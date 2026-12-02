# openlinker-registry

A standalone registry for Agent Skills and MCP servers. One binary, one
PostgreSQL database, a directory for blobs.

It **stores** what you publish to it:

- **Hosted skills**: immutable, content-addressed versions you upload or import
  from a fixed GitHub commit.
- **Indexed skills**: a locator, file manifest and digest for content that
  stays at its source (a GitHub directory, or an entry of another site's
  discovery index).
- **MCP servers**: `server.json` documents, registered by the namespace owner
  or indexed by someone else, with versions and status.

It **forwards to and mirrors other registries** (upstreams): another
openlinker-registry, any registry that speaks the official MCP Registry API
(including `registry.modelcontextprotocol.io`), or a site that publishes an
[agentskills.io discovery index](https://schemas.agentskills.io/discovery/0.2.0/schema.json).
A read of something that is not stored locally can be forwarded to an
upstream; upstreams can also be mirrored on a schedule. Content only flows
in: nothing stored here is ever pushed to an upstream.

It **serves standard clients**: discovery indexes for `npx skills add`, and
the official MCP Registry read API under `/v0.1` (and `/v0`).

The same binary serves a public instance (anonymous reads) and private
deployments (authenticated reads by default, with built-in web pages).

> Status: the registry has its own version numbers; see [Releases](#releases)
> and [CHANGELOG.md](CHANGELOG.md). See also [Not included](#not-included).

## Quick start (private instance)

```sh
cd deploy
cp env.example .env        # set REGISTRY_POSTGRES_PASSWORD and REGISTRY_ADMIN_TOKEN
docker compose up -d --build
```

Open `http://localhost:8080/ui/` and sign in with the admin token. Then, with
`ADMIN=$REGISTRY_ADMIN_TOKEN` and `R=http://localhost:8080`:

```sh
# A namespace and a publishing token for it.
curl -sS -H "Authorization: Bearer $ADMIN" -H 'Content-Type: application/json' \
  -d '{"name":"internal.team","kind":"internal"}' $R/v1/admin/namespaces
curl -sS -H "Authorization: Bearer $ADMIN" -H 'Content-Type: application/json' \
  -d '{"name":"ci","scopes":["skills:read","skills:write"],"roles":[{"namespace":"internal.team","role":"publisher"}]}' \
  $R/v1/admin/tokens          # the token is shown once

# Store a skill and an MCP server.
curl -sS -H "Authorization: Bearer $TOKEN" -H 'Content-Type: text/markdown' \
  --data-binary @SKILL.md "$R/v1/skills/internal.team/my-skill/versions?version=1.0.0"
curl -sS -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  --data-binary @server.json $R/v1/mcp/servers/internal.team

# Forward to and mirror the official MCP Registry.
curl -sS -H "Authorization: Bearer $ADMIN" -H 'Content-Type: application/json' \
  -d '{"name":"official","kind":"mcp-registry","base_url":"https://registry.modelcontextprotocol.io",
       "proxy_on_miss":true,"latest_only":true,"sync_interval_seconds":3600}' $R/v1/admin/upstreams
```

## Boundary

- Skill and MCP content is metadata and bytes. The registry never runs an MCP
  server, never executes skill content and never stores secret values such as
  authentication header values.
- No dependency on any OpenLinker module (SDK, Core, Cloud, CLI, Node or
  Plugin). Dependencies are the Go standard library, `jackc/pgx/v5` and
  `gopkg.in/yaml.v3`. OpenLinker Core is expected to talk to the registry over
  HTTP only.
- The registry never executes skill content. It proves where bytes came from
  and that they were not modified; it does not vouch for their safety.
- Authorization, scheduling and runs stay in OpenLinker Core.

## Building and running

```sh
make build          # bin/openlinker-registry (GOWORK=off is set by the Makefile)
make check          # gofmt check, go vet, go test
make docker         # local image
```

```sh
export REGISTRY_DATABASE_URL='postgres://registry@localhost:5432/registry?sslmode=disable'
export REGISTRY_PUBLIC_URL='https://example.com/registry'
export REGISTRY_ADMIN_TOKEN="$(openssl rand -base64 32)"
bin/openlinker-registry -base-path /registry -mode public
bin/openlinker-registry migrate     # apply migrations and exit
```

Migrations are embedded and applied at startup unless `REGISTRY_AUTO_MIGRATE=false`.

### Configuration

Every flag has an environment variable (`REGISTRY_<NAME>`); flags win.
Secrets are read from the environment only.

| Variable | Flag | Default | Meaning |
|---|---|---|---|
| `REGISTRY_LISTEN` | `-listen` | `:8080` | Listen address |
| `REGISTRY_BASE_PATH` | `-base-path` | `""` | Path prefix such as `/registry` |
| `REGISTRY_DATABASE_URL` | `-database-url` | required | PostgreSQL DSN. The connection pool needs at least 2 connections (`pool_max_conns`, default 4 or the CPU count) |
| `REGISTRY_STORAGE_DIR` | `-storage-dir` | `./data` | Local content-addressed blob store |
| `REGISTRY_PUBLIC_URL` | `-public-url` | required | External URL of the registry root; used in discovery URLs. When a base path is set, its path must end with the base path |
| `REGISTRY_MODE` | `-mode` | `private` | `public` or `private` |
| `REGISTRY_ALLOW_ANONYMOUS_READ` | `-allow-anonymous-read` | `true` if public, else `false` | Anonymous read access |
| `REGISTRY_ALLOW_PUBLIC_VISIBILITY` | `-allow-public` | `true` | Allow `public` visibility |
| `REGISTRY_ADMIN_TOKEN` | env only | unset | Bootstrap admin token (>= 32 chars) |
| `REGISTRY_GITHUB_TOKEN` | env only | unset | Optional read-only GitHub token (sent to the API host only) |
| `REGISTRY_GITHUB_API_URL` | `-github-api-url` | `https://api.github.com` | GitHub API base |
| `REGISTRY_GITHUB_RAW_URL` | `-github-raw-url` | `https://raw.githubusercontent.com` | Raw content base |
| `REGISTRY_GITHUB_WEB_HOST` | `-github-web-host` | `github.com` | Host accepted in source URLs |
| `REGISTRY_GITHUB_TIMEOUT` | `-github-timeout` | `20s` | Per-request timeout |
| `REGISTRY_MAX_UPLOAD_BYTES` | `-max-upload-bytes` | 16 MiB | Upload body limit |
| `REGISTRY_MAX_FILES` / `_MAX_FILE_BYTES` / `_MAX_TOTAL_BYTES` | flags | 256 / 2 MiB / 16 MiB | Skill limits |
| `REGISTRY_CACHE_MAX_AGE` / `_CACHE_MAX_BYTES` | flags | `720h` / 1 GiB | Evictable cache for indexed content |
| `REGISTRY_VERIFY_INTERVAL` | `-verify-interval` | `1h` | Cached indexed content is served only this long after the last successful source verification (`0` = verify on every read) |
| `REGISTRY_ARTIFACT_GC_GRACE` | `-artifact-gc-grace` | `24h` | Unreferenced hosted artifacts (left by failed publishes) older than this are deleted hourly. GC and publishes of the same digest are serialized by an in-process per-digest lock, so one registry process must own a storage directory |
| `REGISTRY_UI` | `-ui` | `true` if private, else `false` | Built-in web pages under `/ui/` |
| `REGISTRY_UPSTREAM_TOKEN_<NAME>` | env only | unset | Bearer token for the upstream `<name>` (upper-cased, `-` as `_`). Never stored in the database; sent only to that upstream's own origin |
| `REGISTRY_UPSTREAM_ALLOW_CIDRS` | `-upstream-allow-cidrs` | empty | Private networks upstreams may live in. Public addresses are always allowed; everything else is refused at connect time |
| `REGISTRY_UPSTREAM_ALLOW_HTTP` | `-upstream-allow-http` | `false` | Allow `http://` upstream URLs |
| `REGISTRY_UPSTREAM_TIMEOUT` | `-upstream-timeout` | `30s` | Per-request timeout for upstreams |
| `REGISTRY_BACKGROUND_SYNC` | `-background-sync` | `true` | Run scheduled upstream syncs in this process |
| `REGISTRY_RATE_LIMIT_READ` / `_WRITE` / `_FORWARD` | flags | 600 / 60 / 30 | Requests per client per minute: reads, writes, and misses forwarded to upstreams (`0` = unlimited). Clients are the token subject, or the address when anonymous. Limits are per process |
| `REGISTRY_RATE_LIMIT_AUTH_FAILURES` | `-rate-limit-auth-failures` | 30 | Failed authentications per client address per minute. An address over the limit is refused without a token lookup until its failures age out, requests with a valid token included |
| `REGISTRY_TRUSTED_PROXIES` | `-trusted-proxies` | empty | Reverse proxies whose `X-Forwarded-For` identifies the client |
| `REGISTRY_ASSERTION_AUDIENCE` | `-assertion-audience` | the public URL | The `aud` that gateway user assertions must carry |
| `REGISTRY_REVIEW` | `-review` | `true` if public, else `false` | Hold new namespaces' first entries and every indexed entry for review |
| `REGISTRY_REPORT_THRESHOLD` | `-report-threshold` | 3 | Distinct open reports that send an approved entry back to review |

## Releases

The registry has its own version numbers, as the other OpenLinker component
repositories do. A release is a `v*` tag pushed to this repository; the push
starts `.github/workflows/release.yml`, which:

1. runs gofmt, `go vet` and the test suite (with PostgreSQL) on the tagged
   commit, and publishes nothing if they fail;
2. pushes a `linux/amd64` + `linux/arm64` image to
   `ghcr.io/openlinker-ai/openlinker-registry`, tagged `sha-<first 12 of the
   commit>` and the release tag; `latest` moves only for a tag without a
   pre-release suffix;
3. attaches archives for Linux, macOS and Windows (amd64 and arm64), each
   with a `.sha256` file, to a GitHub release of the same tag. A tag with a
   suffix (`v0.1.0-rc.1`) is published as a pre-release.

```sh
openlinker-registry version   # openlinker-registry v0.1.0 (<commit>)
```

The `listening` log line carries the same version and commit. An ordinary
local build (`make build`, `docker build`) says `dev`. Only a tag push is a
release: running the workflow by hand, on a branch or on a tag, publishes
only the `sha-` image and keeps the archives as workflow artifacts, both
stamped `sha-<first 12 of the commit>`; the archive CI packages as a smoke
test is stamped `ci`.

[RELEASE.md](RELEASE.md) has the checklist and explains how the OpenLinker
parent repository, which pins a commit of this repository, relates to these
tags. [CHANGELOG.md](CHANGELOG.md), the Releases page and the package list of
this repository show what has actually been published.

## API summary

All paths are relative to the base path. Authentication is
`Authorization: Bearer olr_<id>_<secret>` (or the bootstrap admin token).
Errors are `{"error":{"code","message"[,"source_url"]}}`.

### Read

| Method and path | Notes |
|---|---|
| `GET /v1/skills?q=&namespace=&mode=&compatible=&limit=&cursor=` | List/search, filtered by caller visibility; unlisted and yanked skills excluded |
| `GET /v1/skills/{ns}/{name}` | Detail and versions |
| `GET /v1/skills/{ns}/{name}/versions/{v}` | Manifest, license, source/locator, check result, content access |
| `GET …/versions/{v}/artifact` | Stored artifact (`SKILL.md`, canonical tar, or Core bundle JSON) |
| `GET …/versions/{v}/archive.tar.gz` | Deterministic `.tar.gz` of the canonical tar (used by discovery) |
| `GET …/versions/{v}/files/{path}` | One UTF-8 file as `text/plain` |
| `GET /.well-known/agent-skills/index.json` | Site index: only entries with an admin-assigned global alias |
| `GET /ns/{ns}/.well-known/agent-skills/index.json` | Namespace index |
| `GET /healthz`, `GET /readyz` | Liveness, database readiness |

Visibility: `public` (anyone), `internal` (any authenticated caller with a
read or write scope), `private` (callers with a role in the namespace).
Invisible entries return 404 on every read path.

### Publish (publisher role and `skills:write`)

| Method and path | Notes |
|---|---|
| `POST /v1/skills/{ns}/{name}/versions?version=&visibility=&listed=&license=` | Body is the artifact. `Content-Type`: `text/markdown` (single SKILL.md), `application/x-tar`, `application/gzip`, `application/zip`, or `application/vnd.openlinker.skill-bundle.v1+json` (canonical Core bundle; digest-compatible with Core) |
| `POST /v1/skills/{ns}/github-imports/preview` | `{"url","ref"}` → commit, tree SHA, manifest, digests. No writes |
| `POST /v1/skills/{ns}/github-imports` | Hosted import; requires `commit` and `expected_tree_sha` from the preview |
| `POST /v1/skills/{ns}/indexes/preview`, `POST /v1/skills/{ns}/indexes` | Same, but indexed: only locator, manifest and digests are stored |
| `POST /v1/skills/{ns}/{name}/deprecate`, `…/yank`, `…/versions/{v}/yank` | Optional `{"reason"}` |
| `PATCH /v1/skills/{ns}/{name}` | Owner role: `{"visibility","listed"}` |

### MCP servers

| Method and path | Notes |
|---|---|
| `GET /v1/mcp/servers?q=&namespace=&mode=&version=&limit=&cursor=` | One row per server at its latest version (`version=all` for every version) |
| `GET /v1/mcp/servers/{ns}/{name}`, `…/versions/{v}` | Detail with versions; one version (`latest` allowed) |
| `POST /v1/mcp/servers/{ns}?visibility=&listed=&indexed=` | Body is a `server.json`; its name must be `{ns}/…`. `indexed=true` marks an entry not published by the server's author. Publisher role |
| `POST /v1/mcp/servers/{ns}/{name}/status`, `…/versions/{v}/status` | `{"status":"active\|deprecated\|deleted","message"}` for all versions or one |
| `PATCH /v1/mcp/servers/{ns}/{name}` | Owner role: `{"visibility","listed"}` |
| `GET /v0.1/servers?search=&cursor=&limit=&updated_since=&version=&include_deleted=` | Official MCP Registry list: one record per version ordered by name then version; `version=latest` for latest only; `updated_since` includes deletions |
| `GET /v0.1/servers/{serverName}/versions`, `…/versions/{version\|latest}` | Official read endpoints; `serverName` is URL-encoded (`io.github.a%2Fb`); a decoded slash is accepted too |
| `POST /v0.1/publish` | Body is a `server.json`; authorized by a registry token with the publisher role in the name's namespace |

Every `/v0.1` path is also served under `/v0`. Responses follow the official
shapes (`{"servers":[{"server":…,"_meta":{"io.modelcontextprotocol.registry/official":…}}],"metadata":{"nextCursor","count"}}`,
errors `{"error":"…"}`); this registry's own facts (mode, upstream, digest) are
under `_meta["ai.openlinker.registry/entry"]`.

### Admin (`admin` scope or bootstrap token)

`POST /v1/admin/namespaces`, `GET /v1/admin/namespaces`,
`POST /v1/admin/namespaces/{ns}/roles`,
`POST /v1/admin/tokens` (returns the plaintext once), `GET /v1/admin/tokens`,
`POST /v1/admin/tokens/{id}/revoke`,
`PUT /v1/admin/skills/{ns}/{name}/alias`,
`POST /v1/admin/skills/{ns}/{name}/versions/{v}/approve-license`, `GET /v1/admin/audit`.
`GET /v1/whoami` describes the caller.

Upstreams: `GET|POST /v1/admin/upstreams`, `GET|PATCH|DELETE /v1/admin/upstreams/{name}`,
`POST /v1/admin/upstreams/{name}/sync[?wait=true]`.

## Gateways: reads on behalf of OpenLinker users

An OpenLinker Core (or any service the operator trusts) can read on behalf of
its signed-in users. The operator registers it as a **gateway**: an API token
with `skills:read` (not `admin`), the Ed25519 public keys it signs with, and
the identities it may vouch for.

```sh
curl -sS -H "Authorization: Bearer $ADMIN" -H 'Content-Type: application/json' \
  -d '{"consumer":"core","token_id":"<token id>","identities":["openlinker","github"]}' $R/v1/admin/gateways
curl -sS -H "Authorization: Bearer $ADMIN" -H 'Content-Type: application/json' \
  -d '{"kid":"k1","public_key":"<base64 Ed25519 public key>"}' $R/v1/admin/gateways/core/keys
```

`GET /v1/admin/gateways` lists gateways and keys;
`POST /v1/admin/gateways/{consumer}/keys/{kid}/revoke` revokes one key. Several
keys can be active at once, for rotation.

### The consumer name is part of every user's identity

A user who arrives through a gateway is `openlinker:<consumer>:<sub>`: grants
to that subject, and the `ai.openlinker.*` namespace the user claimed, belong
to that consumer. Registering the same Core under a new consumer therefore
signs every user in as someone else, and their earlier roles stop applying
without any error. Keep the consumer name and change what it is bound to
instead:

- **New token** (for example one that adds `skills:write`):
  `PATCH /v1/admin/gateways/{consumer}` with `{"token_id":"<id>"}`. The token is
  checked as at creation (active, `skills:read`, not `admin`, not bound to
  another gateway). Roles granted to the old `token:<id>` move to the new
  token, keeping the higher one where both hold a role. From then on the old
  token is an ordinary token: switch the gateway's configuration to the new
  token, then revoke the old one (`POST /v1/admin/tokens/{id}/revoke`).
- **New signing key:** add it next to the old key and revoke the old key later.

When a deployment has already switched to another consumer,
`POST /v1/admin/gateways/{to}/move-subjects` with
`{"from":"<old consumer>","dry_run":true}` reports what would move:

```json
{"from":"core","to":"core-catalog","dry_run":true,"roles":4,"merged":1,"namespaces":1,"conflicts":[]}
```

Without `dry_run` it rewrites, in one transaction, every role of an
`openlinker:<from>:<sub>` subject to `openlinker:<to>:<sub>` (where both hold a
role in the same namespace the higher one stays; `merged` counts these) and
the owner of every `ai.openlinker.*` namespace claimed under `<from>`. The old
subjects keep nothing. When a user already owns an `ai.openlinker.*`
namespace under `<to>`, that is a conflict (`conflicts` lists the namespaces
that would move): the move is refused with `409 subject_conflict` until an
administrator resolves it. Running it again moves nothing. `<to>` must be a
registered gateway; `<from>` need not be. The move only renames subjects, so
it is right only when both consumers vouch for the same user ids (the same
Core). It does not touch projected entries, which stay managed by the gateway
that projected them, `github:<id>` grants, or the audit log.

The gateway sends its own token in `Authorization` and, for a signed-in user,
`OpenLinker-User-Assertion: <JWS>` (compact, `alg` `EdDSA`, `typ`
`openlinker-user-assertion+jwt`, `kid`) with these claims:

| Claim | Meaning |
|---|---|
| `aud` | `REGISTRY_ASSERTION_AUDIENCE` |
| `cid` | The gateway's consumer name; must match the token |
| `sub` | The user's id at the gateway (a UUID) |
| `gh` | Optional numeric GitHub account id, when the gateway knows it from GitHub sign-in |
| `act` | Allowed actions: `read`, `import`, `write` |
| `req` | `m` method, `t` target (escaped path including the base path, then the query sorted by key and form-encoded with `+` for spaces; no `?` when empty), `bh` hex sha256 of the body (of the empty string for `GET`) |
| `iat`, `exp` | Seconds; at most 60 s apart; ±30 s clock skew |
| `jti` | 16–128 URL-safe characters, accepted once: kept in PostgreSQL until a minute after the end of the skew window, so a replay is refused for as long as the assertion could be accepted, also by another replica or after a restart |

Any failure is `401 assertion_invalid`. An assertion without a gateway token,
or with an ordinary or admin token, is refused.

What the caller may see and do:

- **Gateway token alone:** public entries, plus entries in namespaces where the
  token itself holds a role (grant a `reader` role to share a namespace with
  a gateway). Not `internal` entries.
- **With an assertion:** additionally `internal` entries, and `private` entries
  in namespaces where the **user** holds a role. User roles come from grants
  to `openlinker:<consumer>:<sub>` (gateways allowed `openlinker`) or
  `github:<id>` (gateways allowed `github`), and, for `github`, ownership of the
  `io.github` namespace bound to that account id.
- **Writes** use only the user's roles, need `write` in `act` and the
  `skills:write` scope on the token; the gateway's own roles never allow a
  write.
- **Import read:** `GET …/versions/{v}/artifact?purpose=import` is for
  gateways. An indexed version is always re-read from its source and
  verified for this request (the recently-verified cache is not used), so an
  import never takes bytes that no longer match the source. With `import` in
  `act`, it also returns the artifact of an indexed version whose license
  does not allow this registry to redistribute it (the user's gateway takes a
  private copy, as if from the source). Visibility, yanks and status still
  apply; the response is `private, no-store`.
- **Signed queries** must not repeat a parameter; a malformed or repeated
  query is refused.

## Review, reports and claims

With `REGISTRY_REVIEW` on (the default in public mode):

- A new entry waits for review (`pending`) when its namespace is not yet
  trusted. Every **indexed** entry waits, and so does each new version of it,
  because its content comes from someone else's source. New versions of an
  approved registered or hosted entry stay approved. Administrators' own
  writes and mirrors are not reviewed.
- An entry that is `pending` or `rejected` is readable only by administrators
  and by members of its namespace: holders of a role through their own token,
  or asserted users with a role. A role granted to a **gateway token** (a share)
  does not count, so neither the gateway nor any of its users sees it. This
  holds on every read path, `purpose=import`, discovery indexes, `/v0` and
  `/v0.1` included. Responses present such an entry's `visibility` as
  `private` and add `review: {state, reason, visibility}` with the requested
  visibility; a downstream mirror therefore never copies it, and withdraws an
  approved entry that goes back to review.
- `GET /v1/admin/review?state=pending&kind=` lists the queue;
  `POST /v1/admin/review/skills/{ns}/{name}` or `…/mcp/servers/{ns}/{name}`
  with `{"decision":"approve"|"reject","revision","reason","trust_namespace"}` decides.
  `revision` is the entry's `review_revision` as the reviewer saw it (in the
  queue and in `review.revision`); every new version and every reopening by
  reports increases it, so an approval of what was seen cannot publish a
  version submitted afterwards (`409 review_stale`).
  A trusted namespace publishes its next entries directly;
  `PATCH /v1/admin/namespaces/{ns}` `{"review_trusted":false}` revokes that.
  A rejected entry goes back to `pending` when a new version is published.
- `POST /v1/reports` `{"kind":"skill"|"mcp","namespace","name","version","category","details"}`
  (categories `malware`, `credential`, `license`, `spam`, `impersonation`,
  `other`) needs a token or a gateway user assertion and an entry the caller
  can see. One open report per reporter and entry. When the distinct open
  reporters of an approved entry reach `REGISTRY_REPORT_THRESHOLD`, it goes
  back to review; a report by an administrator does so at once. With review
  off, reports are only recorded for administrators and never hide an entry. Reports are
  kept per entry and survive a claim. `GET /v1/admin/reports?state=open`,
  `POST /v1/admin/reports/{id}/resolve` `{"resolution":"dismissed"|"actioned"}`.

Through a gateway user assertion with `write` (and a gateway token with
`skills:write`):

- `POST /v1/namespaces` `{"name"}` creates `ai.openlinker.<handle>` (public
  instance, gateways allowed `openlinker`; 3–39 of `a-z 0-9 -`, reserved names
  refused; one per user, never renamed) owned by the user, or
  `io.github.<login>` (gateways allowed `github`; the registry looks the
  asserted numeric id up on GitHub, and the login must match and be a personal
  account). Repeating it for one's own namespace returns it (200).
- `POST /v1/skills/{ns}/{name}/claim` `{"name"?}` moves an entry indexed from
  GitHub into the `io.github.<login>` namespace of the repository's owner,
  checked by the **numeric repository id** recorded when the entry was
  indexed (entries indexed before that was recorded cannot be claimed), and by
  the owner being the asserted personal account. Organization repositories
  cannot be claimed this way. The entry keeps its versions, digests, review
  state and reports and is marked `claimed`; the indexer loses write access.
  The old coordinates answer `308` to the new ones for reads and are reserved
  for good: no publish can take them again. When the name is taken in the
  author's namespace the claim is `409 claim_name_taken` (pass another
  `name`); entries are never merged, because versions never move between
  entries. A write authorized against the old namespace that arrives after a
  claim fails with `409 entry_moved`.

## Projection from OpenLinker Core

A gateway the administrator marks with `{"projection": true}`
(`PATCH /v1/admin/gateways/{consumer}`) can mirror what an OpenLinker Core
publishes, one way. Every request carries a user assertion whose `act`
includes `project` (the owner is the assertion's `sub`) and a gateway token
with `skills:write`; only public instances accept projections.

| Method and path | Body | Effect |
|---|---|---|
| `PUT /v1/projections/skills/{name}/versions/{v}?license=` | Core bundle | Immutable version, created hidden; same bytes again is 200, other bytes 409 |
| `PUT /v1/projections/skills/{name}` | `{op, revision, phase, owner:{sub}, state, listed, versions, current_version, display, legacy}` | The entry's complete state |
| `PUT /v1/projections/mcp/{name}` | `{op, revision, phase, owner:{sub}, state, listed, version, server, metadata, metadata_revision, legacy}` | The MCP server's complete state; a new `version` adds an immutable version |
| `GET /v1/projections/skills/{name}`, `GET /v1/projections/mcp/{name}` | — | The managed entry's projection state (revision, phase, hidden, listed, visible and ingested versions with digests, review state), for its own gateway and owner only; used for reconciliation |
| `POST /v1/projections/validate` | Core bundle | `{ok, code, message}` without writing |
| `POST /v1/projections/namespaces/preflight` | `{subjects}` | The namespace each owner would use, or a conflict |

- Entries go to the owner's generated `ai.openlinker.u<first 12 (or 16) hex
  digits of the owner id>` namespace, or, when the owner had an
  `ai.openlinker.*` handle before the first projection, to that handle. Once
  generated, the namespace never changes, also after a later handle claim.
  Generated names are reserved from self-service.
- Projected entries are managed: only the same gateway and owner may project
  them; ordinary writes, settings changes, claims and indexing are
  `409 managed_by_core`, also for administrators, who can still review,
  reject, deprecate and yank.
- A state applies only when its `(revision, phase)` is newer than the last
  one; `op` replays return the first answer, also when they arrive at once.
  A state for an entry that does not exist yet records a hidden tombstone
  with its revision (a visible one then answers `409 version_missing`), so
  older requests cannot reveal it. An MCP state checks its revision before it
  writes its version, in the same transaction.
- `state: hidden`, and versions left out of `versions`, are hidden from
  everyone but administrators on every read path (stronger than any role or
  share), reversibly. Projection never changes the review state: new entries
  start approved, later holds stay.
- `license=LicenseRef-openlinker-platform-terms` stores an approved custom
  license, for projected versions only.
- `legacy` (at most 4 KiB) and an MCP server's `metadata` (at most 64 KiB)
  with `metadata_revision` appear only in details, under `_meta` keys
  `ai.openlinker/legacy`, `ai.openlinker/metadata` and
  `ai.openlinker/metadata_revision`. Display descriptions follow the SKILL.md
  limit of 2000 characters; `validate` applies the same admission as
  ingestion.
- Mirrors hide versions that disappear from their upstream and show them
  again when they return, also past the version cap. An older version that
  was hidden upstream when the mirror first synced is backfilled once it
  returns; the latest version still follows the upstream.
- `display.name` is shown as `display_name` on projected entries; the path
  keeps the generated name. Namespace allocation and handle claims for one
  owner are serialized.

## Upstreams: forwarding and mirroring

```json
{"name": "hub", "kind": "openlinker-registry", "base_url": "https://registry.example.com",
 "proxy_on_miss": true, "sync_interval_seconds": 3600, "visibility": "internal",
 "namespace_allow": ["com.example.*"], "namespace_deny": [], "priority": 100}
```

| Kind | Upstream | What is mirrored |
|---|---|---|
| `openlinker-registry` | Another openlinker-registry | Skills (through `/v1`) and MCP servers (through `/v0.1`) |
| `mcp-registry` | Any registry with the official MCP read API | MCP servers; `latest_only` keeps one version per server |
| `agent-skills` | A site with `/.well-known/agent-skills/index.json` | Its skills, into the local `target_namespace`; each digest becomes version `sha-<12 hex>`, and the digest the index names now is the latest version (also when the site returns to earlier content). A file that moves without changing is read from its new URL once that URL serves the recorded bytes. An entry that leaves the index is withdrawn and returns when it is listed again |

- **Forward on miss** (`proxy_on_miss`): a direct read of a skill, a version
  of a mirrored skill, or an MCP server version that is not stored here is
  looked up on the upstreams, in priority order, and the answer is mirrored.
  An upstream is only consulted for callers who could see what it mirrors:
  an anonymous caller never makes the registry reach out to an upstream whose
  entries are `internal`. Listings and search only show what is already here,
  so use a sync interval for a complete catalogue.
- **Sync** (`sync_interval_seconds`, or `POST …/sync`). An
  openlinker-registry is read in full on every run: its listing, then the
  detail of every skill, then every entry mirrored earlier that the listing
  no longer shows. The official MCP registry is read in full once and
  incrementally afterwards with `updated_since` (the watermark is the newest
  update stored, never later than the start of the run). Status changes,
  yanks of any version and deletions propagate. With `latest_only` a full run
  takes latest versions only; changes to versions that are mirrored still
  arrive. A malformed entry is skipped, not fatal. A skill with a version
  that cannot be recorded here (not served yet, malformed, or beyond this
  instance's limits) waits for a later run, newer versions included, so
  versions are never recorded out of order or left out. A skill with more
  versions than this instance imports (1000) gets no new versions, but still
  follows the upstream's restrictions and yanks. The content of a recorded
  MCP version never changes; when the upstream's document for it is
  malformed or differs, its status and the server's visibility still follow
  the upstream (counted as `mcp_state_only`). A change the
  upstream could not confirm holds the watermark until it is applied, and
  nothing is taken as removed on the word of a list that could not be read
  completely. A server whose version history is too large for one response
  is reconciled version by version. When the upstream answers one entry with
  an error or a redirect (redirects are never followed), that entry waits for a later run and the sync goes on with the
  rest; a refusal of this instance (`401`, `403`) or an upstream that cannot
  be reached ends the run. For a discovery index that also holds for the
  files the site serves itself; a file on another host that cannot be
  fetched only leaves that entry out. When the upstream throttles a sync
  (`429`), the sync waits for `Retry-After` and continues. One run per
  upstream is active at a time, across replicas. Changing what an upstream selects (URL,
  allow and deny lists, `latest_only`, `visibility`) starts the next sync
  from scratch.
- **A mirror never shows an entry more widely than its upstream does.** An
  openlinker-registry upstream states each entry's visibility and listing:
  `internal` entries stay `internal`, unlisted ones stay unlisted, `private`
  ones are not mirrored. Restrictions are applied before anything new is
  recorded, on a forwarded read as well as at a sync. An entry the upstream
  stops sharing is **withdrawn**: it becomes private and unlisted here (only
  administrators still see it, cached bytes included) and comes back if the
  upstream shares it again. `visibility` on the upstream is the widest a
  mirrored entry can be; lowering it to `internal` applies at once to what
  is already mirrored. Entries of a namespace that the allow and deny lists
  no longer select are withdrawn at the next sync, because nothing is read
  for them any more; they come back when the namespace is selected again. For a discovery
  index the lists apply to its `target_namespace`.
- **Use the right kind.** Another openlinker-registry must be configured as
  `openlinker-registry`; as `mcp-registry` its sync is refused, because that
  kind follows the official change feed, which carries no visibility.
- **Order.** Reading an entry from its upstream and applying the answer
  happen under a per-entry lock shared by all registry processes, so a sync
  and a forwarded read cannot apply their answers in the wrong order. An
  entry that arrives with a listing page, which was read some time earlier,
  may add a version or narrow who sees a server; anything else (a wider
  visibility, a changed status) is confirmed by reading the entry again
  under the lock.
- **Mirrored entries are read-only here**, for administrators too: they
  follow their upstream, and nobody can be given a role in a mirrored
  namespace. Writes made by a sync obey the upstream's settings as they are
  when the write happens, so lowering `visibility` during a running sync
  holds. A skill is mirrored with all of its versions, in
  the upstream's order (skills with more than 1000 versions are skipped).
- **Bytes are pulled through and verified.** Mirroring a skill records its
  metadata; the artifact is fetched from the upstream on first read, checked
  against the recorded sha256 digest and file manifest, then cached. A
  mismatch is recorded as `source_changed` and nothing is served.
- **A mirror serves no more than its source.** Whether artifact bytes and
  file text may be served is taken from the upstream's own answer, and
  followed when it changes (the upstream approves a custom license).
- **Ownership.** Mirrored entries keep their upstream namespace, which
  becomes read-only here and belongs to that one upstream. A namespace that
  exists locally is never forwarded or overwritten; conflicts are counted in
  the sync result. Mirrored entries are `public` or `internal`, never private.
- **Outbound safety.** Upstream URLs must be https and resolve to public
  addresses unless explicitly allowed; the connected address is checked after
  DNS resolution, redirects are not followed, responses are size-capped.
  Tokens are sent only to the upstream's own origin. URLs found inside an
  upstream's data are fetched under the same policy, without the token unless
  they are on the upstream's origin. A discovery entry whose URL has a query
  string or userinfo is skipped: that is where tokens and signatures travel,
  and the registry republishes entry URLs.
- **Untrusted bytes.** An artifact pulled from an upstream is decoded with
  every size checked before memory is allocated, and a tar is accepted only
  if it is exactly the canonical tar of its files.
- **MCP documents** from upstreams are validated leniently; credentials
  (secret values and URL userinfo) are removed before storing, so the stored
  digest is this registry's.
- **Audit.** Every mirrored write is audited in the same transaction as the
  write, like any other.

## Built-in pages

Private instances serve read-only pages under `/ui/`: skills, MCP servers
(with a client configuration snippet), and upstream status for administrators.
English and Chinese, chosen by `Accept-Language`. No scripts and no third-party
resources. Sign-in takes an API token and keeps it in an `HttpOnly`,
`SameSite=Strict` cookie scoped to `/ui/`; the JSON API never reads that
cookie, so downloads offered by the pages are served under `/ui/` as well. The public instance leaves pages to the site in front of it
(`REGISTRY_UI=true` enables them when the registry has its own origin).

## Key rules

- **MCP servers.** Names follow the official pattern `<namespace>/<name>`; the
  namespace part (lowercased) must be a namespace of this registry, and names
  that differ only by letter case are rejected. Published documents are
  validated against the official `server.json` rules (2025-12-11), stored
  byte for byte in canonical form, and identified by the sha256 of those
  bytes. Versions are immutable; only status changes. "Latest" is the highest
  semantic version that is not deleted, or the most recently published when
  versions are not semantic. A document carrying a credential is rejected: a
  literal value on an input flagged `isSecret` or named like a credential
  (`Authorization`, `Cookie`, names ending in `token`, `secret`, `password`,
  `api_key`, …, as a header, environment variable, argument or variable
  name), a URL with userinfo, or a URL query or fragment parameter named
  like a credential. A `{variable}` placeholder is fine, but the variable
  it names is then a credential too and may not carry a literal value or
  default either. That is the extent of the check: free text and the values
  of inputs that are neither flagged nor named like credentials are not
  inspected, because the registry cannot know that an arbitrary string is a
  secret.
- **Names.** Skill names are slugs (`[a-z0-9]+(-[a-z0-9]+)*`, max 64).
  Namespaces are lowercase reverse-DNS: `io.github.<login>` (bound to the
  numeric GitHub id, which must be unique), `ai.openlinker.<handle>` (public
  instance only), `internal.<team>` (private instance only) or a reverse
  domain (verification not implemented yet).
- **Immutability and audit.** Versions never change; only review, check and
  yank fields may be updated, enforced by database triggers (UPDATE, DELETE and
  TRUNCATE). The audit table is append-only, and every mutation writes its
  audit row in the same transaction: if auditing fails, the request fails.
- **Archives.** Uploads are bounded by file count, per-file and total size,
  and a cap on every decompressed byte (headers, PAX/GNU metadata, padding).
  Gzip streams must end cleanly with a valid checksum; trailing data is
  rejected.
- **Caching.** Only anonymous requests for public content on an instance with
  anonymous reads get `Cache-Control: public, max-age=60`; everything else is
  `private, no-store`. Responses carry `Vary: Authorization`.
- **GitHub.** URLs take the ref as one path segment; refs containing `/` are
  rejected (use a commit SHA). The registry resolves to a 40-hex commit, lists
  `git/trees/{commit}:{path}?recursive=1`, rejects truncated trees, symlinks
  and submodules, enforces limits before downloading, fetches raw bytes from the
  raw host and verifies each file's git blob SHA-1 over the raw bytes. Imports
  must present the previewed `commit` and `expected_tree_sha`. Outbound requests
  go only to the configured API and raw hosts and never follow redirects.
- **Canonical tar.** Paths sorted bytewise, explicit directory entries, files
  0644 / directories 0755, uid/gid 0, empty user/group names, mtime 0, no PAX
  or GNU headers, over-long paths rejected, two trailing zero blocks. Written by
  the registry's own encoder so bytes cannot drift with Go releases.
- **Licenses (indexed content).** Redistributable SPDX: full text and cached
  artifact served. `custom`: only after admin approval. `unknown`: metadata,
  manifest and source link only. Hosted `public` skills need an SPDX license or
  `custom` with non-empty text (`license_text` or a root LICENSE file), which is
  stored and returned as `license.text`; `unknown` can only be `internal` or
  `private`. Indexed entries take the license from the SKILL.md frontmatter.
  Indexed content is re-verified against the source once the verification
  interval has passed, even if the bytes are cached.
- **Discovery.** Only `public`, listed, active skills whose latest non-yanked
  version is eligible: hosted entries, single-file indexed entries (raw URL at
  the commit), and multi-file indexed entries whose license permits
  redistribution and whose last source check did not fail. No URL contains
  credentials or signed parameters. A namespace index for an unknown namespace
  is the same empty index as for a namespace without public entries.
  Duplicate-source conflicts do not name the existing entry.

## Not included

GitHub OAuth login on the registry itself, organization namespaces through a
gateway, GitHub Actions OIDC, enterprise OIDC single sign-on, DNS/HTTP
namespace verification (and so claims of MCP remotes by domain), merging a
claimed entry into an existing one, entry-level shares, offline bundles, publisher
signatures, S3 storage (the interface exists; blobs are on local disk, so one
process owns a storage directory), rate limits shared between replicas,
indexing a single arbitrary URL by hand (discovery indexes are synced as
upstreams), write access from the built-in pages.

## Tests

`go test ./...` runs unit tests and the end-to-end HTTP suite on an in-memory
store with a fake GitHub server (no network). Set
`REGISTRY_TEST_DATABASE_URL` to also run the same suite and trigger tests on
PostgreSQL; each test uses its own schema and drops it afterwards.

## License

Apache-2.0
