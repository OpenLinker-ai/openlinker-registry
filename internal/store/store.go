// Package store defines the persistence interface of the registry and an
// in-memory implementation used by tests and local experiments. The Postgres
// implementation lives in package pgstore; both are exercised by the shared
// conformance suite in package store/storetest.
package store

import (
	"context"
	"time"

	"github.com/OpenLinker-ai/openlinker-registry/internal/model"
)

// Store is the registry persistence boundary. Every mutating method takes the
// audit event describing it and must persist both atomically: if the audit
// row cannot be written, the mutation is rolled back.
//
// A context from model.WithUpstreamGuard makes every audited mutation
// conditional on the upstream's settings being unchanged, checked in the
// mutation's own transaction (ConflictError upstream_config_changed).
type Store interface {
	Ping(ctx context.Context) error

	CreateNamespace(ctx context.Context, ns model.Namespace, audit model.AuditEvent) (model.Namespace, error)
	GetNamespace(ctx context.Context, name string) (model.Namespace, error)
	// SetRole and the roles of CreateToken apply to local namespaces only:
	// an upstream-managed namespace has no members (ConflictError
	// namespace_upstream_managed), so an entry withdrawn there is visible to
	// administrators alone.
	SetRole(ctx context.Context, namespace, subject string, role model.Role, audit model.AuditEvent) error
	RolesForSubject(ctx context.Context, subject string) (map[string]model.Role, error)

	CreateToken(ctx context.Context, t model.Token, roles []model.RoleBinding, audit model.AuditEvent) error
	GetToken(ctx context.Context, id string) (model.Token, error)
	RevokeToken(ctx context.Context, id string, at time.Time, audit model.AuditEvent) error

	GetSkill(ctx context.Context, namespace, name string) (model.Skill, error)
	// Writes on behalf of an upstream (PublishVersion and UpdateSkill in an
	// upstream-managed namespace, UpsertMirroredMCP) never make an entry
	// public while the upstream's mirror visibility is internal: the store
	// reads that setting in the transaction of the write, so a write racing
	// with an administrator lowering it cannot undo the change.
	//
	// PublishVersion creates the skill if needed and appends an immutable
	// version atomically. It returns ConflictError codes: mode_mismatch,
	// source_mismatch, source_already_indexed, version_exists, skill_yanked.
	PublishVersion(ctx context.Context, in model.PublishInput, audit model.AuditEvent) (model.Skill, model.Version, error)
	ListVersions(ctx context.Context, skillID int64) ([]model.Version, error)
	// ListVersionSummaries is ListVersions without what can be large in a
	// version (its file manifest and license text): everything a list of
	// versions shows. A skill may have many versions; code that serves
	// requests lists summaries and reads the one version it needs.
	ListVersionSummaries(ctx context.Context, skillID int64) ([]model.Version, error)
	GetVersion(ctx context.Context, skillID int64, version string) (model.Version, error)
	UpdateSkill(ctx context.Context, skillID int64, p model.SkillPatch, audit model.AuditEvent) (model.Skill, error)
	SetSkillStatus(ctx context.Context, skillID int64, status, reason string, audit model.AuditEvent) (model.Skill, error)
	// SetSkillCurrentVersion makes an existing version (ErrNotFound
	// otherwise) the one the skill presents as its latest (see
	// model.LatestVersion) and gives the skill that version's description.
	// Publishing a version afterwards makes the new version the latest again.
	SetSkillCurrentVersion(ctx context.Context, skillID int64, version string, audit model.AuditEvent) (model.Skill, error)
	SetAlias(ctx context.Context, skillID int64, alias string, audit model.AuditEvent) error
	YankVersion(ctx context.Context, versionID int64, reason string, at time.Time, audit model.AuditEvent) error
	ApproveLicense(ctx context.Context, versionID int64, audit model.AuditEvent) error
	// SetVersionCheck records the result of verifying a version's content
	// read from src (see model.CheckSource). The result is recorded only
	// while the version's content is still at that source, decided in the
	// same statement: a check of a location the version has moved away from
	// (see SetVersionLocatorURL), or made through an upstream whose settings
	// have changed since, says nothing about the version and is dropped
	// without error.
	SetVersionCheck(ctx context.Context, versionID int64, src model.CheckSource, result string, at time.Time) error
	// SetVersionMirrorServed records whether the upstream of a mirrored
	// version serves its content (see model.Version.MirrorServed).
	SetVersionMirrorServed(ctx context.Context, versionID int64, served bool, audit model.AuditEvent) error
	SetVersionMirrorHidden(ctx context.Context, versionID int64, hidden bool, audit model.AuditEvent) error

	// SetVersionLocatorURL records where the content of a URL-indexed
	// version is served now (ErrNotFound for any other version), together
	// with the check that found it there: the caller has verified the
	// content at url at the time at. Versions are read with that URL in
	// their locator from then on; nothing else about the version changes.
	SetVersionLocatorURL(ctx context.Context, versionID int64, url string, at time.Time, audit model.AuditEvent) error

	Search(ctx context.Context, q model.SearchQuery) ([]model.SkillSummary, error)
	// IndexCandidates returns public, listed, active skills with their latest
	// non-yanked version. namespace filters by namespace; aliasOnly limits to
	// skills with a global alias.
	IndexCandidates(ctx context.Context, namespace string, aliasOnly bool) ([]model.IndexCandidate, error)

	// ReferencedArtifacts reports which of the given digests are referenced
	// by any hosted version (used by artifact garbage collection).
	ReferencedArtifacts(ctx context.Context, digests []string) (map[string]bool, error)

	AppendAudit(ctx context.Context, e model.AuditEvent) error
	ListAudit(ctx context.Context, limit int) ([]model.AuditEvent, error)

	// ListNamespaces returns every namespace ordered by name.
	ListNamespaces(ctx context.Context) ([]model.Namespace, error)
	// ListTokens returns every token (newest first). SecretHash is not set.
	ListTokens(ctx context.Context) ([]model.Token, error)
	CreateGateway(ctx context.Context, g model.Gateway, audit model.AuditEvent) error
	ListGateways(ctx context.Context) ([]model.Gateway, []model.GatewayKey, error)
	GatewayForToken(ctx context.Context, tokenID string) (model.Gateway, error)
	AddGatewayKey(ctx context.Context, k model.GatewayKey, audit model.AuditEvent) error
	RevokeGatewayKey(ctx context.Context, consumer, kid string, at time.Time, audit model.AuditEvent) error
	GetGatewayKey(ctx context.Context, consumer, kid string) (model.GatewayKey, error)
	ClaimAssertion(ctx context.Context, consumer, jti string, expires, now time.Time) (bool, error)
	NamespaceForGitHubID(ctx context.Context, githubID int64) (model.Namespace, error)

	ClaimNamespace(ctx context.Context, ns model.Namespace, owner string, audit model.AuditEvent) (model.Namespace, bool, error)
	SetNamespaceTrusted(ctx context.Context, name string, trusted bool, audit model.AuditEvent) error
	ListReview(ctx context.Context, kind, state, afterKind string, afterID int64, limit int) ([]model.ReviewItem, error)
	DecideReview(ctx context.Context, d model.ReviewDecision, audit model.AuditEvent) error
	CreateReport(ctx context.Context, rep model.Report, threshold int, reopenNow bool, audit model.AuditEvent) (model.ReportResult, error)
	ListReports(ctx context.Context, state string, afterID int64, limit int) ([]model.Report, error)
	ResolveReport(ctx context.Context, id int64, state, by string, at time.Time, audit model.AuditEvent) (model.Report, error)
	MoveSkill(ctx context.Context, skillID int64, toNamespace, toName string, expectedRevision int64, audit model.AuditEvent) (model.Skill, error)
	SkillRedirect(ctx context.Context, namespace, name string) (model.Skill, error)

	SetGatewayProjection(ctx context.Context, consumer string, projection bool, audit model.AuditEvent) error
	SetGatewayToken(ctx context.Context, consumer, tokenID string, audit model.AuditEvent) error
	MoveGatewaySubjects(ctx context.Context, from, to string, dryRun bool, audit model.AuditEvent) (model.SubjectMove, error)
	ProjectionNamespace(ctx context.Context, owner string, candidates []string, create bool, audit model.AuditEvent) (model.Namespace, error)
	ApplySkillProjection(ctx context.Context, p model.Projection, audit model.AuditEvent) (model.ProjectionResult, error)
	ApplyMCPProjection(ctx context.Context, p model.Projection, audit model.AuditEvent) (model.ProjectionResult, error)

	// ListMirroredSkills pages through every skill in the namespaces of an
	// upstream, in (namespace, name) byte order, whatever its listing,
	// visibility or status: a mirror reconciles all of them, not only the
	// ones a listing would show.
	ListMirroredSkills(ctx context.Context, upstreamID int64, afterNS, afterName string, limit int) ([]model.Skill, error)
	// ListMirroredMCP is ListMirroredSkills for MCP servers, in name order.
	ListMirroredMCP(ctx context.Context, upstreamID int64, afterName string, limit int) ([]model.MCPServer, error)

	// LockMirror takes the mirror lock of one entry (key names it, for
	// example "skill:<namespace>/<name>") and returns the function that
	// releases it. Reading an entry from its upstream and applying what was
	// read happens under this lock, in every registry process, so an older
	// answer can never be applied after a newer one.
	LockMirror(ctx context.Context, key string) (release func(), err error)

	// --- MCP servers ---

	// PublishMCPVersion creates the server if needed and appends an immutable
	// version atomically, deciding IsLatest under the server row lock. The
	// namespace must be local (not upstream-managed). ConflictError codes:
	// namespace_upstream_managed, mode_mismatch, version_exists,
	// server_name_conflict (another server differs only by letter case).
	PublishMCPVersion(ctx context.Context, in model.MCPPublishInput, audit model.AuditEvent) (model.MCPServer, model.MCPVersion, error)
	// UpsertMirroredMCP stores one mirrored version: it creates the
	// upstream-managed namespace and the server when missing, inserts the
	// version, or updates the status fields and IsLatest of an existing one.
	// The input's visibility and listing are applied to an existing server
	// in the same transaction (which counts as an update).
	// With StatusOnly the server's settings are left alone instead, and only
	// the state of an existing version changes.
	// It returns MirrorCreated, MirrorUpdated or MirrorUnchanged; the audit
	// event is written atomically with a created or updated version and not
	// at all for an unchanged one.
	// ConflictError codes: namespace_upstream_managed (the namespace is local
	// or belongs to another upstream), server_name_conflict, digest_mismatch
	// (the stored version has a different server.json; it is left untouched).
	UpsertMirroredMCP(ctx context.Context, in model.MCPMirrorInput, audit model.AuditEvent) (string, error)
	// GetMCPServer looks a server up by its exact full name.
	GetMCPServer(ctx context.Context, name string) (model.MCPServer, error)
	// GetMCPVersion returns one version; version "latest" resolves to the
	// version flagged IsLatest.
	GetMCPVersion(ctx context.Context, serverID int64, version string) (model.MCPVersion, error)
	// ListMCPVersions returns every version of a server, newest first, with
	// its document. A server may have many large documents: code that
	// serves requests uses ListMCPVersionsPage.
	ListMCPVersions(ctx context.Context, serverID int64) ([]model.MCPVersion, error)
	// ListMCPVersionsPage returns versions of a server, newest first (by
	// publication time, then id), as model.MCPVersionPage selects them.
	ListMCPVersionsPage(ctx context.Context, serverID int64, q model.MCPVersionPage) ([]model.MCPVersion, error)
	// SetMCPStatus changes the status of one version, or of every version
	// when version is "". It returns the number of versions changed. When the
	// latest version is deleted, IsLatest moves to the best remaining
	// non-deleted version (and back when a better version is restored).
	SetMCPStatus(ctx context.Context, serverID int64, version, status, message string, at time.Time, audit model.AuditEvent) (int, error)
	UpdateMCPServer(ctx context.Context, serverID int64, p model.MCPPatch, audit model.AuditEvent) (model.MCPServer, error)
	// SearchMCP lists (server, version) rows; see model.MCPQuery.
	SearchMCP(ctx context.Context, q model.MCPQuery) ([]model.MCPEntry, error)

	// --- upstreams ---

	// CreateUpstream stores a new upstream (ConflictError upstream_exists).
	CreateUpstream(ctx context.Context, u model.Upstream, audit model.AuditEvent) (model.Upstream, error)
	GetUpstream(ctx context.Context, name string) (model.Upstream, error)
	// ListUpstreams returns upstreams ordered by priority, then name.
	ListUpstreams(ctx context.Context) ([]model.Upstream, error)
	// UpdateUpstream changes settings. A change to what is selected or how
	// it is shown (base URL, visibility, allow and deny lists, latest only)
	// clears the sync cursor, so the next sync reads everything again.
	// Lowering visibility to internal takes effect at once: every public
	// entry in the upstream's namespaces becomes internal in the same
	// transaction.
	UpdateUpstream(ctx context.Context, name string, p model.UpstreamPatch, audit model.AuditEvent) (model.Upstream, error)
	// DeleteUpstream removes an upstream that manages no namespace
	// (ConflictError upstream_in_use otherwise).
	DeleteUpstream(ctx context.Context, name string, audit model.AuditEvent) error
	// ClaimUpstreamSync marks the upstream as syncing and returns true unless
	// a sync that started after staleBefore is still running. It is atomic
	// across processes.
	ClaimUpstreamSync(ctx context.Context, id int64, now, staleBefore time.Time) (bool, error)
	// FinishUpstreamSync records a sync result and returns the upstream to
	// idle, atomically with the audit event. The cursor is stored only when
	// the result status is SyncOK.
	FinishUpstreamSync(ctx context.Context, id int64, res model.UpstreamSyncResult, audit model.AuditEvent) error
	// EnsureUpstreamNamespace returns the namespace managed by the upstream,
	// creating it (kind "upstream") when missing. A namespace that is local
	// or managed by another upstream yields ConflictError
	// namespace_upstream_managed. The audit event is written atomically with
	// a creation and not at all when the namespace already exists.
	EnsureUpstreamNamespace(ctx context.Context, name string, upstreamID int64, audit model.AuditEvent) (model.Namespace, error)
}
