package apitest

import (
	"strings"
	"testing"

	"github.com/OpenLinker-ai/openlinker-registry/internal/store"
)

func runGatewayIdentity(t *testing.T, newStore func(t *testing.T) store.Store) {
	e := NewEnv(t, newStore(t), Options{})
	for _, ns := range []map[string]any{
		{"name": "io.github.team", "kind": "github", "github_id": 11},
		{"name": "io.github.shared", "kind": "github", "github_id": 12},
		{"name": "io.github.both", "kind": "github", "github_id": 13},
	} {
		e.Expect(e.Do("POST", "/v1/admin/namespaces", AdminToken, "", ns), 201, "ns")
	}
	pub := e.token([]string{"skills:read", "skills:write"}, []map[string]string{
		{"namespace": "io.github.team", "role": "publisher"}, {"namespace": "io.github.shared", "role": "publisher"}, {"namespace": "io.github.both", "role": "publisher"}})
	for _, ns := range []string{"io.github.team", "io.github.shared", "io.github.both"} {
		e.Expect(e.Do("POST", "/v1/skills/"+ns+"/priv/versions?version=1&visibility=private", pub, "text/markdown", md("priv", "Private", "MIT")), 201, "upload "+ns)
	}
	grant := func(ns, subject, role string) {
		t.Helper()
		e.Expect(e.Do("POST", "/v1/admin/namespaces/"+ns+"/roles", AdminToken, "", map[string]any{"subject": subject, "role": role}), 200, "grant "+subject)
	}
	patch := func(consumer string, body map[string]any) Resp {
		return e.Do("PATCH", "/v1/admin/gateways/"+consumer, AdminToken, "", body)
	}
	move := func(to string, body map[string]any) Resp {
		return e.Do("POST", "/v1/admin/gateways/"+to+"/move-subjects", AdminToken, "", body)
	}
	newToken := func(name string, scopes ...string) string {
		t.Helper()
		r := e.Expect(e.Do("POST", "/v1/admin/tokens", AdminToken, "", map[string]any{"name": name, "scopes": scopes}), 201, "token "+name)
		return r.JSON["id"].(string)
	}
	code := func(r Resp, want string) {
		t.Helper()
		if errCode(r) != want {
			t.Fatalf("code %q, want %q: %s", errCode(r), want, r.Body)
		}
	}

	t.Run("replacing the gateway token keeps the consumer and its users", func(t *testing.T) {
		g := newGateway(t, e, "keep", []string{"skills:read"}, []string{"openlinker", "github"})
		grant("io.github.team", "openlinker:keep:"+otherUser, "reader")
		grant("io.github.shared", "token:"+g.tokenID, "reader")
		as := func(x *Assertion) { x.Sub, x.GH = otherUser, "" }
		e.Expect(g.read("/v1/skills/io.github.team/priv", as), 200, "granted before")

		r := e.Expect(e.Do("POST", "/v1/admin/tokens", AdminToken, "", map[string]any{"name": "keep-2", "scopes": []string{"skills:read", "skills:write"}}), 201, "new token")
		next := g
		next.token, next.tokenID = r.JSON["token"].(string), r.JSON["id"].(string)
		r = e.Expect(patch("keep", map[string]any{"token_id": next.tokenID}), 200, "replace token")
		if r.JSON["consumer"] != "keep" || r.JSON["token_id"] != next.tokenID {
			t.Fatalf("patch answer %s", r.Body)
		}
		e.Expect(next.read("/v1/skills/io.github.team/priv", as), 200, "same user, same grant, new token")
		e.Expect(next.do("GET", "/v1/skills/io.github.shared/priv", nil, "", ""), 200, "share to the gateway token follows it")
		e.Expect(g.read("/v1/skills/io.github.team/priv", as), 401, "old token is no longer the gateway")
		e.Expect(g.do("GET", "/v1/skills/io.github.shared/priv", nil, "", ""), 404, "old token lost the gateway share")
		e.Expect(g.do("GET", "/v1/skills", nil, "", ""), 200, "old token still reads public entries until revoked")

		listing := string(e.Expect(e.Do("GET", "/v1/admin/gateways", AdminToken, "", nil), 200, "list").Body)
		if !strings.Contains(listing, next.tokenID) || strings.Contains(listing, `"token_id":"`+g.tokenID+`"`) {
			t.Fatalf("gateway listing %s", listing)
		}
		e.Expect(patch("keep", map[string]any{"projection": true}), 200, "projection alone still patches")
	})

	t.Run("token replacement is validated", func(t *testing.T) {
		newGateway(t, e, "val", []string{"skills:read"}, []string{"openlinker"})
		other := newGateway(t, e, "val-other", []string{"skills:read"}, []string{"openlinker"})
		code(e.Expect(patch("val", map[string]any{}), 422, "empty"), "patch_empty")
		code(e.Expect(patch("val", map[string]any{"token_id": "aaaaaaaaaaaaaaaa"}), 422, "unknown token"), "token_not_found")
		code(e.Expect(patch("val", map[string]any{"token_id": newToken("adm", "skills:read", "admin")}), 422, "admin token"), "token_invalid")
		code(e.Expect(patch("val", map[string]any{"token_id": newToken("w", "skills:write")}), 422, "no read scope"), "token_invalid")
		revoked := newToken("rv", "skills:read")
		e.Expect(e.Do("POST", "/v1/admin/tokens/"+revoked+"/revoke", AdminToken, "", nil), 200, "revoke")
		code(e.Expect(patch("val", map[string]any{"token_id": revoked}), 422, "revoked token"), "token_invalid")
		code(e.Expect(patch("val", map[string]any{"token_id": other.tokenID}), 409, "token of another gateway"), "gateway_token_bound")
		e.Expect(patch("missing", map[string]any{"token_id": newToken("m", "skills:read")}), 404, "unknown gateway")
		e.Expect(e.Do("PATCH", "/v1/admin/gateways/val", pub, "", map[string]any{"token_id": newToken("np", "skills:read")}), 403, "non-admin")
	})

	from := newGateway(t, e, "core", []string{"skills:read", "skills:write"}, []string{"openlinker", "github"})
	to := newGateway(t, e, "core-catalog", []string{"skills:read", "skills:write"}, []string{"openlinker", "github"})
	alice := actor{from, coreUser, ""}
	bob := actor{from, otherUser, ""}
	e.Expect(alice.json("POST", "/v1/namespaces", `{"name":"ai.openlinker.alice"}`), 201, "alice handle under core")
	e.Expect(alice.send("POST", "/v1/skills/ai.openlinker.alice/own/versions?version=1&visibility=private", md("own", "Own", "MIT"), "text/markdown"), 201, "alice uploads as owner")
	grant("io.github.team", "openlinker:core:"+otherUser, "reader")
	grant("io.github.both", "openlinker:core:"+coreUser, "publisher")
	grant("io.github.both", "openlinker:core-catalog:"+coreUser, "reader")
	grant("io.github.shared", "openlinker:core-catalog:"+otherUser, "publisher")
	grant("io.github.shared", "openlinker:core:"+otherUser, "reader")
	newAlice := actor{to, coreUser, ""}
	newBob := actor{to, otherUser, ""}

	t.Run("the new consumer does not inherit the old one's roles", func(t *testing.T) {
		e.Expect(newBob.get("/v1/skills/io.github.team/priv"), 404, "orphaned grant")
		e.Expect(newAlice.get("/v1/skills/ai.openlinker.alice/own"), 404, "orphaned namespace owner")
	})

	t.Run("moving subjects is validated", func(t *testing.T) {
		code(e.Expect(move("core-catalog", map[string]any{"from": "core-catalog"}), 422, "same consumer"), "consumer_invalid")
		code(e.Expect(move("core-catalog", map[string]any{"from": "Core"}), 422, "bad consumer"), "consumer_invalid")
		code(e.Expect(move("core-catalog", map[string]any{}), 422, "missing from"), "consumer_invalid")
		e.Expect(move("missing", map[string]any{"from": "core"}), 404, "unknown target gateway")
		e.Expect(e.Do("POST", "/v1/admin/gateways/core-catalog/move-subjects", pub, "", map[string]any{"from": "core"}), 403, "non-admin")
	})

	t.Run("a dry run reports and changes nothing", func(t *testing.T) {
		r := e.Expect(move("core-catalog", map[string]any{"from": "core", "dry_run": true}), 200, "dry run")
		if r.JSON["dry_run"] != true || r.JSON["from"] != "core" || r.JSON["to"] != "core-catalog" ||
			r.JSON["roles"] != float64(4) || r.JSON["merged"] != float64(2) || r.JSON["namespaces"] != float64(1) {
			t.Fatalf("dry run %s", r.Body)
		}
		if c, _ := r.JSON["conflicts"].([]any); len(c) != 0 {
			t.Fatalf("dry run conflicts %s", r.Body)
		}
		e.Expect(newBob.get("/v1/skills/io.github.team/priv"), 404, "unchanged after dry run")
		e.Expect(bob.get("/v1/skills/io.github.team/priv"), 200, "old grant still there")
	})

	t.Run("a namespace owner conflict refuses the whole move", func(t *testing.T) {
		e.Expect(newAlice.json("POST", "/v1/namespaces", `{"name":"ai.openlinker.alice2"}`), 201, "alice handle under core-catalog")
		r := e.Expect(move("core-catalog", map[string]any{"from": "core", "dry_run": true}), 200, "dry run with conflict")
		c, _ := r.JSON["conflicts"].([]any)
		if len(c) != 1 || c[0] != "ai.openlinker.alice" {
			t.Fatalf("conflicts %s", r.Body)
		}
		code(e.Expect(move("core-catalog", map[string]any{"from": "core"}), 409, "conflict"), "subject_conflict")
		e.Expect(bob.get("/v1/skills/io.github.team/priv"), 200, "nothing moved")
		e.Expect(newBob.get("/v1/skills/io.github.team/priv"), 404, "nothing moved to the new consumer")
	})

	ce := NewEnv(t, newStore(t), Options{})
	t.Run("moving roles and namespace owners", func(t *testing.T) {
		for _, ns := range []map[string]any{
			{"name": "io.github.team", "kind": "github", "github_id": 11},
			{"name": "io.github.both", "kind": "github", "github_id": 13},
		} {
			ce.Expect(ce.Do("POST", "/v1/admin/namespaces", AdminToken, "", ns), 201, "ns")
		}
		cpub := ce.token([]string{"skills:read", "skills:write"}, []map[string]string{
			{"namespace": "io.github.team", "role": "publisher"}, {"namespace": "io.github.both", "role": "publisher"}})
		ce.Expect(ce.Do("POST", "/v1/skills/io.github.team/priv/versions?version=1&visibility=private", cpub, "text/markdown", md("priv", "Private", "MIT")), 201, "upload")
		f := newGateway(t, ce, "core", []string{"skills:read", "skills:write"}, []string{"openlinker", "github"})
		n := newGateway(t, ce, "core-catalog", []string{"skills:read", "skills:write"}, []string{"openlinker", "github"})
		oldA, oldB := actor{f, coreUser, ""}, actor{f, otherUser, ""}
		newA, newB := actor{n, coreUser, ""}, actor{n, otherUser, ""}
		ce.Expect(oldA.json("POST", "/v1/namespaces", `{"name":"ai.openlinker.alice"}`), 201, "alice handle")
		ce.Expect(oldA.send("POST", "/v1/skills/ai.openlinker.alice/own/versions?version=1&visibility=private", md("own", "Own", "MIT"), "text/markdown"), 201, "alice own")
		ce.Expect(ce.Do("POST", "/v1/admin/namespaces/io.github.team/roles", AdminToken, "", map[string]any{"subject": "openlinker:core:" + otherUser, "role": "reader"}), 200, "grant")
		ce.Expect(ce.Do("POST", "/v1/admin/namespaces/io.github.both/roles", AdminToken, "", map[string]any{"subject": "openlinker:core:" + coreUser, "role": "publisher"}), 200, "grant")
		ce.Expect(ce.Do("POST", "/v1/admin/namespaces/io.github.both/roles", AdminToken, "", map[string]any{"subject": "openlinker:core-catalog:" + coreUser, "role": "reader"}), 200, "grant")
		ce.Expect(ce.Do("POST", "/v1/admin/namespaces/io.github.team/roles", AdminToken, "", map[string]any{"subject": "openlinker:core-other:" + otherUser, "role": "reader"}), 200, "unrelated consumer")

		r := ce.Expect(ce.Do("POST", "/v1/admin/gateways/core-catalog/move-subjects", AdminToken, "", map[string]any{"from": "core"}), 200, "move")
		if r.JSON["dry_run"] != false || r.JSON["roles"] != float64(3) || r.JSON["merged"] != float64(1) || r.JSON["namespaces"] != float64(1) {
			t.Fatalf("move %s", r.Body)
		}
		ce.Expect(newB.get("/v1/skills/io.github.team/priv"), 200, "grant follows the user")
		ce.Expect(oldB.get("/v1/skills/io.github.team/priv"), 404, "old consumer no longer holds it")
		ce.Expect(newA.get("/v1/skills/ai.openlinker.alice/own"), 200, "namespace owner follows the user")
		ce.Expect(newA.json("POST", "/v1/namespaces", `{"name":"ai.openlinker.alice"}`), 200, "claim again is the same owner")
		code(ce.Expect(oldA.json("POST", "/v1/namespaces", `{"name":"ai.openlinker.alice"}`), 409, "old subject is no longer the owner"), "namespace_exists")
		ce.Expect(newA.send("POST", "/v1/skills/io.github.both/up/versions?version=1", md("up", "Up", "MIT"), "text/markdown"), 201, "merged role keeps the higher rank")
		roles := ce.Expect(newA.get("/v1/whoami"), 200, "whoami")
		if !strings.Contains(string(roles.Body), `"ai.openlinker.alice":"owner"`) || !strings.Contains(string(roles.Body), `"io.github.both":"publisher"`) {
			t.Fatalf("whoami %s", roles.Body)
		}
		ce.Expect(actor{newGateway(t, ce, "core-other", []string{"skills:read"}, []string{"openlinker"}), otherUser, ""}.get("/v1/skills/io.github.team/priv"), 200, "other consumers untouched")

		again := ce.Expect(ce.Do("POST", "/v1/admin/gateways/core-catalog/move-subjects", AdminToken, "", map[string]any{"from": "core"}), 200, "repeat")
		if again.JSON["roles"] != float64(0) || again.JSON["namespaces"] != float64(0) {
			t.Fatalf("repeat %s", again.Body)
		}
		audit := string(ce.Expect(ce.Do("GET", "/v1/admin/audit?limit=200", AdminToken, "", nil), 200, "audit").Body)
		if !strings.Contains(audit, "gateway.move_subjects") {
			t.Fatalf("audit lacks move: %s", audit)
		}
	})
}
