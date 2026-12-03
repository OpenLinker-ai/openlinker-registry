package pgstore

import (
	"context"
	"fmt"
	"time"

	"github.com/OpenLinker-ai/openlinker-registry/internal/model"
	"github.com/jackc/pgx/v5"
)

func (s *Store) CreateGateway(ctx context.Context, g model.Gateway, audit model.AuditEvent) error {
	return s.inTx(ctx, audit, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `INSERT INTO gateways (consumer, token_id, identities) VALUES ($1, $2, $3)`, g.Consumer, g.TokenID, g.Identities)
		if name, ok := uniqueViolation(err); ok {
			if name == "gateways_pkey" {
				return conflict("gateway_exists", "gateway consumer already exists")
			}
			return conflict("gateway_token_bound", "token is already a gateway")
		}
		if foreignKeyViolation(err) {
			return model.ErrNotFound
		}
		return err
	})
}

func (s *Store) ListGateways(ctx context.Context) ([]model.Gateway, []model.GatewayKey, error) {
	rows, err := s.pool.Query(ctx, `SELECT consumer, token_id, identities, projection, created_at FROM gateways ORDER BY consumer`)
	if err != nil {
		return nil, nil, err
	}
	gs, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (model.Gateway, error) {
		var g model.Gateway
		err := row.Scan(&g.Consumer, &g.TokenID, &g.Identities, &g.Projection, &g.CreatedAt)
		return g, err
	})
	if err != nil {
		return nil, nil, err
	}
	rows, err = s.pool.Query(ctx, `SELECT consumer, kid, public_key, created_at, revoked_at FROM gateway_keys ORDER BY consumer, kid`)
	if err != nil {
		return nil, nil, err
	}
	ks, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (model.GatewayKey, error) {
		var k model.GatewayKey
		err := row.Scan(&k.Consumer, &k.KID, &k.PublicKey, &k.CreatedAt, &k.RevokedAt)
		return k, err
	})
	return gs, ks, err
}

func (s *Store) GatewayForToken(ctx context.Context, tokenID string) (model.Gateway, error) {
	var g model.Gateway
	err := s.pool.QueryRow(ctx, `SELECT consumer, token_id, identities, projection, created_at FROM gateways WHERE token_id = $1`, tokenID).
		Scan(&g.Consumer, &g.TokenID, &g.Identities, &g.Projection, &g.CreatedAt)
	return g, notFound(err)
}

func (s *Store) AddGatewayKey(ctx context.Context, k model.GatewayKey, audit model.AuditEvent) error {
	return s.inTx(ctx, audit, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `INSERT INTO gateway_keys (consumer, kid, public_key) VALUES ($1, $2, $3)`, k.Consumer, k.KID, k.PublicKey)
		if _, ok := uniqueViolation(err); ok {
			return conflict("gateway_key_exists", "key id already exists for this gateway")
		}
		if foreignKeyViolation(err) {
			return model.ErrNotFound
		}
		return err
	})
}

func (s *Store) RevokeGatewayKey(ctx context.Context, consumer, kid string, at time.Time, audit model.AuditEvent) error {
	return s.inTx(ctx, audit, func(tx pgx.Tx) error {
		return rowsOrNotFound(tx.Exec(ctx, `UPDATE gateway_keys SET revoked_at = COALESCE(revoked_at, $3) WHERE consumer = $1 AND kid = $2`, consumer, kid, at))
	})
}

func (s *Store) GetGatewayKey(ctx context.Context, consumer, kid string) (model.GatewayKey, error) {
	var k model.GatewayKey
	err := s.pool.QueryRow(ctx, `SELECT consumer, kid, public_key, created_at, revoked_at FROM gateway_keys WHERE consumer = $1 AND kid = $2`, consumer, kid).
		Scan(&k.Consumer, &k.KID, &k.PublicKey, &k.CreatedAt, &k.RevokedAt)
	return k, notFound(err)
}

func (s *Store) ClaimAssertion(ctx context.Context, consumer, jti string, expires, now time.Time) (bool, error) {
	if _, err := s.pool.Exec(ctx, `DELETE FROM gateway_assertion_jtis WHERE ctid IN (SELECT ctid FROM gateway_assertion_jtis WHERE expires_at < $1 LIMIT 500)`, now); err != nil {
		return false, err
	}
	tag, err := s.pool.Exec(ctx, `INSERT INTO gateway_assertion_jtis (consumer, jti, expires_at) VALUES ($1, $2, $3) ON CONFLICT DO NOTHING`, consumer, jti, expires)
	if err != nil {
		return false, err
	}
	return tag.RowsAffected() == 1, nil
}

func (s *Store) NamespaceForGitHubID(ctx context.Context, githubID int64) (model.Namespace, error) {
	ns, err := scanNamespace(s.pool.QueryRow(ctx, `SELECT `+nsCols+` FROM namespaces WHERE github_id = $1 AND upstream_id IS NULL`, githubID))
	return ns, notFound(err)
}

func (s *Store) SetGatewayProjection(ctx context.Context, consumer string, projection bool, audit model.AuditEvent) error {
	return s.inTx(ctx, audit, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `UPDATE gateways SET projection = $2 WHERE consumer = $1`, consumer, projection)
		if err == nil && tag.RowsAffected() == 0 {
			return model.ErrNotFound
		}
		return err
	})
}

const roleRank = `CASE %s WHEN 'owner' THEN 3 WHEN 'publisher' THEN 2 ELSE 1 END`

func moveRoles(ctx context.Context, tx pgx.Tx, fromPrefix, toPrefix string, exact bool) error {
	match, target := `left(r.subject, length($1)) = $1`, `$2 || substr(r.subject, length($1) + 1)`
	if exact {
		match, target = `r.subject = $1`, `$2`
	}
	if _, err := tx.Exec(ctx, `UPDATE namespace_roles t SET role = r.role FROM namespace_roles r
		WHERE `+match+` AND t.namespace_id = r.namespace_id AND t.subject = `+target+`
		AND `+fmt.Sprintf(roleRank, "r.role")+` > `+fmt.Sprintf(roleRank, "t.role"), fromPrefix, toPrefix); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `DELETE FROM namespace_roles r WHERE `+match+`
		AND EXISTS (SELECT 1 FROM namespace_roles t WHERE t.namespace_id = r.namespace_id AND t.subject = `+target+`)`, fromPrefix, toPrefix); err != nil {
		return err
	}
	_, err := tx.Exec(ctx, `UPDATE namespace_roles r SET subject = `+target+` WHERE `+match, fromPrefix, toPrefix)
	return err
}

func (s *Store) SetGatewayToken(ctx context.Context, consumer, tokenID string, audit model.AuditEvent) error {
	return s.inTx(ctx, audit, func(tx pgx.Tx) error {
		var old string
		if err := tx.QueryRow(ctx, `SELECT token_id FROM gateways WHERE consumer = $1 FOR UPDATE`, consumer).Scan(&old); err != nil {
			return notFound(err)
		}
		if old == tokenID {
			return nil
		}
		_, err := tx.Exec(ctx, `UPDATE gateways SET token_id = $2 WHERE consumer = $1`, consumer, tokenID)
		if _, ok := uniqueViolation(err); ok {
			return conflict("gateway_token_bound", "token is already a gateway")
		}
		if foreignKeyViolation(err) {
			return model.ErrNotFound
		}
		if err != nil {
			return err
		}
		return moveRoles(ctx, tx, "token:"+old, "token:"+tokenID, true)
	})
}

func (s *Store) MoveGatewaySubjects(ctx context.Context, from, to string, dryRun bool, audit model.AuditEvent) (model.SubjectMove, error) {
	out := model.SubjectMove{From: from, To: to, DryRun: dryRun, Conflicts: []string{}}
	fromPrefix, toPrefix := "openlinker:"+from+":", "openlinker:"+to+":"
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		out.Roles, out.Merged, out.Namespaces, out.Conflicts = 0, 0, 0, []string{}
		if err := tx.QueryRow(ctx, `SELECT 1 FROM gateways WHERE consumer = $1 FOR SHARE`, to).Scan(new(int)); err != nil {
			return notFound(err)
		}
		if !dryRun {
			if _, err := tx.Exec(ctx, `LOCK TABLE namespaces, namespace_roles IN SHARE ROW EXCLUSIVE MODE`); err != nil {
				return err
			}
		}
		if err := tx.QueryRow(ctx, `SELECT count(*), count(*) FILTER (WHERE EXISTS (SELECT 1 FROM namespace_roles t
			WHERE t.namespace_id = r.namespace_id AND t.subject = $2 || substr(r.subject, length($1) + 1)))
			FROM namespace_roles r WHERE left(r.subject, length($1)) = $1`, fromPrefix, toPrefix).Scan(&out.Roles, &out.Merged); err != nil {
			return err
		}
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM namespaces WHERE left(openlinker_subject, length($1)) = $1`, fromPrefix).
			Scan(&out.Namespaces); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `SELECT n.name FROM namespaces n WHERE left(n.openlinker_subject, length($1)) = $1
			AND EXISTS (SELECT 1 FROM namespaces o WHERE o.openlinker_subject = $2 || substr(n.openlinker_subject, length($1) + 1))
			ORDER BY n.name`, fromPrefix, toPrefix)
		if err != nil {
			return err
		}
		names, err := pgx.CollectRows(rows, pgx.RowTo[string])
		if err != nil {
			return err
		}
		out.Conflicts = append(out.Conflicts, names...)
		if dryRun {
			return nil
		}
		if len(out.Conflicts) > 0 {
			return conflict("subject_conflict", "a user already owns an ai.openlinker namespace under the target consumer")
		}
		if err := moveRoles(ctx, tx, fromPrefix, toPrefix, false); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE namespaces SET openlinker_subject = $2 || substr(openlinker_subject, length($1) + 1)
			WHERE left(openlinker_subject, length($1)) = $1`, fromPrefix, toPrefix); err != nil {
			return err
		}
		audit.Details = out.AuditDetails()
		return insertAudit(ctx, tx, audit)
	})
	return out, err
}
