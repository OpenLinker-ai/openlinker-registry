package model

import "time"

const (
	IdentityOpenLinker = "openlinker"
	IdentityGitHub     = "github"
)

type Gateway struct {
	Consumer   string
	TokenID    string
	Identities []string
	Projection bool
	CreatedAt  time.Time
}

type SubjectMove struct {
	From       string
	To         string
	DryRun     bool
	Roles      int
	Merged     int
	Namespaces int
	Conflicts  []string
}

func (m SubjectMove) AuditDetails() map[string]any {
	return map[string]any{"from": m.From, "to": m.To, "roles": m.Roles, "merged": m.Merged, "namespaces": m.Namespaces}
}

type GatewayKey struct {
	Consumer  string
	KID       string
	PublicKey []byte
	CreatedAt time.Time
	RevokedAt *time.Time
}
