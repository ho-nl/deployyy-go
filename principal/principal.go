package principal

import (
	"context"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
)

const (
	// Header carries the gateway-signed caller principal on subgraph requests.
	Header = "X-Deployyy-Principal"
	// DefaultIssuer is the expected JWT issuer of Deployyy Mesh gateways.
	DefaultIssuer = "deployyy-mesh"
	// ClockLeeway allows brief NTP skew between gateway and subgraph nodes while keeping lifetime bounded to 1 minute.
	ClockLeeway = 5 * time.Second
	// MaxLifetime bounds how long a signed principal token may be valid.
	MaxLifetime = time.Minute
)

var ErrUnauthorized = errors.New("unauthorized principal")

// Principal is the gateway-verified caller of a federated GraphQL request.
type Principal struct {
	jwt.Claims
	Scope         string       `json:"scope"`
	Via           string       `json:"via"`
	Memberships   []Membership `json:"memberships"`
	Billing       []string     `json:"billing"`
	MFA           bool         `json:"mfa"`
	PlatformAdmin bool         `json:"platform_admin"`
	SuperAdmin    bool         `json:"super_admin"`
	LegalVersion  string       `json:"legal_version,omitempty"`
}

// Membership pairs a Zitadel organization ID with the caller's roles in that team.
type Membership struct {
	Organization string   `json:"org_id"`
	Roles        []string `json:"roles"`
}

// RoleRank maps linear team roles to their authorization precedence.
var RoleRank = map[string]int{
	"viewer":    0,
	"developer": 1,
	"owner":     2,
}

// RolesIn returns all non-billing roles the caller holds in organization.
func (p *Principal) RolesIn(organization string) []string {
	roles := []string{}
	for _, membership := range p.Memberships {
		if membership.Organization == organization {
			roles = append(roles, membership.Roles...)
		}
	}
	return roles
}

// BillingIn reports whether the caller holds billing-only access in organization.
func (p *Principal) BillingIn(organization string) bool {
	return organization != "" && slices.Contains(p.Billing, organization)
}

// RoleIn returns the highest linear role (viewer, developer, owner) in organization, or empty string.
func (p *Principal) RoleIn(organization string) string {
	roles := p.RolesIn(organization)
	role := ""
	for _, held := range []string{"VIEWER", "DEVELOPER", "OWNER"} {
		if slices.ContainsFunc(roles, func(r string) bool { return strings.EqualFold(r, held) }) {
			role = strings.ToLower(held)
		}
	}
	return role
}

// IsMember reports whether the caller has a non-billing membership in organization or is a platform admin.
func (p *Principal) IsMember(organization string) bool {
	if organization == "" {
		return false
	}
	return p.PlatformAdmin || p.RoleIn(organization) != ""
}

// RoleAllows reports whether held satisfies required in the linear team role hierarchy.
func RoleAllows(held, required string) bool {
	h, hok := RoleRank[strings.ToLower(held)]
	r, rok := RoleRank[strings.ToLower(required)]
	return hok && rok && h >= r
}

// ActorKind returns "agent" for API/MCP callers and "person" for interactive console callers.
func (p *Principal) ActorKind() string {
	if p.Via == "api" {
		return "agent"
	}
	return "person"
}

// Verify parses and validates an HS256 principal JWT signed with key.
func Verify(raw, key, issuer, audience string, now time.Time) (*Principal, error) {
	if raw == "" || len(key) < 32 || audience == "" {
		return nil, ErrUnauthorized
	}
	if issuer == "" {
		issuer = DefaultIssuer
	}
	if now.IsZero() {
		now = time.Now()
	}
	token, err := jwt.ParseSigned(raw, []jose.SignatureAlgorithm{jose.HS256})
	if err != nil {
		return nil, ErrUnauthorized
	}
	p := &Principal{}
	if err := token.Claims([]byte(key), p); err != nil {
		return nil, ErrUnauthorized
	}
	if p.Subject == "" || p.IssuedAt == nil || p.Expiry == nil {
		return nil, ErrUnauthorized
	}
	if !p.Expiry.Time().After(p.IssuedAt.Time()) || p.Expiry.Time().Sub(p.IssuedAt.Time()) > MaxLifetime {
		return nil, ErrUnauthorized
	}
	if err := p.ValidateWithLeeway(jwt.Expected{
		Issuer:      issuer,
		AnyAudience: jwt.Audience{audience},
		Time:        now,
	}, ClockLeeway); err != nil {
		return nil, ErrUnauthorized
	}
	if p.Scope != "principal" || (p.Via != "console" && p.Via != "api") {
		return nil, ErrUnauthorized
	}
	return p, nil
}

// Sign mints a short-lived HS256 principal JWT for gateway or test callers.
func Sign(key, issuer, audience string, p Principal, now time.Time, ttl time.Duration) (string, error) {
	if len(key) < 32 || audience == "" {
		return "", ErrUnauthorized
	}
	if issuer == "" {
		issuer = DefaultIssuer
	}
	if now.IsZero() {
		now = time.Now()
	}
	if ttl <= 0 || ttl > MaxLifetime {
		ttl = MaxLifetime
	}
	if p.Scope == "" {
		p.Scope = "principal"
	}
	if p.Via == "" {
		p.Via = "console"
	}
	p.Issuer = issuer
	p.Audience = jwt.Audience{audience}
	p.IssuedAt = jwt.NewNumericDate(now)
	p.Expiry = jwt.NewNumericDate(now.Add(ttl))
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.HS256, Key: []byte(key)}, (&jose.SignerOptions{}).WithType("JWT"))
	if err != nil {
		return "", err
	}
	return jwt.Signed(signer).Claims(p).Serialize()
}

type contextKey struct{}

// WithContext attaches p to ctx.
func WithContext(ctx context.Context, p *Principal) context.Context {
	return context.WithValue(ctx, contextKey{}, p)
}

// FromContext reads the verified Principal from ctx.
func FromContext(ctx context.Context) (*Principal, bool) {
	p, ok := ctx.Value(contextKey{}).(*Principal)
	return p, ok && p != nil
}
