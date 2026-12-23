package principal

import (
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4/jwt"
)

const testKey = "0123456789abcdef0123456789abcdef"

func TestSignVerifyAndClockSkew(t *testing.T) {
	now := time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)
	tok, err := Sign(testKey, DefaultIssuer, "demo-api", Principal{
		Claims:      jwt.Claims{Subject: "user-1"},
		Via:         "console",
		Memberships: []Membership{{Organization: "org-1", Roles: []string{"DEVELOPER"}}},
		Billing:     []string{"org-2"},
		MFA:         true,
	}, now, 30*time.Second)
	if err != nil {
		t.Fatalf("Sign failed: %v", err)
	}

	got, err := Verify(tok, testKey, DefaultIssuer, "demo-api", now.Add(3*time.Second))
	if err != nil {
		t.Fatalf("Verify failed: %v", err)
	}
	if got.Subject != "user-1" || got.RoleIn("org-1") != "developer" || !got.BillingIn("org-2") || !got.MFA {
		t.Fatalf("unexpected principal: %+v", got)
	}

	// Within 5s leeway after expiry must pass.
	if _, err := Verify(tok, testKey, DefaultIssuer, "demo-api", now.Add(34*time.Second)); err != nil {
		t.Fatalf("Verify within 5s leeway failed: %v", err)
	}
	// Beyond 5s leeway after expiry must fail.
	if _, err := Verify(tok, testKey, DefaultIssuer, "demo-api", now.Add(36*time.Second)); err == nil {
		t.Fatalf("Verify past leeway succeeded, want error")
	}
	// Wrong audience must fail.
	if _, err := Verify(tok, testKey, DefaultIssuer, "other-api", now); err == nil {
		t.Fatalf("Verify with wrong audience succeeded, want error")
	}
}

func TestRoleHierarchy(t *testing.T) {
	if !RoleAllows("owner", "developer") || !RoleAllows("developer", "viewer") || RoleAllows("viewer", "developer") || RoleAllows("billing", "viewer") {
		t.Fatalf("unexpected role hierarchy result")
	}
}
