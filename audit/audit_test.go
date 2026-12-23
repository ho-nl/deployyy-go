package audit

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestValidateRedactsSecretsAndCredentials(t *testing.T) {
	args, _ := json.Marshal(map[string]any{
		"name":     "webhook-1",
		"secret":   "super-secret-value",
		"endpoint": "https://user:pass@example.com/hook",
	})
	entry := Entry{
		ID:        "audit-1",
		OrgID:     "org-1",
		At:        time.Now().UTC(),
		Actor:     Actor{Sub: "user-1", Kind: "person"},
		Via:       "console",
		Action:    "demoWebhookCreate",
		Operation: "demoWebhookCreate",
		Outcome:   "succeeded",
		Arguments: args,
		Changes:   []Change{},
	}
	if err := entry.Validate(); err != nil {
		t.Fatalf("Validate failed: %v", err)
	}
	raw := string(entry.Arguments)
	if strings.Contains(raw, "super-secret-value") || strings.Contains(raw, "user:pass") {
		t.Fatalf("secrets leaked in redacted arguments: %s", raw)
	}
	if !strings.Contains(raw, "webhook-1") {
		t.Fatalf("non-secret argument missing: %s", raw)
	}
}

func TestFieldChanges(t *testing.T) {
	change, err := FieldChanges("item/1", map[string]any{"name": "old", "status": "open"}, map[string]any{"name": "new", "status": "open"})
	if err != nil {
		t.Fatalf("FieldChanges failed: %v", err)
	}
	if string(change.Before) != `{"name":"old"}` || string(change.After) != `{"name":"new"}` {
		t.Fatalf("unexpected diff: before=%s after=%s", change.Before, change.After)
	}
}
