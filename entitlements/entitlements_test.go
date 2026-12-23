package entitlements

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

func TestClientCachesAndSurvivesOutage(t *testing.T) {
	var fail atomic.Bool
	limit := 5
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if fail.Load() {
			http.Error(w, "down", http.StatusServiceUnavailable)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"data": map[string]any{
				"billingProductEntitlements": map[string]any{
					"planCode":           "demo.free",
					"subscriptionStatus": "active",
					"features": []Feature{
						{Code: "max_items", Enabled: true, Limit: &limit},
						{Code: "webhooks", Enabled: false},
					},
				},
			},
		})
	}))
	defer srv.Close()

	c := NewClient(srv.URL, "token-0123456789abcdef0123456789abcdef", "demo")
	c.TTL = 10 * time.Millisecond

	if err := c.CheckLimit(context.Background(), "org-1", "max_items", 4, ""); err != nil {
		t.Fatalf("CheckLimit(4) failed: %v", err)
	}
	if err := c.CheckLimit(context.Background(), "org-1", "max_items", 5, ""); err == nil {
		t.Fatalf("CheckLimit(5) succeeded, want PLAN_LIMIT error")
	}
	if err := c.CheckFeature(context.Background(), "org-1", "webhooks", ""); err == nil {
		t.Fatalf("CheckFeature(webhooks) succeeded, want PLAN_LIMIT error")
	}

	// Simulate billing outage after TTL expires: must serve stale cached snapshot.
	fail.Store(true)
	time.Sleep(20 * time.Millisecond)
	snap, err := c.Get(context.Background(), "org-1")
	if err != nil || snap.PlanCode != "demo.free" {
		t.Fatalf("expected stale snapshot during outage, got %+v err=%v", snap, err)
	}
}
