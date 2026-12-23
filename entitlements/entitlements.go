package entitlements

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/ho-nl/deployyy-go/subgraph"
)

// Feature describes one entitlement feature of a product plan.
type Feature struct {
	Code      string `json:"code"`
	Enabled   bool   `json:"enabled"`
	Limit     *int   `json:"limit,omitempty"`
	Unlimited bool   `json:"unlimited"`
}

// Snapshot holds the cached product entitlements for one Team.
type Snapshot struct {
	PlanCode              string             `json:"planCode"`
	SubscriptionStatus    string             `json:"subscriptionStatus"`
	PaymentMethodRequired bool               `json:"paymentMethodRequired"`
	Features              map[string]Feature `json:"features"`
	FetchedAt             time.Time          `json:"-"`
}

// UsageEvent is one idempotent metered event reported for a Team.
type UsageEvent struct {
	OrgID         string         `json:"orgId"`
	Metric        string         `json:"metric"`
	TransactionID string         `json:"transactionId"`
	Properties    map[string]any `json:"properties,omitempty"`
	Timestamp     time.Time      `json:"timestamp"`
}

// Client fetches and caches product entitlements from apps/billing and sends product usage events.
type Client struct {
	Endpoint string
	Token    string
	Product  string
	TTL      time.Duration
	HTTP     *http.Client
	Fallback *Snapshot

	mu    sync.RWMutex
	cache map[string]Snapshot
}

// NewClient constructs a product entitlement & metering client.
func NewClient(endpoint, token, product string) *Client {
	return &Client{
		Endpoint: strings.TrimRight(endpoint, "/"),
		Token:    token,
		Product:  product,
		TTL:      time.Minute,
		HTTP:     &http.Client{Timeout: 5 * time.Second},
		cache:    map[string]Snapshot{},
	}
}

// Get returns the current Snapshot for orgID, serving from cache within TTL and falling back to stale cache during outages.
func (c *Client) Get(ctx context.Context, orgID string) (Snapshot, error) {
	if orgID == "" {
		return Snapshot{}, errors.New("organization id is required")
	}
	now := time.Now()
	c.mu.RLock()
	cached, hasCached := c.cache[orgID]
	c.mu.RUnlock()
	if hasCached && now.Sub(cached.FetchedAt) < c.TTL {
		return cached, nil
	}

	if c.Endpoint == "" || c.Token == "" {
		if c.Fallback != nil {
			return *c.Fallback, nil
		}
		return Snapshot{PlanCode: "local", SubscriptionStatus: "active", Features: map[string]Feature{}}, nil
	}

	fresh, err := c.fetch(ctx, orgID)
	if err != nil {
		if hasCached {
			return cached, nil
		}
		if c.Fallback != nil {
			return *c.Fallback, nil
		}
		return Snapshot{}, err
	}
	fresh.FetchedAt = now
	c.mu.Lock()
	c.cache[orgID] = fresh
	c.mu.Unlock()
	return fresh, nil
}

// CheckFeature verifies that a boolean feature is enabled for orgID.
func (c *Client) CheckFeature(ctx context.Context, orgID, feature, upgradeMessage string) error {
	snap, err := c.Get(ctx, orgID)
	if err != nil {
		return err
	}
	if snap.SubscriptionStatus == "" || snap.SubscriptionStatus == "none" {
		return subgraph.Denial("Choose a plan for this team.", "FORBIDDEN", "PLAN_REQUIRED")
	}
	f, ok := snap.Features[feature]
	if !ok || !f.Enabled {
		msg := upgradeMessage
		if msg == "" {
			msg = "Upgrade the plan to use this feature."
		}
		return subgraph.Denial(msg, "FORBIDDEN", "PLAN_LIMIT")
	}
	return nil
}

// CheckLimit verifies that currentCount is strictly below the plan limit for feature.
func (c *Client) CheckLimit(ctx context.Context, orgID, feature string, currentCount int, upgradeMessage string) error {
	snap, err := c.Get(ctx, orgID)
	if err != nil {
		return err
	}
	if snap.SubscriptionStatus == "" || snap.SubscriptionStatus == "none" {
		return subgraph.Denial("Choose a plan for this team.", "FORBIDDEN", "PLAN_REQUIRED")
	}
	f, ok := snap.Features[feature]
	if !ok {
		return nil
	}
	if f.Unlimited {
		return nil
	}
	if f.Limit != nil && currentCount >= *f.Limit {
		msg := upgradeMessage
		if msg == "" {
			msg = fmt.Sprintf("Plan limit of %d reached. Upgrade to add more.", *f.Limit)
		}
		return subgraph.Denial(msg, "FORBIDDEN", "PLAN_LIMIT")
	}
	return nil
}

// RecordUsage sends an idempotent product usage event to the billing service.
func (c *Client) RecordUsage(ctx context.Context, ev UsageEvent) error {
	if c.Endpoint == "" || c.Token == "" {
		return nil
	}
	if ev.Timestamp.IsZero() {
		ev.Timestamp = time.Now().UTC()
	}
	metric := ev.Metric
	prefix := c.Product + "."
	if c.Product != "" && !strings.HasPrefix(metric, prefix) {
		metric = prefix + metric
	}
	payload, err := json.Marshal(map[string]any{
		"teamId":        "gid://deployyy/Team/" + ev.OrgID,
		"product":       c.Product,
		"metric":        metric,
		"transactionId": ev.TransactionID,
		"properties":    ev.Properties,
		"timestamp":     ev.Timestamp.UTC().Format(time.RFC3339),
	})
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.Endpoint+"/events/product", bytes.NewReader(payload))
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+c.Token)
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return fmt.Errorf("billing usage returned HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	return nil
}

func (c *Client) fetch(ctx context.Context, orgID string) (Snapshot, error) {
	query := `query BillingProductEntitlements($teamId: ID!, $product: String!) {
		billingProductEntitlements(teamId: $teamId, product: $product) {
			planCode
			subscriptionStatus
			paymentMethodRequired
			features { code enabled limit unlimited }
		}
	}`
	body, err := json.Marshal(map[string]any{
		"query": query,
		"variables": map[string]any{
			"teamId":  "gid://deployyy/Team/" + orgID,
			"product": c.Product,
		},
	})
	if err != nil {
		return Snapshot{}, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.Endpoint+"/graphql", bytes.NewReader(body))
	if err != nil {
		return Snapshot{}, err
	}
	req.Header.Set("Authorization", "Bearer "+c.Token)
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return Snapshot{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return Snapshot{}, fmt.Errorf("billing entitlements returned HTTP %d", resp.StatusCode)
	}
	var parsed struct {
		Data struct {
			Result *struct {
				PlanCode              string    `json:"planCode"`
				SubscriptionStatus    string    `json:"subscriptionStatus"`
				PaymentMethodRequired bool      `json:"paymentMethodRequired"`
				Features              []Feature `json:"features"`
			} `json:"billingProductEntitlements"`
		} `json:"data"`
		Errors []struct {
			Message string `json:"message"`
		} `json:"errors"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&parsed); err != nil {
		return Snapshot{}, err
	}
	if len(parsed.Errors) > 0 {
		return Snapshot{}, errors.New(parsed.Errors[0].Message)
	}
	if parsed.Data.Result == nil {
		return Snapshot{Features: map[string]Feature{}}, nil
	}
	snap := Snapshot{
		PlanCode:              parsed.Data.Result.PlanCode,
		SubscriptionStatus:    parsed.Data.Result.SubscriptionStatus,
		PaymentMethodRequired: parsed.Data.Result.PaymentMethodRequired,
		Features:              make(map[string]Feature, len(parsed.Data.Result.Features)),
	}
	for _, f := range parsed.Data.Result.Features {
		snap.Features[f.Code] = f
	}
	return snap, nil
}
