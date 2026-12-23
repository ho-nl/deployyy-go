package audit

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/ho-nl/deployyy-go/principal"
	"github.com/vektah/gqlparser/v2/gqlerror"
)

// Entry records a team write and its redacted changes.
type Entry struct {
	ID          string          `json:"id"`
	OrgID       string          `json:"-"`
	At          time.Time       `json:"at"`
	Actor       Actor           `json:"actor"`
	Via         string          `json:"via"`
	Action      string          `json:"action"`
	Operation   string          `json:"operation"`
	Method      string          `json:"method,omitempty"`
	Path        string          `json:"path,omitempty"`
	Target      string          `json:"target,omitempty"`
	Project     string          `json:"project,omitempty"`
	ProjectSlug string          `json:"projectSlug,omitempty"`
	App         string          `json:"app,omitempty"`
	Environment string          `json:"environment,omitempty"`
	Arguments   json.RawMessage `json:"arguments,omitempty"`
	Outcome     string          `json:"outcome"`
	Status      int             `json:"status,omitempty"`
	Detail      string          `json:"detail,omitempty"`
	Changes     []Change        `json:"changes"`
	RequestID   string          `json:"requestId,omitempty"`
}

// Actor identifies who performed the audited action.
type Actor struct {
	Sub   string `json:"sub,omitempty"`
	Name  string `json:"name,omitempty"`
	Email string `json:"email,omitempty"`
	Kind  string `json:"kind"`
}

// Change records redacted before/after values of one resource.
type Change struct {
	Resource string          `json:"resource"`
	Before   json.RawMessage `json:"before,omitempty"`
	After    json.RawMessage `json:"after,omitempty"`
}

const (
	maxChanges       = 50
	maxChangeBytes   = 16 << 10
	maxArgumentBytes = 8 << 10
	maxArgumentText  = 200
	redacted         = "[redacted]"
)

var (
	outcomes       = map[string]bool{"succeeded": true, "refused": true, "failed": true}
	vias           = map[string]bool{"console": true, "api": true, "mcp": true, "platform": true}
	actorKind      = map[string]bool{"person": true, "agent": true, "system": true}
	secretArgument = regexp.MustCompile(`(?i)(values?|secrets?|password|pass|pwd|token|keys?|content|data|env|credentials?|code|certificate|auth|cookie|salt)$`)
	credentialURL  = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9+.-]*://[^/@\s]*@`)
)

func redact(name string, value any) any {
	if value == nil || value == true || value == false {
		return value
	}
	if secretArgument.MatchString(name) {
		return redacted
	}
	switch typed := value.(type) {
	case map[string]any:
		for key, field := range typed {
			typed[key] = redact(key, field)
		}
	case []any:
		for i, item := range typed {
			typed[i] = redact(name, item)
		}
	case string:
		if len(typed) > maxArgumentText || credentialURL.MatchString(typed) {
			return redacted
		}
	}
	return value
}

// Validate redacts sensitive arguments and checks required fields.
func (e *Entry) Validate() error {
	if len(e.Arguments) > 0 {
		var arguments any
		if json.Unmarshal(e.Arguments, &arguments) != nil {
			arguments = redacted
		}
		e.Arguments, _ = json.Marshal(redact("", arguments))
		if len(e.Arguments) > maxArgumentBytes {
			e.Arguments, _ = json.Marshal(redacted)
		}
	}
	switch {
	case e.ID == "" || len(e.ID) > 100:
		return errors.New("an audit entry needs an id")
	case e.OrgID == "":
		return errors.New("an audit entry needs a team")
	case e.At.IsZero():
		return errors.New("an audit entry needs a time")
	case !actorKind[e.Actor.Kind]:
		return fmt.Errorf("unknown actor kind %q", e.Actor.Kind)
	case e.Actor.Kind != "system" && e.Actor.Sub == "":
		return errors.New("a person or agent needs a subject")
	case !vias[e.Via]:
		return fmt.Errorf("unknown channel %q", e.Via)
	case e.Action == "" || e.Operation == "":
		return errors.New("an audit entry needs an action and an operation")
	case !outcomes[e.Outcome]:
		return fmt.Errorf("unknown outcome %q", e.Outcome)
	case len(e.Changes) > maxChanges:
		return fmt.Errorf("at most %d changes per entry", maxChanges)
	}
	for _, change := range e.Changes {
		if change.Resource == "" {
			return errors.New("a change names its resource")
		}
		if len(change.Before)+len(change.After) > maxChangeBytes {
			return fmt.Errorf("change to %s is too large to record", change.Resource)
		}
	}
	for _, field := range []*string{&e.Detail, &e.Target, &e.Path} {
		*field = truncate(*field, 2000)
	}
	return nil
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n] + "…"
}

// FieldChanges computes the differing top-level JSON fields between before and after.
func FieldChanges(resource string, before, after any) (Change, error) {
	var fields [2]map[string]json.RawMessage
	for index, value := range []any{before, after} {
		body, err := json.Marshal(value)
		if err == nil {
			err = json.Unmarshal(body, &fields[index])
		}
		if err != nil {
			return Change{}, err
		}
	}
	sides := [2]map[string]json.RawMessage{{}, {}}
	for index := range fields {
		for key, value := range fields[index] {
			if string(value) != string(fields[1-index][key]) {
				sides[index][key] = value
			}
		}
	}
	record := Change{Resource: resource}
	var err error
	if record.Before, err = json.Marshal(sides[0]); err == nil {
		record.After, err = json.Marshal(sides[1])
	}
	return record, err
}

// Novu delivers audit entries and workflow notifications to Novu over REST.
type Novu struct {
	HTTP          *http.Client
	URL           string
	Token         string
	AuditWorkflow string
}

// NewNovu validates endpoint and token and returns a Novu client.
func NewNovu(endpoint, token string) (*Novu, error) {
	u, err := url.Parse(endpoint)
	if err != nil || u.Host == "" || u.User != nil || (u.Scheme != "https" && u.Scheme != "http") || token == "" {
		return nil, errors.New("NOVU_SERVICE_URL and NOVU_API_TOKEN are required")
	}
	return &Novu{
		HTTP:          &http.Client{Timeout: 15 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }},
		URL:           strings.TrimRight(endpoint, "/"),
		Token:         token,
		AuditWorkflow: "deployyy-audit",
	}, nil
}

// RecordAudit writes one validated audit entry to Novu under subscriber `audit-<orgId>`.
func (n *Novu) RecordAudit(ctx context.Context, entry Entry) (bool, error) {
	if err := entry.Validate(); err != nil {
		return false, err
	}
	workflow := n.AuditWorkflow
	if workflow == "" {
		workflow = "deployyy-audit"
	}
	return n.Trigger(ctx, workflow, entry.OrgID, []map[string]string{{"subscriberId": "audit-" + entry.OrgID}}, entry, entry.ID)
}

// Trigger invokes Novu POST /v1/events/trigger with Idempotency-Key and org context.
func (n *Novu) Trigger(ctx context.Context, workflow, org string, to []map[string]string, payload any, transactionID string) (bool, error) {
	body, err := json.Marshal(map[string]any{
		"name":          workflow,
		"to":            to,
		"context":       map[string]string{"org": org},
		"payload":       payload,
		"transactionId": transactionID,
	})
	if err != nil {
		return false, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, n.URL+"/v1/events/trigger", bytes.NewReader(body))
	if err != nil {
		return false, err
	}
	req.Header.Set("Authorization", "ApiKey "+n.Token)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Idempotency-Key", transactionID)
	resp, err := n.HTTP.Do(req)
	if err != nil {
		return false, err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return false, err
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return false, fmt.Errorf("Novu answered %d: %s", resp.StatusCode, bytes.TrimSpace(raw))
	}
	var result struct {
		Data *struct {
			Acknowledged bool   `json:"acknowledged"`
			Status       string `json:"status"`
		} `json:"data"`
	}
	if err := json.Unmarshal(raw, &result); err != nil {
		return false, err
	}
	return result.Data != nil && result.Data.Acknowledged && result.Data.Status == "processed", nil
}

// RecordBestEffort writes a mutation audit entry with a 1.5s budget and logs failures without failing the caller.
func RecordBestEffort(ctx context.Context, novu *Novu, p *principal.Principal, orgID, operation, target string, changes []Change, err error) {
	if novu == nil || p == nil || orgID == "" {
		return
	}
	status, outcome := 500, "failed"
	var known *gqlerror.Error
	if err == nil {
		status, outcome = 200, "succeeded"
	} else if errors.As(err, &known) && known.Extensions["code"] == "FORBIDDEN" {
		status, outcome = 403, "refused"
	} else if known != nil && known.Extensions["code"] == "BAD_USER_INPUT" {
		status, outcome = 400, "refused"
	}
	entry := Entry{
		ID:        uuid.NewString(),
		OrgID:     orgID,
		At:        time.Now().UTC(),
		Actor:     Actor{Sub: p.Subject, Kind: p.ActorKind()},
		Via:       p.Via,
		Action:    operation,
		Operation: operation,
		Method:    "POST",
		Path:      "/api/graphql",
		Target:    target,
		Outcome:   outcome,
		Status:    status,
		Changes:   changes,
	}
	if entry.Changes == nil {
		entry.Changes = []Change{}
	}
	if known != nil {
		entry.Detail = known.Message
	}
	budget, cancel := context.WithTimeout(context.WithoutCancel(ctx), 1500*time.Millisecond)
	defer cancel()
	if _, recordErr := novu.RecordAudit(budget, entry); recordErr != nil {
		slog.ErrorContext(ctx, "Audit write failed", "org", orgID, "operation", operation, "error", recordErr)
	}
}
