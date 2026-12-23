package subgraph

import (
	"context"
	"crypto/subtle"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/99designs/gqlgen/graphql"
	"github.com/99designs/gqlgen/graphql/errcode"
	"github.com/99designs/gqlgen/graphql/handler"
	"github.com/99designs/gqlgen/graphql/handler/extension"
	"github.com/99designs/gqlgen/graphql/handler/transport"
	"github.com/ho-nl/deployyy-go/principal"
	"github.com/ho-nl/deployyy-go/tracing"
	"github.com/vektah/gqlparser/v2/ast"
	"github.com/vektah/gqlparser/v2/gqlerror"
)

const (
	DefaultComplexityLimit = 5000
	DefaultMaxBodyBytes    = 128 << 10
	DefaultKeepAlive       = 10 * time.Second
)

// ScopedCaller authenticates a restricted bearer token (e.g. billing or platform-only callers).
type ScopedCaller struct {
	Name           string
	Key            string
	AllowPrincipal bool
	AllowStream    bool
	AllowOperation func(op *ast.OperationDefinition) bool
	RefusalMessage string
}

// Config configures a federated Deployyy GraphQL subgraph HTTP handler.
type Config struct {
	Schema            graphql.ExecutableSchema
	SDL               string
	Key               string
	Issuer            string
	Audience          string
	PrincipalHeader   string
	FallbackHeader    string
	ScopedCallers     []ScopedCaller
	ComplexityLimit   int
	MaxBodyBytes      int64
	KeepAlive         time.Duration
	AroundOperations  []graphql.OperationMiddleware
	AroundFields      []graphql.FieldMiddleware
	HealthCheck       func(ctx context.Context) error
	Clock             func() time.Time
}

type closingKey struct{}
type callerKey struct{}

// CallerName returns the name of a ScopedCaller authenticated on ctx, or empty string for the primary key.
func CallerName(ctx context.Context) string {
	name, _ := ctx.Value(callerKey{}).(string)
	return name
}

// Refusal returns a user-facing GraphQL error with an HTTP-style status code extension.
func Refusal(message, code string, status int) error {
	return &gqlerror.Error{
		Message:    message,
		Extensions: map[string]any{"code": code, "response": map[string]any{"status": status}},
	}
}

// Denial returns a user-facing GraphQL error with an optional machine-readable reason.
func Denial(message, code, reason string) error {
	ext := map[string]any{"code": code}
	if reason != "" {
		ext["reason"] = reason
	}
	return &gqlerror.Error{Message: message, Extensions: ext}
}

// FieldError returns a BAD_USER_INPUT error targeting a specific form input field.
func FieldError(field, message string) error {
	return &gqlerror.Error{
		Message:    message,
		Extensions: map[string]any{"code": "BAD_USER_INPUT", "field": field},
	}
}

// InvalidID returns a standard BAD_USER_INPUT error for a malformed global ID.
func InvalidID(kind string) error {
	return Denial("Invalid "+kind+" ID.", "BAD_USER_INPUT", "")
}

// Handler builds an http.Handler serving /healthz, /schema.graphql and /graphql (POST + SSE).
func Handler(cfg Config) http.Handler {
	if cfg.ComplexityLimit <= 0 {
		cfg.ComplexityLimit = DefaultComplexityLimit
	}
	if cfg.MaxBodyBytes <= 0 {
		cfg.MaxBodyBytes = DefaultMaxBodyBytes
	}
	if cfg.KeepAlive <= 0 {
		cfg.KeepAlive = DefaultKeepAlive
	}
	if cfg.PrincipalHeader == "" {
		cfg.PrincipalHeader = principal.Header
	}
	if cfg.Issuer == "" {
		cfg.Issuer = principal.DefaultIssuer
	}
	now := cfg.Clock
	if now == nil {
		now = time.Now
	}

	stream := transport.SSE{KeepAlivePingInterval: cfg.KeepAlive}
	graph := handler.New(cfg.Schema)
	graph.SetErrorPresenter(func(ctx context.Context, err error) *gqlerror.Error {
		var known *gqlerror.Error
		if errors.As(err, &known) && known.Unwrap() == nil {
			return graphql.DefaultErrorPresenter(ctx, err)
		}
		slog.WarnContext(ctx, "GraphQL request failed", "error", err)
		return graphql.DefaultErrorPresenter(ctx, Refusal("Service is unavailable.", "SERVICE_UNAVAILABLE", 503))
	})
	graph.AroundOperations(tracing.Operations)
	graph.AroundOperations(func(ctx context.Context, next graphql.OperationHandler) graphql.ResponseHandler {
		if name := CallerName(ctx); name != "" {
			for _, sc := range cfg.ScopedCallers {
				if sc.Name == name && sc.AllowOperation != nil && !sc.AllowOperation(graphql.GetOperationContext(ctx).Operation) {
					msg := sc.RefusalMessage
					if msg == "" {
						msg = "Operation is not allowed for this caller."
					}
					return graphql.OneShot(graphql.ErrorResponse(ctx, "%s", msg))
				}
			}
		}
		responses := next(ctx)
		closing, ok := ctx.Value(closingKey{}).(context.Context)
		if !ok || graphql.GetOperationContext(ctx).Operation.Operation != ast.Subscription {
			return responses
		}
		ended := false
		return func(ctx context.Context) *graphql.Response {
			if ended {
				return nil
			}
			response := responses(ctx)
			if response != nil || closing.Err() == nil {
				return response
			}
			ended = true
			return &graphql.Response{Errors: gqlerror.List{{
				Message:    "Live updates interrupted",
				Extensions: map[string]any{"code": "STREAM_REOPEN"},
			}}}
		}
	})
	for _, mw := range cfg.AroundOperations {
		graph.AroundOperations(mw)
	}
	graph.AroundFields(tracing.Fields)
	for _, mw := range cfg.AroundFields {
		graph.AroundFields(mw)
	}
	graph.AddTransport(stream)
	graph.AddTransport(transport.POST{})
	graph.Use(extension.Introspection{})
	graph.Use(&complexityLimit{limit: cfg.ComplexityLimit})

	mux := http.NewServeMux()
	mux.HandleFunc("GET /schema.graphql", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		_, _ = w.Write([]byte(cfg.SDL))
	})
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		if cfg.HealthCheck != nil {
			if err := cfg.HealthCheck(r.Context()); err != nil {
				http.Error(w, "Service is unavailable.", http.StatusServiceUnavailable)
				return
			}
		}
		w.WriteHeader(http.StatusOK)
	})
	mux.Handle("/graphql", tracing.Handler(stream.Supports, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		provided, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		rawPrincipal := r.Header.Get(cfg.PrincipalHeader)
		if rawPrincipal == "" && cfg.FallbackHeader != "" {
			rawPrincipal = r.Header.Get(cfg.FallbackHeader)
		}

		matched := false
		signingKey := cfg.Key
		for _, sc := range cfg.ScopedCallers {
			if ok && len(sc.Key) >= 32 && sc.Key != cfg.Key && subtle.ConstantTimeCompare([]byte(provided), []byte(sc.Key)) == 1 {
				if (!sc.AllowPrincipal && rawPrincipal != "") || (!sc.AllowStream && stream.Supports(r)) {
					http.Error(w, "Unauthorized", http.StatusUnauthorized)
					return
				}
				r = r.WithContext(context.WithValue(r.Context(), callerKey{}, sc.Name))
				signingKey = sc.Key
				matched = true
				break
			}
		}
		if !matched {
			if !ok || len(cfg.Key) < 32 || subtle.ConstantTimeCompare([]byte(provided), []byte(cfg.Key)) != 1 {
				http.Error(w, "Unauthorized", http.StatusUnauthorized)
				return
			}
		}

		if rawPrincipal != "" {
			p, err := principal.Verify(rawPrincipal, signingKey, cfg.Issuer, cfg.Audience, now())
			if err != nil {
				http.Error(w, "Unauthorized", http.StatusUnauthorized)
				return
			}
			r = r.WithContext(principal.WithContext(r.Context(), p))
		}

		if stream.Supports(r) {
			deadlines := http.NewResponseController(w)
			if err := errors.Join(deadlines.SetReadDeadline(time.Time{}), deadlines.SetWriteDeadline(time.Time{})); err != nil {
				slog.WarnContext(r.Context(), "GraphQL stream failed", "error", err)
				http.Error(w, "Service is unavailable.", http.StatusServiceUnavailable)
				return
			}
			if closing, ok := r.Context().Value(closingKey{}).(context.Context); ok {
				ctx, cancel := context.WithCancel(r.Context())
				defer cancel()
				defer context.AfterFunc(closing, cancel)()
				r = r.WithContext(ctx)
			}
		}

		r.Body = http.MaxBytesReader(w, r.Body, cfg.MaxBodyBytes)
		graph.ServeHTTP(w, r)
	})))
	return mux
}

// ListenAndServe runs an HTTP server with graceful 5s shutdown and SSE closing propagation.
func ListenAndServe(ctx context.Context, addr string, h http.Handler) error {
	server := &http.Server{
		Addr:              addr,
		Handler:           h,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       time.Minute,
		BaseContext: func(net.Listener) context.Context {
			return context.WithValue(context.Background(), closingKey{}, ctx)
		},
	}
	done := make(chan error, 1)
	go func() { done <- server.ListenAndServe() }()
	select {
	case err := <-done:
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return err
	case <-ctx.Done():
		shutdown, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		return server.Shutdown(shutdown)
	}
}

type complexityLimit struct {
	limit  int
	schema graphql.ExecutableSchema
}

func (complexityLimit) ExtensionName() string { return "ComplexityLimit" }

func (c *complexityLimit) Validate(schema graphql.ExecutableSchema) error {
	c.schema = schema
	return nil
}

func (c *complexityLimit) MutateOperationContext(_ context.Context, opCtx *graphql.OperationContext) *gqlerror.Error {
	op := *opCtx.Doc.Operations.ForName(opCtx.OperationName)
	op.SelectionSet = included(op.SelectionSet, opCtx.Variables)
	schema := c.schema.Schema()
	root := map[ast.Operation]*ast.Definition{
		ast.Query:        schema.Query,
		ast.Mutation:     schema.Mutation,
		ast.Subscription: schema.Subscription,
	}[op.Operation]
	if n := (complexityCount{schema: schema, fields: map[*ast.Field]int{}}).set(op.SelectionSet, root); n > c.limit {
		err := gqlerror.Errorf("operation has complexity %d, which exceeds the limit of %d", n, c.limit)
		errcode.Set(err, "COMPLEXITY_LIMIT_EXCEEDED")
		return err
	}
	return nil
}

type complexityCount struct {
	schema *ast.Schema
	fields map[*ast.Field]int
}

func (c complexityCount) set(set ast.SelectionSet, parent *ast.Definition) int {
	most := 0
	for _, object := range c.schema.GetPossibleTypes(parent) {
		most = max(most, c.of(set, object))
	}
	return most
}

func (c complexityCount) of(set ast.SelectionSet, object *ast.Definition) int {
	total := 0
	for _, selection := range set {
		switch s := selection.(type) {
		case *ast.Field:
			total += c.field(s)
		case *ast.InlineFragment:
			if c.applies(s.TypeCondition, object) {
				total += c.of(s.SelectionSet, object)
			}
		case *ast.FragmentSpread:
			if c.applies(s.Definition.TypeCondition, object) {
				total += c.of(s.Definition.SelectionSet, object)
			}
		}
	}
	return total
}

func (c complexityCount) field(field *ast.Field) int {
	if n, ok := c.fields[field]; ok {
		return n
	}
	n := 1
	if field.Definition == nil {
		return n
	}
	if child := c.schema.Types[field.Definition.Type.Name()]; child.Name == "__Schema" {
		n = 0
	} else if len(field.SelectionSet) > 0 {
		n += c.set(field.SelectionSet, child)
	}
	c.fields[field] = n
	return n
}

func (c complexityCount) applies(condition string, object *ast.Definition) bool {
	return condition == "" || condition == object.Name || slices.Contains(c.schema.GetPossibleTypes(c.schema.Types[condition]), object)
}

func included(set ast.SelectionSet, variables map[string]any) ast.SelectionSet {
	var kept ast.SelectionSet
	for _, selection := range set {
		var directives ast.DirectiveList
		switch s := selection.(type) {
		case *ast.Field:
			directives = s.Directives
		case *ast.InlineFragment:
			directives = s.Directives
		case *ast.FragmentSpread:
			directives = s.Directives
		}
		if slices.ContainsFunc(directives, func(d *ast.Directive) bool {
			if d.Name != "skip" && d.Name != "include" {
				return false
			}
			value, err := d.Arguments.ForName("if").Value.Value(variables)
			return err == nil && value == (d.Name == "skip")
		}) {
			continue
		}
		switch s := selection.(type) {
		case *ast.Field:
			field := *s
			field.SelectionSet = included(s.SelectionSet, variables)
			kept = append(kept, &field)
		case *ast.InlineFragment:
			fragment := *s
			fragment.SelectionSet = included(s.SelectionSet, variables)
			kept = append(kept, &fragment)
		case *ast.FragmentSpread:
			definition := *s.Definition
			definition.SelectionSet = included(s.Definition.SelectionSet, variables)
			spread := *s
			spread.Definition = &definition
			kept = append(kept, &spread)
		}
	}
	return kept
}
