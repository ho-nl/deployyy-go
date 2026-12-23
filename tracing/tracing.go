// Package tracing continues the W3C trace context of each request, creates
// service spans and exports them over OTLP gRPC. With PYROSCOPE_SERVER_ADDRESS
// it also pushes continuous profiles linked to root spans.
package tracing

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"os"
	"sync"
	"time"

	"github.com/99designs/gqlgen/graphql"
	otelpyroscope "github.com/grafana/otel-profiling-go"
	"github.com/grafana/pyroscope-go"
	"github.com/vektah/gqlparser/v2/ast"
	"go.opentelemetry.io/contrib/instrumentation/net/http/otelhttp"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/exporters/otlp/otlptrace/otlptracegrpc"
	"go.opentelemetry.io/otel/propagation"
	"go.opentelemetry.io/otel/sdk/resource"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	semconv "go.opentelemetry.io/otel/semconv/v1.39.0"
	"go.opentelemetry.io/otel/trace"
)

var tracer = otel.Tracer("github.com/ho-nl/deployyy-go/tracing")

// Start exports spans to OTEL_EXPORTER_OTLP_ENDPOINT over OTLP gRPC.
// Without that variable the service makes no spans of its own and passes trace context on.
func Start(ctx context.Context, defaultServiceName string) (func(context.Context) error, error) {
	otel.SetTextMapPropagator(propagation.NewCompositeTextMapPropagator(propagation.TraceContext{}, propagation.Baggage{}))
	if os.Getenv("OTEL_EXPORTER_OTLP_ENDPOINT") == "" && os.Getenv("OTEL_EXPORTER_OTLP_TRACES_ENDPOINT") == "" {
		return func(context.Context) error { return nil }, nil
	}
	if defaultServiceName == "" {
		defaultServiceName = "deployyy-service"
	}
	exporter, err := otlptracegrpc.New(ctx)
	if err != nil {
		return nil, err
	}
	service, err := resource.New(ctx,
		resource.WithAttributes(semconv.ServiceName(defaultServiceName)),
		resource.WithFromEnv(),
		resource.WithTelemetrySDK(),
	)
	if err != nil {
		return nil, err
	}
	provider := sdktrace.NewTracerProvider(sdktrace.WithBatcher(exporter), sdktrace.WithResource(service))
	server := os.Getenv("PYROSCOPE_SERVER_ADDRESS")
	if server == "" {
		otel.SetTracerProvider(provider)
		return provider.Shutdown, nil
	}
	appName := os.Getenv("OTEL_SERVICE_NAME")
	if appName == "" {
		appName = defaultServiceName
	}
	profiler, err := pyroscope.Start(pyroscope.Config{
		ApplicationName: appName,
		ServerAddress:   server,
		Tags:            map[string]string{"namespace": os.Getenv("POD_NAMESPACE"), "pod": os.Getenv("POD_NAME")},
		ProfileTypes:    []pyroscope.ProfileType{pyroscope.ProfileCPU, pyroscope.ProfileAllocSpace, pyroscope.ProfileInuseSpace, pyroscope.ProfileGoroutines},
	})
	if err != nil {
		return nil, err
	}
	otel.SetTracerProvider(otelpyroscope.NewTracerProvider(provider))
	return func(ctx context.Context) error {
		return errors.Join(provider.Shutdown(ctx), profiler.Stop())
	}, nil
}

// Transport creates a client span for each outbound HTTP call whose context carries a span.
func Transport(base http.RoundTripper) http.RoundTripper {
	if base == nil {
		base = http.DefaultTransport
	}
	traced := otelhttp.NewTransport(base, otelhttp.WithSpanNameFormatter(func(_ string, r *http.Request) string { return r.Method + " " + r.URL.Host }))
	return roundTripper(func(r *http.Request) (*http.Response, error) {
		ctx := r.Context()
		if pending, ok := ctx.Value(fieldKey{}).(*field); ok {
			ctx = pending.open(ctx)
		}
		if !trace.SpanContextFromContext(ctx).IsValid() {
			return base.RoundTrip(r)
		}
		return traced.RoundTrip(r.WithContext(ctx))
	})
}

type roundTripper func(*http.Request) (*http.Response, error)

func (f roundTripper) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// Handler continues W3C trace context in a server span while skipping long-lived SSE streams.
func Handler(isStream func(*http.Request) bool, next http.Handler) http.Handler {
	traced := otelhttp.NewHandler(next, "", otelhttp.WithFilter(func(r *http.Request) bool { return isStream == nil || !isStream(r) }))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if isStream != nil && isStream(r) {
			r = r.WithContext(otel.GetTextMapPropagator().Extract(r.Context(), propagation.HeaderCarrier(r.Header)))
		}
		traced.ServeHTTP(w, r)
	})
}

// Operations starts a span for each GraphQL operation; subscription spans end when the stream starts.
func Operations(ctx context.Context, next graphql.OperationHandler) graphql.ResponseHandler {
	operation := graphql.GetOperationContext(ctx).Operation
	kind := string(operation.Operation)
	name := kind
	if operation.Name != "" {
		name += " " + operation.Name
	}
	ctx, span := tracer.Start(ctx, name, trace.WithAttributes(
		attribute.String("graphql.operation.type", kind),
		attribute.String("graphql.operation.name", operation.Name),
	))
	responses := next(ctx)
	if operation.Operation == ast.Subscription {
		span.End()
		return responses
	}
	ended := false
	return func(ctx context.Context) *graphql.Response {
		response := responses(ctx)
		if !ended {
			ended = true
			if response != nil && len(response.Errors) > 0 {
				span.SetStatus(codes.Error, response.Errors.Error())
			}
			span.End()
		}
		return response
	}
}

// Fields opens a lazy field span on the first outbound HTTP call made by a resolver.
func Fields(ctx context.Context, next graphql.Resolver) (any, error) {
	resolver := graphql.GetFieldContext(ctx)
	if resolver == nil || !resolver.IsResolver {
		return next(ctx)
	}
	pending := &field{resolver: resolver, start: time.Now()}
	result, err := next(context.WithValue(ctx, fieldKey{}, pending))
	pending.close(err)
	return result, err
}

type fieldKey struct{}

type field struct {
	resolver *graphql.FieldContext
	start    time.Time
	mu       sync.Mutex
	span     trace.Span
	closed   bool
}

func (f *field) open(ctx context.Context) context.Context {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.closed {
		return ctx
	}
	if f.span == nil {
		_, f.span = tracer.Start(ctx, f.resolver.Object+"."+f.resolver.Field.Name,
			trace.WithTimestamp(f.start),
			trace.WithAttributes(attribute.String("graphql.field.path", f.resolver.Path().String())),
		)
	}
	return trace.ContextWithSpan(ctx, f.span)
}

func (f *field) close(err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.closed = true
	if f.span == nil {
		return
	}
	if err != nil {
		f.span.RecordError(err)
		f.span.SetStatus(codes.Error, err.Error())
	}
	f.span.End()
}

// SlogHandler injects trace_id and span_id attributes into structured logs.
func SlogHandler(next slog.Handler) slog.Handler { return slogHandler{next} }

type slogHandler struct{ slog.Handler }

func (h slogHandler) Handle(ctx context.Context, record slog.Record) error {
	if span := trace.SpanContextFromContext(ctx); span.IsValid() {
		record.AddAttrs(slog.String("trace_id", span.TraceID().String()), slog.String("span_id", span.SpanID().String()))
	}
	return h.Handler.Handle(ctx, record)
}

func (h slogHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	return slogHandler{h.Handler.WithAttrs(attrs)}
}

func (h slogHandler) WithGroup(name string) slog.Handler {
	return slogHandler{h.Handler.WithGroup(name)}
}
