# deployyy-go

Shared Go backend SDK for Deployyy federated GraphQL subgraphs.

Packages:
- `principal`: HS256 JWT verification for `X-Deployyy-Principal` and team role helpers.
- `subgraph`: `gqlgen` Apollo Federation v2 HTTP/SSE server with complexity limits, scoped caller keys and error presentation.
- `access`: Generic `@access` directive engine with typed scopes and `ActionAbility` refusal mapping.
- `tracing`: OpenTelemetry OTLP/gRPC tracing, Pyroscope profiling, SSE-aware HTTP/GraphQL spans and `slog` correlation.
- `audit`: Redacted team audit entries, JSON field diffs and Novu delivery client.
- `updates`: Bounded ring-buffer SSE event hub with HMAC cursors and overflow reset.
- `nodeid`: Global Relay ID formatting and path-safe parsing.
- `entitlements`: Product entitlement client with TTL/outage cache and idempotent usage metering.
