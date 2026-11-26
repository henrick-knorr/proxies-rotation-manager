# Architecture

## 1. Product objective

Expose one stable SOCKS5 gateway address for all client applications. The gateway routes each newly established SOCKS5 connection through a selected healthy upstream proxy. Clients do not need to know, store, or update upstream proxy addresses.

The initial product is a single Docker application/container with an embedded dashboard and API. Internal packages remain separated by responsibility so the gateway can be tested independently.

## 2. Traffic and group routing

Client -> inbound SOCKS5 listener -> authenticate inbound credentials -> resolve proxy group -> select healthy upstream -> connect through upstream -> relay bytes.

The inbound username/password pair identifies a group. Credentials are gateway credentials, distinct from credentials used by upstream proxies.

Example:
- gateway.example.net:1080 is the stable endpoint.
- username omni selects group omni.
- username scraper-a selects group scraper-a.

A group owns its upstream proxy pool and policy. A group may have one or more inbound credential pairs, with credentials stored as secure password hashes. Upstream credentials must be encrypted at rest or otherwise protected using a documented secret-management design.

If an inbound credential is unknown, disabled, or maps to a disabled group, reject the SOCKS5 authentication. Never fall back to an unauthenticated/default group.

## 3. Rotation semantics

Select an upstream for every new SOCKS5 CONNECT session. The selection strategy is applied within the authenticated group. A successfully established TCP tunnel remains pinned to its selected upstream until it closes.

SOCKS5 is a TCP tunnel protocol. A gateway cannot switch the upstream in the middle of an established tunnel without breaking the connection. HTTP keep-alive or multiple application requests carried over one tunnel therefore do not imply a new rotation. This distinction must be explicit in the UI and docs.

Rotation strategy and health/failover settings are independently configurable per group. The initial strategies are round robin, random, weighted, least-connections, least-used, and sticky. Failover is a bounded connection-establishment behavior, not a strategy. See [Rotation Policies](ROTATION_POLICIES.md) for settings, defaults, health state, and selection rules.

## 4. Upstream protocols

Planned first-release support:
- SOCKS5, with optional username/password authentication.
- HTTP proxy, including HTTP CONNECT tunneling.
- HTTPS proxy transport using TLS to the HTTP proxy.

Initial adapter code for all three has been committed under `internal/upstream`; protocol support is not considered verified until the committed tests are executed and end-to-end integration tests pass. Do not advertise a protocol as production-ready solely because its adapter exists.

SOCKS4 and UDP ASSOCIATE are deferred. Do not claim protocol support until a real upstream integration test passes.

Proxy import should accept common URI forms:
- socks5://user:pass@host:port
- http://user:pass@host:port
- https://user:pass@host:port
- host:port:user:pass (explicitly selected parser format)

Parsing must handle IPv6, URL-escaped credentials, whitespace, comments, invalid rows, duplicate entries, and per-row errors without leaking secrets into logs.

## 5. Components

### SOCKS5 gateway
- TCP listener and SOCKS5 negotiation.
- Required username/password authentication.
- Group resolution.
- Upstream connection establishment and protocol adapters.
- Bidirectional relay, deadlines, connection limits, and graceful shutdown.

### Rotation engine
- Strategy interface.
- Per-group eligible-proxy selection.
- Health state and circuit-breaker/quarantine behavior.
- Bounded connection-establishment retries.
- Concurrency-safe counters and selection.

### Proxy registry
- CRUD for upstream proxies.
- Bulk import/export and preview.
- Group membership.
- Enable/disable and tags/metadata.
- Secret-safe display and credential handling.

### Health monitor
- Configurable checks per group.
- TCP reachability and optional end-to-end egress checks.
- A committed health state machine tracks unknown, healthy, degraded, unhealthy, and quarantined states, failure thresholds, cooldown, and consecutive recovery successes. It reserves probes to prevent overlapping checks.
- The upstream adapter exposes separate endpoint-reachability and protocol-negotiation/egress probe primitives. A scheduled worker, persistence, and dashboard integration are still required.
- Latency and last-check result.
- Failure thresholds, cooldown, and recovery probes.
- Health checks distinguish proxy reachability from successful target egress.

### Dashboard and API
- Dashboard authentication.
- Group and credential management.
- Bulk proxy import with row-level preview and validation.
- Live health and connection status.
- Per-group rotation and health policy configuration.
- Audit events and secret redaction.

### Persistence
- SQLite initially, with versioned migrations and WAL mode.
- Persistent Docker volume.
- Store settings, groups, inbound credential hashes, encrypted upstream secrets, proxy status, and aggregate usage statistics.
- Do not persist raw inbound passwords.

## 6. Single-container deployment

Planned ports:
- TCP 1080: SOCKS5 gateway.
- TCP 8080: dashboard and management API.

Proposed implementation: Go gateway/API with a React + TypeScript dashboard compiled and embedded into the Go application. One process hosts the gateway, API, health monitor, and rotation engine. SQLite is the initial single-node database. See [Architecture Decisions](DECISIONS.md).

The dashboard/API must be protected by authentication. The SOCKS5 listener must require valid credentials by default. Bind/port exposure and reverse-proxy guidance must be documented.

A single container is the deployment requirement, not a requirement to combine all source code into one package. Use one process with clear internal boundaries for the first release.

## 7. Security and reliability

- Never create an open SOCKS5 proxy.
- Require inbound authentication.
- Hash inbound passwords with a suitable password-hashing algorithm.
- Encrypt upstream proxy credentials at rest; document key provisioning and rotation.
- Redact credentials from logs, errors, metrics, and exports.
- Validate imports and cap input sizes.
- Protect dashboard/API against CSRF and unauthorized access as applicable.
- Apply global, group, and upstream connection/resource limits.
- Use bounded retries and timeouts.
- Gracefully close active connections on shutdown.
- Avoid exposing health-check endpoints publicly without protection.

Detailed controls are specified in [Security and Operations](SECURITY_AND_OPERATIONS.md).

## 8. Observability

Per group:
- Total, healthy, unhealthy, and disabled upstreams.
- Active SOCKS5 tunnels.
- Connection attempts and successful connections.
- Upstream connection failures and failovers.
- Latency and last health check.
- Usage/selection count per upstream.
- Explicit reason why each upstream is ineligible.

Metrics must not include passwords or sensitive proxy URLs. Raw connection-event retention is bounded; aggregate older records.

## 9. Data model and API

The logical entities, invariants, import workflow, and initial REST API are defined in [Data Model and Management API](DATA_MODEL_AND_API.md). The API is versioned under /api/v1. All group and proxy management operations must preserve strict group isolation.

## 10. Optional extensions

Subscription management and application integrations are extensions, not core dependencies. Subscription sources are securely fetched, parsed, previewed, and reconciled into the same group-scoped proxy registry used by manual entries. Imported nodes use the same adapters, health monitor, and rotation engine; there is no separate subscription proxy pool. Every source must be explicitly assigned to one group. Failed refreshes preserve the last known-good pool, and SSRF protections, response limits, secret redaction, and safe reconciliation are mandatory.

Optional group-scoped export feeds may be provided for compatible clients, but exporting individual upstream nodes bypasses the stable gateway's rotation and credential-based routing. The recommended OmniRoute integration is to register one stable SOCKS5 gateway endpoint with a dedicated inbound credential mapped to the desired group. OmniRoute does not need to know the upstream pool. Version-specific rotating-egress support and persistent SOCKS connection reuse must be tested and documented. See [Subscription and OmniRoute Integration Extensions](SUBSCRIPTIONS_AND_OMNIROUTE.md).

The core gateway must remain useful without subscription sources or OmniRoute. These extensions are scheduled after the core gateway, registry, rotation, and dashboard foundations.

## 11. Acceptance principles

A feature is complete only when implemented and verified against real behavior. UI-only controls, simulated health states, placeholder adapters, and mocked proxy success do not count as implementation.

Core end-to-end acceptance:
1. Start the container from Docker Compose.
2. Create two groups and multiple inbound credentials.
3. Import real upstream proxies into each group.
4. Connect through the same exposed SOCKS5 host/port using different inbound credentials.
5. Verify each credential pair routes only through its assigned group.
6. Verify repeated new SOCKS5 connections follow each group's selected strategy.
7. Make an upstream fail and verify bounded failover to another healthy upstream.
8. Verify quarantine, recovery probes, and real dashboard metrics.
9. Change a group's strategy/settings and verify new connections use the new policy without restarting.
10. Restart the container and verify persisted groups, credentials, proxies, and policies.
