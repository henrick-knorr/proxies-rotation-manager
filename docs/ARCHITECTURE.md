# Architecture

## 1. Product objective

Expose one stable SOCKS5 gateway address for all client applications. The gateway routes each newly established SOCKS5 connection through a selected healthy upstream proxy. Clients do not need to know, store, or update upstream proxy addresses.

The initial product is a single Docker application/container with an embedded dashboard and API. Internal packages remain separated by responsibility so the gateway can be tested independently.

## 2. Traffic and group routing

Client -> inbound SOCKS5 listener -> authenticate inbound credentials -> resolve proxy group -> select healthy upstream -> connect through upstream -> relay bytes.

The inbound username/password pair identifies a group. Credentials are gateway credentials, distinct from credentials used by upstream proxies.

Example:
- `gateway.example.net:1080` is the stable endpoint.
- `omni:<gateway-password>` selects group `omni`.
- `scraper-a:<gateway-password>` selects group `scraper-a`.

A group owns its upstream proxy pool and policy. A group may have one or more inbound credential pairs, with credentials stored as secure password hashes. Upstream credentials must be encrypted at rest or otherwise protected using a documented secret-management design.

If an inbound credential is unknown, disabled, or maps to a disabled group, reject the SOCKS5 authentication. Never fall back to an unauthenticated/default group.

## 3. Rotation semantics

### Guaranteed behavior

Select an upstream for every new SOCKS5 CONNECT session. The selection strategy is applied within the authenticated group. A successfully established TCP tunnel remains pinned to its selected upstream until it closes.

SOCKS5 is a TCP tunnel protocol. A gateway cannot switch the upstream in the middle of an established tunnel without breaking the connection. HTTP keep-alive or multiple application requests carried over one tunnel therefore do not imply a new rotation. This distinction must be explicit in the UI and docs.

### Strategies

- Round robin: next eligible proxy in deterministic pool order.
- Random: random eligible proxy.
- Least-used: choose the eligible proxy with the lowest connection/use count.
- Weighted: choose according to administrator-configured weights.
- Sticky: retain a selected upstream for a configurable session key/TTL, where a reliable key is available.
- Failover: if connection establishment fails, quarantine/penalize the upstream and try another eligible upstream within bounded retry limits.

Avoid retrying a request after bytes have been relayed: replaying arbitrary TCP/application traffic is not generally safe.

## 4. Upstream protocols

Initial support:
- SOCKS5, with optional username/password authentication.
- HTTP proxy, including HTTP CONNECT tunneling.
- HTTPS proxy transport only if supported by the chosen implementation and verified by integration tests.

SOCKS4 can be considered after the core gateway is stable. Do not claim protocol support until a real upstream integration test passes.

Proxy import should accept common URI forms:
- `socks5://user:pass@host:port`
- `http://user:pass@host:port`
- `https://user:pass@host:port`
- `host:port:user:pass` (explicitly selected parser format)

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
- Atomic/concurrency-safe counters and selection.

### Proxy registry
- CRUD for upstream proxies.
- Bulk import/export.
- Group membership.
- Enable/disable and tags/metadata.
- Secret-safe display and credential handling.

### Health monitor
- Configurable checks per group.
- TCP reachability and optional end-to-end egress checks.
- Latency and last-check result.
- Failure thresholds, cooldown, and recovery probes.
- Health checks must distinguish proxy reachability from successful target egress.

### Dashboard and API
- Dashboard authentication.
- Group and credential management.
- Bulk proxy import.
- Live health and connection status.
- Rotation policy configuration.
- Audit events and secret redaction.

### Persistence
- SQLite initially, with migrations.
- Persistent Docker volume.
- Store settings, groups, inbound credential hashes, encrypted upstream secrets, proxy status, and aggregate usage statistics.
- Do not persist raw inbound passwords.

## 6. Single-container deployment

Planned ports:
- TCP 1080: SOCKS5 gateway.
- TCP 8080: dashboard and management API.

The dashboard/API must be protected by authentication. The SOCKS5 listener must require valid credentials by default. Bind/port exposure and reverse-proxy guidance must be documented.

A single container is the deployment requirement, not a requirement to combine all source code into one package. Use one process with clear internal boundaries for the first release.

## 7. Security and reliability

- Never create an open SOCKS5 proxy.
- Require inbound authentication.
- Hash inbound passwords with a suitable password-hashing algorithm.
- Encrypt upstream proxy credentials at rest; document key provisioning and rotation.
- Redact credentials from logs, errors, metrics, and exports unless the user explicitly exports secrets.
- Validate all imports and cap input sizes.
- Protect dashboard/API against CSRF and unauthorized access as applicable.
- Apply connection, request, and resource limits.
- Use bounded retries and timeouts.
- Gracefully close active connections on shutdown.
- Avoid exposing health-check endpoints publicly without protection.

## 8. Observability

Per group:
- Total, healthy, unhealthy, and disabled upstreams.
- Active SOCKS5 tunnels.
- Connection attempts and successful connections.
- Upstream connection failures and failovers.
- Latency and last health check.
- Usage/selection count per upstream.

Metrics must not include passwords or sensitive proxy URLs.

## 9. Acceptance principles

A feature is complete only when implemented and verified against real behavior. UI-only controls, simulated health states, placeholder adapters, and mocked proxy success do not count as implementation.

Core end-to-end acceptance:
1. Start the container from Docker Compose.
2. Import real upstream proxies into two separate groups.
3. Connect through the same exposed SOCKS5 host/port using two different inbound credential pairs.
4. Verify each credential pair routes only through its assigned group.
5. Verify repeated new SOCKS5 connections rotate across eligible upstreams.
6. Make an upstream fail and verify bounded automatic failover to another healthy upstream.
7. Verify the failed upstream is quarantined and later re-tested.
8. Verify dashboard metrics reflect real gateway events.
9. Restart the container and verify persisted groups and proxy configuration.
