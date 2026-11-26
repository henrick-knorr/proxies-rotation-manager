# Implementation Roadmap

Planning baseline: 2026-11-26

## Phase 0 — Specification and repository foundation

- [x] Confirm repository and default branch.
- [x] Define stable single-endpoint product objective.
- [x] Define credential-based group routing.
- [x] Define rotation and SOCKS5 connection semantics.
- [x] Define security boundaries and acceptance principles.
- [ ] Confirm implementation stack and final scope with product owner.

Exit criteria: architecture and scope are agreed before runtime implementation begins.

## Phase 1 — Real gateway foundation

- Implement the SOCKS5 listener with mandatory inbound username/password authentication.
- Implement group lookup from inbound credentials.
- Implement real upstream SOCKS5 and HTTP CONNECT adapters.
- Implement bidirectional tunnel relay, timeouts, limits, and graceful shutdown.
- Add integration tests using controlled local upstream proxy fixtures.
- Add a minimal Docker image and Compose deployment.

Exit criteria: a client can connect to the stable endpoint and reach a target through a real configured upstream. No fake success paths.

## Phase 2 — Proxy registry and groups

- Group CRUD and inbound credential management.
- Upstream proxy CRUD and bulk import.
- Support URI and documented colon-delimited formats.
- Import preview, row-level validation, duplicate detection, and safe error reporting.
- Group-specific proxy pools and rotation settings.
- Persistent SQLite storage and migrations.

Exit criteria: two different inbound credential pairs reliably select two isolated pools after restart.

## Phase 3 — Rotation and failover

- Round-robin, random, least-used, and weighted strategies.
- Select per new SOCKS5 CONNECT session.
- Bounded connect retries and automatic failover.
- Health state machine, quarantine, cooldown, and recovery probes.
- Concurrency-safe selection and accurate counters.

Exit criteria: real connections rotate and a failing upstream is bypassed without requiring client configuration changes.

## Phase 4 — Dashboard and operations

- Dashboard login and protected API.
- Group and credential screens.
- Bulk proxy import interface.
- Proxy health, active tunnels, latency, and per-group usage.
- Rotation settings and operational controls.
- Secret redaction and audit events.

Exit criteria: all core management operations can be performed from the dashboard and reflect persisted/live gateway state.

## Phase 5 — Hardening and release

- End-to-end tests for multiple groups and upstream protocols.
- Load/concurrency and resource-limit tests.
- Persistence/restart tests.
- Docker health check, signal handling, and clean shutdown.
- Documentation for deployment, credential formats, rotation semantics, troubleshooting, and backup.
- Manual release checklist; no GitHub Actions or CI workflows.

Exit criteria: reproducible Docker deployment with all core acceptance tests passing.

## Non-goals for initial release

- Managing or purchasing upstream proxy subscriptions.
- Rotating inside an already-established TCP tunnel.
- Browser extensions or per-application integrations.
- Distributed multi-node control plane.
- Claims of protocol support without passing integration tests.
