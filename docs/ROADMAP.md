# Implementation Roadmap

Planning baseline: 2026-11-27

## Phase 0 — Specification and repository foundation

- [x] Confirm repository and default branch.
- [x] Define stable single-endpoint product objective.
- [x] Define credential-based group routing and strict pool isolation.
- [x] Define rotation and SOCKS5 connection semantics.
- [x] Define per-group strategies, health policy, failover, and connection limits.
- [x] Define data entities, management API, import workflow, and persistence direction.
- [x] Define security, deployment, observability, and backup requirements.
- [x] Record proposed implementation stack and first-release scope.
- [x] Product owner confirms the proposed Go + React/TypeScript + SQLite baseline and first-release planning direction.

Exit criteria: specification and scope are agreed before runtime implementation begins.

## Phase 1 — Real gateway foundation

Current progress: the authenticated SOCKS5 listener, SOCKS5/HTTP CONNECT/HTTPS adapters, group-aware rotation, bounded pre-relay failover, sticky identity, active tunnel tracking, global/per-group/per-upstream limits, SQLite schema and repositories, Argon2id credentials, AES-GCM upstream-secret storage, persisted health state, bounded live health probes, bearer-token management API, service entry point, Dockerfile, and Compose deployment have been committed. Proxy registry CRUD, one-time preview-token bulk URI import, operator-triggered upstream connectivity testing, per-group statistics/health/policy/usage APIs, audit logging with retention, and global gateway pause/resume/drain controls are implemented. The embedded operator dashboard now supports group and credential lifecycle management, policy editing, proxy add/edit/delete/enable/test/import, health and usage views, audit history, gateway controls, and download of an authenticated secret-redacted diagnostic bundle. Remaining work includes optional subscription extensions and OmniRoute guided setup. Historical attempt latency percentiles and correlated retry attribution have now been implemented (SQLite schema v3). Tests are committed but have not yet been executed; the runtime has not been compiled or verified end-to-end in this environment. A DevOps debugging/test handoff checklist is available in docs/DEVOPS_HANDOFF.md.

- Implement Go service skeleton and configuration/bootstrap handling.
- Implement SOCKS5 listener with mandatory inbound username/password authentication.
- Resolve inbound credentials to one group; reject unknown/disabled credentials and groups.
- Implement real upstream SOCKS5 and HTTP CONNECT adapters, with protocol-level tests.
- Implement bidirectional TCP relay, half-close behavior, timeouts, connection limits, and graceful shutdown.
- Add integration tests using controlled local upstream proxy fixtures.
- Add multi-stage Docker build, non-root runtime, Compose deployment, persistent data volume, and health check.

Exit criteria: a client reaches a real target through a configured upstream using the stable endpoint; no fake success paths.

## Phase 2 — Proxy registry, groups, and persistence

- Implement SQLite schema and versioned migrations.
- Group CRUD and multiple inbound credentials per group.
- [x] Upstream proxy create/read/update/delete, enable/disable, endpoint credential replacement, tags, metadata, and group ownership preservation.
- [x] URI-based bulk import preview API with row-level validation, duplicate detection, and secret-safe output.
- [x] Atomic bulk import commit for URI lines with duplicate rejection and all-or-nothing persistence.
- [x] One-time preview-token binding with expiry and group ownership.
- [x] Row selection, CSV parsing, and explicit update-existing reconciliation with preview-bound atomic mixed create/update commits.
- Encrypt upstream secrets and hash inbound secrets.
- Persist groups, credentials, upstreams, and group policies.
- Add backup/restore documentation and persistence tests.

Exit criteria: two credential pairs select two isolated pools reliably after restart; secrets are not exposed in normal API responses or logs.

## Phase 3 — Rotation, health, and failover

- Implement round robin, random, weighted, least-connections, least-used, and sticky strategies.
- Implement independent per-group policies and validated runtime updates.
- Select per new SOCKS5 CONNECT session; existing tunnels remain pinned.
- Implement bounded connection-establishment retries and failure classification.
- Implement health state machine, quarantine, cooldown, jittered recovery probes, cancellation-safe probe scheduling, and regression tests.
- Implement global/group/upstream connection caps and concurrency-safe counters.

Exit criteria: strategy behavior is deterministic in tests; real connections rotate; failed upstreams are bypassed and later re-tested without client reconfiguration.

## Phase 4 — Dashboard and operations

- [x] Dashboard token-entry bootstrap; token is held in sessionStorage for the current browser tab and management API calls remain bearer-token protected.
- [x] Embed a responsive, dependency-free operator dashboard in the Go HTTP service; no separate web service or frontend build pipeline is required.
- [ ] Migrate the interim vanilla JavaScript dashboard to the originally selected React + TypeScript frontend stack before release, if that baseline remains mandatory.
- [x] Group listing/creation and enable/disable controls.
- [x] Credential management UI: create, one-time generated/custom secret display, rotate, enable/disable, and revoke.
- [x] Proxy listing, enable/disable, one-time connectivity test, add proxy, and bulk import preview/commit UI.
- [x] Proxy edit/delete UI for endpoint URI, enabled state, weight, connection cap, tags, provider, region, and notes.
- [x] Browser-side CSV parsing for URI-column or protocol/host/port CSV, selectable valid-row preview, and selected-row token-bound atomic commit.
- [x] Explicit update-existing reconciliation: opt-in preview identifies the matched proxy; commit replaces endpoint credentials atomically while preserving operational settings.
- [x] Per-group rotation and health policy editor with strategy selection, bounded numeric inputs, persisted API update, and runtime policy hook.
- [x] Per-group proxy health and credential count summary API.
- [x] Persisted per-proxy health detail API with redacted diagnostics.
- [x] Per-group policy read API.
- [x] Operator-triggered upstream protocol/CONNECT test with group timeout and secret-safe result.
- [x] Partial proxy update API for endpoint, encrypted credentials, limits, tags, and operator metadata.
- [x] Cancellation-safe health probe reservation and regression test.
- [x] Per-proxy connection-establishment usage and bounded recent selection-event history API.
- [x] Authenticated active CONNECT tunnel inventory with group, client, destination, upstream endpoint, connected-at, live duration, and upstream establishment latency; dashboard refreshes every 15 seconds.
- [x] Persist per-attempt upstream establishment latency, retry sequence, and per-CONNECT chain ID in SQLite schema v2/v3, with bounded per-proxy average/p50/p95 reporting and recovered/exhausted failover attribution (latest 10,000 measured samples per group).
- [x] Per-proxy usage API with bounded-window attempt/success/failure totals, average/p50/p95 establishment latency, retry-attempt counts, recovered/exhausted failover-chain totals, and latest 100 correlated events.
- [x] Secret-safe management mutation audit API (method/resource/status only).
- [x] Secret-safe management mutation audit API with bounded query and configurable retention.
- [x] Authenticated, bounded diagnostic bundle with proxy/health/policy context and explicit credential/secret redactions; dashboard download control.

- [x] Global gateway pause/resume/status and bounded drain API, with embedded dashboard controls.

Exit criteria: all core management operations are available in the UI and reflect persisted/live service state.

## Phase 5 — Hardening and release

- End-to-end tests for multiple groups and upstream protocols.
- Load/concurrency, resource-limit, and soak tests.
- Persistence, backup/restore, key-rotation, and restart tests.
- Docker signal handling, health check, non-root runtime, and clean shutdown.
- Documentation for deployment, credential formats, strategy semantics, security, troubleshooting, backup, and recovery.
- Manual release checklist; no GitHub Actions or CI workflows.

Exit criteria: reproducible Docker deployment with all core acceptance tests passing.

## Phase 6 — Optional subscription and integration extensions

- Add subscription source CRUD, secure fetch, format detection, parser adapters, and preview.
- Reconcile subscription nodes into the existing group-scoped proxy registry without bypassing health or rotation.
- Add safe refresh scheduling, backoff, last-known-good preservation, SSRF protections, and secret redaction.
- Add optional group-scoped export tokens and compatible subscription rendering.
- Add OmniRoute compatibility guide, stable SOCKS5 setup examples, rotating-egress version notes, and real connection-reuse/exit-IP integration tests.
- Keep all extension features optional; core gateway operation must not require OmniRoute or a subscription provider.

Exit criteria: imported subscription nodes behave exactly like manually managed proxies, exports remain group-scoped, and OmniRoute can use one stable endpoint without learning individual upstreams.

## Non-goals for initial release

- Managing or purchasing upstream proxy subscriptions; importing externally supplied feeds is an optional Phase 6 extension.
- Rotating inside an already-established TCP tunnel.
- Browser extensions or per-application integrations.
- Distributed multi-node control plane.
- Billing or public multi-tenant SaaS.
- SOCKS4 and UDP ASSOCIATE until core TCP behavior is stable.
- Advanced adaptive strategies until baseline metrics are trustworthy.


- [x] Global gateway pause/resume, active client-socket status, and bounded graceful drain controls.
\n\n### Embedded dashboard checkpoint\n\nThe first operator-facing UI is served from the same HTTP listener as the API (`/`). Static assets are embedded into the Go binary; there is no separate frontend container, package manager, CDN, or build-time JavaScript dependency. The UI asks for the management bearer token and stores it in `sessionStorage` for the current tab. API endpoints remain bearer-token protected. This is an initial operational slice, not Phase 4 completion: React/TypeScript migration remains a release decision. Credential and policy screens, proxy edit/delete, diagnostic bundle, active-tunnel inventory, and historical latency/failover reporting are now implemented.\n\nThe dashboard now also includes inbound credential lifecycle controls and the full group rotation/health policy editor. The credential password is displayed only in the create/rotate response flow and is not retained by the UI after the dialog is closed.\n\n**Frontend architecture note:** the current embedded UI is functional vanilla JavaScript/CSS rather than React/TypeScript. This was chosen as a no-build interim implementation; it is a documented deviation from the original stack decision and must not be represented as React completion.\n