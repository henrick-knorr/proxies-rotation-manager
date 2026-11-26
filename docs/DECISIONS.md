# Architecture Decision Record

Planning baseline: 2026-11-26. This records the proposed Phase 0 baseline. Changes to locked decisions should be recorded here.

## Product decisions

| Topic | Decision |
|---|---|
| Primary product | One stable authenticated SOCKS5 gateway endpoint |
| Group routing | Inbound SOCKS5 username/password resolves exactly one group |
| Credentials per group | Multiple independently revocable credentials may map to one group |
| Proxy pool isolation | An upstream belongs to one group in first release |
| Rotation unit | Each new SOCKS5 CONNECT session |
| Existing tunnel | Remains pinned to selected upstream until close |
| Failure retry | During connection establishment only, before payload relay |
| Default strategy | Round robin |
| Strategy scope | Independently configurable per group |
| Management | Web dashboard and versioned REST API |
| Deployment | One Docker application container and persistent volume |
| Database | SQLite for single-node first release |
| Automation | No GitHub Actions or hosted CI dependency |

## Proposed implementation stack
- **Backend and gateway:** Go. One process hosts SOCKS5 listener, management API, health monitor, and rotation engine. Go suits concurrent TCP tunnels and compact deployment.
- **Dashboard:** React + TypeScript, built into static assets and embedded in the Go binary/container. No separate runtime dashboard service.
- **Persistence:** SQLite with versioned migrations, WAL mode, and foreign keys.
- **API:** JSON REST API under /api/v1.
- **Packaging:** Multi-stage Docker build; final image runs as a non-root user.
- **Tests:** Go unit, integration, and end-to-end tests with real local proxy fixtures. Tests run manually or in developer environments; GitHub Actions are not required.

This is the recommended baseline: simple runtime deployment with clear internal boundaries. Do not add Redis, Kubernetes, or a separate database until measured scale requires them.

## Initial scope

### Required for first usable release
1. Authenticated SOCKS5 gateway with strict group routing.
2. Real upstream SOCKS5 and HTTP CONNECT support, each with protocol-specific integration tests.
3. Per-group strategies: round robin, random, weighted, least-connections, least-used, and sticky.
4. Per-group health policy, quarantine, recovery, bounded failover, and connection limits.
5. Persistent groups, inbound credentials, upstream proxies, and policy settings.
6. Bulk import with preview, row validation, duplicate handling, and secret redaction.
7. Dashboard login, group/proxy/policy management, health, active tunnels, and useful statistics.
8. Docker Compose deployment, persistent data, secure bootstrap, backup/restore, and operational documentation.

### Explicitly deferred
- SOCKS4 and UDP ASSOCIATE.
- Rotation inside an established TCP tunnel.
- Subscription purchasing or provider account management.
- Multi-node/distributed control plane and shared distributed counters.
- Billing, multi-tenant SaaS, and hosted public service.
- Browser extensions or application-specific client integrations.
- Advanced adaptive strategies until baseline metrics are trustworthy.

## Optional extension decision

Subscription import/refresh, group-scoped subscription export, and OmniRoute compatibility are approved as optional extensions. They must reuse the core group-scoped proxy registry and rotation engine; they must not introduce a parallel pool or make the gateway depend on OmniRoute. The recommended OmniRoute mode is one stable SOCKS5 endpoint with a dedicated group credential. Subscription ingestion and export are delivered after the core gateway foundations. Detailed requirements are in [Subscription and OmniRoute Integration Extensions](SUBSCRIPTIONS_AND_OMNIROUTE.md).

## Configuration philosophy
- Safe defaults are editable per group.
- The dashboard shows effective policy and validates changes before saving.
- Policy updates affect new connections only.
- A global safety ceiling protects the process even when a group is configured as unlimited.
- Unknown credentials are rejected; no fallback group exists.
- Management UI exposure is configurable; deployment guidance recommends firewall restrictions and TLS termination.

## Risks to validate
- Some clients reuse a SOCKS5 tunnel for multiple requests, reducing observed rotation frequency. Explain this in UI.
- Sticky behavior needs a well-defined identity key and is opt-in.
- SQLite write contention must be measured under realistic connection churn; network operations never run inside database transactions.
- Upstream providers vary in HTTP CONNECT, TLS transport, authentication, and DNS behavior. Support claims require live tests.
- Health probes may disagree with target reachability; display proxy reachability and end-to-end egress separately.

## Phase 0 exit checklist
- [x] Stable endpoint and group routing defined.
- [x] SOCKS5 rotation semantics and retry boundary defined.
- [x] Per-group strategies and health-policy model defined.
- [x] Data entities and management API outlined.
- [x] Security, deployment, and operational requirements outlined.
- [x] First-release scope and deferred features recorded.
- [x] Proposed stack and defaults documented.
- [x] Product owner confirms the proposed Go + React/TypeScript + SQLite baseline and first-release planning direction.
