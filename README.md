# Proxies Rotation Manager

A Docker-first SOCKS5 gateway that exposes one stable proxy endpoint and rotates traffic across managed upstream proxy pools.

## Product goal

Applications such as OmniRoute, browsers, and scrapers configure one SOCKS5 host and port once. The gateway chooses a healthy upstream proxy for each new SOCKS5 connection, performs automatic failover, and keeps the upstream pool hidden from the client.

Inbound username/password credentials select isolated proxy groups. Each group has its own upstream pool, rotation strategy, health policy, limits, and statistics. Multiple credentials can be issued for one group and revoked independently.

## Status

Phases 1–4 runtime and operator-dashboard implementation are in progress. The repository now contains a service entry point, authenticated SOCKS5 gateway, SOCKS5/HTTP CONNECT/HTTPS adapters, group-aware rotation and bounded failover, active-tunnel tracking, connection limits, SQLite schema/repositories, Argon2id inbound credential hashes, AES-GCM upstream-secret encryption, a health state machine/probe worker, a bearer-token management API with per-group statistics and secret-safe URI import preview with expiring one-time commit tokens, and Docker packaging. Automated tests have been committed but have not yet been executed in this environment. URI/CSV bulk import supports row selection and preview-bound atomic create commits; opt-in update-existing mode replaces endpoint credentials for a matching protocol/host/port while preserving operational settings. Preview tokens expire after 10 minutes and stale or conflicting plans are rejected without partial writes. Per-group usage reporting and a secret-safe management audit endpoint are also available. Per-attempt upstream establishment latency is persisted with retry sequence, failure category, and a per-CONNECT attempt-chain ID; usage reports average/p50/p95 latency, retry counts, recovered/exhausted failover chains, and bounded recent attempt details. Existing databases migrate automatically to SQLite schema v3. An embedded operator dashboard is available; its current implementation is vanilla JavaScript/CSS, with React/TypeScript migration documented as a release decision. Subscription/OmniRoute extensions remain planned. Do not treat this as a verified production release.

## Planning documents

- [Architecture](docs/ARCHITECTURE.md)
- [Architecture decisions and proposed stack](docs/DECISIONS.md)
- [Per-group rotation and health policies](docs/ROTATION_POLICIES.md)
- [Data model and management API](docs/DATA_MODEL_AND_API.md)
- [Security and operations](docs/SECURITY_AND_OPERATIONS.md)
- [Deployment and management API setup](docs/DEPLOYMENT.md)
- [Subscription management and OmniRoute integration extensions](docs/SUBSCRIPTIONS_AND_OMNIROUTE.md)
- [Implementation roadmap](docs/ROADMAP.md)
- [DevOps debugging and test handoff](docs/DEVOPS_HANDOFF.md)

## Optional extensions

- Subscription sources can be imported into a selected group and reconciled into the same upstream registry used by manual proxies.
- Optional group-scoped subscription exports can serve compatible clients; they are distinct from the recommended stable-gateway integration.
- OmniRoute can register one stable authenticated SOCKS5 endpoint. The gateway, not OmniRoute, owns upstream group selection and rotation.
- These extensions are planned after the core gateway/registry foundations and are not required to run the core product.

## Planned deployment

- One Docker image / one application container.
- TCP 1080: authenticated SOCKS5 gateway.
- TCP 8080: embedded operator dashboard, bearer-token management API, and local health endpoint.
- Persistent SQLite database volume plus a separately mounted encryption-key secret.
- Current dashboard: dependency-free vanilla JavaScript/CSS embedded into the Go application; React + TypeScript migration remains a documented release decision.
- No GitHub Actions or CI workflows are required.

## Core design constraints

- One stable inbound SOCKS5 endpoint.
- Per-new-SOCKS5-CONNECT upstream selection.
- Credential-based group routing with strict pool isolation.
- Per-group configurable rotation, health, retry, and connection-limit policies.
- Bulk proxy import with preview, validation, and duplicate handling.
- Real upstream proxying; mocks do not count as implementation.
- Mandatory authentication; never operate as an open proxy.
- Secrets encrypted or hashed appropriately and redacted from logs.

## Important protocol behavior

SOCKS5 selects the upstream when a SOCKS5 CONNECT request establishes a tunnel. It cannot transparently change the upstream in the middle of an already-established TCP tunnel. Therefore, the guaranteed rotation unit is each new SOCKS5 connection, not every HTTP request multiplexed or keep-alived inside an existing tunnel. A policy change affects new connections; existing tunnels stay on their current upstream.


## Operator dashboard\n\nThe service includes a lightweight embedded dashboard at `http://HOST:8080/`. Enter the `ADMIN_API_TOKEN` to view groups, proxy pools, health and usage summaries, recent audit events, and gateway controls. The initial UI supports group creation and enable/disable, proxy add/import/test/enable/disable, and global gateway pause/resume/drain. Credential create/rotate/enable/disable/revoke and group policy editing are included. A secret-redacted diagnostic bundle can be downloaded from the dashboard. The dashboard includes authenticated active-tunnel inventory with upstream endpoint, live duration, and connection-establishment latency; historical latency distributions and richer failover attribution remain on the roadmap.\n\nThe dashboard is served by the same Go process; no separate frontend service or JavaScript package installation is required. The token is kept in browser `sessionStorage` for the current tab. Keep the management port on a trusted network or behind a TLS reverse proxy.\n