# Security and Operations Requirements

## Safe defaults and threat model
This service exposes a network proxy and is an internet-facing security boundary.
- SOCKS5 username/password authentication is mandatory. No anonymous access or fallback group.
- Dashboard/API authentication is mandatory and separate from SOCKS5 credentials.
- Bind management UI to a configurable interface; document TLS termination and reverse-proxy deployment.
- Recommend firewall allowlists or private-network exposure for the SOCKS5 port.
- Apply global and per-group connection limits to prevent resource exhaustion.

## Secret handling
- Hash inbound gateway passwords using Argon2id; the initial implementation uses fixed memory/time/parallelism parameters and bounds accepted encoded parameters.
- Encrypt upstream passwords at rest using AES-256-GCM. The key is loaded from a mounted secret file or environment variable; startup fails if it is missing or invalid.
- Throttle repeated inbound SOCKS5 authentication failures per source IP with a configurable temporary block.
- Supply the encryption key through a dedicated environment secret or mounted secret file. Never silently generate an ephemeral key when encrypted credentials already exist.
- Fail startup clearly if encrypted secrets exist but the key is missing or invalid.
- Document explicit key rotation and backup procedures.
- Redact credentials and full proxy URIs from logs, errors, metrics, traces, audit events, and diagnostic bundles.
- Do not place secrets in URLs, command-line arguments, Docker labels, or checked-in examples.

## Dashboard/API protection
- Current management API uses a high-entropy bearer token supplied through `ADMIN_API_TOKEN`; it is not stored in SQLite and must be rotated through deployment configuration.
- First-run admin-user bootstrap, browser sessions, and dashboard login are future dashboard work; never ship a known default password.
- Require a strong admin password or one-time bootstrap token and force replacement of bootstrap credentials.
- Use secure, HttpOnly, SameSite browser session cookies and CSRF protection for state-changing requests.
- Rate-limit login and credential guessing; expire sessions and invalidate them on logout.
- Scope API tokens and store only hashes if API tokens are implemented.
- Use an explicit CORS allowlist; no wildcard credentialed CORS.

## Network and proxy safety
- Validate upstream host/port and reject malformed addresses.
- Restrict health-check targets to explicit operator configuration; guard against SSRF and access to internal metadata/control endpoints.
- Define DNS resolution behavior and protect against DNS rebinding where applicable.
- Set dial, handshake, idle, and relay timeouts.
- Enforce global, per-group, and optional per-upstream tunnel caps.
- Use bounded retries with jitter; never retry after tunnel payload relay starts.
- Bound and jitter health probes to avoid probe storms.
- Handle TCP half-close correctly so one direction closing does not unnecessarily truncate the other. The listener tracks active client sockets and closes them on process shutdown; a configurable graceful drain window remains to be implemented.
- Drain active tunnels for a configurable period on SIGTERM/SIGINT.

## Container deployment
- One application container for first release, with SOCKS5 and dashboard/API listeners.
- Persist the SQLite database and protect encryption-key material separately. Back up both securely.
- Run as a non-root user with a minimal, pinned base image and reproducible build.
- Expose only required ports: TCP 1080 and TCP 8080, configurable as needed.
- Add a Docker health check for local process readiness, not external internet reachability.
- Support read-only root filesystem where practical, with explicit writable data/temp paths.
- Document volume ownership, resource limits, backup/restore, upgrades, and rollback.
- No GitHub Actions or hosted CI dependency.

## Observability and privacy
- Structured logs with connection correlation IDs.
- Metrics for active tunnels, attempts, successes, failures, failovers, selection distribution, health, latency, and limit rejections.
- Never collect or store tunneled payloads.
- Make raw event retention configurable and bounded; aggregate older records.
- Explain why each proxy is currently ineligible.
- Readiness/liveness endpoints disclose no secrets or internal topology.

## Backup, recovery, and operations
- Provide a SQLite backup method safe with WAL enabled.
- Back up the encryption key separately from the database and restrict access to both.
- Validate migrations against a backup before release.
- On restore, verify encrypted upstream credentials decrypt before accepting traffic.
- Offer non-secret configuration export and a separately confirmed secret export path.
- Provide pause/resume group, disable proxy, test proxy, quarantine/release proxy, drain connections, and secret-redacted diagnostic bundle operations.
- Audit security-sensitive management actions.
- Display version, migration version, uptime, and backup reminder.
