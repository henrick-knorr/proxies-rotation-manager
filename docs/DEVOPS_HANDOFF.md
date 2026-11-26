# DevOps Debugging and Test Handoff

Checkpoint: 2026-11-27

This handoff describes the current backend implementation checkpoint. It is intended for engineering validation, not production approval. The source and regression tests are committed, but this environment could not clone the repository or download Go modules because outbound DNS/network access to GitHub and the Go module proxy was unavailable. No claim is made that `go test`, `go build`, or Docker build has passed.

## Repository and constraints

- Repository: `henrick-knorr/proxies-rotation-manager`
- Branch: `main`
- Go: 1.23+
- Database: SQLite
- Runtime: one Docker application container
- No GitHub Actions or hosted CI workflows; run checks manually.
- Keep `.env`, `secrets/encryption_key`, database files, and real proxy credentials out of commits and logs.

## Historical latency and failover attribution checks

- Confirm SQLite migrations v1 → v3 add `duration_ms`, `attempt_number`, and `attempt_chain_id` without losing existing selection events; fresh databases should report schema version 3.
- Establish connections through a group with one failing upstream followed by a working upstream. Confirm each attempt is recorded with its duration, one-based retry number, and shared attempt-chain ID, while the successful tunnel's establishment latency still appears in the active-tunnel inventory.
- Check `GET /api/v1/groups/{id}/usage?hours=24`: per-proxy average, p50, p95 and sample count should reflect measured attempts; `retry_attempts` counts attempts numbered above one. `failover_chains` counts correlated CONNECT attempts requiring retry and `recovered_failover_chains` counts those with a successful attempt. `recent_events` is capped at 100, and percentile calculation uses at most the latest 10,000 measured attempts per group.
- Historical records created before schema v2 have zero duration and empty chain IDs; they are excluded from latency percentiles and correlated failover totals, while their existing success/failure counts remain available.
- Latency measures upstream connection plus proxy negotiation/CONNECT establishment only. It excludes client-side relay duration and intentionally does not persist destination hostnames or application payload.

## First validation pass

Run these from the repository root in a Go 1.23+ environment with module proxy access:

```sh
go mod tidy
make fmt
go test ./...\ngo test -race ./...
go test -race ./...
go vet ./...
make build
```

Review and commit the generated `go.sum` after verifying dependency versions. Then validate the container:

```sh
docker compose config
docker compose build --no-cache
docker compose up -d
docker compose ps
docker compose logs --tail=200 proxy-rotation-manager
```

Confirm the service is healthy:

```sh
curl -fsS http://127.0.0.1:8080/healthz
```

Expected response: HTTP 200 with `{"status":"ok"}`.

## Configuration prerequisites

Create `.env` with:
- `ADMIN_API_TOKEN`: at least 32 characters, random, private.
- `HEALTH_PROBE_TARGET`: operator-approved `host:port` reachable through upstream proxies.

Create `secrets/encryption_key` as a persistent 32-byte encryption key in the format accepted by `security.LoadEncryptionKey`. Preserve it with the database backup. Losing it makes stored upstream passwords unrecoverable.

Port 1080 is the authenticated SOCKS5 listener. Port 8080 serves the embedded operator dashboard at `/`, the bearer-token management API under `/api/v1/`, and `/healthz`. The dashboard static shell is served without a token; all management data and mutations remain protected by the existing bearer-token middleware. The UI stores the entered token in browser `sessionStorage` for the current tab only. Restrict port 8080 to a trusted management network or TLS reverse proxy; do not expose it directly to the public internet.

## API smoke-test sequence

All management requests require `Authorization: Bearer $ADMIN_API_TOKEN`.

1. Create a group with `POST /api/v1/groups`; save the returned group ID.
2. Read group policy with `GET /api/v1/groups/{id}/policy`.
3. Create an inbound credential with `POST /api/v1/groups/{id}/credentials`; save the one-time password securely.
4. Add one upstream with `POST /api/v1/groups/{id}/proxies` and verify it appears in `GET /api/v1/groups/{id}/proxies`.
5. Exercise `PATCH /api/v1/proxies/{proxyID}` for enable/disable, weight, connection cap, tags, metadata, and URI/credential replacement. Confirm omitted fields remain unchanged and responses do not expose secrets.
6. Check `GET /api/v1/groups/{id}/stats` and `GET /api/v1/groups/{id}/health`.
7. Preview a batch with `POST /api/v1/groups/{id}/proxies/import/preview`. Confirm invalid rows and duplicates are reported without returning usernames or proxy passwords.
8. Repeat the preview with `update_existing:true` for an endpoint already in the group. Confirm the row is labeled update with the existing proxy ID, credentials are not returned, and the default mode still skips duplicates. Commit the token and verify only endpoint identity/credentials change while enabled state, weight, connection cap, tags, and provider metadata remain intact. Also verify stale-preview identity changes reject the complete transaction.\n9. Copy the returned `preview_token`; commit it using `POST /api/v1/groups/{id}/proxies/import` with body `{"preview_token":"..."}`. Confirm the token cannot be reused and a token from another group is rejected.
9. Update a group policy with `PUT /api/v1/groups/{id}/policy`; read it back and confirm the runtime hook applies it.
10. Read per-proxy usage with `GET /api/v1/groups/{id}/usage?hours=24`; confirm attempt/success/failure counts and recent events match the smoke-test sequence.
11. Read `GET /api/v1/gateway/tunnels` while a SOCKS5 CONNECT tunnel is open. Confirm group ID, client address, destination, upstream proxy TCP address, connected timestamp, elapsed duration, and establishment latency are present; confirm the list empties after client disconnect or forced drain. This endpoint exposes connection metadata and must remain restricted to trusted administrators.
12. Confirm the dashboard refreshes live tunnel inventory every 15 seconds and displays connection-establishment latency separately from tunnel duration.
13. Read the management audit log with `GET /api/v1/audit?limit=100`; confirm successful mutations are recorded and no request bodies, proxy URIs, usernames, or passwords appear.
14. Test a proxy with `POST /api/v1/proxies/{proxyID}/test`. This performs a real upstream protocol handshake and CONNECT to the configured `HEALTH_PROBE_TARGET`; verify success/failure and latency are returned without credentials.
15. Verify group isolation by creating a second group and credential. A credential from group A must never select group B's upstream.

The import preview token is group-bound, one-time, expires after 10 minutes, and is held in memory. A process restart invalidates outstanding preview tokens. The commit transaction rechecks duplicates to prevent stale-preview races and rejects the complete batch rather than partially inserting it.

## SOCKS5 end-to-end checks

After adding an upstream that is reachable and passes its health probe, test from a client machine:

```sh
curl --proxy socks5h://INBOUND_USER:INBOUND_PASSWORD@GATEWAY_HOST:1080 https://api.ipify.org
```

Run repeated requests as separate new SOCKS5 connections and confirm the observed exit changes according to the selected strategy and pool health. Do not expect rotation inside an already-established TCP tunnel or a client-side pooled connection. Test failure before tunnel establishment to confirm bounded failover; after relay begins, the gateway must not replay application payload through another upstream.

Test each supported upstream protocol independently:
- SOCKS5
- HTTP CONNECT
- HTTPS proxy transport

Also test bad inbound credentials, disabled credentials, disabled groups, empty groups, unhealthy/quarantined proxies, upstream authentication failures, connection caps, idle timeout, client disconnect, and SIGTERM shutdown.

## Regression areas added in this checkpoint

- Operator connectivity test: proxy secret is loaded only for the internal dialer; the API response is secret-safe and uses the group health timeout.
- Proxy PATCH: endpoint credentials are encrypted on replacement, omitted fields are preserved, and the group association cannot be changed through the update request.

- Atomic proxy batch persistence: any duplicate or invalid record aborts the transaction.
- Preview-token binding: only the reviewed server-side create/update plan can be committed; tokens are one-time and group-bound. Update plans also bind the existing proxy identity observed at preview.
- Active tunnel inventory: records appear only after successful upstream CONNECT establishment, include client/destination/upstream metadata, elapsed duration, and establishment latency, and disappear after disconnect or forced gateway close.
- Authenticated `GET /api/v1/gateway/tunnels` returns a point-in-time snapshot; the dashboard refreshes it every 15 seconds. The snapshot excludes inbound usernames and all proxy credentials.
- Health probe cancellation: cancelling during queue wait or jitter must release the in-flight reservation and restore the previous probe schedule.
- Per-group health detail API: persisted health state and redacted diagnostics are returned without upstream secrets.
- Per-group policy read API: persisted effective policy values can be retrieved.

## Known gaps before production release

- Embedded dashboard covers group and credential lifecycle, policy editing, proxy CRUD/import/test, health/usage, audit, gateway controls, secret-redacted diagnostics, and live active-tunnel inventory with establishment latency. Historical latency percentiles, per-CONNECT attempt-chain correlation, and recovered/exhausted failover counts are implemented; validate them with the schema v3 checks above.
- Import reconciliation is opt-in. Preview identifies matching protocol/host/port endpoints and commit atomically replaces upstream username/password while preserving operational settings. The preview token binds the group and reviewed update identity/revision timestamp; even a password-only operator edit after preview makes the update stale and rejects the complete batch. Multiple existing proxies sharing one protocol/host/port are treated as ambiguous and require manual resolution. Default import mode remains non-destructive and skips duplicates.
- No subscription source manager or OmniRoute guided setup; these remain optional extensions.
- Global pause/resume/status and bounded drain controls are implemented. Drain is global to the single gateway process; successful drain leaves admission paused, while timeout closes remaining sockets. Per-group pause is not implemented.
- A committed `go.sum` is not present at this checkpoint; generate and review it with `go mod tidy`.
- Full unit, integration, race, load, soak, Docker, backup/restore, and restart testing remain to be run.

## Exit criteria for the debugging handoff

Do not mark this checkpoint production-ready until:
- `gofmt`, `go test ./...`, `go test -race ./...`, `go vet ./...`, and `go build ./...` pass.
- Docker Compose builds and starts with non-root/read-only settings.
- All API smoke tests and SOCKS5 end-to-end tests pass.
- Two-group isolation, proxy failover, health recovery, and connection limits pass.
- No credentials or encrypted secret material appear in logs, API list/detail responses, or diagnostics.
- SIGTERM shutdown and restart behavior are documented and verified.


## Additional operations APIs added at the current checkpoint

- `GET /api/v1/groups/{id}/usage?hours=24`: per-proxy connection-establishment attempt, connected, and failed counts for 1–720 hours; includes at most the latest 100 group-scoped selection events. This is not byte-level traffic accounting and does not measure established tunnel duration.
- `GET /api/v1/audit?limit=100`: latest successful management mutations, capped at 500. Audit records contain method, resource identifier, timestamp, and HTTP status only. Request bodies and proxy credentials are deliberately not recorded.
- Audit metadata is pruned hourly; default retention is 90 days. Set `AUDIT_EVENT_RETENTION` to a duration (minimum accepted retention is seven days; shorter values fall back to 90 days).
- Audit writes are best-effort after successful mutations; audit persistence failure does not roll back an already-completed management operation. DevOps should verify database permissions and inspect audit continuity during restart/backup tests.


## Gateway operational controls

All endpoints require the management bearer token.

- `GET /api/v1/gateway/status`: reports admission pause state and current client socket count. The count includes in-progress SOCKS handshakes and established tunnels; no client address or identity is exposed.
- `POST /api/v1/gateway/pause`: stops admitting new sessions while existing sessions remain connected.
- `POST /api/v1/gateway/resume`: re-enables admission.
- `POST /api/v1/gateway/drain`: pauses admission and waits for existing client sockets to close. An optional body `{"timeout_seconds":20}` is accepted from 1–20 seconds (default 20). On timeout remaining client sockets are force-closed; the gateway remains paused. On successful drain it also remains paused until explicitly resumed.
- Controls are global to this single gateway process, not per group. Validate in staging/maintenance windows; do not use pause or drain casually on a live customer endpoint.
\n\n## Embedded dashboard smoke tests\n\n- Open `http://127.0.0.1:8080/`; confirm the dashboard shell and token-entry screen load.\n- Enter `ADMIN_API_TOKEN`; confirm group list, proxy pool, usage, health, audit, and gateway status load from live API responses.\n- Create and disable/enable a group. Add one proxy and run the operator connectivity test.\n- Preview a multi-line import, verify counts, then commit; confirm the pool refreshes and the preview token cannot be replayed.\n- Import a CSV with a header row and quoted fields, select only a subset of valid rows, commit, and confirm only selected rows were inserted.
- Create an inbound credential, copy its one-time password, rotate it, verify the old password fails, then enable/disable and revoke the credential.
- Edit each supported group policy value, save, read it back through the API, and verify runtime strategy/health/connection-limit behavior changes.
- Edit a proxy endpoint/credentials, weight, connection cap, tags, and metadata; verify omitted fields are preserved and secrets never appear in list responses. Delete a disposable proxy and confirm it is removed.
- Inspect dashboard/API response headers for the Content-Security-Policy, X-Frame-Options, nosniff, no-store, and Permissions-Policy protections.\n- Download the diagnostic bundle from the dashboard; verify it includes group/policy/proxy health context but excludes inbound usernames, password hashes, upstream usernames/passwords, proxy URIs, admin token, and encryption key.\n- Pause, resume, and (only in staging/maintenance) drain the gateway; confirm the displayed state and active connection count.\n- Reload the browser tab: the token may persist only in that tab's `sessionStorage`; closing the tab should end that session.\n- Verify API calls without a bearer token still return 401. The dashboard shell itself is intentionally public and contains no management data.\n\nThe current dashboard is dependency-free static JavaScript/CSS embedded with `go:embed`; there is no npm build step or separate frontend service. This is an interim implementation and differs from the original React + TypeScript stack decision. Treat React/TypeScript migration as a release decision/gap if that stack remains mandatory. The Go compiler and browser behavior still require DevOps validation.\n\n- Credential UI: create inbound credentials, show returned password once, rotate secrets, enable/disable, and revoke. Verify the password is copied before closing the dialog; it cannot be retrieved again.\n- Policy UI: edit all supported rotation/health policy values. Confirm the API accepts valid bounds, rejects invalid values, and the runtime hook applies the saved policy.\n