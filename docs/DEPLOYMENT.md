# Deployment Guide

## Current runtime status

The repository contains the service entry point and deployment artifacts for an initial service composition: authenticated SOCKS5 listener, bearer-token management API, SQLite persistence, encrypted upstream credentials, group-aware rotation, and health probing. The code has not yet been compiled or verified end-to-end, so treat this guide as the intended setup for the current implementation checkpoint rather than a certified release.

The React dashboard, subscription import/export extension, and OmniRoute guided setup screen are not implemented yet. Port 8080 currently serves the management API and local health endpoint only.

## Requirements

- Docker Engine and Docker Compose v2.
- A reachable, operator-approved health-check target in host:port form.
- At least one upstream SOCKS5 or HTTP CONNECT proxy.
- A persistent encryption key. Losing this key makes stored upstream passwords unrecoverable.

## First-time setup

Create a private encryption key and an independent admin API token:

```sh
mkdir -p secrets
openssl rand -base64 32 > secrets/encryption_key
chmod 700 secrets
chmod 444 secrets/encryption_key
printf 'ADMIN_API_TOKEN=%s\nHEALTH_PROBE_TARGET=example.com:443\n' "$(openssl rand -base64 48 | tr -d '\n')" > .env
chmod 600 .env
```

Keep both `.env` and `secrets/encryption_key` out of source control and back them up securely. The encryption key is mounted as a Docker secret and is not stored in SQLite.

Start the service:

```sh
docker compose up -d --build
docker compose logs -f proxy-rotation-manager
```

The container exposes:
- TCP 1080: authenticated SOCKS5 gateway.
- TCP 8080: management API and local health endpoint.

Restrict access to TCP 8080 with a firewall or private network. The API currently uses a bearer token and does not terminate TLS itself. Use a trusted TLS reverse proxy if remote management is required.

## Initial API setup

Load the bearer token from the protected local environment file, then create a group:

```sh
set -a
. ./.env
set +a

curl -sS http://127.0.0.1:8080/api/v1/groups \
  -H "Authorization: Bearer $ADMIN_API_TOKEN"

curl -sS -X POST http://127.0.0.1:8080/api/v1/groups \
  -H "Authorization: Bearer $ADMIN_API_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"name":"omniroute","description":"Dedicated OmniRoute egress pool"}'
```

Copy the returned `id` into `GROUP_ID`, then create a dedicated inbound credential. If the password is omitted, the API generates a high-entropy secret and returns it once:

```sh
GROUP_ID="paste-group-id-here"

curl -sS -X POST "http://127.0.0.1:8080/api/v1/groups/$GROUP_ID/credentials" \
  -H "Authorization: Bearer $ADMIN_API_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"username":"omniroute-client","label":"OmniRoute gateway credential"}'
```

Save the returned password in your secret manager. It cannot be retrieved later.

For a larger pool, preview up to 500 URI lines before adding anything. Preview is read-only and reports invalid and duplicate entries without returning credentials:

```sh
curl -sS -X POST "http://127.0.0.1:8080/api/v1/groups/$GROUP_ID/proxies/import/preview" \\
  -H "Authorization: Bearer $ADMIN_API_TOKEN" \\
  -H "Content-Type: application/json" \\
  --data-binary @- <<'JSON'
{"lines":["socks5://user:password@proxy1.example.net:1080","http://user:password@proxy2.example.net:8080"]}
JSON
```

This checkpoint provides preview only; it does not yet commit imported rows. Add proxies individually using the endpoint below until bulk commit is implemented.

Add an upstream proxy. The URI is encrypted at rest; normal proxy-list responses never return its password:

```sh
curl -sS -X POST "http://127.0.0.1:8080/api/v1/groups/$GROUP_ID/proxies" \
  -H "Authorization: Bearer $ADMIN_API_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"uri":"socks5://upstream-user:upstream-password@proxy.example.net:1080","enabled":true,"weight":1}'
```

The health worker checks endpoint reachability and then attempts a real proxy CONNECT to `HEALTH_PROBE_TARGET`. A proxy remains ineligible until it has passed its initial health check. Health checks are bounded by each group's configured timeout and concurrency limits.

## Use the stable SOCKS5 endpoint

Configure client applications with the gateway address and the inbound credential created for that group:

```text
socks5://omniroute-client:INBOUND_PASSWORD@gateway.example.net:1080
```

For clients that support remote DNS through SOCKS5, enable it. For curl, use:

```sh
curl --proxy socks5h://omniroute-client:INBOUND_PASSWORD@127.0.0.1:1080 https://api.ipify.org
```

The inbound username/password selects the group. It is not the same as the upstream proxy credentials.

## Management API currently available

All `/api/v1` routes require `Authorization: Bearer $ADMIN_API_TOKEN`.

- `GET/POST /api/v1/groups`
- `GET/PATCH /api/v1/groups/{id}`
- `GET/POST /api/v1/groups/{id}/credentials`
- `POST /api/v1/credentials/{id}/rotate-secret` (returns the new secret once)
- `PATCH/DELETE /api/v1/credentials/{id}`
- `GET/POST /api/v1/groups/{id}/proxies`
- `PATCH/DELETE /api/v1/proxies/{id}`
- `PUT /api/v1/groups/{id}/policy`
- `GET /healthz` (local container health check)

Policy updates are applied to the live rotation selector, health monitor, and group connection limiter without restarting the process.

## Operational notes

- Back up `/data/proxies.db` and the encryption key together, but store them separately with appropriate access controls.
- Losing the encryption key prevents decrypting stored upstream passwords.
- Existing SOCKS5 tunnels remain pinned to their selected upstream. Rotation applies to new CONNECT sessions.
- Failover is limited to upstream connection establishment; the gateway never replays application payload after relay begins.
- The current API token is an operator-level bearer secret. Rotate it by updating the environment and restarting the container.
- No GitHub Actions or hosted CI is used. Run `make fmt`, `make test`, and `make build` in a Go 1.23+ environment before deployment.


### Commit a validated URI batch

After reviewing the preview, submit the URI lines to the authenticated commit endpoint:

```sh
curl -X POST "$API/api/v1/groups/$GROUP_ID/proxies/import" \\
  -H "Authorization: Bearer $ADMIN_TOKEN" \\
  -H 'Content-Type: application/json' \\
  --data '{"lines":["socks5://user:password@proxy.example:1080","http://proxy2.example:8080"]}'
```

The commit is all-or-n-nothing: any invalid URI or duplicate (including a duplicate already in the group) rejects the complete batch. Blank lines and lines beginning with `#` are ignored. The current importer accepts URI lines, not CSV, and does not apply row-level selections.
