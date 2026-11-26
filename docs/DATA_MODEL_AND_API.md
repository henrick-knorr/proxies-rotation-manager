# Data Model and Management API

This document defines first-release logical entities and API boundaries. SQL details may evolve, but the invariants are required.

## Core entities
- **Group:** stable ID, unique name, description, enabled flag, validated per-group policy, created/updated timestamps.
- **Inbound credential:** ID, group ID, label, username, password hash, enabled flag, creation/last-used/optional expiry timestamps. Multiple independently revocable credentials may map to one group. A raw inbound password is never stored or returned after creation.
- **Upstream proxy:** ID, protocol, host, port, optional auth username, encrypted auth password, enabled flag, tags, optional provider/region/notes, timestamps. Secret fields are never returned by normal list/detail APIs.
- **Group membership:** in the first release, each upstream belongs to exactly one group. Keep the schema evolvable to many-to-many membership, but do not enable cross-group sharing until isolation and accounting are designed.
- **Proxy health:** proxy ID, health and administrative states, last probe/success timestamps, consecutive failure/success counts, proxy-connect and egress latency, cooldown expiry, failure category, redacted diagnostic.
- **Connection aggregates/events:** attempts, successes, failures, selected proxy, failovers, start/end times and redacted failure categories. Use bounded retention and aggregates; never store tunnel payloads or credentials.
- **Audit event:** actor, action, target type/ID, timestamp, and redacted before/after summaries.
- **Application settings:** non-secret settings in SQLite; encryption keys and bootstrap secrets supplied externally.

## Optional extension entities

The subscription extension adds these entities without changing the core proxy ownership model:
- **Subscription source:** ID, display name, encrypted source URL, target group ID, format/parser, enabled state, refresh interval, last attempt/success, next refresh, failure/backoff state, reconciliation policy, and timestamps.
- **Subscription node identity:** source ID, stable source-node key, upstream proxy ID, last-seen time, and source metadata needed for safe reconciliation. Imported upstream records remain ordinary group-owned proxies.
- **Subscription export token:** hashed high-entropy token, group ID, label, enabled/expiry state, created/last-used/revoked timestamps, and rate-limit metadata. Raw tokens are shown only once.

Potential extension endpoints (not part of the core API milestone): GET/POST/PATCH/DELETE /api/v1/subscriptions; POST /api/v1/subscriptions/{id}/preview; POST /api/v1/subscriptions/{id}/refresh; GET /api/v1/subscriptions/{id}/status; POST /api/v1/groups/{groupID}/subscription-tokens; DELETE /api/v1/subscription-tokens/{tokenID}. Public feed routes use opaque tokens, are group-scoped, rate-limited, and must never expose admin credentials.

## Required invariants
1. Every inbound credential maps to exactly one group.
2. Disabled credentials and disabled groups cannot authenticate.
3. A credential authenticated into group A can never select a proxy in group B.
4. There is no implicit/default group.
5. Disabled, unhealthy, quarantined, or connection-capped proxies cannot be selected.
6. Secrets are omitted from list/detail, import preview, audit, and errors unless a deliberate secret export is explicitly requested.
7. Migrations are versioned. A failed migration fails startup rather than leaving a partially upgraded service.

## REST API
Management endpoints are versioned under /api/v1 and require dashboard/admin authentication or a separately scoped API token. SOCKS5 credentials are not dashboard credentials.

### Authentication and system
- POST /api/v1/auth/login
- POST /api/v1/auth/logout
- GET /api/v1/me
- GET /api/v1/system/health
- GET /api/v1/system/version

### Groups and inbound credentials
- GET /api/v1/groups
- POST /api/v1/groups
- GET /api/v1/groups/{groupID}
- PATCH /api/v1/groups/{groupID}
- DELETE /api/v1/groups/{groupID} (only when safe; otherwise disable/archive)
- POST /api/v1/groups/{groupID}/credentials
- PATCH /api/v1/credentials/{credentialID}
- POST /api/v1/credentials/{credentialID}/rotate-secret
- DELETE /api/v1/credentials/{credentialID}

Credential creation returns a generated or supplied secret once. Later reads never return it.

### Proxies and imports
- GET /api/v1/groups/{groupID}/proxies (implemented)
- POST /api/v1/groups/{groupID}/proxies (implemented)
- PATCH /api/v1/proxies/{proxyID} (implemented: partial endpoint/credential, enabled state, weight, connection cap, tags, provider, region, and notes updates)
- DELETE /api/v1/proxies/{proxyID} (implemented)
- POST /api/v1/proxies/{proxyID}/test (implemented: real protocol negotiation and CONNECT probe to configured `HEALTH_PROBE_TARGET`; reports safe status/latency only)
- POST /api/v1/groups/{groupID}/proxies/import/preview (implemented: secret-safe URI preview and one-time token)
- POST /api/v1/groups/{groupID}/proxies/import (implemented: atomic commit of preview token)
- GET /api/v1/groups/{groupID}/stats (implemented: summary counts)
- GET /api/v1/groups/{groupID}/usage (implemented: per-proxy connection-establishment outcomes and latest 100 group-scoped events; default 24-hour window, configurable 1–720 hours)
- GET /api/v1/audit (implemented: bounded latest successful management mutations; records method/resource/status only, never request bodies or credentials)

The implemented preview accepts up to 500 URI lines (`socks5://`, `http://`, `https://`), ignores blank and comment lines, validates each URI, detects duplicates against the target group and within the submitted batch, and returns only non-secret parsed fields. Preview is read-only. `POST /api/v1/groups/{groupID}/proxies/import` commits the preview-token batch atomically; blank/comment lines are ignored during preview and any duplicate discovered at commit time rejects the entire transaction. The preview returns a high-entropy, one-time token bound to the target group and valid, non-duplicate rows. Tokens expire after 10 minutes and are held in memory (restart invalidates them). Commit accepts only the preview token; it does not accept replacement URI lines. The storage transaction rechecks duplicates to prevent stale-preview races and rejects the entire batch if the group changed. CSV parsing, row selection, and update-existing behavior are not implemented yet.

### Policies, health, and operations
- GET /api/v1/groups/{groupID}/stats (implemented: group status, proxy enabled/disabled and health counts, credential enabled/disabled counts)
- GET /api/v1/groups/{groupID}/usage (implemented: per-proxy attempt/connected/failed totals and latest 100 selection events within a bounded time window)
- GET /api/v1/audit (implemented: latest successful management mutations with secret-safe metadata)
- GET /api/v1/groups/{groupID}/health (implemented: persisted per-proxy state, failure counters, timestamps, cooldown, and redacted diagnostics)
- GET /api/v1/groups/{groupID}/policy (implemented)
- POST /api/v1/proxies/{proxyID}/test (implemented: explicit upstream connectivity test)
- PUT /api/v1/groups/{groupID}/policy
- POST /api/v1/groups/{groupID}/health/check
- GET /api/v1/connections/active
- GET /api/v1/stats/summary
- GET /api/v1/stats/groups/{groupID}
- GET /api/v1/audit

Proxy PATCH updates only supplied fields. Replacing `uri` replaces protocol, endpoint, username, and encrypted password while retaining group ownership; a URI without a password clears the prior upstream password. The API response never returns credentials.\n\nThe proxy test endpoint loads the encrypted upstream secret only for the internal dial operation, uses the group health timeout, and never serializes credentials or raw dial errors. It is unavailable unless a probe target and real upstream dialer are configured.\n\nUse pagination, bounded filters, request-size limits, consistent validation errors, and stable opaque IDs. Never expose arbitrary SQL, filesystem paths, or secrets in URLs.

## Bulk import
Accept pasted text and text/CSV uploads. Require a target group before commit. Support explicit parser selection or safe format detection with the detected format shown. Parse URI forms and documented colon-delimited formats, including bracketed IPv6 and URL-escaped credentials. Preview valid, invalid, duplicate, and skipped counts; allow row-level selection/correction. Never log raw import lines. Apply configurable file and row limits.

## Persistence and concurrency
SQLite is appropriate for the single-node first release. Enable WAL, foreign keys, busy timeout, and indexes for credential lookup, group membership, and health eligibility. Keep write transactions short; never hold a transaction while dialing or relaying network connections.

Active tunnel counts are in-memory concurrency-safe state and are reset/reconciled at process start. Persist aggregate statistics periodically or asynchronously. A crash must not leave phantom active connections.

## Compatibility
Version the API from the first release. Reject unknown policy values instead of silently coercing them. Return structured validation errors suitable for inline dashboard display.
