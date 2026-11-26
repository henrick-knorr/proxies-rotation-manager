# Subscription and OmniRoute Integration Extensions

Status: approved product direction; planned extension work, not implemented yet.

## 1. Purpose and boundaries

Subscription management and application integrations are optional extensions around the core gateway. The core remains independently usable without either feature.

The core product continues to own:
- The stable authenticated SOCKS5 endpoint.
- Inbound credential authentication and strict group selection.
- Upstream registry, health, per-group policies, rotation, failover, and TCP relay.

The subscription extension imports externally supplied proxy feeds into the gateway's own registry. The OmniRoute extension documents and streamlines using the stable gateway endpoint from OmniRoute. Neither extension may weaken group isolation or make the core depend on OmniRoute.

## 2. Subscription extension

### 2.1 Inbound subscription sources

Allow an administrator to create, edit, pause, refresh, and delete subscription sources. A source has:
- Display name and optional description.
- Secret source URL (redacted in UI, API, logs, and audit).
- Target group, required before import/activation.
- Parser/format selection or safe format detection.
- Refresh interval, last attempt, last success, and next refresh.
- Enabled/paused state and safe fetch diagnostics.
- Reconciliation mode and duplicate policy.

The first useful formats should be:
1. Plain proxy URI lists: SOCKS5, HTTP, and HTTPS proxy URI schemes that are genuinely supported by the gateway.
2. Base64-wrapped URI lists, commonly used by subscription providers.
3. Clash/Clash.Meta YAML for supported node types, with unsupported nodes reported clearly.

Do not silently accept a node type the runtime cannot actually dial. Protocol adapters and integration tests remain the source of truth for support. Formats such as Shadowsocks, VMess, VLESS, Trojan, Hysteria, TUIC, and WireGuard require a compatible local core/adapter; they are not native gateway support merely because a parser can recognize them.

### 2.2 Import and reconciliation behavior

- Fetch a source, parse it, validate each node, and show a preview before first activation.
- Bind every source to exactly one target group. Never infer a group from the feed.
- Imported nodes belong only to that group and cannot be selected by another group.
- Track source ID and source-node identity on imported registry records.
- Reconcile refreshes by stable node identity where possible; update metadata and credentials only according to explicit policy.
- Preserve administrator-disabled nodes; a refresh must not silently re-enable them.
- Handle removed nodes according to an explicit policy: disable by default, with optional delete after a retention period.
- Report added, updated, unchanged, removed/disabled, duplicate, invalid, and unsupported counts.
- Failed fetch/parse must not erase the last known-good pool.
- Never overwrite manually managed proxies or another subscription's nodes through an ambiguous duplicate match.
- Source URL credentials and node credentials are secrets; redact them everywhere and encrypt stored source URLs if they contain credentials.

### 2.3 Refresh scheduler and reliability

Use a bounded, jittered scheduler with per-source intervals, timeouts, response-size limits, and concurrency limits. Prevent overlapping refreshes for the same source. Apply backoff after repeated failures. Show last-good timestamp and stale status. A subscription refresh updates the registry transactionally, but no database transaction may remain open during network fetches.

Protect against SSRF: restrict schemes to HTTP/HTTPS, reject loopback/link-local/private destinations by default, validate every redirect target, limit redirects, resolve and re-check DNS results, and provide an explicit trusted-network override for private subscription servers. Do not allow arbitrary file URLs or local filesystem reads.

### 2.4 Subscription export

An optional export endpoint may publish a group-scoped feed in a documented client-compatible format (initially a minimal Clash-compatible YAML or URI list only for protocols we support).

- Export tokens are high-entropy, independently revocable, and scoped to one group.
- Never expose the management API or raw admin credentials through an export URL.
- Redact or omit upstream credentials unless the format and explicit export policy require them.
- Rate-limit and audit export access without logging the token.
- Provide a rotate-token action and clear last-used metadata.

Important: exporting the group's individual upstream nodes causes the client to manage/choose those nodes itself. It bypasses our stable gateway's per-connection rotation and group credential routing. Therefore, export is an optional interoperability mode, not the recommended OmniRoute integration.

## 3. OmniRoute integration extension

### 3.1 Recommended integration: one gateway proxy

Register our stable SOCKS5 endpoint as a normal proxy in OmniRoute. Example:

`socks5://<omniroute-inbound-user>:<password>@<gateway-host>:1080`

Use a dedicated inbound credential mapped to the intended gateway group. Configure that proxy in the desired OmniRoute global or provider/rule scope. OmniRoute sees one proxy; this application performs upstream pool selection and rotation behind it.

Do not register every upstream node in OmniRoute when the goal is to keep upstream selection and group isolation inside this gateway.

### 3.2 Rotating-egress semantics

Some OmniRoute versions expose a rotating-egress proxy flag. Where available, enable it for this gateway endpoint so OmniRoute does not treat per-IP quota refusals as evidence that a fixed exit IP is permanently shared or unavailable. The extension must document version-specific availability and verify behavior against the actual OmniRoute version; do not assume the flag exists in every release.

This flag does not force a new SOCKS5 connection for every application request. SOCKS5 CONNECT establishes a TCP tunnel, and a tunnel remains pinned to one selected upstream until it closes. OmniRoute connection pooling or keep-alive can therefore reduce observed rotation frequency. Integration tests must measure real connection reuse and observed exit-IP changes.

### 3.3 Extension deliverables

- Versioned OmniRoute compatibility guide and tested configuration examples.
- A setup checklist for creating a dedicated gateway credential and registering one SOCKS5 proxy.
- Compatibility notes for global vs rule/provider scopes and rotating-egress availability.
- An optional guided integration screen or copyable configuration snippet in the dashboard, only after core proxy and credential management are stable.
- End-to-end test procedure using an actual OmniRoute deployment, including persistent connection behavior and exit-IP verification.

The first integration release should not require an OmniRoute API token or direct control-plane coupling. A manual proxy registration is robust and keeps the gateway application-neutral. A future optional API adapter may be added only if a stable supported OmniRoute management API provides meaningful automation.

### 3.4 Not the same as a local protocol core

OmniRoute's local core endpoint is intended for a local sing-box/Clash-compatible core that translates protocols OmniRoute cannot handle natively. Our standard SOCKS5 gateway is not that core endpoint and should be registered as a normal SOCKS5 proxy.

## 4. Extension architecture

Keep extension code behind internal interfaces:
- `SubscriptionFetcher`: secure HTTP(S) retrieval and bounded response handling.
- `SubscriptionParser`: format-specific parsing into normalized candidate nodes.
- `SubscriptionReconciler`: preview and safe group-scoped registry reconciliation.
- `SubscriptionScheduler`: refresh scheduling, jitter, backoff, and overlap prevention.
- `ExportRenderer`: group-scoped feed rendering and token authorization.
- `IntegrationGuide`: static compatibility metadata and configuration examples; no mandatory runtime dependency on OmniRoute.

Subscription-created nodes use the same registry, health monitor, adapters, and rotation engine as manually entered proxies. There must not be a second hidden proxy pool or a separate rotation path.

## 5. Acceptance criteria

Subscription extension:
1. Create a source and bind it to one group.
2. Preview valid, duplicate, invalid, and unsupported nodes without changing the active pool.
3. Activate a reviewed import and verify nodes appear only in the selected group.
4. Refresh a changed feed and verify additions/updates/removals follow the configured reconciliation policy.
5. Verify failed refresh preserves the last known-good pool.
6. Verify disabled nodes remain disabled after refresh.
7. Verify SSRF protections, secret redaction, token revocation, and response-size limits.

OmniRoute extension:
1. Register one stable SOCKS5 endpoint using a dedicated group credential.
2. Verify OmniRoute traffic exits through an upstream in only that group.
3. Verify upstream rotation across new SOCKS5 connections.
4. Measure behavior when OmniRoute reuses connections; document the observed limit.
5. Verify rotating-egress handling only on OmniRoute versions that expose the setting.
6. Confirm the gateway remains fully functional when OmniRoute is absent.

## 6. Delivery order

Implement after the core gateway, registry, rotation, and dashboard foundations:
- Extension A: subscription source management, parser/preview, safe reconciliation, scheduler.
- Extension B: group-scoped export tokens and compatible feed renderer.
- Extension C: OmniRoute guide, compatibility verification, and optional dashboard setup helper.

This order avoids coupling the first working gateway release to external subscription formats or OmniRoute version-specific behavior.
