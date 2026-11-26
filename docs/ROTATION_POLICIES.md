# Rotation and Health Policies

## Policy ownership
Rotation is configured independently for each proxy group. A global default may be used when creating a group, but every group has a persisted effective policy. Policy changes take effect for new SOCKS5 CONNECT sessions without restarting the service. Existing tunnels remain pinned to their selected upstream.

## Selection strategies

| Strategy | Behavior | Best fit |
|---|---|---|
| Round robin | Select next eligible upstream in stable order; advance atomically | General balanced rotation |
| Random | Uniformly choose from eligible upstreams | Simple distribution |
| Weighted | Choose according to a positive administrator-defined weight | Different provider capacities or reliability |
| Least connections | Choose the eligible upstream with fewest active tunnels | Long-lived or uneven-duration connections |
| Least used | Choose the lowest selection count within a configurable rolling window | Spread connection starts |
| Sticky | Reuse upstream for a configured identity and TTL while it remains eligible | Source-IP consistency |

Failover is not a selection strategy. It is the bounded connection-establishment behavior applied when a selected upstream fails.

### Strategy safeguards
- Disabled, unhealthy, quarantined, zero-weight, and connection-capped proxies are ineligible.
- Weighted selection validates positive bounded weights and uses overflow-safe arithmetic.
- Least-connections uses concurrency-safe active tunnel counts and deterministic tie-breaking.
- Least-used has a configurable rolling window; counters must not grow without bound.
- Sticky mode explicitly selects an identity key: authenticated gateway credential by default, with client source IP as an opt-in alternative. It must not silently key on destination host.
- Sticky entries expire and are invalidated when an upstream becomes ineligible. Sticky mode never overrides health or administrative disablement.
- If no candidate is eligible, fail closed with a clear connection error. Never cross group boundaries.

## Per-group policy settings

Initial defaults are starting values and must be editable per group:

| Setting | Default | Behavior |
|---|---:|---|
| Selection strategy | Round robin | One of the strategies above |
| Sticky TTL | 10 minutes | Only used in sticky mode |
| Sticky identity | Gateway credential | Client IP is optional |
| Least-used window | 15 minutes | Only used in least-used mode |
| Maximum active tunnels | 0 (unlimited) | Global safety cap still applies |
| Maximum tunnels per upstream | 0 (unlimited) | Optional per-proxy cap |
| Upstream connect timeout | 10 seconds | Per connection attempt |
| Maximum upstream attempts | 3 | Bounded; never repeat a candidate in one cycle |
| Health interval | 60 seconds | Per-group probe schedule |
| Health timeout | 5 seconds | Separate from connect timeout |
| Failure threshold | 3 consecutive failures | Before quarantine |
| Recovery cooldown | 60 seconds | Delay before recovery probe |
| Recovery successes | 2 consecutive successes | Before returning to eligible |
| Health probe target | Explicitly configured | Proxy reachability and egress are distinct |

Expose safe min/max ranges, show effective values, and validate the complete policy before saving. A failed update must not leave partially changed settings.

## Failover algorithm
1. Select an eligible upstream using the group's strategy.
2. Establish the upstream proxy connection and requested target tunnel.
3. If establishment fails before any client payload is relayed, record the failure and try another eligible upstream up to the configured attempt limit.
4. Do not select the same candidate twice in one attempt cycle unless the eligible pool is exhausted and an explicit retry option permits it.
5. Classify failures: DNS, TCP connect, upstream authentication, protocol negotiation, target rejection, timeout, or unknown.
6. Apply health thresholds and cooldowns. Invalid upstream credentials may be classified as configuration failures rather than transient network failures.
7. Once tunnel payload relay begins, never retry or replay arbitrary TCP traffic.

If all attempts fail, return the appropriate SOCKS5 failure reply. Diagnostics must be useful but redact credentials and full proxy URIs.

## Health state model
Administrative state and health state are separate. Administrative disablement always overrides health recovery.

Health states: unknown, healthy, degraded, unhealthy, quarantined. Disabled is an administrative state, not a health result.

A health probe must distinguish:
- Proxy endpoint reachability.
- Successful proxy negotiation/authentication.
- Optional end-to-end egress to an explicitly configured safe target.

A successful TCP connection to a proxy endpoint does not prove that target egress works. Display these results separately. Recovery probes are rate-limited and jittered to avoid synchronized bursts. Manual tests obey the same resource limits as background probes.

## Dashboard requirements
Group detail must show strategy, effective settings, eligible pool size, exclusion reasons, per-proxy weight, active tunnels, recent selections, latency, health state, last check, and last failure category. Operators can test, disable, quarantine, or restore a proxy. Policy changes are audited and clearly marked as applying to new connections only.

## Later strategies
After baseline telemetry is reliable, consider latency-aware, recent-success-rate-aware, tag/region-filtered, time-scheduled, and provider-aware balancing. These are not first-release requirements.
