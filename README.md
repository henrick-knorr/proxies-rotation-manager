# Proxies Rotation Manager

A Docker-first SOCKS5 gateway that exposes one stable proxy endpoint and rotates traffic across managed upstream proxy pools.

## Product goal

Applications such as OmniRoute, browsers, and scrapers configure one SOCKS5 host and port once. The gateway chooses a healthy upstream proxy for each new SOCKS5 connection, performs automatic failover, and keeps the upstream pool hidden from the client.

Inbound SOCKS5 credentials can select an isolated proxy group. This allows multiple platforms or workloads to share the same public endpoint while using different upstream pools.

## Status

Planning / architecture phase. No runtime functionality is claimed yet.

See:
- [Architecture](docs/ARCHITECTURE.md)
- [Implementation roadmap](docs/ROADMAP.md)

## Planned deployment

- One Docker image / one application container.
- SOCKS5 listener exposed on port 1080.
- Web dashboard and management API exposed on port 8080.
- Persistent database/configuration volume.
- No GitHub Actions or CI workflows are required.

## Core design constraints

- One stable inbound SOCKS5 endpoint.
- Per-new-SOCKS5-connection upstream selection.
- Credential-based group routing.
- Bulk proxy import and validation.
- Health checks, quarantine, recovery, and automatic failover.
- Real end-to-end proxying; no mock gateway behavior.
- Authenticated gateway and dashboard; never operate as an open proxy.

## Important protocol behavior

SOCKS5 selects the upstream when a SOCKS5 CONNECT request establishes a tunnel. It cannot transparently change the upstream in the middle of an already-established TCP tunnel. Therefore, the guaranteed rotation unit is each new SOCKS5 connection, not every HTTP request multiplexed or keep-alived inside an existing tunnel. The dashboard and documentation must state this clearly.
