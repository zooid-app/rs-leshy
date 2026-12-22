## Why

Autonomous agents now probe applications for secrets and weak routes. Blocking them tells them to try something else. Sending them down false trails wastes their budget, and a fake secret that comes back is a near certain sign of an intruder. Existing tools are tied to an app framework, a vendor edge, or a large rule engine. We want one small binary that sits in front of any HTTP service.

## What Changes

- A Rust reverse proxy, `leshy`, configured only by `LESHY_*` environment variables.
- Built-in traps: fake `.env`, git config, API description, database dump and an endless maze.
- Fake secrets watermarked with an HMAC, recognised when replayed, with no storage and no readable data inside.
- Response modes `report`, `decoy` and `block`.
- JSON logs that cloud log services can alert on, and optional Prometheus metrics.

## Capabilities

### New Capabilities

- `reverse-proxy`: forwarding, WebSocket pass-through, timeouts and resource limits.
- `configuration`: environment variables and startup validation.
- `decoys`: the trap catalog and what each returns.
- `fake-secrets`: minting and replay detection.
- `detection-response`: client identity, flagging and modes.
- `observability`: logs, metrics and health.

### Modified Capabilities

None.

## Out of scope

TLS termination, HTTP/2 and gRPC, upgrades other than WebSocket, body inspection, HTML rewriting, rule languages, LLM calls, shared state between instances, admin API, dashboard, webhooks.

## Impact

New code only. Dependencies to be added as tasks need them: tokio, hyper, hyper-util, http, http-body-util, bytes, hmac, sha2, getrandom.
