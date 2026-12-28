## Why

Autonomous agents now probe applications for secrets and weak routes. Blocking them tells them to try something else. Sending them down false trails wastes their budget, and a fake secret that comes back is a near certain sign of an intruder. Existing tools are tied to an app framework, a vendor edge, or a large rule engine. We want one small binary that sits in front of any HTTP service.

## What Changes

- A Rust reverse proxy, `leshy`, configured only by `LESHY_*` environment variables.
- Built-in traps: fake `.env` and cloud credentials, git config and an inert decoy repository, API description, database dump, an endless maze with endless backup folders, staged 401 and 403 error pages that leak the next trap, a weak key token canary, a stop page for agents that obey notices, and a slow failing npm and PyPI registry, plus killing traps for automated clients: memory bomb, tarbomb, file flood, hanging git hook and hooked repository archive.
- A read-only catch dashboard on a separate listener, off by default, showing catches from the last 7 days.
- Fake secrets watermarked with an HMAC, recognised when replayed, with no storage and no readable data inside.
- Every strategy from the reference tools that fits one binary with no storage or third party, listed in `strategies.md`.
- Response modes `report`, `decoy` and `block`.
- JSON logs that cloud log services can alert on, and optional Prometheus metrics.

## Capabilities

### New Capabilities

- `reverse-proxy`: forwarding, WebSocket pass-through, timeouts and resource limits.
- `configuration`: environment variables and startup validation.
- `decoys`: the trap catalog and what each returns.
- `fake-secrets`: minting and replay detection.
- `decoy-catalog`: the decoy families.
- `maze`: generated pages, tarpit and hidden links.
- `interactive-traps`: fake authentication, GraphQL, MCP and cloud APIs.
- `attack-detection`: probes, attack waves and actor classes.
- `response-actions`: allow and block lists, shadowed writes, decoy hosts.
- `lure-hooks`: wiring from each lure to an endpoint that receives its use.
- `agent-confusion`: injected nonsense for flagged agents; nothing collected.
- `slowdown`: making agents wait and spend.
- `killing-traps`: archive bombs, hanging git hooks and the hooked decoy repository served only to automated clients.
- `shadow-upstream`: sending flagged clients to a copy.
- `detection-response`: client identity, flagging and modes.
- `observability`: logs, metrics and health.
- `dashboard`: bounded in-memory catch table served read-only on a separate listener.

### Modified Capabilities

None.

## Out of scope

TLS termination, HTTP/2 and gRPC, upgrades other than WebSocket, inspecting bodies sent to the application, rule languages, LLM calls, shared state between instances, admin API, authenticated dashboard, charts or JavaScript, webhooks, bzip2 or xz archives, payloads that call back from or exfiltrate from the visitor, and cloud canaries. Tarpits.ai's tarbomb, file flood, memory bomb and executable hooks are built in `killing-traps` and served only to automated clients; there is no new setting.

## Impact

New code only. No new dependency for the new traps or the dashboard. Dependencies to be added as tasks need them: tokio, hyper, hyper-util, http, http-body-util, bytes, hmac, sha2, getrandom.
