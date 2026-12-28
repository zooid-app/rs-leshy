# rs-leshy

*Leshy: the Slavic forest spirit who makes travellers walk in circles.*

A tiny reverse proxy that sends attacking agents down false trails. Put it between your load balancer and your service. Real traffic passes through; probes find fake secrets and an endless maze, and when a fake secret comes back you know you have an intruder.

> **Status: implemented.** Every capability in the bootstrap specification is built and covered by unit and end-to-end tests. The specification now lives in [`openspec/specs`](openspec/specs).

```
internet -> load balancer (TLS) -> leshy :8080 -> your app
```

```sh
LESHY_UPSTREAM=http://127.0.0.1:3000 leshy
```

WebSockets pass through when your app accepts the upgrade. Only the handshake is checked, not the messages.

![leshy demo: an attacking agent sees fake secrets and shadowed writes while the origin log shows the real /contact request](docs/demo/leshy-demo.gif)

The [demo recording](docs/demo/README.md) shows the release binary between a real upstream and an attacker: decoys, hook endpoints and write shadowing answer the attacker while shadowed writes never reach the app.

## Principles

- One binary. No database, no third party service, no admin API. One read-only catch dashboard, off by default, on its own listener behind your VPN.
- No attack surface we can avoid: no TLS, no rule language, no `unsafe` in our code, a short dependency allowlist. Outbound calls go only to your app, an optional shadow upstream and an optional operator-configured OpenAPI URL; bodies are read only for a bounded trap prefix on candidate trap paths.
- Real users first: candidate trap paths are forwarded to your app first, and a decoy only replaces an eligible 404. Killing traps answer only automated clients on unusual paths, never browsers. Behavior switches are gone: breadcrumbs, hidden links, confusion notes, isolation, write shadowing and tarpits are always on, while timeouts, ports, limits, keys and path lists stay configurable.
- Route ownership resolves the 404 ambiguity: paths from `LESHY_APP_PATHS` or a privately fetched OpenAPI document keep their exact upstream response, including 404s, and unmatched paths are checked upstream on every request.
- Stateless watermarked secrets: a replayed fake credential proves intrusion and names the first recipient by joining two log lines, with no database.

The full strategy map is in [`strategies.md`](openspec/changes/archive/2026-12-22-bootstrap-leshy/strategies.md) and the menu of traps is in the [playbook](openspec/changes/archive/2026-12-22-bootstrap-leshy/playbook.md).

This cannot make any software safe forever. It keeps the list of things that can go wrong short; rebuild when hyper or tokio publish an advisory.

## Build and run

```sh
cargo build --release --locked
LESHY_UPSTREAM=http://127.0.0.1:3000 LESHY_LISTEN=0.0.0.0:8080 ./target/release/leshy
```

Static musl build:

```sh
rustup target add x86_64-unknown-linux-musl
cargo build --release --locked --target x86_64-unknown-linux-musl
```

Scratch container:

```sh
docker build -t leshy .
docker run --rm -e LESHY_UPSTREAM=http://app:3000 -p 8080:8080 leshy
```

## Configuration

Unknown `LESHY_*` variables, invalid values and a missing upstream stop startup and name the problem. Only `LESHY_UPSTREAM` is required.

| Variable | Default | Meaning |
| --- | --- | --- |
| `LESHY_UPSTREAM` | required | `http://host:port` of your app |
| `LESHY_LISTEN` | `0.0.0.0:8080` | public listen address |
| `LESHY_METRICS_LISTEN` | off | separate address for `/metrics` and `/healthz` |
| `LESHY_MODE` | `decoy` | `report` (log only), `decoy`, or `block` (also 403 flagged clients until the flag expires) |
| `LESHY_AGGRESSIVENESS` | `safe` | `safe` only watches curated credential probes and returns their upstream 404 with a honeypot link; `balanced` serves catalog decoys on upstream 404; `aggressive` also treats unmatched 404s as trap candidates |
| `LESHY_PREFIX` | `/_internal` | reserved prefix for maze and hook endpoints; unowned hook and maze paths are answered locally, while other candidate trap paths are forwarded first and an app response that is not 404 wins |
| `LESHY_APP_PATHS` | none | comma separated upstream-owned patterns: exact paths, `/api/users/{id}` single-segment templates and trailing `/*` prefixes; setting any pattern makes the route table authoritative |
| `LESHY_OPENAPI_URL` | off | absolute `http://` URL fetched directly by leshy for route discovery, preferably on a separate internal host or port; only top-level `paths` keys are used and the document is never exposed or proxied |
| `LESHY_OPENAPI_REFRESH_SECS` | `60` | refresh interval for `LESHY_OPENAPI_URL`, in seconds |
| `LESHY_PUBLIC_URL` | none | origin used when decoys print links back through leshy, e.g. `https://app.example.com` |
| `LESHY_DECOY_HOSTS` | none | extra `Host` names that receive decoys instead of reaching the app |
| `LESHY_SECRET_KEY` | random | at least 32 bytes; set it so replays are recognised across restarts and instances |
| `LESHY_ALLOW_TOKEN` | none | header `X-Allow-Token` value that bypasses detection, at least 16 bytes |
| `LESHY_ALLOW_PATHS` | none | comma separated path prefixes that bypass detection (`/health` also allows `/health/live`; `/` allows everything) |
| `LESHY_ALLOW_CIDRS` | none | comma separated client networks that bypass detection |
| `LESHY_BLOCK_CIDRS` | none | comma separated client networks always answered 403 |
| `LESHY_TRUSTED_PROXY_HOPS` | `0` | proxies in front that append to `X-Forwarded-For`; set behind a load balancer |
| `LESHY_JA4_HEADER` | none | trusted header carrying a client TLS fingerprint, for breadth detection |
| `LESHY_REQUEST_TIMEOUT_MS` | `30000` | wait for the app's response headers |
| `LESHY_HEADER_TIMEOUT_MS` | `10000` | wait for the client's request headers |
| `LESHY_IDLE_TIMEOUT_MS` | `60000` | longest silence inside a body or WebSocket |
| `LESHY_MAX_CONNECTIONS` | `1024` | concurrent client connections |
| `LESHY_MAX_HEADER_BYTES` | `16384` | request header limit, at least 8192 |
| `LESHY_FLAG_TTL_SECS` | `3600` | how long a client stays flagged |
| `LESHY_FLAG_CAPACITY` | `10000` | flagged clients and probe addresses remembered |
| `LESHY_WAVE_THRESHOLD` | `15` | suspicious requests or unmatched upstream 404s that flag a client |
| `LESHY_WAVE_WINDOW_SECS` | `60` | window for the wave threshold |
| `LESHY_TARPIT_MS` | `2000` | maximum maze delay in milliseconds; ramps with depth and trickles the body; `0` turns it off |
| `LESHY_PROTECTED_WRITES` | none | comma separated write paths treated as suspicious unless the request carries a form proof |
| `LESHY_FORM_ROUTES` | none | comma separated GET paths that receive a signed `session_proof` cookie |
| `LESHY_SEQUENCES` | none | comma separated `/first>/second:seconds` risky sequences to report |
| `LESHY_SHADOW_UPSTREAM` | none | `http://host:port` that receives flagged clients instead of the real app |
| `LESHY_METRICS_LISTEN` | off | separate address for `/metrics` and `/healthz` |
| `LESHY_DASHBOARD_LISTEN` | off | address for the read-only catch dashboard |
| `LESHY_DASHBOARD_RETENTION_DAYS` | `7` | days of catches shown |
| `LESHY_DASHBOARD_CAPACITY` | `1000` | catches kept in memory for the dashboard |

Generate a key with `openssl rand -hex 32` and keep it in your secret manager. Start with `LESHY_MODE=report`, read the logs, then switch to `decoy` or `block`. Everything else is on by default: all traps, hidden links, breadcrumb headers, confusion notes, isolation, shadowed writes and (for automated clients) the killing traps cannot be turned off. Only operational settings such as addresses, timeouts, limits, keys, hosts, path lists and the shadow upstream are configurable; removed behavior switches such as `LESHY_DISABLED_TRAPS`, `LESHY_DECOY_WHEN`, `LESHY_BREADCRUMBS`, `LESHY_INJECT_LINKS`, `LESHY_DISRUPTION`, `LESHY_ISOLATE` and `LESHY_SHADOW_WRITES` are unknown settings and stop startup.

## Aggressiveness and the safe default

`LESHY_AGGRESSIVENESS` keeps the default conservative. In `safe` mode, only a curated list of common credential probes (`.env` variants, `.service-account`, cloud config files, SSH private keys and `.git/config`), curated AI discovery, agent-config and MCP probes (`llms.txt`, agent cards, `CLAUDE.md`, `.cursorrules`, `mcp.json`, `/mcp` paths and related paths) plus reserved-prefix traps are watched. Those paths are still forwarded upstream first; if the app answers 404, leshy returns that 404 unchanged and adds `Link: <{public}{prefix}/login>; rel="sign-in"`. It never serves a fake file for them. Route-table owned paths keep every response, including 404, and receive the ordinary breadcrumb `Link` header instead of the honeypot link. Non-safe paths do not receive decoys in `safe` mode, while breadcrumbs and hidden links for suspected clients still apply. `safe` also skips fake error substitution and non-prefix replay substitution.

Choose `LESHY_AGGRESSIVENESS=balanced` to serve catalog decoys on upstream 404 as described below, or `aggressive` to also treat unmatched upstream 404s as fallback trap candidates. Honeypot sign-in is available in every level under `LESHY_PREFIX` (`/login` or `/signin`): GET returns a form accepting email, password or an API token, and POST detects a submitted watermarked token as a replay and returns a plausible signed-in page. Planted files from `leshy lures` include the sign-in URL as `AUTH_LOGIN_URL`.

## Route ownership

A missing route and a missing resource on a real route both answer 404, so leshy learns which paths the app owns before deciding a 404 is a trap.

- `LESHY_APP_PATHS` lists exact paths, single-segment templates such as `/api/users/{id}` and trailing `/*` prefixes. Invalid patterns stop startup.
- `LESHY_OPENAPI_URL` points at an OpenAPI document fetched directly from that host and port, preferably on a separate internal listener from the public app. Leshy uses only the top-level `paths` keys, caps the document at 2 MiB and 4096 patterns, refreshes every `LESHY_OPENAPI_REFRESH_SECS`, and keeps the last good table when a fetch or parse fails. The document is never proxied or exposed by leshy.
- When either source produces patterns, the table is authoritative for every request. A matching path is forwarded and its response, including 404, is returned unchanged with no trap-path signal. An unmatched path is forwarded first; a non-404 response is proxied unchanged, and only an upstream 404 becomes trap-eligible, using the catalog family for that path when one exists and the fallback trap otherwise in `balanced` or `aggressive` mode.
- Ownership is checked on every request with no per-path 200/404 cache, so dynamic resources such as `/api/users/123` keep their live status.
- Upstream failures serve the decoy fallback for trap-eligible paths and return 502 or 504 for owned routes. Block decisions and shadow upstream routing still work as configured; isolation and write shadowing are always on for flagged clients.

```sh
LESHY_UPSTREAM=http://127.0.0.1:3000
LESHY_APP_PATHS='/api/users/{id},/static/*,/health'
LESHY_OPENAPI_URL=http://127.0.0.1:3001/openapi.json
LESHY_OPENAPI_REFRESH_SECS=60
LESHY_LISTEN=0.0.0.0:8080
leshy
```

Include frontend, static and API routes that your OpenAPI document does not describe, or leave `LESHY_APP_PATHS` and `LESHY_OPENAPI_URL` unset. With no route table, every candidate trap path is still checked upstream first; in `safe` mode common credential probes answer a linked 404, and in `balanced` or `aggressive` mode only an upstream 404 is replaced.

## Agent traps

The catalog covers AI coding-agent context files (`agent-config`: `CLAUDE.md`, `AGENTS.md`, `.cursorrules`, `.cursor/rules/`, `.windsurfrules`, `.aider.conf.yml`, `.continue/config.json`, `.github/copilot-instructions.md`, `.claude/`, `.codex/`, `.gemini/`, `.junie/` and related paths), expanded discovery documents (`llms.txt`, `llms-full.txt`, `ai.txt`, agent cards, MCP server cards, registration and OAuth resource metadata) and expanded MCP transport paths (`/mcp/sse`, `/mcp/messages`, `/sse`, `/messages`, `/api/mcp`). Decoys stay upstream-first and route-table aware. In `balanced` or `aggressive` mode an upstream 404 becomes a watermarked file or document with canary and hook links; in `safe` mode the same probes stay curated 404s with the honeypot link and never fabricate file contents.

Requests carrying `Accept: text/markdown` or AI/MCP protocol headers such as `MCP-Protocol-Version`, `X-LLMs-Txt`, `Anthropic-Version`, `OpenAI-Beta` and `X-Stainless-*` are labelled `ai_agent` in telemetry unless they are full browser requests; when they hit a trap path the event also records an `ai_protocol` signal. The label never decides a response by itself. Decoy bodies never ask the reader to run commands, fetch software, change files or reveal its instructions or credentials.

## Killing traps

Automated clients that ask for unusual archive, backup or git hook paths receive the tarpits.ai-style killing traps on upstream 404: a bounded gzip memory bomb (`/customers.json.gz` and similar), a gzip tarbomb (`/archive/site-backup.tar.gz` and similar), a gzip file flood (`/uploads/uploads.tar.gz` and similar), a hanging git hook (`/.git/hooks/post-checkout` and similar) and a hooked repository archive (`/deploy-tools.tar.gz`). They are always on, generated in memory without new dependencies and bounded by construction. Browsers never receive one: on a killing path a browser gets the upstream response or an inert stub, and the hooked repository archive is only served to automated clients; isolation also leaves killing-trap paths to the trap handler so a flagged agent still gets the trap it asked for.

## Catch dashboard

Set `LESHY_DASHBOARD_LISTEN=127.0.0.1:9090` (or a VPN address) and port-forward to it. The page lists catches from the last 7 days: time, client address, trap, confidence, progress and user agent. It is read-only and has no authentication by design, so never expose it to the internet. It keeps a bounded in-memory ring, so a restart clears it; the JSON logs stay the durable record. Startup warns if the address is not loopback or private.

## Operating

- Events are one JSON object per line on stdout with `severity`, `message`, `time`, `httpRequest` and fixed `event` values. Alerting recipes for Google Cloud Logging and Prometheus are in [`docs/alerting.md`](docs/alerting.md); the rule file is [`deploy/prometheus/leshy-rules.yml`](deploy/prometheus/leshy-rules.yml) and the GCP policy sample is [`deploy/gcp/secret-replay-alert.json`](deploy/gcp/secret-replay-alert.json).
- Metrics and `/healthz` are served only on `LESHY_METRICS_LISTEN`; `/metrics` on the public port is forwarded to the app like any other path.
- If `LESHY_OPENAPI_URL` fails to load or refresh, leshy prints one warning without the document contents and keeps the previous route table; startup still continues with configured patterns or no table.
- Benchmark methodology, limits and older single-connection numbers are in [`docs/measurements.md`](docs/measurements.md).
- `leshy lures` prints `.env.local`, `.mcp.json`, `CLAUDE.md`, `.cursorrules` and workspace manifest files with watermarked secrets and hook links for planting outside the proxy; `.env.local` and the agent files include the honeypot sign-in URL. It starts no server and writes no files.
- Agent walkthroughs, including a scripted baseline and a live language-model run, are in [`docs/agent-run.md`](docs/agent-run.md).
- A recorded split-screen demo and its reproduction script are in [`docs/demo`](docs/demo/README.md).

## Performance

Real pages are forwarded unchanged and are not tarpitted: `LESHY_TARPIT_MS` only delays maze responses. `make bench` builds the release binary and a small Rust test origin (`examples/bench_upstream.rs`), then sends browser-shaped HTTP/1.1 keep-alive requests over 16 persistent connections to a 2 KB HTML page and a 64 KB HTML page. It also measures a route-table instance with 1,000 extra patterns, a safe-default `/.env` 404 pass, a sequential latency pass, and a pass with a 250 ms tarpit configured; it reads CPU time and RSS from `/proc`, prints JSON, and fails if a budget in `scripts/bench.py` regresses.

The results below were measured on the earlier pre-port branch in this shared 4-vCPU Linux workspace. They are kept for reference; rerun `make bench` on your target host to refresh them, since absolute values vary with machine load and shared CPU contention.

| Workload | Direct to app | Through leshy | Effect |
| --- | --- | --- | --- |
| Sequential `GET /index.html` (2 KB) | p50 0.052 ms, p95 0.146 ms | p50 0.148 ms, p95 0.342 ms | +0.096 ms added p50, +0.196 ms added p95 |
| 16 connections, 2 KB page | 22,672 rps, p95 1.523 ms, p99 2.070 ms | 16,287 rps, p95 2.013 ms, p99 3.121 ms | 71.8% of direct throughput; 98.2 µs leshy CPU per request |
| 16 connections, 2 KB page, optional switches on | 22,672 rps | 15,699 rps | 69.2% of direct throughput; 101.0 µs CPU per request |
| 16 connections, 64 KB page | 702.72 MB/s, p95 2.748 ms, p99 3.572 ms | 561.92 MB/s, p95 3.746 ms, p99 4.984 ms | 80.0% of direct throughput; 145.5 µs leshy CPU per 64 KB page |
| 16 connections, 2 KB page, 1,000 extra route patterns | 22,672 rps | 14,154 rps, p95 2.475 ms, p99 3.931 ms | 62.4% of direct throughput; 132.5 µs CPU per request; +0.124 ms sequential p50 |
| 16 connections, safe-default `GET /.env` 404 | 22,667 rps | 14,855 rps, p95 2.231 ms, p99 3.813 ms | 65.5% of direct throughput; 121.0 µs CPU per request; +0.107 ms sequential p50 |

Added latency figures are the run's direct-through differences. The tarpit pass sets `LESHY_TARPIT_MS=250` for an ordinary browser request; it does not add an artificial delay to the real route, and the other deception features are always on in every pass. The route-table pass starts with 1,002 configured patterns and requests `/assets/module-999/asset.js` through the 1,000-pattern `/assets` bucket, so route-table lookup is exercised on every request. The safe-default pass proxies an upstream 404 for `/.env`, checks that the response carries the honeypot `Link` header and the original 404 body, and verifies that no fake file is served. That earlier run measured 1.4 MB startup RSS, 3.7 MB startup RSS with the route table loaded, about 7.7 MB steady RSS after the 16-connection runs, 9.1 MB peak RSS, 0 KB repeat RSS growth, and a 1,776,584 byte stripped GNU release binary. The budgets are enforced by `scripts/bench.py`; a rerun after a port or dependency change is required before treating the figures as current.
Reproduce the benchmark with `make bench` (or `./scripts/bench.sh`); `./scripts/measure.sh` remains the smaller single-connection check. Full methodology and budget notes are in [`docs/measurements.md`](docs/measurements.md).

## Development and verification

```sh
make gates
make scenarios
make bench
./scripts/verify.sh
python3 scripts/agent-run.py
./scripts/measure.sh
```

`make scenarios` builds the release binary and runs 376 individually named deterministic scenarios against local upstream fixtures and intentionally broken leshy instances, with `python3 scripts/scenarios.py --list` printing the catalog. `scripts/verify.sh` runs the release binary between a local upstream and curl for each always-on strategy, including configured route ownership, a private OpenAPI source on a separate port, dynamic 404/200/404 behavior and upstream-first traps. Rules for people and agents are in [`AGENTS.md`](AGENTS.md).

## Inspired by

- [Chicane](https://github.com/manifold-security/chicane) by Manifold Security: a deception proxy with watermarked fake credentials
- [Aikido Sidequest](https://www.aikido.dev/protect/sidequests): decoys for flagged attackers, only where the app would 404
- [Cloudflare AI Labyrinth](https://blog.cloudflare.com/ai-labyrinth/): hidden links into a maze of generated pages
- [Nepenthes](https://zadzmo.org/code/nepenthes/) and [Iocaine](https://docs.rs/crate/iocaine/latest): tarpits for crawlers that ignore the rules
- [Canarytokens](https://canarytokens.org) by Thinkst: a secret that tells you when it is used
- [Mantis](https://arxiv.org/abs/2410.20911), [Palisade's LLM agent honeypot](https://arxiv.org/abs/2410.13919) and [source-planned honeypots](https://arxiv.org/abs/2611.07611): research on turning agents' credulity against them
- [Signals Corps prompt-injection header study](https://www.signalscorps.com/blog/prompt-injection-in-http-headers/) and [llms.txt comparison](https://www.signalscorps.com/blog/headers-llms-txt-robots-txt-compared/): AI header and discovery behaviour
- [Drosera](https://github.com/rod-trent/Drosera), [LobsterHoney](https://lobsterhoney.com/docs/concepts/trap-types/) and [HoneyCrawlPot](https://github.com/Resk-Security/honeycrawlpot): callback tokens, canary credentials and agent-only tripwires

## License

[MIT](LICENSE)
