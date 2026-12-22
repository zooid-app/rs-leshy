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

![leshy demo: an attacking agent sees fake secrets and shadowed writes while the origin log only shows the real /contact request](docs/demo/leshy-demo.gif)

The [demo recording](docs/demo/README.md) shows the release binary between a real upstream and an attacker: decoys, hook endpoints and write shadowing answer the attacker while the upstream access log records only the real request.

## Principles

- One binary. No database, no third party, no dashboard, no admin API.
- No attack surface we can avoid: no TLS, no rule language, no reading bodies sent to your app, no outbound calls except to your app (and an optional shadow upstream), no `unsafe` in our code, a short dependency allowlist.
- Real users first: by default a decoy only replaces your app's 404. Tarpit, hidden links, write shadowing and isolation are opt in; disruption only touches flagged agents and can be turned off.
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
| `LESHY_DECOY_WHEN` | `not-found` | `not-found` (only replace upstream 404) or `always` |
| `LESHY_DISABLED_TRAPS` | none | comma separated trap ids to disable: `dotenv`, `cloud-config`, `infrastructure`, `git-config`, `openapi`, `discovery`, `backup-dump`, `source-map`, `locked-archive`, `captcha`, `spring`, `wordpress`, `php`, `python`, `rails`, `go`, `internal-api`, `fake-errors`, `fallback`, `maze`, `auth`, `gate`, `graphql`, `mcp`, `cloud-api`, `slowdown`, `hook-admin`, `hook-registry`, `hook-git`, `hook-cloud`, `hook-cluster`, `hook-token`, `canary`, `robots` |
| `LESHY_PREFIX` | `/_internal` | reserved path prefix for the maze and hook endpoints; never shadowed by the app |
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
| `LESHY_WAVE_THRESHOLD` | `15` | suspicious requests or upstream 404s that flag a client |
| `LESHY_WAVE_WINDOW_SECS` | `60` | window for the wave threshold |
| `LESHY_BREADCRUMBS` | `false` | add a `Link` header to upstream responses pointing into the maze |
| `LESHY_INJECT_LINKS` | `false` | insert hidden maze links and comments into bounded HTML for suspected or flagged clients |
| `LESHY_DISRUPTION` | `true` | inject confusing notes into decoys and hooks for flagged agents; `false` turns it off |
| `LESHY_ISOLATE` | `false` | answer flagged clients locally instead of forwarding to the app |
| `LESHY_TARPIT_MS` | off | maximum maze delay in milliseconds; ramps with depth and trickles the body |
| `LESHY_SHADOW_WRITES` | `false` | answer a flagged client's writes locally with a fake success instead of forwarding |
| `LESHY_PROTECTED_WRITES` | none | comma separated write paths treated as suspicious unless the request carries a form proof |
| `LESHY_FORM_ROUTES` | none | comma separated GET paths that receive a signed `session_proof` cookie |
| `LESHY_SEQUENCES` | none | comma separated `/first>/second:seconds` risky sequences to report |
| `LESHY_SHADOW_UPSTREAM` | none | `http://host:port` that receives flagged clients instead of the real app |

Generate a key with `openssl rand -hex 32` and keep it in your secret manager. Start with `LESHY_MODE=report`, read the logs, then switch on `decoy` or `block`.

## Operating

- Events are one JSON object per line on stdout with `severity`, `message`, `time`, `httpRequest` and fixed `event` values. Alerting recipes for Google Cloud Logging and Prometheus are in [`docs/alerting.md`](docs/alerting.md); the rule file is [`deploy/prometheus/leshy-rules.yml`](deploy/prometheus/leshy-rules.yml) and the GCP policy sample is [`deploy/gcp/secret-replay-alert.json`](deploy/gcp/secret-replay-alert.json).
- Metrics and `/healthz` are served only on `LESHY_METRICS_LISTEN`; `/metrics` on the public port is forwarded to the app like any other path.
- Benchmark methodology, limits and older single-connection numbers are in [`docs/measurements.md`](docs/measurements.md).
- `leshy lures` prints `.env.local`, `.mcp.json` and workspace manifest files with watermarked secrets for planting outside the proxy; it starts no server and writes no files.
- Agent walkthroughs, including a scripted baseline and a live language-model run, are in [`docs/agent-run.md`](docs/agent-run.md).
- A recorded split-screen demo and its reproduction script are in [`docs/demo`](docs/demo/README.md).

## Performance

Real pages are forwarded unchanged and are not tarpitted: `LESHY_TARPIT_MS` only delays maze responses. `make bench` builds the release binary and a small Rust test origin (`examples/bench_upstream.rs`), then sends browser-shaped HTTP/1.1 keep-alive requests over 16 persistent connections to a 2 KB HTML page and a 64 KB HTML page. It also runs a sequential latency pass and a pass with the optional real-page switches enabled, reads CPU time and RSS from `/proc`, prints JSON, and fails if a budget in `scripts/bench.py` regresses.

The results below are medians of three runs on the shared 4-vCPU Linux workspace, so absolute values vary with machine load.

| Workload | Direct to app | Through leshy | Effect |
| --- | --- | --- | --- |
| Sequential `GET /index.html` (2 KB) | p50 0.069 ms, p95 0.084 ms | p50 0.156 ms, p95 0.249 ms | +0.087 ms added p50, +0.166 ms added p95 |
| 16 connections, 2 KB page | 24,306 rps, p95 1.413 ms, p99 1.919 ms | 17,864 rps, p95 1.759 ms, p99 3.462 ms | about 74% of direct throughput; 83 µs leshy CPU per request |
| 16 connections, 2 KB page, optional switches on | 24,306 rps | 16,998 rps | about 70-72% of direct throughput; 82 µs CPU per request |
| 16 connections, 64 KB page | 863 MB/s, p95 2.278 ms, p99 3.134 ms | 654 MB/s, p95 3.139 ms, p99 4.535 ms | about 76% of direct throughput; 127 µs CPU per 64 KB page |

The optional-switches pass enables `LESHY_BREADCRUMBS`, `LESHY_INJECT_LINKS`, `LESHY_TARPIT_MS=250`, `LESHY_DISRUPTION` and `LESHY_SHADOW_WRITES` for an ordinary browser request; it does not add an artificial delay to the real route. Resource use was 1.4 MB RSS at startup, about 6.4 MB steady RSS after the 16-connection runs, 8.7 MB peak RSS, and 0 KB RSS growth on a second 1.5 second load. The stripped GNU release binary is 1,673,752 bytes and the static musl build is 1,811,304 bytes.

Reproduce the benchmark with `make bench` (or `./scripts/bench.sh`); `./scripts/measure.sh` remains the smaller single-connection check. Full methodology and budget notes are in [`docs/measurements.md`](docs/measurements.md).

## Development and verification

```sh
make gates
make bench
./scripts/verify.sh
python3 scripts/agent-run.py
./scripts/measure.sh
```

`scripts/verify.sh` runs the release binary between a local upstream and curl for each strategy on and off. Rules for people and agents are in [`AGENTS.md`](AGENTS.md).

## Inspired by

- [Chicane](https://github.com/manifold-security/chicane) by Manifold Security: a deception proxy with watermarked fake credentials
- [Aikido Sidequest](https://www.aikido.dev/protect/sidequests): decoys for flagged attackers, only where the app would 404
- [Cloudflare AI Labyrinth](https://blog.cloudflare.com/ai-labyrinth/): hidden links into a maze of generated pages
- [Nepenthes](https://zadzmo.org/code/nepenthes/) and [Iocaine](https://docs.rs/crate/iocaine/latest): tarpits for crawlers that ignore the rules
- [Canarytokens](https://canarytokens.org) by Thinkst: a secret that tells you when it is used
- [Mantis](https://arxiv.org/abs/2410.20911), [Palisade's LLM agent honeypot](https://arxiv.org/abs/2410.13919) and [source-planned honeypots](https://arxiv.org/abs/2611.07611): research on turning agents' credulity against them

## License

[MIT](LICENSE)
