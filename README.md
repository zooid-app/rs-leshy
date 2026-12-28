# rs-leshy

*Leshy: the Slavic forest spirit who makes travellers walk in circles.*

A tiny reverse proxy that sends attacking agents down false trails. Put it between your load balancer and your service. Real traffic passes through; probes find fake secrets and an endless maze, and when a fake secret comes back you know you have an intruder.

The behaviour is specified in [`openspec/changes/bootstrap-leshy`](openspec/changes/bootstrap-leshy). The proxy, deception catalog, maze, interactive traps, response actions, hooks, detection, telemetry and optional catch dashboard are implemented in one static-friendly binary.

```
internet ─▶ load balancer (TLS) ─▶ leshy :8080 ─▶ your app
```

```sh
LESHY_UPSTREAM=http://127.0.0.1:3000 leshy
```

WebSockets pass through when your app accepts the upgrade. Only the handshake is checked, not the messages.

## Principles

- One binary. No database, no third party, no admin API. One read-only catch dashboard, off by default, on its own listener behind your VPN.
- No attack surface we can avoid: no TLS, no rule language, no reading bodies sent to your app, no outbound calls except to your app, no `unsafe` in our code, a short dependency allowlist.
- Real users first: by default a decoy only replaces your app's 404.

The full set of planned strategies, and the ones deliberately left out, is in [`strategies.md`](openspec/changes/bootstrap-leshy/strategies.md). The menu of things to serve attacking agents is the [playbook](openspec/changes/bootstrap-leshy/playbook.md).

This cannot make any software safe forever. It keeps the list of things that can go wrong short; rebuild when hyper or tokio publish an advisory.

## Configuration

| Variable | Default | Meaning |
| --- | --- | --- |
| `LESHY_UPSTREAM` | required | `http://host:port` of your app |
| `LESHY_LISTEN` | `0.0.0.0:8080` | public address |
| `LESHY_PUBLIC_URL` | request `Host` | public base URL used in decoy links, checked for safe characters |
| `LESHY_PREFIX` | `/_internal` | reserved path prefix for maze, hooks and generated trap paths |
| `LESHY_MODE` | `decoy` | `report` (log only, changes nothing), `decoy`, or `block` (also 403 flagged clients) |
| `LESHY_DECOY_WHEN` | `not-found` | `not-found` or `always` |
| `LESHY_DISABLED_TRAPS` | none | comma separated trap ids: `dotenv`, `git-config`, `openapi`, `backup-dump`, `maze`, `cloud-canary`, `error-lure`, `token-canary`, `stop-page`, `package-registry`, `repo-archive`, `stack-probe`, `internal-api`, `auth`, `graphql`, `mcp`, `cloud-api`, `hook` |
| `LESHY_BREADCRUMBS` | `false` | add a `Link` header that leads into the maze |
| `LESHY_INJECT_LINKS` | `false` | add hidden maze links to upstream HTML for suspected clients only |
| `LESHY_TARPIT_MS` | off | bounded delay for maze links, folders and stalled package downloads; at most a fixed share of connections delay at once |
| `LESHY_DECOY_HOSTS` | none | comma separated hostnames answered with decoys and never forwarded; the client is flagged for all hosts |
| `LESHY_DISRUPTION` | `true` | inject varied misleading notes into replies to flagged agents |
| `LESHY_ISOLATE` | `false` | answer flagged agents from the local maze instead of the upstream |
| `LESHY_SECRET_KEY` | random | at least 32 bytes; set it so replays are recognised across restarts and instances |
| `LESHY_TRUSTED_PROXY_HOPS` | `0` | proxies in front that append to `X-Forwarded-For`; set this behind a load balancer |
| `LESHY_REQUEST_TIMEOUT_MS` | `30000` | wait for the app's response headers |
| `LESHY_HEADER_TIMEOUT_MS` | `10000` | wait for the client's request headers |
| `LESHY_IDLE_TIMEOUT_MS` | `60000` | longest silence inside a body or WebSocket |
| `LESHY_MAX_CONNECTIONS` | `1024` | concurrent client connections |
| `LESHY_MAX_HEADER_BYTES` | `16384` | request header limit, at least 8192 |
| `LESHY_FLAG_TTL_SECS` | `3600` | how long a client stays flagged |
| `LESHY_FLAG_CAPACITY` | `10000` | flagged clients remembered |
| `LESHY_WAVE_THRESHOLD` | `15` | suspicious requests or upstream 404s that flag a client within the window |
| `LESHY_WAVE_WINDOW_SECS` | `60` | window for attack waves and fingerprint breadth |
| `LESHY_ALLOW_CIDRS` | none | comma separated CIDRs that bypass detection and blocking |
| `LESHY_ALLOW_PATHS` | none | comma separated path prefixes forwarded untouched |
| `LESHY_ALLOW_TOKEN` | none | token accepted in `X-Leshy-Allow-Token`, `X-Allow-Token` or `Authorization: Bearer`; constant time comparison |
| `LESHY_BLOCK_CIDRS` | none | comma separated CIDRs answered 403 in `decoy` and `block` mode |
| `LESHY_JA4_HEADER` | none | trusted-proxy header carrying a client fingerprint for breadth detection |
| `LESHY_SHADOW_WRITES` | `false` | answer unsafe methods from flagged clients with a local 201 confirmation instead of forwarding |
| `LESHY_PROTECTED_WRITES` | none | comma separated write paths that require a signed form proof cookie |
| `LESHY_FORM_ROUTES` | none | comma separated form routes that receive the proof cookie |
| `LESHY_SEQUENCES` | none | comma separated `first>second@seconds` write preparation traps, for example `/email>/payout@30` |
| `LESHY_SHADOW_UPSTREAM` | off | `http://host:port` that receives flagged clients' ordinary requests instead of the real upstream |
| `LESHY_METRICS_LISTEN` | off | address for `/metrics` and `/healthz`; when unset those paths are forwarded on the public port |
| `LESHY_DASHBOARD_LISTEN` | off | address for the read-only catch dashboard |
| `LESHY_DASHBOARD_RETENTION_DAYS` | `7` | days of catches shown |
| `LESHY_DASHBOARD_CAPACITY` | `1000` | catches kept in memory for the dashboard |

Generate a key with `openssl rand -hex 32` and keep it in your secret manager. Invalid values and unknown `LESHY_` variables stop startup and name the variable. Start with `LESHY_MODE=report`, read the logs, then switch on `decoy` or `block`. The full requirements live in the [configuration spec](openspec/changes/bootstrap-leshy/specs/configuration/spec.md).

Plant lures in a workspace without starting the server or writing files:

```sh
leshy lures
```

It prints `.env.local`, `.mcp.json`, `package.json`, `pyproject.toml` and `Cargo.toml` containing watermarked secrets bound to `LESHY_SECRET_KEY`; a secret copied back to the proxy emits a replay event.

## Alerting

Security events are JSON lines on stdout using the field names Google Cloud Logging understands (`severity`, `message`, `httpRequest`), and readable by any log service that parses JSON. Alert on `jsonPayload.event="secret_replay"` and `jsonPayload.event="secret_forged"`: nobody holds or forges those values unless they took a secret from a decoy. Prometheus counters are available on `LESHY_METRICS_LISTEN`. Exact GCP log-based alert and Prometheus rule examples are in [`docs/alerting.md`](docs/alerting.md).

## Catch dashboard

Set `LESHY_DASHBOARD_LISTEN=127.0.0.1:9090` (or a VPN address) and port-forward to it. The page lists catches from the last 7 days: time, client address, trap, confidence, progress and user agent. It is read-only and has no authentication by design, so never expose it to the internet. It keeps a bounded in-memory ring, so a restart clears it; the JSON logs stay the durable record. Startup warns if the address is not loopback or private.

## Development

```sh
make gates
```

Release and static build notes and the measured overhead are in [`docs/measurements.md`](docs/measurements.md). The root `Dockerfile` builds a static musl binary into a scratch image, and CI runs `cargo-deny` plus the musl target alongside the gates.

Rules for people and agents are in [`AGENTS.md`](AGENTS.md).

## Inspired by

- [Chicane](https://github.com/manifold-security/chicane) by Manifold Security: a deception proxy with watermarked fake credentials
- [Aikido Sidequest](https://www.aikido.dev/protect/sidequests): decoys for flagged attackers, only where the app would 404
- [Cloudflare AI Labyrinth](https://blog.cloudflare.com/ai-labyrinth/): hidden links into a maze of generated pages
- [Nepenthes](https://zadzmo.org/code/nepenthes/) and [Iocaine](https://docs.rs/crate/iocaine/latest): tarpits for crawlers that ignore the rules
- [Canarytokens](https://canarytokens.org) by Thinkst: a secret that tells you when it is used
- [Mantis](https://arxiv.org/abs/2410.20911), [Palisade's LLM agent honeypot](https://arxiv.org/abs/2410.13919) and [source-planned honeypots](https://arxiv.org/abs/2611.07611): research on turning agents' credulity against them
- [tarpits.ai](https://tarpits.ai/) by Eye Security: staged 401 and 403 lures, token canary, stop page, package registry and endless folders, without its disk and memory destroying traps

## License

[MIT](LICENSE)
