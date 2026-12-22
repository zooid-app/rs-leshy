# rs-leshy

*Leshy: the Slavic forest spirit who makes travellers walk in circles.*

A tiny reverse proxy that sends attacking agents down false trails. Put it between your load balancer and your service. Real traffic passes through; probes find fake secrets and an endless maze, and when a fake secret comes back you know you have an intruder.

> **Status: skeleton.** Configuration loading and trap path matching exist. The proxy does not serve traffic yet. The behaviour below is the plan, specified in [`openspec/changes/bootstrap-leshy`](openspec/changes/bootstrap-leshy).

```
internet ─▶ load balancer (TLS) ─▶ leshy :8080 ─▶ your app
```

```sh
LESHY_UPSTREAM=http://127.0.0.1:3000 leshy
```

WebSockets pass through when your app accepts the upgrade. Only the handshake is checked, not the messages.

## Principles

- One binary. No database, no third party, no dashboard, no admin API.
- No attack surface we can avoid: no TLS, no rule language, no reading bodies sent to your app, no outbound calls except to your app, no `unsafe` in our code, a short dependency allowlist.
- Real users first: by default a decoy only replaces your app's 404.

The full set of planned strategies, and the ones deliberately left out, is in [`strategies.md`](openspec/changes/bootstrap-leshy/strategies.md). The menu of things to serve attacking agents is the [playbook](openspec/changes/bootstrap-leshy/playbook.md).

This cannot make any software safe forever. It keeps the list of things that can go wrong short; rebuild when hyper or tokio publish an advisory.

## Configuration

| Variable | Default | Meaning |
| --- | --- | --- |
| `LESHY_UPSTREAM` | required | `http://host:port` of your app |
| `LESHY_LISTEN` | `0.0.0.0:8080` | public address |
| `LESHY_MODE` | `decoy` | `report` (log only), `decoy`, or `block` (also 403 flagged clients) |
| `LESHY_DECOY_WHEN` | `not-found` | `not-found` or `always` |
| `LESHY_DISABLED_TRAPS` | none | any of `dotenv`, `git-config`, `openapi`, `backup-dump`, `maze` |
| `LESHY_BREADCRUMBS` | `false` | add a `Link` header that leads into the maze |
| `LESHY_SECRET_KEY` | random | at least 32 bytes; set it so replays are recognised across restarts and instances |
| `LESHY_TRUSTED_PROXY_HOPS` | `0` | proxies in front that append to `X-Forwarded-For`; set this behind a load balancer |
| `LESHY_REQUEST_TIMEOUT_MS` | `30000` | wait for the app's response headers |
| `LESHY_HEADER_TIMEOUT_MS` | `10000` | wait for the client's request headers |
| `LESHY_IDLE_TIMEOUT_MS` | `60000` | longest silence inside a body or WebSocket |
| `LESHY_MAX_CONNECTIONS` | `1024` | concurrent client connections |
| `LESHY_MAX_HEADER_BYTES` | `16384` | request header limit, at least 8192 |
| `LESHY_FLAG_TTL_SECS` | `3600` | how long a client stays flagged |
| `LESHY_FLAG_CAPACITY` | `10000` | flagged clients remembered |
| `LESHY_METRICS_LISTEN` | off | address for `/metrics` and `/healthz` |

Generate a key with `openssl rand -hex 32` and keep it in your secret manager. Further settings for the planned strategies are in the [configuration spec](openspec/changes/bootstrap-leshy/specs/configuration/spec.md).

Start with `LESHY_MODE=report`, read the logs, then switch on `decoy` or `block`.

## Alerting

Security events are JSON lines on stdout using the field names Google Cloud Logging understands (`severity`, `message`, `httpRequest`), and readable by any log service that parses JSON. Alert on `jsonPayload.event="secret_replay"`: nobody holds that value unless they took it from a decoy. Prometheus metrics are available on `LESHY_METRICS_LISTEN`.

## Development

```sh
make gates
```

Rules for people and agents are in [`AGENTS.md`](AGENTS.md).

## Inspired by

- [Chicane](https://github.com/manifold-security/chicane) by Manifold Security: a deception proxy with watermarked fake credentials
- [Aikido Sidequest](https://www.aikido.dev/protect/sidequests): decoys for flagged attackers, only where the app would 404
- [Cloudflare AI Labyrinth](https://blog.cloudflare.com/ai-labyrinth/): hidden links into a maze of generated pages
- [Nepenthes](https://zadzmo.org/code/nepenthes/) and [Iocaine](https://docs.rs/crate/iocaine/latest): tarpits for crawlers that ignore the rules
- [Canarytokens](https://canarytokens.org) by Thinkst: a secret that tells you when it is used
- [Mantis](https://arxiv.org/abs/2410.20911), [Palisade's LLM agent honeypot](https://arxiv.org/abs/2410.13919) and [source-planned honeypots](https://arxiv.org/abs/2611.07611): research on turning agents' credulity against them

## License

[MIT](LICENSE)
