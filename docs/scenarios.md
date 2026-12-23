# Gateway resilience scenarios

`scripts/scenarios.py` is the deterministic end-to-end scenario suite for the client-to-upstream path. It uses only the Python standard library, starts local raw-socket upstream fixtures and leshy instances on loopback ports, and fails when fewer than 250 scenarios are defined or any scenario fails. Run `make scenarios` from the repository root, or `python3 scripts/scenarios.py --list` to print every named scenario and the current count.

## Coverage

| Area | What it proves |
| --- | --- |
| Configuration and lures | 46 invalid settings exit non-zero and name the setting; minimal startup works; six lure output checks cover files, sign-in URL and canary link |
| Real traffic integrity | Seven methods, query encoding, statuses from 200 through 503, HTML, gzip, duplicate headers and cookies, redirects, chunked responses, 100 KB bodies, HEAD, 204 and 304 stay unchanged |
| Body framing | Trap-candidate small, chunked and 20 KB bodies reach upstream once with matching length and hash; form-proof cookies never collide or attach to errors |
| Protocol and limits | HTTP/1.0, absolute-form, OPTIONS `*`, keep-alive, Expect 100-continue, chunked client bodies, duplicate headers, hop-by-hop stripping, forwarded header hygiene, allow lists, CIDR blocks, oversized and stalled headers, malformed requests and client disconnects |
| Safe probes | 89 scenarios over 84 credential, cloud, SSH, git, agent-config, discovery and MCP paths stay upstream 404 with a honeypot link, no fake file and no upstream shadowing; owned routes and disabled families stay untouched |
| Trap matrix | 86 balanced and route-table (including 55 balanced trap paths across catalog families) replace an upstream 404 with deterministic, non-reflecting, watermarked or hook-bearing decoys, including compatible MCP and honeypot forms |
| Route ownership and OpenAPI | Exact, template, prefix and OpenAPI-owned paths preserve 404s and real responses; invalid refresh keeps the last good table; new OpenAPI paths appear after refresh; failed startup falls back to configured paths |
| Modes and optional actions | Report mode is byte-for-byte; aggressive fallback, safe defaults, block flags and TTL, cross-site protection, loopback protection, shadow upstream, isolation, shadow writes, protected writes, sequences, breadcrumbs, HTML link injection, tarpit and custom prefixes |
| Failure handling | Unreachable, malformed, closed, slow-header, slow-body and truncated upstreams return 502 or 504 promptly and later requests recover |
| WebSockets and concurrency | Upgrade, tunnel echo, refusal status, h2c stripping, idle close, 16 concurrent real requests, 12 concurrent POST body integrity |
| Anti-learning variation | Keyed backup archives, cloud account identifiers, MCP resource URIs and maze links differ across keys; decoy tokens differ per client; hidden links and bait notes differ per request; internal trap identifiers never appear in decoy bodies |
| Telemetry and lures | Public `/metrics` and `/healthz` are not intercepted; the metrics listener serves counters and health; MCP ping and fake-token sign-in work without reflection |

## Fixtures

- `main` upstream: raw HTTP server with echo, real, error, 204/304, redirect, compressed, duplicate-header, chunked, large, slow, malformed and WebSocket handlers, plus normal 404 for trap candidates.
- `shadow` upstream and private `openapi` upstream: separate local servers for shadow routing and route discovery.
- Leshy instances: default safe, balanced, aggressive, report, route-table owned, allow list, block, block TTL, block CIDR, features, shadow upstream, disabled traps, custom prefix, decoy host, tight limits, unreachable upstream, metrics listener and OpenAPI refresh.

## Adding a scenario

Register each case with `add("unique name", fn)` so it appears in `--list` and the summary. Keep fixtures deterministic and loopback-only, prefer shared instances for speed, and assert both the client-visible response and upstream hit details when forwarding integrity matters.
