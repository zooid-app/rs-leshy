# Measurements

## Real-page benchmark

Measured on the shared 4-vCPU Linux workspace with `target/release/leshy` and `make bench` (`scripts/bench.sh` and `scripts/bench.py`). The benchmark starts `examples/bench_upstream.rs` as a local HTTP/1.1 origin and sends browser-shaped keep-alive requests with TCP_NODELAY. It runs a sequential latency pass and 16-connection load passes for a 2 KB HTML page and a 64 KB HTML page, plus a pass with optional real-page switches enabled, a route-table instance with 1,002 configured patterns, and a safe-default `/.env` upstream 404 pass. The numbers below are from the latest benchmark run; absolute values vary with load on the shared machine.

| Metric | Direct to app | Through leshy | Effect |
| --- | --- | --- | --- |
| Sequential `GET /index.html` (2 KB), p50 | 0.073 ms | 0.150 ms | +0.077 ms |
| Sequential `GET /index.html` (2 KB), p95 | 0.090 ms | 0.251 ms | +0.161 ms |
| 16 connections, 2 KB page throughput | 22,742 rps | 17,905 rps | 78.7% of direct |
| 16 connections, 2 KB page latency | p95 1.518 ms, p99 2.016 ms | p95 1.871 ms, p99 2.724 ms | 89.1 µs leshy CPU per request |
| 16 connections, 2 KB page with optional switches on | 22,742 rps | 17,396 rps | 76.5% of direct throughput; 90.6 µs CPU per request |
| 16 connections, 64 KB page throughput | 734.56 MB/s | 596.94 MB/s | 81.3% of direct |
| 16 connections, 64 KB page latency | p95 2.647 ms, p99 3.433 ms | p95 3.470 ms, p99 4.652 ms | 133.4 µs leshy CPU per page |
| 16 connections, 2 KB page with 1,000 extra route patterns | 22,742 rps | 14,639 rps | 64.4% of direct; p95 2.334 ms, p99 3.277 ms; 132.2 µs CPU per request |
| Sequential fronting with the route table loaded | 0.046 ms p50 | 0.202 ms p50 | +0.156 ms added p50; +0.259 ms added p95 |
| 16 connections, safe-default `GET /.env` 404 | 23,035 rps | 16,095 rps | 69.9% of direct; p95 2.011 ms, p99 2.805 ms; 115.9 µs CPU per request |
| Sequential safe-default `GET /.env` 404 | 0.043 ms p50 | 0.220 ms p50 | +0.177 ms added p50; +0.219 ms added p95 |

Added latency figures are the run's direct-through differences. The optional-switches pass sets `LESHY_BREADCRUMBS=true`, `LESHY_INJECT_LINKS=true`, `LESHY_TARPIT_MS=250`, `LESHY_DISRUPTION=true` and `LESHY_SHADOW_WRITES=true` while sending ordinary browser requests. The real route is still forwarded without artificial delay; tarpit and decoy work apply only to trap or flagged paths. The route-table pass sets `LESHY_APP_PATHS` to `/index.html`, `/large` and 1,000 `/assets/module-<n>/asset.js` patterns, then requests `/assets/module-999/asset.js` so route matching scans the full 1,000-pattern `/assets` bucket. The safe-default pass requests `/.env`, verifies the 404 response carries the honeypot `Link` header and preserves the upstream 404 body, and confirms that no fake file is served.

Resources:

| Metric | Value |
| --- | --- |
| GNU release binary, stripped | 1,769,960 bytes (1.77 MB) |
| Static PIE musl release binary, stripped (previous measurement, not rerun here) | 1,885,064 bytes (1.88 MB) |
| RSS at startup | 1,384 KB (1.4 MB) |
| Route-table RSS at startup (1,002 patterns) | 3,740 KB (3.7 MB) |
| Route-table peak RSS during load | 6,144 KB (6.0 MB) |
| RSS steady state after 16-connection load | about 7.8 MB |
| Peak RSS during benchmark | 9,628 KB (9.4 MB) |
| RSS growth on a second 1.5 second load | 264 KB |
| Worker threads | 5 (main plus 4 Tokio workers) |

The scratch image contains the statically linked musl binary alone and runs with a non-root numeric user `65534:65534`; it has no shell, package manager or CA bundle.

`scripts/bench.py` enforces regression budgets by default: startup RSS at most 8 MB, peak RSS at most 16 MB, repeat-load RSS growth at most 1 MB, added sequential p50 at most 1 ms, throughput at least 50% of direct for each load pass, and CPU at most 200 µs per request. The route-table pass also budgets its startup RSS at most 8 MB and its added sequential p50 at most 1 ms; the safe-default `/.env` pass budgets its added p50 at most 1 ms and CPU at most 200 µs per request. Use `./scripts/bench.sh --no-check` for exploratory runs without the budgets.

Reproduce the results with:

```sh
make bench
```

The older single-connection check remains available with `./scripts/measure.sh`.

## Earlier single-connection measurement

Before the concurrency benchmark was added, `scripts/measure.sh` measured 500 sequential requests with a 1,424 KB RSS at startup and after 530 requests, a GNU release binary of 1,649,904 bytes and a musl binary of 1,786,728 bytes. Added latency was reported as 0.229 ms median and 0.150 ms mean in one representative run, though the shared machine produced noticeable run-to-run variance and occasional negative added-latency samples. The newer benchmark above is the authoritative performance result.
