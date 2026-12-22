# Measurements

## Real-page benchmark

Measured on the shared 4-vCPU Linux workspace with `target/release/leshy` and `make bench` (`scripts/bench.sh` and `scripts/bench.py`). The benchmark starts `examples/bench_upstream.rs` as a local HTTP/1.1 origin and sends browser-shaped keep-alive requests with TCP_NODELAY. It runs a sequential latency pass and 16-connection load passes for a 2 KB HTML page and a 64 KB HTML page, plus a pass with optional real-page switches enabled, a route-table instance with 1,002 configured patterns, and a safe-default `/.env` upstream 404 pass. The numbers below are medians of three runs; absolute values vary with load on the shared machine.

| Metric | Direct to app | Through leshy | Effect |
| --- | --- | --- | --- |
| Sequential `GET /index.html` (2 KB), p50 | 0.071 ms | 0.179 ms | +0.110 ms |
| Sequential `GET /index.html` (2 KB), p95 | 0.091 ms | 0.265 ms | +0.173 ms |
| 16 connections, 2 KB page throughput | 22,207 rps | 17,188 rps | 77.3% of direct |
| 16 connections, 2 KB page latency | p95 1.552 ms, p99 2.107 ms | p95 1.901 ms, p99 2.649 ms | 87 µs leshy CPU per request |
| 16 connections, 2 KB page with optional switches on | 22,207 rps | 17,802 rps | 78.2% of direct throughput; 86 µs CPU per request |
| 16 connections, 64 KB page throughput | 715.22 MB/s | 572.88 MB/s | 80.1% of direct |
| 16 connections, 64 KB page latency | p95 2.723 ms, p99 3.529 ms | p95 3.547 ms, p99 4.785 ms | 135 µs leshy CPU per page |
| 16 connections, 2 KB page with 1,000 extra route patterns | 22,207 rps | 14,524 rps | 65.4% of direct; p95 2.326 ms, p99 3.182 ms; 129 µs CPU per request |
| Sequential fronting with the route table loaded | 0.050 ms p50 | 0.203 ms p50 | +0.151 ms added p50; +0.200 ms added p95 |
| 16 connections, safe-default `GET /.env` 404 | 23,191 rps | 16,626 rps | 71.7% of direct; p95 1.940 ms, p99 2.624 ms; 111 µs CPU per request |
| Sequential safe-default `GET /.env` 404 | 0.053 ms p50 | 0.210 ms p50 | +0.151 ms added p50; +0.251 ms added p95 |

Added latency figures are medians of per-run differences, so they may differ by rounding from the difference of the displayed per-column medians.

The optional-switches pass sets `LESHY_BREADCRUMBS=true`, `LESHY_INJECT_LINKS=true`, `LESHY_TARPIT_MS=250`, `LESHY_DISRUPTION=true` and `LESHY_SHADOW_WRITES=true` while sending ordinary browser requests. The real route is still forwarded without artificial delay; tarpit and decoy work apply only to trap or flagged paths. The route-table pass sets `LESHY_APP_PATHS` to `/index.html`, `/large` and 1,000 `/assets/module-<n>/asset.js` patterns, then requests `/assets/module-999/asset.js` so route matching scans the full 1,000-pattern `/assets` bucket. The safe-default pass requests `/.env`, verifies the 404 response carries the honeypot `Link` header and preserves the upstream 404 body, and confirms that no fake file is served.

Resources:

| Metric | Value |
| --- | --- |
| GNU release binary, stripped | 1,752,848 bytes (1.75 MB) |
| Static PIE musl release binary, stripped | 1,885,064 bytes (1.88 MB) |
| RSS at startup | 1,388 KB (1.4 MB) |
| Route-table RSS at startup (1,002 patterns) | 3,664 KB (3.6 MB) |
| Route-table peak RSS during load | 6,120 KB (6.0 MB) |
| RSS steady state after 16-connection load | about 6.9 MB |
| Peak RSS during benchmark | 9,004 KB (8.8 MB) |
| RSS growth on a second 1.5 second load | 0 KB median (264 KB in one run) |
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
