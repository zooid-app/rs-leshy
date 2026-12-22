# Measurements

## Real-page benchmark

Measured on the shared 4-vCPU Linux workspace with `target/release/leshy` and `make bench` (`scripts/bench.sh` and `scripts/bench.py`). The benchmark starts `examples/bench_upstream.rs` as a local HTTP/1.1 origin and sends browser-shaped keep-alive requests with TCP_NODELAY. It runs a sequential latency pass and 16-connection load passes for a 2 KB HTML page and a 64 KB HTML page, plus a pass with optional real-page switches enabled. The numbers below are medians of three runs; absolute values vary with load on the shared machine.

| Metric | Direct to app | Through leshy | Effect |
| --- | --- | --- | --- |
| Sequential `GET /index.html` (2 KB), p50 | 0.069 ms | 0.179 ms | +0.110 ms |
| Sequential `GET /index.html` (2 KB), p95 | 0.087 ms | 0.273 ms | +0.186 ms |
| 16 connections, 2 KB page throughput | 22,548 rps | 18,021 rps | 79.9% of direct |
| 16 connections, 2 KB page latency | p95 1.509 ms, p99 2.031 ms | p95 1.795 ms, p99 2.431 ms | 92 µs leshy CPU per request |
| 16 connections, 2 KB page with optional switches on | 22,548 rps | 17,787 rps | about 79% of direct throughput; 94 µs CPU per request |
| 16 connections, 64 KB page throughput | 730.53 MB/s | 560.05 MB/s | 76.7% of direct |
| 16 connections, 64 KB page latency | p95 2.699 ms, p99 3.508 ms | p95 3.606 ms, p99 4.891 ms | 144 µs leshy CPU per page |

The optional-switches pass sets `LESHY_BREADCRUMBS=true`, `LESHY_INJECT_LINKS=true`, `LESHY_TARPIT_MS=250`, `LESHY_DISRUPTION=true` and `LESHY_SHADOW_WRITES=true` while sending ordinary browser requests. The real route is still forwarded without artificial delay; tarpit and decoy work apply only to trap or flagged paths.

Resources:

| Metric | Value |
| --- | --- |
| GNU release binary, stripped | 1,746,800 bytes (1.75 MB) |
| Static PIE musl release binary, stripped | 1,880,968 bytes (1.88 MB) |
| RSS at startup | 1,380 KB (1.4 MB) |
| RSS steady state after 16-connection load | about 6.4 MB |
| Peak RSS during benchmark | 8,424 KB (8.4 MB) |
| RSS growth on a second 1.5 second load | 0 KB |
| Worker threads | 5 (main plus 4 Tokio workers) |

The scratch image contains the statically linked musl binary alone and runs with a non-root numeric user `65534:65534`; it has no shell, package manager or CA bundle.

`scripts/bench.py` enforces regression budgets by default: startup RSS at most 8 MB, peak RSS at most 16 MB, repeat-load RSS growth at most 1 MB, added sequential p50 at most 1 ms, throughput at least 50% of direct for each load pass, and CPU at most 200 µs per small request. Use `./scripts/bench.sh --no-check` for exploratory runs without the budgets.

Reproduce the results with:

```sh
make bench
```

The older single-connection check remains available with `./scripts/measure.sh`.

## Earlier single-connection measurement

Before the concurrency benchmark was added, `scripts/measure.sh` measured 500 sequential requests with a 1,424 KB RSS at startup and after 530 requests, a GNU release binary of 1,649,904 bytes and a musl binary of 1,786,728 bytes. Added latency was reported as 0.229 ms median and 0.150 ms mean in one representative run, though the shared machine produced noticeable run-to-run variance and occasional negative added-latency samples. The newer benchmark above is the authoritative performance result.
