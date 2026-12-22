# Measurements

Measured on the test Linux workspace with `target/release/leshy` and `scripts/measure.sh`, which starts a local HTTP/1.1 upstream, a leshy release binary and a persistent HTTP client. The client sends 30 warmup requests then 500 sequential `GET /index.html` requests, once directly to the upstream and once through leshy, on the same loopback interface with TCP_NODELAY enabled.

| Metric | Value |
| --- | --- |
| GNU release binary, stripped | 1,649,904 bytes (1.65 MB) |
| Static PIE musl release binary, stripped | 1,786,728 bytes (1.79 MB) |
| RSS at startup | 1,424 KB |
| RSS after 530 requests through leshy | 1,424 KB |
| Direct upstream latency, median | 0.682 ms |
| Through leshy latency, median | 0.911 ms |
| Added latency, median | 0.229 ms |
| Direct upstream latency, mean | 0.741 ms |
| Through leshy latency, mean | 0.891 ms |
| Added latency, mean | 0.150 ms |
| Through leshy latency, p95 | 1.039 ms |

The scratch image contains the statically linked musl binary alone and `docker image inspect leshy:test --format '{{.Size}}'` reported 1,786,728 bytes, matching the local musl build. It runs with a non-root numeric user `65534:65534` and has no shell, package manager or CA bundle.

Reproduce the measurements with:

```sh
cargo build --release --locked
./scripts/measure.sh
```

The test machine was shared with other workloads, so absolute latency varies by run; the added column is the comparison made in the same run. Memory is bounded rather than growing with traffic: the detection tables have fixed capacities (`LESHY_FLAG_CAPACITY`, header limits, bounded response bodies and connection count). A longer soak or concurrency benchmark is a useful next step on target hardware.
