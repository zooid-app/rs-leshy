# Measurements

These measurements predate the follow-up feature port and are kept as historical reference. Rerun `make bench` and `./scripts/measure.sh` on the current binary before relying on them for capacity planning.

Measured in this workspace on Linux x86_64 with Rust 1.100.0, release profile, against a synthetic loopback upstream that writes each HTTP/1.1 response in one send. These are indicative local numbers, not a promise for your network or upstream.

## Binary size and build

| Build | Size | Notes |
| --- | --- | --- |
| `cargo build --locked --release` (GNU target) | 1,535,816 bytes (1.47 MiB) | full release build took 44 s in this workspace; an incremental rebuild took about 30 s |
| `cargo build --locked --release --target x86_64-unknown-linux-musl` | 1,672,040 bytes (1.59 MiB) | static-pie executable; musl build took 40 s; served an HTTP 200 against the test upstream |

The root `Dockerfile` builds the musl target and copies only `/leshy` into a `scratch` image. To check the binary type:

```sh
file target/x86_64-unknown-linux-musl/release/leshy
# ELF 64-bit LSB pie executable, x86-64, static-pie linked
```

## Added latency

Method: 100 warm-up requests then 1,500 sequential keep-alive `GET /html` requests from Python's `http.client` over loopback, alternating only the target port (direct upstream on 40380 versus leshy on 40301). The upstream and leshy ran on the same machine; the client and upstream are Python processes. Values are microseconds for the full request/response cycle.

| Path | Median | p95 | Mean |
| --- | --- | --- | --- |
| Direct to synthetic upstream | 134.9 us | 200.2 us | 146.7 us |
| Through leshy | 749.4 us | 1,028.4 us | 790.9 us |
| Added median | 614.5 us | | |

The proxy opens a connection to the upstream per request and streams the response; overhead includes parsing, header sanitation, forwarding headers, security-header capture and response streaming. A real upstream with its own latency dominates this figure.

## Memory

Read from `/proc/<pid>/status` for the release binary:

| State | VmRSS | Threads |
| --- | --- | --- |
| Just started, before traffic | 1,388 kB (1.36 MiB) | 5 |
| After 500 forwarded requests and 200 trap hits from distinct client addresses | 2,684 kB (2.62 MiB) | 5 |

Memory is bounded by configuration: the flag table (`LESHY_FLAG_CAPACITY`), detection counters (same capacity), sequence and catch rings (`LESHY_DASHBOARD_CAPACITY`), and the 16 KiB trap body limit. The dashboard ring keeps at most `LESHY_DASHBOARD_CAPACITY` catches (default 1,000) and expires entries after `LESHY_DASHBOARD_RETENTION_DAYS` (default 7).

## Reproduce

The benchmark upstream and load script were scratch files, not committed. Equivalent commands on any machine:

```sh
cargo build --locked --release
cargo build --locked --release --target x86_64-unknown-linux-musl
ls -l target/release/leshy target/x86_64-unknown-linux-musl/release/leshy
LESHY_UPSTREAM=http://127.0.0.1:40380 LESHY_LISTEN=127.0.0.1:40301 \
  LESHY_SECRET_KEY=$(openssl rand -hex 32) ./target/release/leshy
```

Measure RSS with `awk '/VmRSS/{print $2}' /proc/$(pidof leshy)/status` and latency with a keep-alive HTTP client running against the upstream and then against leshy.
