## Why

A security proxy must not become the way in or let ordinary traffic take it down. A review found entry points that let clients spoof their identity, desynchronise request framing, escape the connection limit on WebSocket upgrades, hold trap body reads without a deadline, grow bounded tables through unbounded per-key values, reflect raw path data into JSON or HTML, and receive wrong form-proof cookies or flag private proxy addresses. These fixes tighten existing contracts without adding dependencies, endpoints or configuration.

## What Changes

- Reject missing or duplicate Host on HTTP/1.1, duplicate Content-Length, conflicting Content-Length and Transfer-Encoding, and CONNECT before forwarding.
- Strip `http2-settings`, client `X-Forwarded-Proto` and client `X-Forwarded-Host` before setting the forwarding headers; append the peer address to `X-Forwarded-For`.
- Parse `X-Forwarded-For` by position including invalid entries, fall back to the peer when there are fewer entries than trusted hops or the selected entry is invalid, and normalise IPv4-mapped IPv6 addresses.
- Never flag a private or loopback client address even when trusted proxy hops are configured.
- Bound the body read wait on trap paths by the idle timeout and answer 408 on timeout.
- Keep WebSocket tunnels and connection tasks counted against the connection limit, and reap finished connection tasks.
- Bound detection wave, breadth and sequence state, truncate catch fields before storing them, and release delayed slots on cancellation.
- Escape or validate reflected path data in JSON and HTML replies.
- Add the form-proof cookie only on successful or redirect responses and never when the upstream already sets `session_proof`.
- Trust `LESHY_JA4_HEADER` only when trusted proxy hops are configured.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `reverse-proxy`: request framing validation, header hygiene, body idle timeout, connection accounting and header limits on auxiliary listeners.
- `detection-response`: unspoofable client address and private peer handling.
- `attack-detection`: bounded per-key detection state and trusted fingerprint header.
- `response-actions`: bounded sequence state and safer form-proof cookie behaviour.
- `interactive-traps`: no reflection of unchecked path data.
- `dashboard`: client fields truncated before storage.
- `observability`: bounded state and safe escaped output unchanged.

## Out of scope

TLS termination, HTTP/2 and gRPC, new dependencies, new configuration variables, inspecting bodies sent to the application, rule languages, shared state between instances, admin API and authenticated dashboard.

## Impact

No new dependency. Changes in `src/proxy.rs`, `src/actions.rs`, `src/config.rs`, `src/dashboard.rs`, `src/decoys.rs`, `src/detection.rs`, `src/flags.rs`, `src/interactive.rs`, `src/maze.rs`, `src/slowdown.rs` and their tests.
