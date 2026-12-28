# Gateway resilience

## Why

Real client-to-upstream traffic must survive broken or hostile setups without leshy adding cookies, altering framing, or running middleware that is not needed. The audit found a duplicate `session_proof` cookie when the upstream already sets that cookie, and several redundant or unconditional paths that can be simplified without weakening traps.

## What Changes

- Never inject leshy's form-proof cookie when the upstream already sets `session_proof`, and only set it on successful or redirect responses from configured form routes.
- Preserve request body bytes and exact size framing when a trap-candidate request is forwarded upstream, including bodies larger than the bounded inspection window and chunked requests.
- Remove redundant header-cleaning wrappers and unconditional form-proof state, and keep optional middleware inactive unless its configuration is present.
- Reject or safely normalize ambiguous request framing, strip non-WebSocket upgrade headers including `http2-settings`, send WebSocket targets in origin-form, and never flag private or loopback client addresses even behind trusted proxy hops.
- Add a 370-scenario deterministic suite covering broken configurations, upstream failures, malformed clients, route ownership, all deception modes, WebSockets, concurrency, telemetry and real-traffic preservation.

## Out of scope

Replacing auth routes with decoys, adding new outbound destinations, new dependencies (there are none), a dashboard or external service, and changing route-table ownership semantics.

## Impact

Affected specs: reverse-proxy, detection-response. Affected code: `src/proxy.rs`, tests, `scripts/scenarios.py`, `Makefile`, docs.
