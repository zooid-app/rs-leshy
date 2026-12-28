# Design

## Real traffic first

Normal requests and responses stay upstream-first and streaming. Default-safe requests get no body rewrite, form-proof cookie, delay, or synthetic response. Header hygiene removes only hop-by-hop headers and `Connection`-nominated headers while adding forwarding headers.

## Trap-candidate body framing

A bounded body scan exists only to recognise replayed fake secrets on trap paths. When the body exceeds the inspection window, forwarding must preserve all bytes in order and provide an exact `SizeHint` if the original body had an exact length. Chunked requests remain chunked or length-framed consistently, and no bytes are dropped or duplicated.

## Form-proof cookie safety

The proxy-generated `session_proof` cookie is opt-in through `LESHY_FORM_ROUTES`. It must not collide with an upstream cookie of the same name and is injected only on successful or redirect responses. Missing proofs still flag protected writes.

## Simplification

Remove duplicate header-cleaning wrapper functions and compute form-proof path matching only when `LESHY_PROTECTED_WRITES` is configured. Keep decoy catalog, safe probes, route ownership, agent traps and opt-in isolation/shadow behavior.

## Request framing and upgrade safety

Reject HTTP/1.1 requests without Host or with duplicate Host and duplicate Content-Length before forwarding. Conflicting Content-Length and Transfer-Encoding must be rejected or normalized so upstream never receives ambiguous framing. Strip `http2-settings` with other non-WebSocket upgrade headers. WebSocket handshakes go upstream with an origin-form target while preserving the client Host. Never flag private or loopback client addresses, even when trusted proxy hops are configured: a proxy that omits a forwarded address must not cause all users behind it to be flagged.

## Scenario suite

`scripts/scenarios.py` starts controlled local upstreams and leshy instances, then runs at least 250 individually named deterministic scenarios. It intentionally tests invalid environment settings, malformed raw requests, unreachable and misbehaving upstreams, all trap/aggressiveness/mode combinations, body and header integrity, and optional strategies. The suite fails if any scenario fails or if fewer than 250 scenarios ran.

## Verification

All behavior changes are covered by Rust tests and the scenario suite alongside `make gates`, `./scripts/verify.sh`, `make bench` budgets and independent review.

## Attack surface and false positives

The change adds no dependency, outbound destination or public endpoint. Request validation and bounded body inspection run before forwarding, hop-by-hop and h2c upgrade headers are stripped, and WebSocket handshakes stay on the existing tunnel path. A false positive can no longer flag a private or loopback client address, so a proxy that omits a forwarded address cannot cause all users behind it to be blocked, isolated or shadowed; successful and redirect form-route responses never gain a duplicate `session_proof` cookie, and report mode stays byte-for-byte.
