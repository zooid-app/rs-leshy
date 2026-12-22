# reverse-proxy Specification

## Purpose
Forward HTTP/1.1 and WebSocket traffic to one upstream with header hygiene, timeouts, connection limits and graceful shutdown.

## Requirements

### Requirement: Requests are forwarded unchanged
The system SHALL forward method, path, query, headers and body to the configured upstream and stream the response back, removing only hop-by-hop headers and headers named in `Connection`, and setting the forwarding headers.

#### Scenario: Ordinary request
- **WHEN** a client requests a path that is not a trap
- **THEN** it receives the upstream's status, headers and body

#### Scenario: Connection-nominated header
- **WHEN** a request carries `Connection: x-secret` and an `x-secret` header
- **THEN** the upstream receives neither

### Requirement: Upstream requests have a deadline
The system SHALL answer 504 when the upstream has not sent response headers within the request timeout.

#### Scenario: Slow upstream
- **WHEN** the upstream takes longer than `LESHY_REQUEST_TIMEOUT_MS`
- **THEN** the client receives 504

### Requirement: Clients cannot hold resources without limit
The system SHALL enforce the header timeout, the body idle timeout, the maximum header size and the maximum connection count.

#### Scenario: Oversized headers
- **WHEN** request headers exceed `LESHY_MAX_HEADER_BYTES`
- **THEN** the client receives 431 and the upstream receives nothing

#### Scenario: Stalled headers
- **WHEN** a client does not finish its headers within the header timeout
- **THEN** the connection is closed

### Requirement: WebSockets pass through
The system SHALL forward a `websocket` upgrade request to the upstream and copy bytes in both directions only after the upstream answers 101. It SHALL NOT forward any other upgrade.

#### Scenario: Upstream accepts
- **WHEN** the upstream answers 101 to a WebSocket handshake
- **THEN** the client receives 101 and messages flow both ways

#### Scenario: Upstream refuses
- **WHEN** the upstream answers a WebSocket handshake with any other status
- **THEN** the client receives that response and no tunnel is opened

#### Scenario: Another protocol
- **WHEN** a request asks to upgrade to `h2c`
- **THEN** the upstream receives the request without the upgrade headers

#### Scenario: Silent tunnel
- **WHEN** no bytes cross a tunnel for the idle timeout
- **THEN** both connections are closed

### Requirement: Real upstream traffic is preserved
For an unflagged request that is not a trap candidate, the system SHALL forward the method, path, query, headers, body, status, response headers and response body without deception mutations, body rewriting, cookies or artificial delay.

#### Scenario: Ordinary real request
- **WHEN** an unflagged client sends a request to an ordinary path and the upstream returns 200
- **THEN** the client receives the upstream status, headers and body unchanged except hop-by-hop removal and forwarding headers

#### Scenario: Trap-named path returns a real response
- **WHEN** a request to a trap-named path receives an upstream non-404 response
- **THEN** the client receives that upstream response unchanged

### Requirement: Trap-candidate bodies forward losslessly
When a trap-candidate request is forwarded upstream, the system SHALL preserve all request body bytes and framing, including bodies larger than the bounded inspection window and chunked transfer bodies.

#### Scenario: Large body on a trap path
- **WHEN** a client posts a 20000 byte body to a trap path and the upstream returns 200
- **THEN** the upstream receives all 20000 bytes in order with matching length framing

#### Scenario: Chunked body on a trap path
- **WHEN** a client posts a chunked body to a trap path and the upstream returns 200
- **THEN** the upstream receives the decoded bytes exactly once

### Requirement: Form-proof cookies never collide with upstream
The system SHALL NOT add a `session_proof` cookie when the upstream response already sets that cookie name. It SHALL add its form-proof cookie only on successful or redirect responses to configured `LESHY_FORM_ROUTES` paths.

#### Scenario: Upstream already sets session_proof
- **WHEN** a configured form route upstream response includes `Set-Cookie: session_proof=realapp`
- **THEN** the client receives only the upstream cookie and no duplicate leshy cookie

#### Scenario: Upstream form route fails
- **WHEN** a configured form route returns an upstream error response
- **THEN** leshy does not add a form-proof cookie

### Requirement: Upstream failures map cleanly
The system SHALL return 502 when the upstream is unreachable or sends an invalid response, and 504 when the upstream exceeds the configured request timeout, without replacing real-route failures with decoys.

#### Scenario: Unreachable upstream
- **WHEN** the configured upstream refuses connections and a client requests a real route
- **THEN** the client receives 502

#### Scenario: Timed out upstream
- **WHEN** the upstream does not send response headers within the timeout
- **THEN** the client receives 504

### Requirement: Ambiguous framing and non-WebSocket upgrades are not forwarded
The system SHALL reject an HTTP/1.1 request with no Host or duplicate Host headers, SHALL reject or safely normalize a request carrying both Content-Length and Transfer-Encoding or duplicate Content-Length, and SHALL strip non-WebSocket upgrade headers including `http2-settings` before forwarding.

#### Scenario: Missing Host
- **WHEN** an HTTP/1.1 request arrives without a Host header or URI authority
- **THEN** the client receives 400 and the upstream receives nothing

#### Scenario: Duplicate Host
- **WHEN** a request carries two Host headers
- **THEN** the client receives 400 and the upstream receives nothing

#### Scenario: Non-WebSocket upgrade
- **WHEN** a request carries `Upgrade: h2c`, `Connection: upgrade` and `http2-settings`
- **THEN** the upstream receives none of those headers and the request is forwarded normally

### Requirement: WebSocket handshakes use origin-form upstream targets
The system SHALL send WebSocket upgrade requests upstream with an origin-form request target while preserving the client Host header.

#### Scenario: WebSocket accepted
- **WHEN** a client sends a WebSocket upgrade for `/ws`
- **THEN** the upstream receives request target `/ws`, not an absolute URI
