## ADDED Requirements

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
