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
