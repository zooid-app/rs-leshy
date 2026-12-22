## ADDED Requirements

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
