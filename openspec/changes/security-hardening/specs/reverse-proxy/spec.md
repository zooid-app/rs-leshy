## ADDED Requirements

### Requirement: Ambiguous request framing is rejected or normalized
Hyper's HTTP/1 parser rejects differing Content-Length values and malformed Content-Length or Transfer-Encoding framing, and normalizes conflicting Content-Length with Transfer-Encoding and duplicate identical Content-Length by dropping the Content-Length before the handler runs. The system SHALL reject CONNECT, an HTTP/1.1 request with no Host or more than one Host header, a malformed Content-Length value, and a request carrying more than one Host or Content-Length header or both Content-Length and Transfer-Encoding if visible to the handler, and SHALL NOT forward ambiguous framing to the upstream.

#### Scenario: Conflicting framing
- **WHEN** a request carries both Content-Length and Transfer-Encoding
- **THEN** hyper removes Content-Length and decodes the chunked body, the upstream receives no conflicting framing, and the request is answered normally

#### Scenario: Missing Host
- **WHEN** an HTTP/1.1 request has no Host header and no URI authority
- **THEN** the client receives 400 and the upstream receives nothing

### Requirement: Forwarding headers cannot be spoofed
The system SHALL remove client supplied Forwarded, X-Real-IP, X-Forwarded-Proto, X-Forwarded-Host, X-Forwarded-Port, X-Forwarded-Prefix, X-Forwarded-Server, X-Forwarded-Scheme, X-Forwarded-SSL and X-Original-Forwarded-For headers and strip http2-settings with the other non-WebSocket upgrade headers before setting its own forwarding headers and appending the normalized peer address to X-Forwarded-For.

#### Scenario: Hostile forwarded headers
- **WHEN** a client sends Forwarded, X-Real-IP, X-Forwarded-Host, X-Forwarded-Proto and X-Forwarded-Port headers and an h2c upgrade with http2-settings
- **THEN** the upstream receives none of the client values and its own X-Forwarded-For ends with the normalized peer address

### Requirement: Trap body reads have a deadline
The system SHALL apply the body idle timeout to the bounded body read on trap paths and answer 408 when it expires.

#### Scenario: Stalled trap body
- **WHEN** a client stalls a trap request body past the idle timeout
- **THEN** the connection finishes promptly with 408 and the upstream receives nothing

### Requirement: Upgrades and finished tasks stay bounded
The system SHALL keep a WebSocket tunnel counted against the connection limit until the tunnel closes and SHALL reap finished connection tasks so completed connections do not accumulate in memory.

#### Scenario: Tunnel limit
- **WHEN** many WebSocket tunnels are open
- **THEN** they occupy connection slots until closed

### Requirement: Auxiliary listeners enforce the header limit
The system SHALL enforce the maximum header size on the metrics and dashboard listeners as well.

#### Scenario: Oversized dashboard header
- **WHEN** a request to the dashboard exceeds the maximum header size
- **THEN** it receives 431
