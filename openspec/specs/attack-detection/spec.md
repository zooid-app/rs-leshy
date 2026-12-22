# attack-detection Specification

## Purpose
Recognise probes, attack waves, deep maze walks, actor classes and shared-fingerprint swarms using bounded in-memory state.

## Requirements

### Requirement: Probes are recognised
The system SHALL count as suspicious: trap paths the upstream does not own, SQL injection and path traversal patterns, cloud metadata and cluster DNS targets, unusual methods such as `PROPFIND` and `TRACE`, and user agents of known scanners and AI crawlers.

#### Scenario: Scanner user agent
- **WHEN** a request identifies itself as a known scanner
- **THEN** an event records the signal

#### Scenario: Owned route
- **WHEN** a request matches a path in `LESHY_APP_PATHS` or the OpenAPI route table
- **THEN** no trap-path signal is recorded for that request

### Requirement: Attack waves flag a client
The system SHALL flag a client that makes `LESHY_WAVE_THRESHOLD` suspicious requests or upstream 404s within `LESHY_WAVE_WINDOW_SECS`, defaulting to 15 in 60 seconds.

#### Scenario: Burst
- **WHEN** a client makes the threshold number of probes within the window
- **THEN** it is flagged

#### Scenario: Slow errors
- **WHEN** a client hits occasional 404s spread over hours
- **THEN** it is not flagged

### Requirement: Depth in the maze flags a client
The system SHALL flag a client that follows four or more links deep into the maze.

#### Scenario: Deep walk
- **WHEN** a client reaches the fourth level
- **THEN** it is flagged

### Requirement: Events carry an actor class
The system SHALL label events `ai_agent`, `script`, `browser` or `unknown` from the user agent, the browser client hint and fetch metadata headers, request cadence and interaction with traps written for agents. The label SHALL NOT decide a response by itself.

#### Scenario: Browser claim without browser headers
- **WHEN** a user agent claims a browser but sends none of its headers
- **THEN** the request is labelled a script

### Requirement: Breadth across addresses is visible
The system SHALL, when `LESHY_JA4_HEADER` names a fingerprint header set by a trusted proxy, report one fingerprint probing from many addresses.

#### Scenario: Swarm
- **WHEN** many addresses with one fingerprint probe within the window
- **THEN** a breadth event is emitted

### Requirement: Detection state is bounded
The system SHALL keep detection counters in fixed size memory with eviction.

#### Scenario: Address flood
- **WHEN** more addresses appear than capacity
- **THEN** memory does not grow
