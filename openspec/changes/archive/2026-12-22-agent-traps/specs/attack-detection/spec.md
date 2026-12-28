## MODIFIED Requirements

### Requirement: Probes are recognised
The system SHALL count as suspicious: trap paths the upstream does not own, SQL injection and path traversal patterns, cloud metadata and cluster DNS targets, unusual methods such as `PROPFIND` and `TRACE`, and user agents of known scanners and AI crawlers. It SHALL label requests carrying AI client protocol headers as `ai_agent` without letting that label decide a response by itself, and SHALL record an `ai_protocol` signal when such a request hits a trap path.

#### Scenario: Scanner user agent
- **WHEN** a request identifies itself as a known scanner
- **THEN** an event records the signal

#### Scenario: Owned route
- **WHEN** a request matches a path in `LESHY_APP_PATHS` or the OpenAPI route table
- **THEN** no trap-path signal is recorded for that request

#### Scenario: AI protocol header
- **WHEN** a client sends `Accept: text/markdown` or `MCP-Protocol-Version` to a trap path
- **THEN** the event records `ai_protocol` and the actor is labelled `ai_agent`

#### Scenario: Browser request with protocol header
- **WHEN** a user agent claims a browser and sends browser client hints
- **THEN** the client remains labelled `browser`

### Requirement: Events carry an actor class
The system SHALL label events `ai_agent`, `script`, `browser` or `unknown` from the user agent, browser client hints and fetch metadata headers, AI protocol headers such as `Accept: text/markdown`, `MCP-Protocol-Version`, `X-LLMs-Txt`, provider SDK headers, request cadence and interaction with traps written for agents. The label SHALL NOT decide a response by itself.

#### Scenario: Browser claim without browser headers
- **WHEN** a user agent claims a browser but sends none of its headers
- **THEN** the request is labelled a script

#### Scenario: Coding agent hint
- **WHEN** a script user agent sends `Accept: text/markdown` without browser hints
- **THEN** the request is labelled `ai_agent`
