# Spec Delta

## MODIFIED Requirements

### Requirement: Probes are recognised

The system SHALL count as suspicious: trap paths the upstream does not own, SQL injection and path traversal patterns, cloud metadata and cluster DNS targets, unusual methods such as `PROPFIND` and `TRACE`, and user agents of known scanners and AI crawlers.

#### Scenario: Scanner user agent
- **WHEN** a request identifies itself as a known scanner
- **THEN** an event records the signal

#### Scenario: Owned route
- **WHEN** a request matches a path in `LESHY_APP_PATHS` or the OpenAPI route table
- **THEN** no trap-path signal is recorded for that request
