## ADDED Requirements

### Requirement: Detection state is bounded
The system SHALL keep per-client wave lists and per-fingerprint breadth lists at or below the configured wave threshold and SHALL store only configured sequence paths in the sequence tracker.

#### Scenario: Repeated suspicious requests
- **WHEN** one client sends many times more suspicious requests than the wave threshold within the window
- **THEN** memory for that client does not grow beyond the threshold

### Requirement: Fingerprint headers come from trusted proxies
The system SHALL read LESHY_JA4_HEADER only when LESHY_TRUSTED_PROXY_HOPS is greater than zero.

#### Scenario: Direct client fingerprint
- **WHEN** hops is zero and a client sends the configured fingerprint header
- **THEN** breadth detection ignores it
