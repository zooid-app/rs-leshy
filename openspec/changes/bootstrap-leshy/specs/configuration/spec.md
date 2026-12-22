## ADDED Requirements

### Requirement: One variable is enough
The system SHALL start with only `LESHY_UPSTREAM` set, listening on `0.0.0.0:8080` in `decoy` mode.

#### Scenario: Minimal start
- **WHEN** `LESHY_UPSTREAM=http://app:3000` is the only setting
- **THEN** requests to port 8080 reach `app:3000`

### Requirement: Invalid configuration stops startup
The system SHALL exit non-zero, naming the variable, on a missing upstream, an invalid value or an unknown `LESHY_` variable.

#### Scenario: Typo
- **WHEN** `LESHY_MOED=block` is set
- **THEN** startup fails and names `LESHY_MOED`

### Requirement: Timeouts are configurable
The system SHALL read the request, header and idle timeouts from the environment.

#### Scenario: Shorter request timeout
- **WHEN** `LESHY_REQUEST_TIMEOUT_MS=1500`
- **THEN** an upstream silent for 2 seconds yields 504
