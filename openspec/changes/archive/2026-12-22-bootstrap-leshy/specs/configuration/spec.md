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

### Requirement: Detection and trust settings
The system SHALL read `LESHY_WAVE_THRESHOLD`, `LESHY_WAVE_WINDOW_SECS`, `LESHY_ALLOW_CIDRS`, `LESHY_ALLOW_PATHS`, `LESHY_ALLOW_TOKEN`, `LESHY_BLOCK_CIDRS`, `LESHY_JA4_HEADER` from the environment.

#### Scenario: Detection and trust settings
- **WHEN** a wave threshold is set
- **THEN** that threshold is used

### Requirement: Deception settings
The system SHALL read `LESHY_TARPIT_MS`, `LESHY_DECOY_HOSTS`, `LESHY_PUBLIC_URL`, `LESHY_PREFIX` from the environment.

#### Scenario: Deception settings
- **WHEN** only the upstream is set
- **THEN** tarpit delays, decoys and hidden links are on, and bots still stay within the fixed share of delayed connections

### Requirement: Write and routing settings
The system SHALL read `LESHY_PROTECTED_WRITES`, `LESHY_FORM_ROUTES`, `LESHY_SEQUENCES`, `LESHY_SHADOW_UPSTREAM` from the environment.

#### Scenario: Write and routing settings
- **WHEN** only the upstream is set
- **THEN** writes by flagged clients are shadowed and there is no shadow upstream

### Requirement: Behaviour is not switchable
The system SHALL NOT read any setting that enables or disables traps, breadcrumbs, hidden links, confusion, isolation or shadowed writes. Those behaviours SHALL be always on, and their only controls SHALL be the mode and the kill switch `LESHY_MODE=report`.

#### Scenario: Removed switch
- **WHEN** `LESHY_DISABLED_TRAPS=all` is set
- **THEN** startup fails and names the variable as unknown

### Requirement: Dashboard settings
The system SHALL read `LESHY_DASHBOARD_LISTEN`, `LESHY_DASHBOARD_RETENTION_DAYS` and `LESHY_DASHBOARD_CAPACITY` from the environment, defaulting retention to 7 days and capacity to 1000.

#### Scenario: Dashboard on a port
- **WHEN** `LESHY_DASHBOARD_LISTEN=127.0.0.1:9090`
- **THEN** the dashboard is served there and nowhere on the public port

### Requirement: Report mode changes nothing
The system SHALL NOT alter, delay, block or answer in place of the upstream any request in `report` mode, whatever else is configured.

#### Scenario: Everything enabled
- **WHEN** all strategies are configured and the mode is `report`
- **THEN** responses equal the upstream's and events are still logged
