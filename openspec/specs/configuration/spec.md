# configuration Specification

## Purpose
Load, validate and expose every leshy setting from LESHY_* environment variables with safe defaults and one required variable.

## Requirements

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
The system SHALL read `LESHY_TARPIT_MS`, `LESHY_DECOY_HOSTS`, `LESHY_PUBLIC_URL` and `LESHY_PREFIX` from the environment, defaulting `LESHY_TARPIT_MS` to `2000`; `0` disables the delay. Hidden links, breadcrumbs, confusion notes, isolation and write shadowing SHALL be always on for their eligible clients and cannot be turned off.

#### Scenario: Deception settings
- **WHEN** only the upstream is set
- **THEN** the default 2000 ms tarpit applies to maze responses, while breadcrumbs, hidden links, disruption and isolation are on for eligible clients

### Requirement: Write and routing settings
The system SHALL read `LESHY_PROTECTED_WRITES`, `LESHY_FORM_ROUTES`, `LESHY_SEQUENCES` and `LESHY_SHADOW_UPSTREAM` from the environment.

#### Scenario: Write and routing settings
- **WHEN** only the upstream is set
- **THEN** protected writes, form routes and sequences are empty, no shadow upstream is configured, and flagged writes are still shadowed in decoy mode

### Requirement: Behavior switches are removed
The system SHALL reject `LESHY_DISABLED_TRAPS`, `LESHY_DECOY_WHEN`, `LESHY_BREADCRUMBS`, `LESHY_INJECT_LINKS`, `LESHY_DISRUPTION`, `LESHY_ISOLATE` and `LESHY_SHADOW_WRITES` as unknown settings and stop startup, naming the variable.

#### Scenario: Removed switch
- **WHEN** `LESHY_ISOLATE=true` is set
- **THEN** startup fails and names `LESHY_ISOLATE`

### Requirement: Report mode changes nothing
The system SHALL NOT alter, delay, block or answer in place of the upstream any request in `report` mode, whatever else is configured.

#### Scenario: Everything enabled
- **WHEN** all strategies are configured and the mode is `report`
- **THEN** responses equal the upstream's and events are still logged

### Requirement: Route ownership settings
The system SHALL read `LESHY_APP_PATHS`, `LESHY_OPENAPI_URL` and `LESHY_OPENAPI_REFRESH_SECS`. It SHALL reject invalid path patterns, a non-http OpenAPI URL, or a zero refresh interval at startup, naming the variable.

#### Scenario: Valid settings
- **WHEN** `LESHY_APP_PATHS=/api/users/{id}` and `LESHY_OPENAPI_URL=http://127.0.0.1:9001/openapi.json` are set
- **THEN** startup succeeds and the route table uses both sources

#### Scenario: Invalid OpenAPI URL
- **WHEN** `LESHY_OPENAPI_URL=https://docs.internal/openapi.json` is set
- **THEN** startup fails and names `LESHY_OPENAPI_URL`

### Requirement: Aggressiveness setting
The system SHALL read `LESHY_AGGRESSIVENESS` as `safe`, `balanced` or `aggressive`, defaulting to `safe`. It SHALL reject any other value at startup and name `LESHY_AGGRESSIVENESS`.

#### Scenario: Default aggressiveness
- **WHEN** `LESHY_AGGRESSIVENESS` is not set
- **THEN** startup uses `safe`

#### Scenario: Invalid aggressiveness
- **WHEN** `LESHY_AGGRESSIVENESS=loud` is set
- **THEN** startup fails and names `LESHY_AGGRESSIVENESS`

### Requirement: Dashboard settings
The system SHALL read `LESHY_DASHBOARD_LISTEN`, `LESHY_DASHBOARD_RETENTION_DAYS` and `LESHY_DASHBOARD_CAPACITY` from the environment, defaulting retention to 7 days and capacity to 1000.

#### Scenario: Dashboard on a port
- **WHEN** `LESHY_DASHBOARD_LISTEN=127.0.0.1:9090`
- **THEN** the dashboard is served there and nowhere on the public port

