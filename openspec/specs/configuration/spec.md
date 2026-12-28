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
The system SHALL read `LESHY_TARPIT_MS`, `LESHY_INJECT_LINKS`, `LESHY_DECOY_HOSTS`, `LESHY_DISRUPTION`, `LESHY_ISOLATE`, `LESHY_PUBLIC_URL`, `LESHY_PREFIX` from the environment.

#### Scenario: Deception settings
- **WHEN** only the upstream is set
- **THEN** there is no tarpit or link injection, and disruption reaches only flagged agents

### Requirement: Write and routing settings
The system SHALL read `LESHY_SHADOW_WRITES`, `LESHY_PROTECTED_WRITES`, `LESHY_FORM_ROUTES`, `LESHY_SEQUENCES`, `LESHY_SHADOW_UPSTREAM` from the environment.

#### Scenario: Write and routing settings
- **WHEN** only the upstream is set
- **THEN** there is no write shadowing or shadow upstream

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

### Requirement: Decoy policy setting
The system SHALL read `LESHY_DECOY_WHEN` as `not-found` (default) or `always`. `always` SHALL widen upstream 404 trap eligibility to paths not in the route table and not curated safe probes, but SHALL NOT answer locally before checking the upstream, SHALL NOT shadow a non-404 response, and SHALL NOT trap a route present in the route table.

#### Scenario: Always never shadows a real route
- **WHEN** `LESHY_DECOY_WHEN=always` and a catalog path returns upstream 200 or is in the route table
- **THEN** the client receives the upstream response

#### Scenario: Always widens 404 trapping
- **WHEN** `LESHY_AGGRESSIVENESS=balanced`, `LESHY_DECOY_WHEN=always`, and an unmatched path returns 404
- **THEN** the client receives a decoy

#### Scenario: Safe probes stay 404 under always
- **WHEN** `LESHY_AGGRESSIVENESS=safe`, `LESHY_DECOY_WHEN=always`, and `/.env` returns upstream 404
- **THEN** the client receives the linked 404, not a fake file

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

