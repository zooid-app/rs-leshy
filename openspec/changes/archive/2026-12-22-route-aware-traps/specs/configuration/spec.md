# Spec Delta

## ADDED Requirements

### Requirement: Route ownership settings

The system SHALL read `LESHY_APP_PATHS`, `LESHY_OPENAPI_URL` and `LESHY_OPENAPI_REFRESH_SECS`. It SHALL reject invalid path patterns, a non-http OpenAPI URL, or a zero refresh interval at startup, naming the variable.

#### Scenario: Valid settings
- **WHEN** `LESHY_APP_PATHS=/api/users/{id}` and `LESHY_OPENAPI_URL=http://127.0.0.1:9001/openapi.json` are set
- **THEN** startup succeeds and the route table uses both sources

#### Scenario: Invalid OpenAPI URL
- **WHEN** `LESHY_OPENAPI_URL=https://docs.internal/openapi.json` is set
- **THEN** startup fails and names `LESHY_OPENAPI_URL`

### Requirement: Decoy policy setting

The system SHALL read `LESHY_DECOY_WHEN` as `not-found` (default) or `always`. `always` SHALL widen upstream 404 trap eligibility to paths not in the route table, but SHALL NOT answer locally before checking the upstream, SHALL NOT shadow a non-404 response, and SHALL NOT trap a route present in the route table.

#### Scenario: Always never shadows a real route
- **WHEN** `LESHY_DECOY_WHEN=always` and a catalog path returns upstream 200 or is in the route table
- **THEN** the client receives the upstream response

#### Scenario: Always widens 404 trapping
- **WHEN** `LESHY_DECOY_WHEN=always` and an unmatched path returns 404
- **THEN** the client receives a decoy
