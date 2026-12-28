# route-ownership Specification

## Purpose
Identify which HTTP paths the upstream application owns from configured patterns and a private OpenAPI document so real routes keep their upstream responses while unknown paths can become traps.

## Requirements

### Requirement: Configured route patterns

The system SHALL read `LESHY_APP_PATHS` as a comma-separated list of upstream-owned path patterns. A pattern starts with `/`, supports exact literal segments, `{name}` matching one non-empty segment, and a trailing `/*` matching any remaining path under that prefix.

#### Scenario: Exact and template paths
- **WHEN** `LESHY_APP_PATHS=/api/users/{id},/static/*`
- **THEN** `/api/users/123` and `/static/app.js` match the route table while `/api/users` and `/other` do not

#### Scenario: Invalid pattern
- **WHEN** `LESHY_APP_PATHS` contains a pattern without a leading slash
- **THEN** startup fails and names `LESHY_APP_PATHS`

### Requirement: OpenAPI route discovery

When `LESHY_OPENAPI_URL` is set, the system SHALL fetch the document directly from that URL on its configured host and port, never through the public listener, and SHALL treat the top-level `paths` keys as route patterns. It SHALL NOT expose the fetched document or its contents to clients.

#### Scenario: Separate OpenAPI host
- **WHEN** `LESHY_OPENAPI_URL=http://127.0.0.1:9001/openapi.json` while the app listens on another port
- **THEN** leshy fetches the document from port 9001 and public requests still go only to `LESHY_UPSTREAM`

#### Scenario: OpenAPI path template
- **WHEN** the document lists `/api/users/{id}` and a request asks for `/api/users/123`
- **THEN** the path is treated as upstream-owned

#### Scenario: OpenAPI document is not public
- **WHEN** a client requests the OpenAPI URL path on the public listener and the upstream app does not own that path
- **THEN** leshy does not return the internal OpenAPI document

### Requirement: Route table refresh is bounded and fail open

The system SHALL refresh the OpenAPI route table every `LESHY_OPENAPI_REFRESH_SECS`, with a request timeout, a maximum response size of 2 MiB, and a maximum of 4096 route patterns. A failed fetch or invalid document SHALL keep the last good table, and startup SHALL continue with configured patterns or no route table.

#### Scenario: Failed refresh keeps routes
- **WHEN** a later OpenAPI fetch times out or returns invalid JSON
- **THEN** route matching continues using the last valid table

#### Scenario: Oversized document
- **WHEN** the OpenAPI response exceeds 2 MiB or lists more than 4096 patterns
- **THEN** the response is rejected without changing the table

#### Scenario: Route change picked up on refresh
- **WHEN** the upstream adds `/api/reports` to the OpenAPI document on the next refresh
- **THEN** subsequent requests match the new route

### Requirement: Owned routes are authoritative

When `LESHY_APP_PATHS` is non-empty or the OpenAPI document has loaded at least one path, the route table is authoritative. The system SHALL forward any path matching the table to the upstream and proxy its response for every method and status, including 404, without treating the path as a trap; only the ordinary breadcrumb header may be added.

#### Scenario: Missing resource on a real route
- **WHEN** `/api/users/{id}` is in the route table and the upstream answers 404 for `/api/users/999`
- **THEN** the client receives that 404 unchanged and no decoy is served

#### Scenario: Catalog path owned by the app
- **WHEN** `/openapi.json` is in `LESHY_APP_PATHS` and the upstream answers 404
- **THEN** the 404 is proxied unchanged

### Requirement: No per-path response cache

The system SHALL determine ownership from the current route table and check the upstream for unmatched paths on every request. It SHALL NOT remember whether a specific path returned 200 or 404.

#### Scenario: Dynamic resource toggles
- **WHEN** an unmatched path returns 404, then 200, then 404 on successive upstream requests
- **THEN** leshy handles each request using that request's upstream response

### Requirement: Unmatched paths are not assumed missing

When the route table is authoritative and a path matches no pattern, the system SHALL forward the request to the upstream first. It SHALL proxy any non-404 response unchanged and SHALL only consider the path trap-eligible when the upstream answers 404 and `balanced` or `aggressive` aggressiveness makes it decoy-eligible.

#### Scenario: New route missing from OpenAPI
- **WHEN** the route table is loaded and the upstream answers 200 for a path not in the table
- **THEN** the client receives the upstream 200 response
