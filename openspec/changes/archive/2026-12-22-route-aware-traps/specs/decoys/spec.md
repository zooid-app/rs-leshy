# Spec Delta

## MODIFIED Requirements

### Requirement: Real routes are not shadowed by default

The system SHALL forward a candidate trap path to the upstream before serving any decoy, including catalog paths, paths under `LESHY_PREFIX` and paths covered by `LESHY_DECOY_WHEN=always`. It SHALL proxy any non-404 upstream response unchanged, SHALL proxy any 404 for a path in the route table unchanged, and SHALL serve a trap only for an eligible upstream 404.

#### Scenario: Upstream owns the path
- **WHEN** the upstream answers 200 for `/openapi.json`
- **THEN** the client receives the upstream response

#### Scenario: Nobody owns the path
- **WHEN** the upstream answers 404 for `/.env` and the path is not in the route table
- **THEN** the client receives a fake `.env` with status 200

#### Scenario: Reserved prefix owned by the app
- **WHEN** the upstream answers 200 for `/_internal/admin`
- **THEN** the client receives the upstream response instead of a maze page

#### Scenario: Missing resource on a known route
- **WHEN** the path matches the route table and the upstream answers 404
- **THEN** the client receives the upstream 404

## ADDED Requirements

### Requirement: Unmatched paths with 404 meet a trap

When a route table is authoritative and an upstream request for a path missing from the table answers 404, the system SHALL serve a decoy to the client regardless of client class. The decoy SHALL use the catalog family for that path when one exists and the fallback trap otherwise, unless the matching trap family is disabled.

#### Scenario: Unknown missing path
- **WHEN** the route table is authoritative, `/old/config.bak` is not in it, and the upstream answers 404
- **THEN** the client receives a decoy

#### Scenario: Disabled trap family
- **WHEN** the matching trap family is in `LESHY_DISABLED_TRAPS` and the upstream answers 404
- **THEN** the path is forwarded like any other without a decoy

### Requirement: Upstream failure fallback preserves trap candidates

When the upstream is unreachable or times out, the system SHALL serve a decoy for a path that is trap-eligible by catalog, reserved prefix, route table mismatch or `LESHY_DECOY_WHEN=always`. It SHALL return the upstream gateway error for a route present in the route table.

#### Scenario: Upstream down on a trap candidate
- **WHEN** the upstream is unreachable and a client requests `/.env` without an authoritative route match
- **THEN** the client receives a decoy instead of 502

#### Scenario: Upstream down on a known route
- **WHEN** the upstream is unreachable and the path matches the route table
- **THEN** the client receives 502 or 504
