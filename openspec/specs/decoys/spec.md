# decoys Specification

## Purpose
Serve harmless uncacheable decoy responses in place of missing routes and an endless generated maze, without shadowing real routes or announcing leshy.

## Requirements

### Requirement: Real routes are not shadowed by default
The system SHALL serve a decoy for a trap path only when the upstream answers 404, unless `LESHY_DECOY_WHEN=always` or the path is under the reserved `LESHY_PREFIX`.

#### Scenario: Upstream owns the path
- **WHEN** the upstream answers 200 for `/openapi.json`
- **THEN** the client receives the upstream response

#### Scenario: Nobody owns the path
- **WHEN** the upstream answers 404 for `/.env` in `decoy` mode
- **THEN** the client receives a fake `.env` with status 200

### Requirement: Decoys are harmless and uncacheable
The system SHALL build decoys without any real credential, publicly resolvable hostname or reflected request content, and send them with `Cache-Control: no-store`.

#### Scenario: Fake env file
- **WHEN** a `.env` decoy is served
- **THEN** every host in it is a generated name under `.internal` and the response is not cacheable

### Requirement: The maze never ends
The system SHALL generate maze pages that link to further maze pages, the same content for the same path and key, without storing them.

#### Scenario: Walking deeper
- **WHEN** a client follows a link on a maze page
- **THEN** it receives another page with further links

### Requirement: Traps can be turned off
The system SHALL ignore any trap listed in `LESHY_DISABLED_TRAPS`.

#### Scenario: Disabled maze
- **WHEN** `LESHY_DISABLED_TRAPS=maze`
- **THEN** `/_internal/x` is forwarded like any other path

### Requirement: Breadcrumb headers are opt in
The system SHALL add a `Link` header pointing into the maze to upstream responses only when `LESHY_BREADCRUMBS=true` and the mode is not `report`.

#### Scenario: Default
- **WHEN** breadcrumbs are not configured
- **THEN** upstream responses gain no header

### Requirement: Decoys differ between deployments
The system SHALL derive decoy host names, ordering and filler values from the key, and SHALL NOT use names reserved for documentation or testing.

#### Scenario: Different keys
- **WHEN** two deployments with different keys serve a `.env` decoy
- **THEN** their host names and layout values differ

#### Scenario: Shared key
- **WHEN** two instances share a key
- **THEN** they derive the same host names and layout

### Requirement: Leshy does not announce itself
The system SHALL NOT put its name, a version or a leshy specific header in any response.

#### Scenario: Any response
- **WHEN** a decoy, maze page or block response is served
- **THEN** nothing in it names leshy

### Requirement: Decoys tell one coherent story
The system SHALL use the same derived organisation, hosts, database, commit hashes and environment names across all decoys of a deployment, and SHALL lead from one decoy to the next.

#### Scenario: Following a lead
- **WHEN** a decoy names another internal path
- **THEN** that path is a trap that agrees with the first

### Requirement: Decoys match the application around them
The system SHALL send decoys with the security headers seen on upstream responses, and SHALL delay them by a small jitter within the response times of a real application.

#### Scenario: Header comparison
- **WHEN** a client compares a decoy with a real response
- **THEN** the server and security headers agree
