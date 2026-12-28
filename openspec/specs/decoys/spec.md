# decoys Specification

## Purpose
Serve harmless uncacheable decoy responses in place of missing routes and an endless generated maze when aggressiveness and decoy policy make them eligible, without shadowing real routes or announcing leshy.

## Requirements

### Requirement: Real routes are not shadowed by default
The system SHALL forward non-hook candidate trap paths to the upstream before serving any decoy, including catalog paths, non-hook paths under `LESHY_PREFIX` and paths covered by `LESHY_DECOY_WHEN=always`. It SHALL proxy any non-404 upstream response unchanged, SHALL proxy any 404 for a path in the route table unchanged, and SHALL serve a trap only for an eligible upstream 404. Unowned reserved-prefix hook and maze endpoints are answered locally in `decoy` and `block` mode without contacting the upstream.

#### Scenario: Upstream owns the path
- **WHEN** the upstream answers 200 for `/openapi.json`
- **THEN** the client receives the upstream response

#### Scenario: Nobody owns the path
- **WHEN** `LESHY_AGGRESSIVENESS=balanced`, the upstream answers 404 for `/.env`, and the path is not in the route table
- **THEN** the client receives a fake `.env` with status 200

#### Scenario: Reserved prefix owned by the app
- **WHEN** the route table owns `/_internal/admin` and the upstream answers 200
- **THEN** the client receives the upstream response instead of a local hook

#### Scenario: Unowned reserved hook stays local
- **WHEN** `/_internal/admin` is not in the route table and the upstream would answer 200
- **THEN** the client receives the local hook response and the upstream receives nothing

#### Scenario: Missing resource on a known route
- **WHEN** the path matches the route table and the upstream answers 404
- **THEN** the client receives the upstream 404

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

### Requirement: Unmatched paths with 404 meet a trap outside safe mode
When a route table is authoritative, `LESHY_AGGRESSIVENESS` is `balanced` or `aggressive`, and an upstream request for a path missing from the table answers 404, the system SHALL serve a decoy to the client regardless of client class. The decoy SHALL use the catalog family for that path when one exists and the fallback trap otherwise, unless the matching trap family is disabled.

#### Scenario: Unknown missing path
- **WHEN** `LESHY_AGGRESSIVENESS=balanced`, the route table is authoritative, `/old/config.bak` is not in it, and the upstream answers 404
- **THEN** the client receives a decoy

#### Scenario: Disabled trap family
- **WHEN** `LESHY_AGGRESSIVENESS=balanced`, the matching trap family is in `LESHY_DISABLED_TRAPS`, and the upstream answers 404
- **THEN** the path is forwarded like any other without a decoy

### Requirement: Safe mode preserves route-table miss 404s
In `safe` aggressiveness, when a route table is authoritative and a path missing from the table answers upstream 404, the system SHALL return that 404 unchanged without a decoy. `LESHY_DECOY_WHEN=always` SHALL make unmatched paths that are not curated safe probes fallback trap-eligible.

#### Scenario: Safe route-table miss
- **WHEN** `LESHY_AGGRESSIVENESS=safe`, the route table is authoritative, `/old/config.bak` is not in it, and the upstream answers 404
- **THEN** the client receives the upstream 404 unchanged without a decoy

#### Scenario: Safe widening
- **WHEN** `LESHY_AGGRESSIVENESS=safe`, `LESHY_DECOY_WHEN=always`, the route table is authoritative, `/old/config.bak` is not in it, and the upstream answers 404
- **THEN** the client receives a fallback decoy

### Requirement: Upstream failure fallback preserves trap candidates
When the upstream is unreachable or times out, the system SHALL serve a decoy for a path that is decoy-eligible under the active aggressiveness and `LESHY_DECOY_WHEN`, using the same rules as an upstream 404. It SHALL return the upstream gateway error for a route present in the route table and for paths that are not decoy-eligible, including curated safe probes in `safe` aggressiveness.

#### Scenario: Upstream down on a trap candidate
- **WHEN** `LESHY_AGGRESSIVENESS=balanced`, the upstream is unreachable, and a client requests `/.env` without an authoritative route match
- **THEN** the client receives a decoy instead of 502

#### Scenario: Upstream down on a safe probe
- **WHEN** `LESHY_AGGRESSIVENESS=safe` and the upstream is unreachable for `/.env`
- **THEN** the client receives 502 or 504 and no fake file

#### Scenario: Upstream down on a known route
- **WHEN** the upstream is unreachable and the path matches the route table
- **THEN** the client receives 502 or 504

### Requirement: Safe default preserves common-probe 404s
In `safe` aggressiveness, the system SHALL NOT replace common credential probe paths, curated AI discovery or agent-config paths or curated MCP paths with fake files. It SHALL proxy non-404 upstream responses unchanged and preserve upstream 404 status and body while adding a honeypot sign-in `Link` header. Other non-prefix paths SHALL pass through unless an explicit operator action or `LESHY_DECOY_WHEN=always` applies.

#### Scenario: Common probe upstream 404
- **WHEN** safe mode receives an upstream 404 for `/.env`
- **THEN** the body is the upstream 404 body and the response links to the honeypot sign-in

#### Scenario: Agent discovery upstream 404
- **WHEN** safe mode receives an upstream 404 for `/llms.txt` or `/CLAUDE.md`
- **THEN** the body is the upstream 404 body and the response links to the honeypot sign-in

#### Scenario: Non-catalog path
- **WHEN** safe mode receives an upstream 404 for `/missing-page`
- **THEN** the client receives the upstream 404 unchanged

#### Scenario: Explicit aggressive widening
- **WHEN** safe mode sets `LESHY_DECOY_WHEN=always` and an unmatched path returns 404
- **THEN** the client receives a fallback decoy

### Requirement: Generated identifiers vary by key and context
The system SHALL derive backup archive names, cloud account and user identifiers, MCP resource URIs, maze archive references, fake-error trace IDs and canary response IDs from the secret key and the relevant path or client instead of fixed constants. Two deployments with different keys SHALL NOT share these values, and the same key and context SHALL reproduce the same value.

#### Scenario: Different deployments
- **WHEN** two instances with different keys serve a backup or cloud decoy
- **THEN** the archive names and cloud identifiers differ

#### Scenario: Same deployment and context
- **WHEN** the same instance serves the same decoy path again
- **THEN** the generated identifiers are the same

#### Scenario: Derived archive remains a trap
- **WHEN** a client follows a keyed archive name referenced by a backup decoy
- **THEN** the path is still recognised as a locked archive trap

### Requirement: Story vocabularies are wider and key coherent
The system SHALL select organisation, environment, region and user names from wider keyed vocabularies while keeping one coherent story for a key and key separation across deployments.

#### Scenario: Vocabulary separation
- **WHEN** two instances with different keys serve decoys
- **THEN** their organisation, environment, region and user names differ, while the same key reproduces the same values
