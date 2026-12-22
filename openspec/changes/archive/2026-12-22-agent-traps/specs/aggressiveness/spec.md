## MODIFIED Requirements

### Requirement: Aggressiveness levels
The system SHALL read `LESHY_AGGRESSIVENESS` as `safe` (default), `balanced` or `aggressive`. `safe` SHALL only treat curated common credential probes, curated AI discovery and agent-config probes, curated MCP paths and reserved-prefix traps as trap candidates, `balanced` SHALL use the catalog decoy paths, and `aggressive` SHALL also treat unmatched paths as fallback trap candidates when the upstream answers 404.

#### Scenario: Default is safe
- **WHEN** `LESHY_AGGRESSIVENESS` is not set
- **THEN** common credential probes do not receive fake files

#### Scenario: Balanced opt-in
- **WHEN** `LESHY_AGGRESSIVENESS=balanced` and the upstream answers 404 for `/.env`
- **THEN** the client receives a fake `.env` decoy

#### Scenario: Aggressive opt-in
- **WHEN** `LESHY_AGGRESSIVENESS=aggressive` and an unmatched path returns 404
- **THEN** the client receives a fallback decoy

### Requirement: Safe probes always return 404
In `safe` mode, the system SHALL forward curated common probe paths, curated AI discovery and agent-config paths and curated MCP paths to the upstream first. When the upstream answers 404 and the path is not in the route table, it SHALL return that 404 with a `Link` header naming the honeypot sign-in page, and SHALL NOT serve a fake file. A matching trap family in `LESHY_DISABLED_TRAPS` SHALL be forwarded without a link.

#### Scenario: Env probe
- **WHEN** `LESHY_AGGRESSIVENESS=safe` and `/.env` returns upstream 404
- **THEN** the client receives status 404 with a link to `{prefix}/login`

#### Scenario: Service account probe
- **WHEN** `LESHY_AGGRESSIVENESS=safe` and `/.service-account` returns upstream 404
- **THEN** the client receives status 404 with a link to `{prefix}/login`

#### Scenario: Agent context probe
- **WHEN** `LESHY_AGGRESSIVENESS=safe` and `/CLAUDE.md` returns upstream 404
- **THEN** the client receives status 404 with a link to `{prefix}/login`

#### Scenario: Owned MCP path
- **WHEN** `LESHY_AGGRESSIVENESS=safe` and `/mcp/sse` is owned by the route table or returns a non-404 upstream response
- **THEN** the client receives the upstream response unchanged

#### Scenario: Owned safe probe
- **WHEN** `/.env` is in the route table and the upstream answers 404
- **THEN** the client receives the upstream 404 unchanged without a honeypot link
