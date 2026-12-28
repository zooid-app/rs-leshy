## MODIFIED Requirements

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
