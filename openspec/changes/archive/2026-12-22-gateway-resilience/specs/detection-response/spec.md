## MODIFIED Requirements

### Requirement: Outsiders cannot get real users blocked
The system SHALL NOT flag a client for a browser request marked as cross-site, and SHALL NOT flag a private or loopback client address even when trusted proxy hops are configured.

#### Scenario: Image tag on another site
- **WHEN** a request for `/.env` carries `Sec-Fetch-Site: cross-site`
- **THEN** the client is not flagged

#### Scenario: Private proxy peer
- **WHEN** a request arrives from a private or loopback address with trusted proxy hops configured and no public forwarded client address
- **THEN** the client is not flagged or blocked
