# detection-response Specification

## Purpose
Translate flags, secret replays and mode settings into report, decoy or block responses while keeping client identity unspoofable and flag memory bounded.

## Requirements

### Requirement: The mode decides the response
The system SHALL treat a trap hit or a secret replay according to `LESHY_MODE` and the active aggressiveness: `report` forwards every request unchanged, `decoy` serves decoys for paths made decoy-eligible by aggressiveness and decoy policy, and `block` also answers 403 to a flagged client until the flag expires.

#### Scenario: Report
- **WHEN** the mode is `report` and a client requests `/.env`
- **THEN** the upstream response is returned and the hit is logged

#### Scenario: Block
- **WHEN** the mode is `block` and a flagged client requests `/`
- **THEN** it receives 403 and the upstream receives nothing

### Requirement: Client address cannot be spoofed
The system SHALL identify a client by the peer address, or by the `X-Forwarded-For` entry added by the outermost of the `LESHY_TRUSTED_PROXY_HOPS` trusted proxies.

#### Scenario: Forged header without trusted proxies
- **WHEN** hops is 0 and a request carries `X-Forwarded-For`
- **THEN** the peer address is used

### Requirement: Outsiders cannot get real users blocked
The system SHALL NOT flag a client for a browser request marked as cross-site, and SHALL NOT flag a private or loopback client address even when trusted proxy hops are configured.

#### Scenario: Image tag on another site
- **WHEN** a request for `/.env` carries `Sec-Fetch-Site: cross-site`
- **THEN** the client is not flagged

#### Scenario: Private proxy peer
- **WHEN** a request arrives from a private or loopback address with trusted proxy hops configured and no public forwarded client address
- **THEN** the client is not flagged or blocked

### Requirement: Flag memory is bounded
The system SHALL keep at most `LESHY_FLAG_CAPACITY` flags, each expiring after `LESHY_FLAG_TTL_SECS`.

#### Scenario: Full table
- **WHEN** the table is full and another client is flagged
- **THEN** the oldest flag is dropped
