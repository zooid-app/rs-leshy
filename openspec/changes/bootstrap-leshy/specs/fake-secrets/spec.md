## ADDED Requirements

### Requirement: Every fake secret is unique and traceable
The system SHALL mint secrets made of a random identifier and a keyed watermark, encoding no time, client address or other readable data, and SHALL log the identifier with the client it was given to.

#### Scenario: Two visitors
- **WHEN** two clients fetch the fake `.env`
- **THEN** they receive different secrets, and each identifier is logged with its client

#### Scenario: Comparing secrets
- **WHEN** one client compares secrets minted at different times or for different addresses
- **THEN** no part of them follows the time or the address

### Requirement: Replay is detected without storage
The system SHALL recognise its own secrets in request headers, including decoded Basic authorization, and in the path and query, using only the key.

#### Scenario: Replayed key
- **WHEN** a client sends a minted secret as a bearer token
- **THEN** a replay event is emitted with the secret's identifier and the current client, matching the identifier logged when it was handed out

#### Scenario: Forged lookalike
- **WHEN** a token has the right shape but a wrong watermark
- **THEN** no replay event is emitted

### Requirement: The key is configurable
The system SHALL use `LESHY_SECRET_KEY` when set, and otherwise generate a random key at startup and warn that replays will not be recognised after a restart.

#### Scenario: Restart with a key
- **WHEN** leshy restarts with the same key
- **THEN** secrets minted before the restart are still recognised
