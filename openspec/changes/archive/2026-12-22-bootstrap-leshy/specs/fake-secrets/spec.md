## ADDED Requirements

### Requirement: Every fake secret is unique and traceable
The system SHALL mint secrets made of an identifier, derived from the key, client, trap and position so it looks random, and a keyed watermark, encoding no time, client address or other readable data, and SHALL log the identifier with the client it was given to.

#### Scenario: Two visitors
- **WHEN** two clients fetch the fake `.env`
- **THEN** they receive different secrets, and each identifier is logged with its client

#### Scenario: Fetching twice
- **WHEN** one client fetches the same decoy twice
- **THEN** it receives the same secrets, and nothing was stored to do so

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

### Requirement: Token canary catches forgery
The system SHALL mint JWTs for the fake API signed with HS256 using a deliberately weak key of low entropy derived from the deployment key, SHALL answer a minted token unchanged with a dull read-only answer and a replay event, and SHALL emit a `secret_forged` event at high confidence when a JWT's signature verifies under that key but the token was not minted by leshy. A forged token SHALL receive the same answer as a minted one. Verification SHALL be bounded by the header size limit and SHALL use only a strict base64url alphabet without building a JSON tree.

#### Scenario: Replayed token
- **WHEN** a client replays a leaked minted JWT unchanged
- **THEN** it receives a read-only answer and a replay event

#### Scenario: Forged token
- **WHEN** a client cracks the weak key and signs a token with a wider scope
- **THEN** a forged event is emitted at high confidence and the API answers as if the token were valid

#### Scenario: Lookalike
- **WHEN** a token is not signed with the weak key
- **THEN** no forged event is emitted

### Requirement: The key is configurable
The system SHALL use `LESHY_SECRET_KEY` when set, and otherwise generate a random key at startup and warn that replays will not be recognised after a restart.

#### Scenario: Restart with a key
- **WHEN** leshy restarts with the same key
- **THEN** secrets minted before the restart are still recognised

### Requirement: Secrets carry no recognisable leshy pattern
The system SHALL shape each secret like an ordinary credential of the kind the decoy shows, with no prefix, suffix, checksum or marker specific to leshy, and SHALL find its own secrets by testing every candidate of a minted length against the watermark.

#### Scenario: No marker
- **WHEN** secrets from different decoys and deployments are compared
- **THEN** nothing identifies leshy as their source

#### Scenario: Unmarked candidate
- **WHEN** a header contains a minted secret inside other text
- **THEN** it is recognised

### Requirement: Common credential kinds are covered
The system SHALL mint API keys, cloud access key pairs for AWS, Azure and GCP including Azure client secrets and SAS tokens, signed JWTs, database connection strings, passwords, registry tokens, git remote credentials and canary URLs that point back through the proxy.

#### Scenario: Canary URL
- **WHEN** a client requests a URL that appeared only inside a decoy
- **THEN** a replay event is emitted

#### Scenario: Password in a connection string
- **WHEN** a client presents a minted password as Basic authorization
- **THEN** a replay event is emitted

#### Scenario: Cloud credential use
- **WHEN** a client presents a minted Azure or GCP credential to a trap
- **THEN** a replay event is emitted

### Requirement: Lures can be planted outside the proxy
The system SHALL provide a `leshy lures` command that prints `.env.local`, `.mcp.json` and workspace manifest files containing watermarked secrets, without starting a server or writing files.

#### Scenario: Planted repository
- **WHEN** a secret from a generated lure is later sent to the proxy with the same key
- **THEN** a replay event is emitted

### Requirement: Secrets are found in trap request bodies
The system SHALL also scan the bounded body of a request to a trap for minted secrets.

#### Scenario: Secret posted to a trap
- **WHEN** a fake login receives a minted password in its body
- **THEN** a replay event is emitted
