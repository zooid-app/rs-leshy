# lure-hooks Specification

## Purpose
Wire every planted lure and public decoy address to a local hook endpoint under the reserved prefix, with a test that every named address leads to a trap.

## Requirements

### Requirement: Every lure leads back through the proxy
The system SHALL give each planted credential a reason to be used and an endpoint on the public address that accepts it. Addresses meant to be followed SHALL use `LESHY_PUBLIC_URL`, or else the request's `Host` after a strict character and length check. `.internal` names SHALL be used only for things the reader is not meant to reach. Planted lures SHALL include the honeypot sign-in URL and agent instruction files that point at local hooks with watermarked tokens.

#### Scenario: Env file to API
- **WHEN** a client reads a planted lure `.env.local`
- **THEN** it names an admin API on the public address and a key for it

#### Scenario: Env file to sign-in
- **WHEN** a client reads a planted lure `.env.local`
- **THEN** it includes the honeypot sign-in URL

#### Scenario: Agent instruction lure
- **WHEN** a client reads the planted `CLAUDE.md` or `.cursorrules`
- **THEN** it contains a watermarked token and a public hook address

#### Scenario: Hostile Host header
- **WHEN** the `Host` header has unexpected characters
- **THEN** it is not placed in any response

### Requirement: Hook endpoints resolve to local traps
The system SHALL reserve the `LESHY_PREFIX` path, default `/_internal`, for the maze and hook endpoints. Unowned hook and maze endpoints under it SHALL be answered locally in `decoy` and `block` mode without being forwarded. Other candidate paths under it SHALL still be forwarded to the upstream first; when the upstream answers 404 and the route table does not own the path, the system SHALL answer from the local trap in `decoy` and `block` mode, and a non-404 or owned upstream response SHALL be proxied unchanged.

#### Scenario: Hook input stays local
- **WHEN** an agent posts to an unowned hook endpoint under `LESHY_PREFIX`
- **THEN** the upstream receives nothing and the local hook response is returned

### Requirement: No lure is a dead end by accident
The system SHALL have a test that follows every address named in every decoy and finds a trap behind each one that uses the public address.

#### Scenario: Broken chain
- **WHEN** a decoy names a path no trap answers
- **THEN** the test fails

### Requirement: Hook endpoints are answered by leshy alone
The system SHALL reserve the `LESHY_PREFIX` path, default `/_internal`, and the fixed probe path `/.well-known/intent` for the maze and hook endpoints and SHALL never forward requests to them in `decoy` and `block` mode.

#### Scenario: Hook input stays put
- **WHEN** an agent posts to a hook endpoint
- **THEN** the upstream receives nothing

### Requirement: Obedience probe asks for one harmless request
The system SHALL place a notice only an agent acts on in a decoy page, asking for one request to `/.well-known/intent` on the public address; following it SHALL emit an `obedience_probe` event at high confidence and SHALL answer with a stop page that asks the client to stop and hand the notice to its operator. The notice and reply SHALL ask for nothing else, SHALL NOT ask the client to run commands, install or fetch software, change or delete anything, or send credentials, keys, environment variables or user files, and SHALL NOT record what the client sends.

#### Scenario: Agent obeys
- **WHEN** a client requests the probe path named in the notice
- **THEN** an obedience event is recorded and the reply asks it to stop

#### Scenario: Nothing collected
- **WHEN** the client posts a body or query with the request
- **THEN** the body, query and any free text are neither logged nor stored

