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

### Requirement: Hook endpoints resolve to local traps after upstream 404
The system SHALL reserve the `LESHY_PREFIX` path, default `/_internal`, for the maze and hook endpoints. Candidate paths under it SHALL still be forwarded to the upstream first. When the upstream answers 404 and the route table does not own the path, the system SHALL answer from the local trap or hook in `decoy` and `block` mode; a non-404 or owned upstream response SHALL be proxied unchanged.

#### Scenario: Hook input stays local after upstream 404
- **WHEN** an agent posts to a hook endpoint under `LESHY_PREFIX` and the upstream answers 404
- **THEN** the upstream 404 is replaced by the local hook response and the upstream body is not returned

### Requirement: No lure is a dead end by accident
The system SHALL have a test that follows every address named in every decoy and finds a trap behind each one that uses the public address.

#### Scenario: Broken chain
- **WHEN** a decoy names a path no trap answers
- **THEN** the test fails
