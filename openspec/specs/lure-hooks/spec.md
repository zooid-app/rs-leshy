# lure-hooks Specification

## Purpose
Wire every planted lure and public decoy address to a local hook endpoint under the reserved prefix, with a test that every named address leads to a trap.

## Requirements

### Requirement: Every lure leads back through the proxy
The system SHALL give each planted credential a reason to be used and an endpoint on the public address that accepts it. Addresses meant to be followed SHALL use `LESHY_PUBLIC_URL`, or else the request's `Host` after a strict character and length check. `.internal` names SHALL be used only for things the reader is not meant to reach. Planted lures SHALL include the honeypot sign-in URL.

#### Scenario: Env file to API
- **WHEN** a client reads a planted lure `.env.local`
- **THEN** it names an admin API on the public address and a key for it

#### Scenario: Env file to sign-in
- **WHEN** a client reads a planted lure `.env.local`
- **THEN** it includes the honeypot sign-in URL

#### Scenario: Hostile Host header
- **WHEN** the `Host` header has unexpected characters
- **THEN** it is not placed in any response

### Requirement: Hook endpoints are answered by leshy alone
The system SHALL reserve the `LESHY_PREFIX` path, default `/_internal`, for the maze and hook endpoints and SHALL never forward requests under it in `decoy` and `block` mode.

#### Scenario: Hook input stays put
- **WHEN** an agent posts to a hook endpoint
- **THEN** the upstream receives nothing

### Requirement: No lure is a dead end by accident
The system SHALL have a test that follows every address named in every decoy and finds a trap behind each one that uses the public address.

#### Scenario: Broken chain
- **WHEN** a decoy names a path no trap answers
- **THEN** the test fails
