# Spec Delta

## MODIFIED Requirements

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
