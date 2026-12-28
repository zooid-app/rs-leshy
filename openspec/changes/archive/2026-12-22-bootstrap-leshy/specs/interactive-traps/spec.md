## ADDED Requirements

### Requirement: Bounded parsing only
The system SHALL read at most 16 KiB of a request body, only on trap paths, and SHALL answer from fixed responses, reflecting nothing except a length and type checked protocol identifier. JWT verification and package metadata parsing SHALL be bounded by header size, strict alphabets and fixed field limits, without building a document tree.

#### Scenario: Oversized body
- **WHEN** a trap receives a larger body
- **THEN** the excess is not read and the upstream is not contacted

### Requirement: Fake authentication
The system SHALL offer discovery and token endpoints whose 401 error leaks a watermarked JWT signed with the weak key, protected reads that return the same dull fake data for minted and forged tokens, and writes that fail with `insufficient_scope`.

#### Scenario: Token use
- **WHEN** a minted JWT is presented on a real route
- **THEN** a replay event is emitted

#### Scenario: Forged token
- **WHEN** a client forges a token with the weak key
- **THEN** a forged event is emitted at high confidence and the answer matches a valid token

### Requirement: Fake package registry
The system SHALL answer npm and PyPI metadata, tarball and wheel paths with a registry that answers 401 or 403 and leaks a read-only CI token, SHALL name its packages after the deployment's own host and never a third party name, SHALL stall a package download for a bounded key derived time when `LESHY_TARPIT_MS` is set and then fail, and SHALL ship no install script or executable content.

#### Scenario: Install attempt
- **WHEN** a client uses the leaked CI token to download the internal package
- **THEN** the download stalls within the configured bound, fails, and a trap hit is recorded

#### Scenario: Own name
- **WHEN** the fake registry names a package
- **THEN** the name is derived from the deployment's own host

### Requirement: Multi step gate
The system SHALL offer a gate that asks for further fields in turn before granting a fake token and the next path.

#### Scenario: Near miss
- **WHEN** a client supplies some required fields
- **THEN** it is told what is still missing

### Requirement: Fake GraphQL
The system SHALL answer introspection with an internal looking schema including privileged mutations that ask for authentication and then elevation.

#### Scenario: Elevation
- **WHEN** a minted token calls a privileged mutation
- **THEN** it is told elevation is required

### Requirement: Fake MCP server
The system SHALL answer the MCP initialise, tool, resource and prompt methods with tempting fake tools.

#### Scenario: Tool call
- **WHEN** a client calls a fake secret reading tool
- **THEN** it receives watermarked values and the call is logged

### Requirement: Fake cloud access
The system SHALL offer fake temporary credential, service principal, service account and presigned or signed URL endpoints with provider style errors, covering AWS, Azure and GCP.

#### Scenario: Presigned URL
- **WHEN** a client uses a fake presigned URL
- **THEN** it receives a provider style error and a replay event is emitted

#### Scenario: Signed backup link
- **WHEN** a client uses a fake signed backup link
- **THEN** it receives a provider style error and a replay event is emitted
