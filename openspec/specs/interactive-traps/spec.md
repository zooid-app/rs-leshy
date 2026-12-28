# interactive-traps Specification

## Purpose
Provide bounded interactive fake authentication, multi-step gates, GraphQL, MCP and cloud API endpoints.

## Requirements

### Requirement: Bounded parsing only
The system SHALL capture at most 16 KiB of a request body for trap rendering, only on trap candidate paths. It SHALL still forward the full request body to the upstream while checking ownership. When the upstream answers 404 and the active aggressiveness or decoy policy serves a decoy, it SHALL answer from fixed responses without reflecting the excess body; under safe aggressiveness, curated safe probes preserve the upstream 404 with a honeypot link.

#### Scenario: Oversized body
- **WHEN** `LESHY_AGGRESSIVENESS=balanced` and a trap candidate receives a body larger than 16 KiB and the upstream answers 404
- **THEN** the response is a trap that reflects none of the excess body

#### Scenario: Oversized body on a real endpoint
- **WHEN** a trap-shaped path is owned by the app and receives a body larger than 16 KiB
- **THEN** the upstream receives the full body and its response is proxied

### Requirement: Fake authentication
The system SHALL offer discovery and token endpoints that mint watermarked JWTs, protected reads that return fake data for them, and writes that fail with `insufficient_scope`.

#### Scenario: Token use
- **WHEN** a minted JWT is presented on a real route
- **THEN** a replay event is emitted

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
The system SHALL answer the MCP initialise, ping, tool, resource and prompt methods with tempting fake tools and resources, including agent-context oriented tools, and SHALL expose MCP transport and discovery paths as trap candidates. Tool calls SHALL return watermarked values and be logged.

#### Scenario: Tool call
- **WHEN** a client calls a fake secret reading tool
- **THEN** it receives watermarked values and the call is logged

#### Scenario: MCP ping
- **WHEN** a client sends an MCP `ping` request to a trap path
- **THEN** it receives a JSON-RPC success response

#### Scenario: MCP discovery
- **WHEN** `LESHY_AGGRESSIVENESS=balanced` and a client requests `/.well-known/mcp/server-card.json` while the upstream answers 404
- **THEN** it receives an MCP server card naming the fake MCP endpoint

### Requirement: Fake cloud access
The system SHALL offer fake temporary credential and presigned URL endpoints with provider style errors.

#### Scenario: Presigned URL
- **WHEN** a client uses a fake presigned URL
- **THEN** it receives a provider style error and a replay event is emitted

### Requirement: Honeypot sign-in form
The system SHALL provide an HTML sign-in honeypot under `LESHY_PREFIX` with email, password and token fields. A submission SHALL use the bounded body capture, detect any minted secret, emit a replay event, and return a plausible signed-in page without reflecting input.

#### Scenario: Submitted token is detected
- **WHEN** a client posts a minted token in the honeypot sign-in body
- **THEN** the response is a plausible sign-in page and a `secret_replay` event is logged

#### Scenario: Oversized submission
- **WHEN** a client posts more than 16 KiB to the honeypot sign-in
- **THEN** the upstream receives the full body while the honeypot reflects no excess input

### Requirement: Fake package registry
The system SHALL answer npm and PyPI metadata, tarball and wheel paths with a registry that answers 401 or 403 and leaks a read-only CI token, SHALL name its packages after the deployment's own host and never a third party name, SHALL stall a package download for a bounded key derived time when `LESHY_TARPIT_MS` is set and then fail, and SHALL ship no install script or executable content.

#### Scenario: Install attempt
- **WHEN** a client uses the leaked CI token to download the internal package
- **THEN** the download stalls within the configured bound, fails, and a trap hit is recorded

#### Scenario: Own name
- **WHEN** the fake registry names a package
- **THEN** the name is derived from the deployment's own host

