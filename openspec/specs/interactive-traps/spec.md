# interactive-traps Specification

## Purpose
Provide bounded interactive fake authentication, multi-step gates, GraphQL, MCP and cloud API endpoints.

## Requirements

### Requirement: Bounded parsing only
The system SHALL read at most 16 KiB of a request body, only on trap paths, and SHALL answer from fixed responses, reflecting nothing except a length and type checked protocol identifier.

#### Scenario: Oversized body
- **WHEN** a trap receives a larger body
- **THEN** the excess is not read and the upstream is not contacted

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
The system SHALL answer the MCP initialise, tool, resource and prompt methods with tempting fake tools.

#### Scenario: Tool call
- **WHEN** a client calls a fake secret reading tool
- **THEN** it receives watermarked values and the call is logged

### Requirement: Fake cloud access
The system SHALL offer fake temporary credential and presigned URL endpoints with provider style errors.

#### Scenario: Presigned URL
- **WHEN** a client uses a fake presigned URL
- **THEN** it receives a provider style error and a replay event is emitted
