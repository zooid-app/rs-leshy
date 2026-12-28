# response-actions Specification

## Purpose
Let operators allow or block clients, catch form-proof bypasses and risky sequences, shadow writes, and route decoy hostnames.

## Requirements

### Requirement: Trusted callers are never deceived
The system SHALL forward untouched, without detection, requests from `LESHY_ALLOW_CIDRS`, to `LESHY_ALLOW_PATHS`, or carrying `LESHY_ALLOW_TOKEN` compared in constant time.

#### Scenario: Own scanner
- **WHEN** a request carries the allow token and probes `/.env`
- **THEN** the upstream response is returned and nothing is flagged

### Requirement: Flagged agents can be isolated from the application
The system SHALL, when `LESHY_ISOLATE=true` in `decoy` mode, answer every request from a flagged client labelled `ai_agent` or `script` from traps, or from the shadow upstream when one is set, and never from the real upstream. It is off by default.

#### Scenario: Real route after flagging
- **WHEN** isolation is on and a flagged agent requests a route the application serves
- **THEN** the real upstream receives nothing

#### Scenario: Default
- **WHEN** isolation is not enabled
- **THEN** existing routes are still forwarded

### Requirement: Operator block list
The system SHALL answer 403 to addresses in `LESHY_BLOCK_CIDRS`, except in `report` mode.

#### Scenario: Listed address
- **WHEN** a listed address sends a request
- **THEN** it receives 403

### Requirement: Writes by flagged clients can be shadowed
The system SHALL, when `LESHY_SHADOW_WRITES=true` in `decoy` mode, answer unsafe methods from flagged clients with a plausible success and confirmation id without contacting the upstream. It is off by default.

#### Scenario: Shadowed post
- **WHEN** a flagged client posts a form
- **THEN** it receives 201 and the upstream receives nothing

#### Scenario: Default
- **WHEN** shadowing is not enabled
- **THEN** the write is forwarded

### Requirement: Writes can require a rendered form
The system SHALL treat a write to a route in `LESHY_PROTECTED_WRITES` as suspicious when it lacks the signed proof set on a response for a route in `LESHY_FORM_ROUTES`.

#### Scenario: Direct post
- **WHEN** a client posts without ever loading the form
- **THEN** it is flagged

### Requirement: Risky action sequences are reported
The system SHALL emit an event when a client performs the second route of a pair in `LESHY_SEQUENCES` within that pair's window after the first.

#### Scenario: Takeover pattern
- **WHEN** an email change is followed by a payout change inside the window
- **THEN** a sequence event is emitted

### Requirement: Decoy hosts never reach the upstream
The system SHALL answer every request for a host in `LESHY_DECOY_HOSTS` with decoys, disallow all crawling there, and flag the client for all hosts.

#### Scenario: Fake staging host
- **WHEN** a client visits a decoy host and then the real one
- **THEN** it is already flagged
