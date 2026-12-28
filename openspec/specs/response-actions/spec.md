# response-actions Specification

## Purpose
Let operators allow or block clients, catch form-proof bypasses and risky sequences, shadow writes, and route decoy hostnames.

## Requirements

### Requirement: Trusted callers are never deceived
The system SHALL forward untouched, without detection, requests from `LESHY_ALLOW_CIDRS`, to `LESHY_ALLOW_PATHS`, or carrying `LESHY_ALLOW_TOKEN` compared in constant time.

#### Scenario: Own scanner
- **WHEN** a request carries the allow token and probes `/.env`
- **THEN** the upstream response is returned and nothing is flagged

### Requirement: Flagged agents are isolated from the application
The system SHALL, in `decoy` mode, answer every request from a flagged client labelled `ai_agent` or `script` from traps, or from the shadow upstream when one is set, and never from the real upstream. Killing trap paths, the repository archive path and reserved-prefix endpoints such as hooks SHALL be left to their local handlers so they stay local even under isolation or a shadow upstream.

#### Scenario: Real route after flagging
- **WHEN** a flagged agent requests a route the application serves in decoy mode
- **THEN** the real upstream receives nothing

#### Scenario: Hook after flagging
- **WHEN** a flagged agent requests a reserved-prefix hook while a shadow upstream is set
- **THEN** the local hook answers and the shadow upstream receives nothing

#### Scenario: Killing trap after flagging
- **WHEN** a flagged automated agent requests a killing trap path
- **THEN** the killing trap handler answers instead of isolation

### Requirement: Operator block list
The system SHALL answer 403 to addresses in `LESHY_BLOCK_CIDRS`, except in `report` mode.

#### Scenario: Listed address
- **WHEN** a listed address sends a request
- **THEN** it receives 403

### Requirement: Writes by flagged clients are shadowed
The system SHALL, in `decoy` mode, answer unsafe methods from flagged clients with a plausible success and confirmation id without contacting the upstream. Unflagged clients SHALL have their writes forwarded.

#### Scenario: Shadowed post
- **WHEN** a flagged client posts a form in decoy mode
- **THEN** it receives 201 and the upstream receives nothing

#### Scenario: Unflagged write
- **WHEN** a client that is not flagged posts a form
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
