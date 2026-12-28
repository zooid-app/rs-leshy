# shadow-upstream Specification

## Purpose
Send flagged clients to an optional shadow upstream while keeping reserved-prefix hooks local and returning 502 when the shadow is unreachable.

## Requirements

### Requirement: Flagged clients can be sent to a copy
The system SHALL, when `LESHY_SHADOW_UPSTREAM` is set and the mode is not `report`, forward flagged clients' requests to it instead of the real upstream. The operator runs that copy without real data or secrets.

#### Scenario: Confirmed attacker
- **WHEN** a flagged client sends an exploit
- **THEN** only the shadow receives it

#### Scenario: Shadow down
- **WHEN** the shadow does not answer
- **THEN** the client gets 502 and the real upstream receives nothing
