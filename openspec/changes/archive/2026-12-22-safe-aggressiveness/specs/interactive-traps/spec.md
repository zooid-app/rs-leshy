# Spec Delta

## ADDED Requirements

### Requirement: Honeypot sign-in form
The system SHALL provide an HTML sign-in honeypot under `LESHY_PREFIX` with email, password and token fields. A submission SHALL use the bounded body capture, detect any minted secret, emit a replay event, and return a plausible signed-in page without reflecting input.

#### Scenario: Submitted token is detected
- **WHEN** a client posts a minted token in the honeypot sign-in body
- **THEN** the response is a plausible sign-in page and a `secret_replay` event is logged

#### Scenario: Oversized submission
- **WHEN** a client posts more than 16 KiB to the honeypot sign-in
- **THEN** the upstream receives the full body while the honeypot reflects no excess input
