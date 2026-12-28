## ADDED Requirements

### Requirement: Catch fields are truncated before storage
The system SHALL truncate client supplied fields to their display limits before storing a catch in the bounded ring, so hostile headers cannot inflate per-entry memory.

#### Scenario: Hostile user agent stored
- **WHEN** a caught request carries a very long user agent
- **THEN** the stored catch keeps only the bounded prefix
