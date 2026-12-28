## ADDED Requirements

### Requirement: Reflected path data is escaped or constrained
The system SHALL escape path values placed into HTML attributes and SHALL constrain path values placed into JSON responses to a safe alphabet and length.

#### Scenario: Hostile path
- **WHEN** a trap path contains quote or script characters
- **THEN** the reply does not contain unescaped markup or invalid JSON from the path
