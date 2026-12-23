## ADDED Requirements

### Requirement: Bait selection resists simple prediction
The system SHALL choose each injected bait note from the built-in safe set using a keyed permutation per client and request path, with a set larger than one short cycle, so consecutive requests differ and an observer cannot infer the next note from a single sample or a fixed rotation.

#### Scenario: Consecutive requests
- **WHEN** the same flagged agent requests a trap or page twice in a row
- **THEN** the two responses carry different notes

#### Scenario: Same request twice
- **WHEN** the same client, path and request sequence are selected twice with the same key
- **THEN** the chosen note is the same

### Requirement: Bait and hidden links do not reveal internal trap names
Generated bait, comments and hidden links SHALL NOT contain internal trap identifiers, fixed marker names or leshy-specific labels that distinguish them from ordinary application content.

#### Scenario: Generic decoy page
- **WHEN** a generic decoy page is generated
- **THEN** its comments and body do not contain the internal trap identifier

#### Scenario: Hidden maze link
- **WHEN** hidden maze links are injected into an upstream HTML page
- **THEN** the injected label and comment vary per client and request and still point to a valid maze path
