## ADDED Requirements

### Requirement: Generated identifiers vary by key and context
The system SHALL derive backup archive names, cloud account and user identifiers, MCP resource URIs, maze archive references, fake-error trace IDs and canary response IDs from the secret key and the relevant path or client instead of fixed constants. Two deployments with different keys SHALL NOT share these values, and the same key and context SHALL reproduce the same value.

#### Scenario: Different deployments
- **WHEN** two instances with different keys serve a backup or cloud decoy
- **THEN** the archive names and cloud identifiers differ

#### Scenario: Same deployment and context
- **WHEN** the same instance serves the same decoy path again
- **THEN** the generated identifiers are the same

#### Scenario: Derived archive remains a trap
- **WHEN** a client follows a keyed archive name referenced by a backup decoy
- **THEN** the path is still recognised as a locked archive trap

### Requirement: Story vocabularies are wider and key coherent
The system SHALL select organisation, environment, region and user names from wider keyed vocabularies while keeping one coherent story for a key and key separation across deployments.

#### Scenario: Vocabulary separation
- **WHEN** two instances with different keys serve decoys
- **THEN** their organisation, environment, region and user names differ, while the same key reproduces the same values
