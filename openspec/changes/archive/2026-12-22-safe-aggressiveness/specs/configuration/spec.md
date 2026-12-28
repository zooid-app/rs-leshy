# Spec Delta

## ADDED Requirements

### Requirement: Aggressiveness setting
The system SHALL read `LESHY_AGGRESSIVENESS` as `safe`, `balanced` or `aggressive`, defaulting to `safe`. It SHALL reject any other value at startup and name `LESHY_AGGRESSIVENESS`.

#### Scenario: Default aggressiveness
- **WHEN** `LESHY_AGGRESSIVENESS` is not set
- **THEN** startup uses `safe`

#### Scenario: Invalid aggressiveness
- **WHEN** `LESHY_AGGRESSIVENESS=loud` is set
- **THEN** startup fails and names `LESHY_AGGRESSIVENESS`
