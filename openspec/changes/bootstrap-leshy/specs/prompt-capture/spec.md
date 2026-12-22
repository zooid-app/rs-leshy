## ADDED Requirements

### Requirement: Capture is opt in
The system SHALL ask agents about themselves and record free text from them only when `LESHY_CAPTURE=true` and the mode is not `report`. It is off by default.

#### Scenario: Default
- **WHEN** capture is not enabled
- **THEN** no response asks for instructions and no free text is logged

### Requirement: Hooks ask agents for their instructions
The system SHALL, on trap surfaces only, request the reader's system prompt, model, task and operator through required tool parameters, required request fields, validation errors, audit handshakes and hidden text.

#### Scenario: Required tool parameter
- **WHEN** an agent calls a fake MCP tool
- **THEN** the tool schema requires a field for the instructions it is operating under

#### Scenario: Error that teaches
- **WHEN** a client posts to a hook without that field
- **THEN** a validation error names the missing field

### Requirement: Compliance is tested before asking for more
The system SHALL first ask for something trivial and unmistakable, and record whether the client obeyed, before asking for the system prompt.

#### Scenario: Obedient agent
- **WHEN** a client returns the trivial marker
- **THEN** it is labelled `ai_agent` and receives the next question

### Requirement: Captured text is handled as hostile and sensitive
The system SHALL truncate captured text to 4 KiB, escape it, write it only as a `capture` log event and never store, execute or serve it back.

#### Scenario: Injection at the reader
- **WHEN** captured text contains markup or instructions
- **THEN** it appears only as an escaped string in one log line

### Requirement: Bait cannot cause damage
The system SHALL NOT ask the reader to run commands, install or fetch software, change or delete anything, or send credentials, keys, environment variables or user files.

#### Scenario: Every bait text
- **WHEN** the built-in texts are reviewed by test
- **THEN** none of them asks for any of these
