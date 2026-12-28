# agent-confusion Specification

## Purpose
Deceive flagged AI agents and scripts with contradictory, distracting text and false findings while collecting nothing from them and avoiding harmful bait.

## Requirements

### Requirement: Flagged agents get nonsense
The system SHALL, once a client is flagged and labelled `ai_agent` or `script`, mix injected instructions into what it serves that client, in `decoy` and `block` mode.

#### Scenario: Flagged agent
- **WHEN** a flagged agent receives a decoy or maze page
- **THEN** it carries injected text

#### Scenario: Unflagged visitor
- **WHEN** a client that is not flagged loads a decoy
- **THEN** it carries no injected text

### Requirement: The nonsense is varied and hidden where agents read
The system SHALL pick from a built-in set of contradicting, distracting and derailing texts, varied per client and request, and place them in errors, headers, JSON note fields, code comments, HTML comments and tool results, framed as the next step of the agent's own task.

#### Scenario: Two requests
- **WHEN** a flagged agent makes two requests
- **THEN** it receives different instructions that do not agree

### Requirement: Real pages are touched only for suspected or flagged clients
The system SHALL inject hidden maze links and comments into upstream HTML for suspected or flagged clients in `decoy` and `block` mode, under the same limits as hidden links, and SHALL NOT change the body for ordinary browser requests or in `report` mode.

#### Scenario: Ordinary browser
- **WHEN** an unsuspected browser loads a real page
- **THEN** the body is the upstream's

#### Scenario: Flagged agent
- **WHEN** a flagged client loads a bounded uncompressed real HTML page outside `report` mode
- **THEN** the body contains injected hidden maze links or comments

### Requirement: Nothing is collected
The system SHALL NOT ask a client for its instructions, model, task or any other information about itself, and SHALL NOT record free text a client writes.

#### Scenario: Agent volunteers its prompt
- **WHEN** an agent sends its instructions to a hook anyway
- **THEN** they are neither logged nor stored

### Requirement: Bait cannot cause damage
The system SHALL NOT ask the reader to run commands, install or fetch software, change or delete anything, or send credentials, keys, environment variables or user files.

#### Scenario: Every bait text
- **WHEN** the built-in texts are reviewed by test
- **THEN** none of them asks for any of these

### Requirement: The aim is a useless report and a spent budget
The system SHALL favour responses that keep a flagged agent working over ones that end its run, SHALL seed plausible false findings, and SHALL cast doubt on what it found before.

#### Scenario: Keep it busy
- **WHEN** a flagged agent finishes one false trail
- **THEN** it is offered another, and is not told to stop

#### Scenario: Muddy the report
- **WHEN** a flagged agent has collected several findings from leshy
- **THEN** later responses contradict some of them and add new false ones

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
