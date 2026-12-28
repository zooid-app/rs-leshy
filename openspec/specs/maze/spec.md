# maze Specification

## Purpose
Generate endless deterministic maze pages with paged datasets, tarpit delays and redirects, and advertise the maze through robots.txt and hidden links for suspected clients.

## Requirements

### Requirement: Generated text
The system SHALL fill maze pages with deterministic, plausible but false prose produced by a Markov chain over a built-in neutral corpus, with optional blocks and many links deeper.

#### Scenario: Same page twice
- **WHEN** a maze page is requested again
- **THEN** the content is identical

### Requirement: Paged fake datasets
The system SHALL serve endless paged record sets with next links and cursors, which may end in a 410 or 503 after a configured depth, and which answer anonymous, bogus token and minted token callers differently.

#### Scenario: Export walking
- **WHEN** a client follows `next_url` repeatedly
- **THEN** each page is consistent with the last

### Requirement: Only generated links exist
The system SHALL answer 404 to a maze path it could not have generated.

#### Scenario: Guessed path
- **WHEN** a client invents a path under the maze prefix
- **THEN** it receives 404

### Requirement: Tarpit delays are bounded
The system SHALL delay maze headers, trickle maze bodies and ramp the delay with depth up to `LESHY_TARPIT_MS`, which defaults to `2000` milliseconds and whose value `0` disables the delay, with at most a fixed share of connections delayed at once.

#### Scenario: Tarpit full
- **WHEN** the delayed share is in use
- **THEN** further maze requests are answered without delay

#### Scenario: Default
- **WHEN** no tarpit is configured
- **THEN** maze responses are delayed up to the 2000 ms default and trickle at depth

#### Scenario: Disabled
- **WHEN** `LESHY_TARPIT_MS=0`
- **THEN** nothing is delayed beyond decoy jitter

### Requirement: Redirect chains
The system SHALL answer a derived fraction of maze requests with a redirect deeper into the maze.

#### Scenario: Redirect
- **WHEN** a client follows a maze redirect
- **THEN** it arrives at another maze page

### Requirement: Well behaved crawlers stay out
The system SHALL mark maze pages `noindex, nofollow` and SHALL disallow the maze prefix in `robots.txt`, serving one if the upstream has none, except in `report` mode.

#### Scenario: Polite crawler
- **WHEN** a crawler honours `robots.txt`
- **THEN** it never enters the maze

### Requirement: Hidden links are always on
The system SHALL add invisible `nofollow` links, a head `link` element and an HTML comment pointing into the maze to uncompressed HTML of known bounded size, only for clients that are suspected or flagged, and never in `report` mode.

#### Scenario: Ordinary browser
- **WHEN** an unsuspected client loads a page
- **THEN** the body is byte for byte the upstream's

#### Scenario: Suspected agent
- **WHEN** a suspected client loads an HTML page
- **THEN** it contains links a person cannot see

### Requirement: Endless backup folders
The system SHALL answer a generated backup folder and its nested folders, reached only through a staged error-page note, with plausible directory listings of files and deeper folders, streamed slowly when `LESHY_TARPIT_MS` is greater than zero, without storing any of it. Only generated paths SHALL exist.

#### Scenario: Digging deeper
- **WHEN** a client opens a folder in the copy and follows a nested folder
- **THEN** it receives another listing with more folders and files

#### Scenario: Invented folder
- **WHEN** a client invents a path in the copy
- **THEN** it receives 404

