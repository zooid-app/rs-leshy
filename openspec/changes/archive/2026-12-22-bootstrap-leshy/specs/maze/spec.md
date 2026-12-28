## ADDED Requirements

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

### Requirement: Endless backup folders
The system SHALL answer a generated backup folder and its nested folders, reached only through a staged error-page note, with plausible directory listings of files and deeper folders, streamed slowly when `LESHY_TARPIT_MS` is set, without storing any of it. Listings SHALL name the ordinary decoy files and `app.tar.gz`, `uploads.tar.gz`, `customers.json.gz` and `deploy-tools.tar.gz`; the last four are inert stubs to a browser and serve the killing traps only to automated clients, as described in `killing-traps`. Only generated paths SHALL exist.

#### Scenario: Digging deeper
- **WHEN** a client opens a folder in the copy and follows a nested folder
- **THEN** it receives another listing with more folders and files

#### Scenario: Invented folder
- **WHEN** a client invents a path in the copy
- **THEN** it receives 404

### Requirement: Tarpit delays are opt in and bounded
The system SHALL, when `LESHY_TARPIT_MS` is set, delay maze headers, trickle maze bodies and ramp the delay with depth up to that value, with at most a fixed share of connections delayed at once.

#### Scenario: Tarpit full
- **WHEN** the delayed share is in use
- **THEN** further maze requests are answered without delay

#### Scenario: Default
- **WHEN** no tarpit is configured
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
The system SHALL add invisible `nofollow` links, a head `link` element and an HTML comment pointing into the maze to uncompressed HTML of known bounded size, only for clients that are suspected or flagged, and never in `report` mode, and SHALL include a comment pointing into the maze in any served `robots.txt`.

#### Scenario: Ordinary browser
- **WHEN** an unsuspected client loads a page
- **THEN** the body is byte for byte the upstream's

#### Scenario: Suspected agent
- **WHEN** a suspected client loads an HTML page
- **THEN** it contains links a person cannot see
