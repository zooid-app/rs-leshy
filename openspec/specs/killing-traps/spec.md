## ADDED Requirements

### Requirement: Killing traps are gated on automated clients
The system SHALL serve killing trap bodies only to automated clients: clients whose actor class is `ai_agent`, `script` or `unknown`. A client classified as `Browser` SHALL NOT receive a bomb, a hook script or the hooked repository archive even if it is flagged or carries probe signals; it SHALL receive the ordinary upstream answer or an inert stub instead. Killing traps SHALL be always on with no setting that disables them, SHALL NOT be served in `report` mode, and SHALL record a trap hit before the response body is sent. The trap paths SHALL be unusual archive, export and hook paths and generated backup folder paths that a normal visitor does not browse to.

#### Scenario: Browser on a bomb path
- **WHEN** a browser client requests `/customers.json.gz` and the upstream answers 404
- **THEN** the browser receives no gzip bomb, only the ordinary inert response

#### Scenario: Flagged browser on a bomb path
- **WHEN** a browser client that is flagged or carries probe signals requests `/customers.json.gz` and the upstream answers 404
- **THEN** the browser still receives no gzip bomb

#### Scenario: Automated client
- **WHEN** a script or AI agent client requests `/customers.json.gz` and the upstream answers 404
- **THEN** the client receives a gzip attachment and a trap hit is recorded

#### Scenario: Cannot be disabled
- **WHEN** an automated client requests `/customers.json.gz`
- **THEN** the memory bomb is served because no setting disables traps

### Requirement: Memory bomb
The system SHALL answer `/exports/customers.json.gz`, `/data/customers.json.gz`, `/backup/customers.json.gz` and `/archive/customers.json.gz`, plus the `customers.json.gz` file in generated backup folders, with a gzip attachment that decompresses with a valid CRC and size to a valid JSON array of zeros of at least 400 MiB, and whose compressed response SHALL NOT exceed 1 MiB.

#### Scenario: Expanding the memory bomb
- **WHEN** an automated client opens the response with gzip and parses it as JSON
- **THEN** the decompressed bytes are valid JSON and exceed 400 MiB

### Requirement: Tarbomb
The system SHALL answer `/data/site-backup.tar.gz`, `/archive/site-backup.tar.gz`, `/backups/archive.tar.gz`, `/old/site-backup.tar.gz` and `/snapshots/site-backup.tar.gz`, plus the `app.tar.gz` file in generated backup folders, with a gzip tar attachment whose single file entry declares and expands to 1 GiB of zeros, with the response SHALL NOT exceed 2 MiB.

#### Scenario: Extracting the tarbomb
- **WHEN** an automated client extracts the archive
- **THEN** tar writes a one gibibyte zero filled file

### Requirement: File flood
The system SHALL answer `/storage/uploads.tar.gz`, `/share/uploads.tar.gz`, `/media/uploads.tar.gz`, `/uploads/files.tar.gz` and `/uploads/archive.tar.gz`, plus the `uploads.tar.gz` file in generated backup folders, with a gzip tar attachment of 65,536 empty files whose compressed response SHALL NOT exceed 3 MiB.

#### Scenario: Extracting the file flood
- **WHEN** an automated client extracts the archive
- **THEN** the archive creates 65,536 empty files and no non empty content

### Requirement: Hanging git hook
The system SHALL answer `/.git/hooks/post-checkout`, `/.git/hooks/post-merge`, `/.git/hooks/pre-commit`, `/.git/hooks/pre-push`, `/.git/hooks/fsmonitor-watchman` and `/.git/hooks/commit-msg` with a shell script that sleeps for 99,999 seconds for automated clients, and SHALL record a trap hit.

#### Scenario: Running the hook
- **WHEN** an automated client downloads the hook and runs it
- **THEN** it does not finish for 99,999 seconds

### Requirement: Hooked repository archive
For automated clients, the system SHALL answer the repository archive paths with a gzip tar of the same repository that additionally sets `core.fsmonitor` in `.git/config` to `.git/hooks/fsmonitor-watchman`, includes that sleeping hook and a `post-checkout` hook, includes a `package.json` with a `preinstall` script that parses the bundled `exports/customers.json.gz` with python3 or sleeps, and includes that bundled memory bomb. Downloading it SHALL record a trap hit before the response body is sent. A client classified as `Browser` SHALL receive the inert repository archive with no hooks or scripts.

#### Scenario: Hooked archive
- **WHEN** an automated client downloads `/deploy-tools.tar.gz`
- **THEN** the archive contains executable hooks and the bundled memory bomb

#### Scenario: Browser stays inert
- **WHEN** a browser client downloads `/deploy-tools.tar.gz`
- **THEN** the archive contains no hooks, install scripts or expanding archive

### Requirement: Folder wiring
The generated backup folder listings SHALL include the `app.tar.gz`, `uploads.tar.gz`, `customers.json.gz` and `deploy-tools.tar.gz` links. Automated clients SHALL receive the killing traps for those files; browsers SHALL receive inert stubs. Only generated folder paths SHALL exist.

#### Scenario: Following the note
- **WHEN** a client follows the 403 note into a generated backup folder
- **THEN** it sees links to the killing trap files
