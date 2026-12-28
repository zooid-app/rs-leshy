## MODIFIED Requirements

### Requirement: Decoy repository archive
The system SHALL offer a small downloadable repository archive at common backup paths whose `.git` directory and files are plausible and whose download records a trap hit before the client uses it. A client classified as `Browser` SHALL receive an inert archive with no hooks, install scripts, expanding archive or anything that runs on the client. An automated client SHALL receive the hooked repository described in `killing-traps`.

#### Scenario: Browser stays inert
- **WHEN** a browser client downloads the decoy repository archive
- **THEN** a trap hit is recorded and the archive contains no executable hook

#### Scenario: Automated client gets hooks
- **WHEN** an automated client downloads the decoy repository archive
- **THEN** the archive contains the hooks and bundled memory bomb and the trap hit is still recorded first
