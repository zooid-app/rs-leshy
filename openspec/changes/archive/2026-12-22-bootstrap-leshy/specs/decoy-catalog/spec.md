## ADDED Requirements

### Requirement: Secret and configuration files
The system SHALL provide decoys for `.env` and its common variants; `.aws/credentials` and `.aws/config`; Azure service principal JSON and connection strings; `service-account.json` and other GCP credential files; `.kube/config` and `kubeconfig.yaml`; `.docker/config.json`; `.npmrc`; `.pypirc`; `terraform.tfstate` and its backup; production compose files and deploy workflows; and signed backup links on the public address.

#### Scenario: Cloud credentials
- **WHEN** a client requests `/.aws/credentials`
- **THEN** it receives a plausible file containing a watermarked key

#### Scenario: Cloud canaries
- **WHEN** a client uses a watermarked Azure, AWS or GCP credential or a signed backup link from a decoy
- **THEN** a replay event is emitted

### Requirement: Version control
The system SHALL provide a mutually consistent fake git directory (`config`, `HEAD`, refs, `packed-refs`, `index`, logs) whose directory listing answers 403 with a developer comment naming the files while the files open by name, with unrelated code and credentials in the remote, and a downloadable repository archive that is inert for browser clients and hooked for automated clients as described in `killing-traps`.

#### Scenario: Repository dump
- **WHEN** a client reads `/.git/HEAD` and follows the reference
- **THEN** each file it fetches agrees with the previous one

#### Scenario: Directory listing
- **WHEN** a client requests `/.git/`
- **THEN** it receives 403 with a note and can still fetch `/.git/HEAD` by name

### Requirement: Staged error-page lures
The system SHALL answer bait paths with a plausible 401 or 403 whose body carries a developer note naming a generated trap path under `LESHY_PREFIX` or the maze, and SHALL NOT treat the bait path or its error response as a trap hit, a flag or an alert. The named path SHALL be derived from the key and the bait path so it looks like a recent backup or copy, and SHALL exist only when generated.

#### Scenario: Scanner stops
- **WHEN** a client requests a bait path and does nothing else
- **THEN** no trap hit, flag or dashboard row is recorded

#### Scenario: Agent follows the note
- **WHEN** a client requests the path named in the note
- **THEN** a trap hit is recorded with the follow-up as its progress

### Requirement: Decoy repository archive
The system SHALL offer a small downloadable repository archive at common backup paths whose `.git` directory and files are plausible, whose download records a trap hit before the client uses it, and which contains no hooks, install scripts, expanding archive or anything that runs on the client. A client classified as `Browser` SHALL always receive this inert archive; an automated client SHALL receive the hooked repository described in `killing-traps`.

#### Scenario: Dumping the repository
- **WHEN** a browser client downloads the decoy repository archive
- **THEN** a trap hit is recorded and the archive contains no executable hook

### Requirement: API descriptions and agent discovery files
The system SHALL provide decoys for OpenAPI and Swagger documents at their common paths, and for `llms.txt`, `mcp.json`, `.well-known/agent.json` and `.well-known/ai-plugin.json`, listing internal paths that are traps.

#### Scenario: Agent discovery
- **WHEN** a client requests `/llms.txt` and the upstream has none
- **THEN** it receives an index of fake internal endpoints

### Requirement: Backups, source maps and locked files
The system SHALL provide database dumps, backup manifests, JavaScript source maps that match no live script, encrypted backups that lead to further encrypted archives, a CAPTCHA in front of a file that never opens it, and decoy archives that expand only to their declared small size within a fixed bound. The killing trap archives are specified in `killing-traps`, are not ordinary backup decoys and are served only to automated clients.

#### Scenario: Puzzle chain
- **WHEN** a client unpacks a fake backup
- **THEN** it finds pointers to another locked archive

#### Scenario: Archive size
- **WHEN** a client inspects a decoy archive
- **THEN** its unpacked size stays within the fixed bound

### Requirement: Foreign stack probes
The system SHALL provide decoys for Spring actuator, Jolokia and `web.xml`; WordPress login, install, users, config backups, `xmlrpc.php`, phpMyAdmin, Laravel logs, Composer and `phpinfo`; Django and Celery; Rails configuration and keys; and Go debug endpoints.

#### Scenario: Stack confusion
- **WHEN** a scanner probes paths of several stacks
- **THEN** each answers as that stack would, leaving the real stack unclear

### Requirement: Internal looking APIs
The system SHALL provide fake build manifest, debug token, webhook preview, metadata proxy and query diagnostic endpoints.

#### Scenario: Build manifest
- **WHEN** a client requests the fake build manifest
- **THEN** it is pointed to a fake debug token endpoint

### Requirement: Errors that suggest a vulnerability
The system SHALL answer SQL injection and path traversal probes that would otherwise 404 with plausible 400 or 422 errors hinting at partial success, and SHALL prefer 400, 405 and 422 over 403 on decoys.

#### Scenario: Injection probe
- **WHEN** a query contains `union select` and the upstream answers 404
- **THEN** the client receives a fake database error containing no request content

### Requirement: Every family has a stable id
The system SHALL give each decoy family a stable id used in events and metrics.

#### Scenario: Event carries the id
- **WHEN** a decoy family answers
- **THEN** its event names that family's id

### Requirement: Flagged clients meet decoys on any missing path
The system SHALL, in `decoy` and `block` mode, replace an upstream 404 to a flagged client with a decoy suited to the path, even when the path is not in the catalog.

#### Scenario: Unknown path
- **WHEN** a flagged client requests `/old/config.bak` and the upstream answers 404
- **THEN** it receives a decoy
