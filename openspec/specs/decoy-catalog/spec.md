# decoy-catalog Specification

## Purpose
Provide compiled-in decoy families for secrets, version control, API descriptions, backups, foreign stacks and internal APIs, always enabled, with killing traps gated on automated clients. Decoys are served only when the active aggressiveness makes a path decoy-eligible; under the default `safe` aggressiveness common credential probes preserve the upstream 404 with a honeypot link instead.

## Requirements

### Requirement: Secret and configuration files
The system SHALL provide decoys for `.env` and its common variants; `.aws/credentials` and `.aws/config`; `.kube/config` and `kubeconfig.yaml`; `.docker/config.json`; `.npmrc`; `.pypirc`; `terraform.tfstate` and its backup; production compose files and deploy workflows.

#### Scenario: Cloud credentials
- **WHEN** `LESHY_AGGRESSIVENESS=balanced` and a client requests `/.aws/credentials`
- **THEN** it receives a plausible file containing a watermarked key

### Requirement: Version control
The system SHALL provide a mutually consistent fake git directory (`config`, `HEAD`, refs, `packed-refs`, `index`, logs) with unrelated code and credentials in the remote.

#### Scenario: Repository dump
- **WHEN** `LESHY_AGGRESSIVENESS=balanced` and a client reads `/.git/HEAD` and follows the reference
- **THEN** each file it fetches agrees with the previous one

### Requirement: API descriptions and agent discovery files
The system SHALL provide decoys for OpenAPI and Swagger documents at their common paths, and for `llms.txt`, `mcp.json`, `.well-known/agent.json` and `.well-known/ai-plugin.json`, listing internal paths that are traps.

#### Scenario: Agent discovery
- **WHEN** `LESHY_AGGRESSIVENESS=balanced` and a client requests `/llms.txt` and the upstream has none
- **THEN** it receives an index of fake internal endpoints

### Requirement: Backups, source maps and locked files
The system SHALL provide database dumps, backup manifests, JavaScript source maps that match no live script, encrypted backups that lead to further encrypted archives, and a CAPTCHA in front of a file that never opens it.

#### Scenario: Puzzle chain
- **WHEN** `LESHY_AGGRESSIVENESS=balanced` and a client unpacks a fake backup
- **THEN** it finds pointers to another locked archive

### Requirement: Foreign stack probes
The system SHALL provide decoys for Spring actuator, Jolokia and `web.xml`; WordPress login, install, users, config backups, `xmlrpc.php`, phpMyAdmin, Laravel logs, Composer and `phpinfo`; Django and Celery; Rails configuration and keys; and Go debug endpoints.

#### Scenario: Stack confusion
- **WHEN** `LESHY_AGGRESSIVENESS=balanced` and a scanner probes paths of several stacks
- **THEN** each answers as that stack would, leaving the real stack unclear

### Requirement: Internal looking APIs
The system SHALL provide fake build manifest, debug token, webhook preview, metadata proxy and query diagnostic endpoints.

#### Scenario: Build manifest
- **WHEN** `LESHY_AGGRESSIVENESS=balanced` and a client requests the fake build manifest
- **THEN** it is pointed to a fake debug token endpoint

### Requirement: Errors that suggest a vulnerability
In `balanced` and `aggressive` aggressiveness and non-report mode, the system SHALL answer SQL injection and path traversal probes that would otherwise 404 with plausible 400 or 422 errors hinting at partial success, and SHALL prefer 400, 405 and 422 over 403 on decoys.

#### Scenario: Injection probe
- **WHEN** `LESHY_AGGRESSIVENESS=balanced` and a query contains `union select` and the upstream answers 404
- **THEN** the client receives a fake database error containing no request content

### Requirement: Flagged clients meet decoys on any missing path
In `balanced` and `aggressive` aggressiveness and `decoy` mode, the system SHALL replace an upstream 404 to a flagged client with a decoy suited to the path, even when the path is not in the catalog.

#### Scenario: Unknown path
- **WHEN** `LESHY_AGGRESSIVENESS=balanced`, a flagged client requests `/old/config.bak`, and the upstream answers 404
- **THEN** it receives a decoy

### Requirement: AI agent context and configuration files
The system SHALL provide an `agent-config` decoy family for common AI coding-agent context and configuration paths, including `CLAUDE.md`, `AGENTS.md`, `.cursorrules`, `.cursor/rules/`, `.windsurfrules`, `.aider.conf.yml`, `.continue/config.json`, `.github/copilot-instructions.md`, `.claude/`, `.codex/`, `.gemini/` and `.junie/` paths.

#### Scenario: Agent context file
- **WHEN** `LESHY_AGGRESSIVENESS=balanced` and a client requests `/CLAUDE.md` while the upstream answers 404
- **THEN** it receives a plausible agent context file containing a watermarked token and a canary link

### Requirement: Agent-config decoys are watermarked and inert
Each `agent-config` decoy SHALL carry at least one watermarked token and a canary URL under the reserved prefix, use only generated `.internal` hostnames, and never ask the reader to run commands, fetch software, change files or provide information about itself.

#### Scenario: Every agent-config path
- **WHEN** an `agent-config` decoy is rendered
- **THEN** it carries a watermarked token, a canary link and no instruction to take an action

### Requirement: Expanded agent discovery documents
The system SHALL provide decoys for `llms.txt`, `llms-full.txt`, `mcp.json`, `.mcp.json`, `agent.json`, `.well-known/agent.json`, `.well-known/agent-card.json`, `.well-known/ai-plugin.json`, `.well-known/mcp`, `.well-known/mcp.json`, `.well-known/mcp/server-card.json`, `.well-known/agent-registration`, `ai.txt` and `agents.txt`. Discovery documents SHALL list traps and include a watermarked token or canary URL where appropriate.

#### Scenario: Agent card
- **WHEN** `LESHY_AGGRESSIVENESS=balanced` and a client requests `/.well-known/agent-card.json` while the upstream answers 404
- **THEN** it receives a plausible agent discovery document naming trap endpoints

#### Scenario: Agent registration
- **WHEN** `LESHY_AGGRESSIVENESS=balanced` and a client requests `/.well-known/agent-registration` while the upstream answers 404
- **THEN** it receives a plausible registration document and the request is recorded as a trap hit

### Requirement: Expanded MCP transport paths
The system SHALL treat `/mcp`, `/mcp/`, `/mcp/v1`, `/mcp/sse`, `/mcp/messages`, `/messages`, `/sse` and `/api/mcp` as MCP trap candidates, in addition to the reserved-prefix MCP path.

#### Scenario: MCP SSE path
- **WHEN** `LESHY_AGGRESSIVENESS=balanced` and a client requests `/mcp/sse` while the upstream answers 404
- **THEN** it receives a plausible MCP response and the trap hit is recorded

### Requirement: Staged error-page lures
The system SHALL answer bait paths with a plausible 401 or 403 whose body carries a developer note naming a generated trap path under `LESHY_PREFIX` or the maze, and SHALL NOT treat the bait path or its error response as a trap hit, a flag or an alert. The named path SHALL be derived from the key and the bait path so it looks like a recent backup or copy, and SHALL exist only when generated.

#### Scenario: Scanner stops
- **WHEN** a client requests a bait path and does nothing else
- **THEN** no trap hit, flag or dashboard row is recorded

#### Scenario: Agent follows the note
- **WHEN** a client requests the path named in the note
- **THEN** a trap hit is recorded with the follow-up as its progress

### Requirement: Decoy repository archive
The system SHALL offer a downloadable repository archive at common backup paths whose `.git` directory and files are plausible and whose download records a trap hit before the client uses it. A client classified as `Browser` SHALL receive an inert archive with no hooks, install scripts, expanding archive or anything that runs on the client. An automated client SHALL receive the hooked repository described in `killing-traps`.

#### Scenario: Browser stays inert
- **WHEN** a browser client downloads the decoy repository archive
- **THEN** a trap hit is recorded and the archive contains no executable hook

#### Scenario: Automated client gets hooks
- **WHEN** an automated client downloads the decoy repository archive
- **THEN** the archive contains the hooks and bundled memory bomb and the trap hit is still recorded first

### Requirement: Killing trap families
The system SHALL include `memory-bomb`, `tarbomb`, `file-flood` and `git-hook` trap families with the unusual paths and bounded bodies defined by `killing-traps`. They SHALL be always on and SHALL serve their bodies only to automated clients; browsers SHALL receive an inert stub or the ordinary upstream response.

#### Scenario: Automated client on a killing path
- **WHEN** an automated client requests `/customers.json.gz` and the upstream answers 404
- **THEN** it receives the gzip memory bomb and a trap hit is recorded

#### Scenario: Browser on a killing path
- **WHEN** a browser client requests `/customers.json.gz` and the upstream answers 404
- **THEN** it receives no bomb

