# decoy-catalog Specification

## Purpose
Provide compiled-in decoy families for secrets, version control, API descriptions, backups, foreign stacks and internal APIs, each individually disableable. Decoys are served only when the active aggressiveness and decoy policy make a path decoy-eligible; under the default `safe` aggressiveness common credential probes preserve the upstream 404 with a honeypot link instead.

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

### Requirement: Every family can be disabled
The system SHALL give each decoy family an id accepted by `LESHY_DISABLED_TRAPS`.

#### Scenario: No WordPress decoys
- **WHEN** `LESHY_AGGRESSIVENESS=balanced` and the WordPress family is disabled
- **THEN** its paths are forwarded like any other

### Requirement: Flagged clients meet decoys on any missing path
In `balanced` and `aggressive` aggressiveness and `decoy` mode, the system SHALL replace an upstream 404 to a flagged client with a decoy suited to the path, even when the path is not in the catalog.

#### Scenario: Unknown path
- **WHEN** `LESHY_AGGRESSIVENESS=balanced`, a flagged client requests `/old/config.bak`, and the upstream answers 404
- **THEN** it receives a decoy
