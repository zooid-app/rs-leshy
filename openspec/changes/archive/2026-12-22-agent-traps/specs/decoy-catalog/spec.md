## ADDED Requirements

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

#### Scenario: Agent config disabled
- **WHEN** `LESHY_DISABLED_TRAPS=agent-config` and a client requests `/CLAUDE.md` while the upstream answers 404
- **THEN** the path is forwarded without a decoy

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
