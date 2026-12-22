## MODIFIED Requirements

### Requirement: Fake MCP server
The system SHALL answer the MCP initialise, ping, tool, resource and prompt methods with tempting fake tools and resources, including agent-context oriented tools, and SHALL expose MCP transport and discovery paths as trap candidates. Tool calls SHALL return watermarked values and be logged.

#### Scenario: Tool call
- **WHEN** a client calls a fake secret reading tool
- **THEN** it receives watermarked values and the call is logged

#### Scenario: MCP ping
- **WHEN** a client sends an MCP `ping` request to a trap path
- **THEN** it receives a JSON-RPC success response

#### Scenario: MCP discovery
- **WHEN** `LESHY_AGGRESSIVENESS=balanced` and a client requests `/.well-known/mcp/server-card.json` while the upstream answers 404
- **THEN** it receives an MCP server card naming the fake MCP endpoint
