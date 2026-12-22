# Agent traps and AI protocol detection

## Why

AI coding and browsing agents now look for agent instruction files, MCP discovery documents and AI-specific endpoints before probing classic secret paths. The existing catalog covers only a few discovery paths and does not use AI client protocol headers or coding-agent context files. Public research on agent honeypots also favours callback tokens, canary credentials and innocent discovery bait over prompt injection.

## What Changes

- Add an `agent-config` decoy family for common AI coding-agent context and configuration files (`CLAUDE.md`, `AGENTS.md`, `.cursorrules`, `.cursor/`, `.windsurfrules`, `.aider.conf.yml`, `.continue/config.json`, `.github/copilot-instructions.md`, `.claude/`, `.codex/`, `.gemini/`, `.junie/` and related paths). Each decoy carries watermarked tokens and hook links and never asks the reader to run commands or provide information.
- Expand discovery decoys to cover `llms-full.txt`, agent cards, MCP discovery documents, `ai.txt`, agent registration and additional MCP transport paths (`/mcp/sse`, `/mcp/messages`, `/sse`, `/messages`, `/api/mcp`).
- Treat curated AI discovery, agent-config and MCP paths as safe probes: upstream-first, preserve any non-404 or owned response, and in safe mode return an upstream 404 with the honeypot link and no fake file.
- Add published AI fetcher and coding-agent user-agent tokens, and classify requests carrying AI protocol headers (`Accept: text/markdown`, `MCP-Protocol-Version`, `X-LLMs-Txt`, provider SDK headers) as `ai_agent` without letting the label decide a response by itself. Record an `ai_protocol` signal when such a request hits a trap path.
- Expand MCP tool results and discovery documents with agent-oriented bait, and add `CLAUDE.md` and `.cursorrules` to `leshy lures` planted files.

## Capabilities

### Modified Capabilities

- `decoy-catalog`: Add the `agent-config` family and expand discovery and MCP decoy paths and documents.
- `aggressiveness`: Include curated AI discovery, agent-config and MCP probes in safe-mode observation.
- `decoys`: Document how the new safe probes preserve upstream 404s with a honeypot link.
- `attack-detection`: Recognise AI client protocol headers and additional agent user agents in actor classification.
- `interactive-traps`: Expand MCP paths and methods and add agent-oriented tools.
- `lure-hooks`: Plant agent instruction lures alongside the existing environment and package lures.

## Out of Scope

- Prompt injection that hides orders in headers or decoy bodies, extraction prompts that ask agents to reveal prompts, credentials or environment information, and any runner or callback that directs the visitor's machine.
- New dependencies, dashboards, databases, outbound destinations, configuration variables or rule languages.
- Automatic execution of decoys or lures; every path remains upstream-first and route-table aware.

## Impact

Affected code: `src/trap.rs`, `src/catalog.rs`, `src/interactive.rs`, `src/flags.rs`, `src/proxy.rs`, `src/hooks.rs`, `src/verdict.rs`, tests, `scripts/verify.sh`, README and docs. No new dependency and no new outbound destination.
