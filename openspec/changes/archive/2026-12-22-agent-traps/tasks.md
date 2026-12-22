# Tasks: agent traps and AI protocol detection

## 1. Trap catalog and safe probes

- [x] 1.1 Add `Trap::AgentConfig`, agent-config path matching, expanded discovery/MCP paths and safe-probe coverage with unit tests.
- [x] 1.2 Render `agent-config` decoys and expanded discovery/MCP documents with watermarked tokens and canary links; add catalog tests.

## 2. Detection and interactive traps

- [x] 2.1 Extend AI user-agent tokens and add protocol-header hints to actor classification with unit tests; record `ai_protocol` on trap-path events.
- [x] 2.2 Expand MCP handlers and tools, and add agent instruction lures to `leshy lures` with tests.

## 3. Specs, docs and verification

- [x] 3.1 Update README, configuration docs, disable list and verification script for the new traps and detection signals.
- [x] 3.2 Add end-to-end coverage for upstream-first agent-config decoys, safe-mode linked 404s and protocol-signal events.
- [x] 3.3 Run `make gates`, `make bench`, `./scripts/verify.sh`, sync specs, validate and archive the change, review and push.
