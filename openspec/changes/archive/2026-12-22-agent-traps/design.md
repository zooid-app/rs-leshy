# Design: agent traps and AI protocol detection

## Research basis

Public writeups and projects reviewed for this change:

- Signals Corps prompt-injection header study and llms.txt/robots.txt comparison: header injections rarely reach a model and mostly fail; AI clients send `Accept: text/markdown` and provider headers; discovery pointers are routine.
- Drosera: separates automation, agency and hostility; a comprehension or self-declaration signal is needed before calling a client an agent, and a hidden callback link is a stronger tripwire than traffic shape alone.
- LobsterHoney: callback tokens, canary credentials and hard tripwires; behavioural signals alone must not produce a malicious label.
- HoneyCrawlPot: decoy files at scanner paths with watermarked values; canary strings alert when copied into reports or reused.
- Nepenthes and existing leshy maze: endless generated content and opt-in tarpits, with warnings about search-crawler collateral.

The change takes the straightforward, non-destructive parts: agent discovery/context decoys, callback and canary links, protocol self-declaration hints, and expanded MCP bait. It does not implement prompt extraction, hidden orders, code execution, reverse callbacks or destructive bait, all of which conflict with the project rules and the existing playbook.

## Trap family and paths

Add `Trap::AgentConfig` with id `agent-config`. Matching is raw path equality plus a small bounded prefix for `.cursor/rules/`. New paths are added to `for_path_with_prefix`, and the same path helper is reused by `safe_probe` so safe mode observes them without serving fake files. Discovery paths are expanded in `api_path`; MCP transport paths are expanded in `api_path` and the reserved prefix. The route table check happens before trap matching, and the upstream is contacted before any local answer, so a real app path always wins.

## Decoy bodies and attack surface

Agent-config bodies are derived from the existing HMAC story and minted secrets. They contain only generated `.internal` addresses, public hook paths under `LESHY_PREFIX`, watermarked tokens and a canary URL. No request content is reflected, no new outbound connection is made, and no parser is added: path dispatch is exact matching and a bounded prefix. Bodies are small static strings and responses keep `Cache-Control: no-store` through the existing decoy response path.

Canary links use the existing `/_internal/c/{canary}` hook. The canary token is minted with the same bounded secret format and included in `token_ids`; following it produces an ordinary trap hit and replay evidence through existing logic. Agent-config files never ask the reader to run, fetch, change or delete anything and never ask for its instructions, model, credentials or environment.

## Detection

`flags::Hints` gains an `agent_protocol` bit. The proxy sets it when a request has `Accept: text/markdown` or an AI/MCP protocol header such as `MCP-Protocol-Version`, `X-LLMs-Txt`, `Anthropic-Version`, `OpenAI-Beta`, `X-Stainless-Lang` or `X-Agent-Purpose`. A full browser request (browser user agent plus client hints/fetch metadata) remains `browser`; an otherwise empty or script user agent with AI protocol headers becomes `ai_agent`; a declared AI user agent remains `ai_agent`. The label only affects telemetry and existing flagged-agent behaviour; it never triggers a response alone.

`ai_protocol` is recorded as a signal only when the request already matched a trap path. This prevents a legitimate API client that happens to send `Accept: text/markdown` to accumulate suspicious requests by itself; a trap-path hit is still required for wave flagging.

The user-agent lists add published AI fetchers and common coding/browser-agent tokens. Scanner tokens stay in the suspicious list; automation framework tokens are classified without becoming suspicious on their own, so they do not wave-flag routine browser test traffic.

## False positives and real users

Safe-mode probes preserve an upstream 404 body and status and only append a `Link` header. A real route served by the app, or any path in the authoritative route table, is never trapped. A human requesting an agent context file that the app really serves gets the app response; a human who gets a 404 sees the same 404 plus an inert link. AI header classification does not change proxying, tarpitting, blocking or response bodies unless the client is already flagged through trap paths or waves. `LESHY_DISABLED_TRAPS=agent-config` removes the new family, and existing configuration variables and defaults are unchanged.

## Verification

Unit tests cover trap path round-trips, safe probes, decoy tokens and canary links, MCP methods, user-agent and protocol-header classification, and lure links. End-to-end tests cover upstream-first agent-config decoys, safe-mode linked 404s, MCP discovery and protocol signal logging. `make gates`, `scripts/verify.sh` against the real Python upstream, and `make bench` verify the request-path change.
