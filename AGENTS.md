# rs-leshy

A deception reverse proxy in pure Rust. One binary, no database, no third party services, and one optional read-only catch dashboard off by default on its own listener. `CLAUDE.md` is a symlink to this file.

## Priorities, in order

1. **It must not become the way in.** A security tool that adds an attack surface has failed.
2. **It must not hurt real users.** No real route is shadowed by default, no real user is blocked by a trick an outsider can play on them, and killing traps (memory bomb, tarbomb, file flood, hooks) answer only automated clients on unusual paths; a browser never receives one.
3. **Small and fast.**
4. Better traps.

When two conflict, the lower number wins. If you are unsure whether something belongs here, stop and ask the human. "Nothing more, nothing less": a reverse proxy.

## Layout

```
src/main.rs        read the environment, start, exit codes
src/lib.rs         module list
src/config.rs      LESHY_* environment variables to a typed Config
src/proxy.rs       listening, forwarding, timeouts, limits, dashboard and metrics listeners
src/routes.rs      route table and bounded OpenAPI path parsing
src/trap.rs        the trap catalog and path matching
src/secret.rs      minting and recognising fake secrets
src/flags.rs       the bounded in-memory table of flagged clients
src/verdict.rs     pure decision: forward, decoy or block
src/telemetry.rs   JSON log lines and Prometheus metrics
src/dashboard.rs   bounded catch ring and escaped read-only HTML
src/decoys.rs      decoy catalog bodies and fallbacks
src/maze.rs        maze pages, folders, datasets, robots and tarpit timing
src/detection.rs   probe signals, actor classes, waves and fingerprint breadth
src/interactive.rs bounded parsers and fake auth, GraphQL, MCP, registry, cloud
src/hooks.rs       lure hook endpoints and the stop page
src/actions.rs     form proof, sequences, duration helpers
src/confusion.rs   misleading notes for flagged agents
src/slowdown.rs    retry hints, job polling, long listings, stalled downloads
src/reply.rs       fixed response shape for local replies
openspec/          specs (what it does) and changes (what we are changing)
.agents/skills/    skills; .claude/skills is a symlink to it
scripts/checks.sh  repo rules a machine can check
```

## Rules

- **Spec first** for any change in behaviour: open an OpenSpec change (`openspec-propose`) before writing code.
- **No new dependency** without the human's agreement. `scripts/checks.sh` holds the allowlist.
- **No `unsafe`, no `unwrap`/`expect`/`panic!`, no indexing** outside tests. Held by `Cargo.toml` lints. Never `#[allow]`; fix the cause.
- **Pure core, IO at the edge.** Only `proxy.rs`, `telemetry.rs` and `main.rs` do IO.
- **No comments by default.** Allowed: `spec:` links and `why:` for a non-obvious constraint. A `///` line where a public contract is not visible from the signature.
- **No em-dash** anywhere. **Markdown is never hard-wrapped.**

These rules win over any skill that disagrees with them (`rust-best-practices` allows `#[expect]`; this repo does not).

## Done means

`make gates` passes, and for anything on the request path you ran the binary against a real upstream (the `verify` skill) and said what you saw.

## Skills

`rust-best-practices`, `attack-surface` (read before touching the request path or dependencies), `verify`, `openspec` and its `openspec-*` steps.
