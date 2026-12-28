## Why

Tarpits.ai ships traps that end a probing agent's usefulness quickly: archives that expand far beyond their download size (memory bomb, tarbomb, file flood) and a leaked repository whose git and npm hooks hang or exhaust the reader, plus a standalone hanging git hook. The bootstrap change deliberately left these out. We now want parity with tarpits.ai without adding setup knobs: the traps are on by default like the rest of the catalog, sit on unusual paths a normal person does not visit, and their dangerous bodies are served only to clients already identified as automated. Walking the generated maze or following a staged error-page note is what marks a client as automated; a normal browser never receives a bomb or a hook.

## What Changes

- Memory bomb: `customers.json.gz` at unusual export and backup paths, and in the generated backup folders, which decompresses to a large JSON array of zeros.
- Tarbomb: `.tar.gz` archives at unusual backup and archive paths, and as `app.tar.gz` in the generated folders, which declare and expand to a 1 GiB zero filled file.
- File flood: `uploads.tar.gz` at unusual upload and share paths, and in the generated folders, a tar of 65,536 empty files.
- Hanging git hook: unusual `/.git/hooks/*` paths return a shell script that sleeps for a very long time.
- Hooked repository: for automated clients, the decoy repository archive is a gzipped tar carrying a git fsmonitor hook, a post-checkout hook and an npm preinstall script that parse a bundled memory bomb with python3, or sleep if python3 is absent; a detected browser still gets the inert archive.
- Killing trap bodies are served only to automated clients: flagged clients, clients with probe signals, and actors other than Browser. A browser gets the ordinary upstream answer or an inert stub. Every killing trap is a trap hit recorded before the response is sent, none is served in `report` mode, and the traps cannot be disabled.

## Capabilities

### New Capabilities

- `killing-traps`: archive bombs, hanging git hooks and the hooked decoy repository served only to automated clients.

### Modified Capabilities

- `decoy-catalog`: repository archive gains a hooked form for automated clients; backup archive decoys gain the bomb forms for automated clients.

## Out of scope

TLS termination, HTTP/2 and gRPC, upgrades other than WebSocket, inspecting bodies sent to the application, rule languages, LLM calls, shared state between instances, admin API, authenticated dashboard, charts or JavaScript, webhooks, bzip2 or xz archives (gzip only), payloads that call back from or exfiltrate from the visitor's machine, and cloud canaries already covered by `interactive-traps`. No new environment variable and no switch to disable traps: killing traps are always on and only the automated-client gate keeps a browser safe.

## Impact

No new dependency. New module `src/bombs.rs`; changes in `trap.rs`, `decoys.rs`, `maze.rs`, `proxy.rs`, `confusion.rs` and the bootstrap spec and strategy documents.
