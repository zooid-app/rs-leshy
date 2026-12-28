## Context

The bootstrap change excluded tarpits.ai's killing traps to protect real visitors. This change adds them the same way as every other trap, with no new setting. The dangerous responses are gated on the existing automated client detection, so a normal browser never receives an archive bomb or a hook.

## Goals / Non-Goals

**Goals:** parity with tarpits.ai's memory bomb, tarbomb, file flood, leaked repository and git hook; valid standard gzip and tar output with no new dependency; bounded server memory, CPU and response size; no new configuration; browsers stay safe by detection and by paths no person visits.

**Non-Goals:** bzip2 or xz, cloud canaries (already covered), payloads that call back, persistence, or anything that damages the leshy host.

## Decisions

**No new configuration, no off switch.** Killing traps are in the catalog and always on like the others; there is no environment variable that enables or disables traps or any other behaviour. Setup stays one environment variable.

**Dangerous bodies go only to automated clients.** A request is automated when its actor class is `ai_agent`, `script` or `unknown`. A `Browser` actor is never automated, even when flagged or probing, so a detected browser on a killing trap path or folder file is forwarded upstream or given the inert stub; it never receives a bomb or a hook. The hidden maze folder paths and the unusual archive and hook paths mean a person would not find them anyway, so detection and paths back each other up.

**Gzip is written by hand in `src/bombs.rs`.** No compression crate is on the dependency allowlist. The encoder emits RFC 1952 gzip frames with RFC 1951 deflate blocks: a stored block for the small literal prefix, a dynamic Huffman block whose only symbols are length 258 and one distance for the repeating body, and a stored block for the trailer. Ratios stay near the DEFLATE limit of 1032:1. The hooked repository archive uses gzip stored blocks because its inner memory bomb is already compressed.

**Payloads are static and cached with `LazyLock`.** No client input reaches a payload. Memory is bounded: about 0.5 MiB for the memory bomb, about 1 MiB for the tarbomb and about 1 to 2 MiB for the file flood, allocated only after a killing trap is first hit. Each request copies one bounded `Vec<u8>` into the existing reply path.

**Memory bomb content is a valid JSON array of zeros.** Compression is about 1032:1, so the roughly 0.5 MiB download expands to about 492 MiB of JSON and to gigabytes once parsed into integer or object structures by a client. The attachment is named `customers.json.gz`.

**Tarbomb is one tar entry with a 1 GiB zero size.** The gzip stream expands to the 512 byte header, one gibibyte of zeros and the 1024 byte tar trailer. The declared file size fits the standard 11 digit octal field.

**File flood is a tar of 65,536 empty files.** Headers share a template; a small previous header matcher and fixed Huffman codes keep the archive around 1 to 2 MiB while it expands to about 32 MiB and 65,536 inodes.

**Hooks and the leaked repository.** For an automated client the decoy repository archive is a gzipped tar with `.git/config` setting `core.fsmonitor` to `.git/hooks/fsmonitor-watchman`, a post-checkout hook and a `package.json` preinstall script. The fsmonitor hook sleeps 99,999 seconds; post-checkout and preinstall parse the bundled `exports/customers.json.gz` with python3 and otherwise sleep. `/.git/hooks/*` paths return a sleeping shell script. A trap hit is recorded before the response is sent. A browser still receives the inert archive.

**CRC and sizes without expanding huge arrays.** Direct CRC32 plus `crc32_combine` style GF(2) matrix exponentiation computes the gzip trailer over repeated blocks in logarithmic time. Every payload is deterministic.

## Attack surface

No new parser reads client input. The new trap paths are exact string matches in the existing catalog and folder validation. Payloads are constant for the process, generated once, and bounded (at most about 2 MiB compressed; 1 GiB logical tar expansion). Connection, header, body and timeout limits are unchanged. Binary replies skip agent confusion injection so a gzip stream is never rewritten.

## What a false positive does

A real browser is classified `Browser` and receives no bomb or hook. A real person using curl or a script is classified `Script` and could download a bomb by visiting one of the unusual archive or hook paths directly, or by walking a generated maze path; the download itself is harmless until unpacked or run, and the trap hit fires on the request. That matches tarpits.ai's model where following a hidden agent-only path is the evidence of automation.

## Risks / Trade-offs

- [A human with a script-like client guesses a killing trap path] -> the client is indistinguishable from a scanner and can download the bomb; the trap hit is logged and the archive is still not unpacked by the browser path.
- [An attacker requests a bomb path repeatedly to spend leshy CPU] -> payloads are generated once with `LazyLock`; each response only copies a bounded static buffer, and connection limits bound concurrency.
- [The fixed Huffman flood archive is larger than a tuned dynamic encoder] -> accepted; still bounded to a few MiB.
- [Python may not exist on the visitor] -> hooks fall back to `sleep 99999`, the same time wasting effect as the git hook trap.
