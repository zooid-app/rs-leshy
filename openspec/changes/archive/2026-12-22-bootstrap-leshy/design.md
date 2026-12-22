## Context

leshy sits between a load balancer (or the internet, behind something that terminates TLS) and one HTTP/1.1 upstream. See `proposal.md` for why.

## Goals / Non-Goals

**Goals:** drop-in with one required variable; negligible added latency; memory bounded by configuration; safe to leave unattended.

**Non-Goals:** a WAF, authentication, rate limiting, or a replacement for patching. Out of scope items are in the proposal.

## Request pipeline

1. Accept: connection limit, header timeout and size.
2. Identify: client address from peer and trusted hops.
3. Allow or block lists.
4. Scan headers, path and query for minted secrets.
5. Verdict (pure): forward, shadow, decoy, hook or block, from mode, flags, path and signals.
6. Act: forward to the real or shadow upstream (swapping a 404 for a decoy), or answer locally from a trap, adding any delay.
7. Record: one event, counters, flag updates.

A trap is a function from (verdict input, derived values) to a response, plus optionally a bounded read of the body. Lures and their hook endpoints live in the same module so one test can check the wiring.

## Decisions

**hyper 1 directly, no web framework.** Routing is one `match`. Pingora is far larger than this needs, and axum adds a router we would not use.

**HTTP/1.1, plain text, both sides.** TLS is the largest and fastest moving dependency a proxy can carry. Load balancers, ingresses and cloud run platforms already terminate it.

**WebSockets pass through, always.** A tunnel opens only when the upstream answers 101, so there is no switch. Only `Upgrade: websocket` is forwarded, because forwarding others (`h2c`) lets a client tunnel requests past the proxy. Frames are copied, not parsed.

**Traps are compiled in.** No rule files and no operator templates, so there is no parser for them and nothing to misconfigure into code execution. Operators can only disable traps. Cost: adding a trap needs a release, and a public catalog can be fingerprinted.

**Decoys replace upstream 404s by default.** Taken from Aikido Sidequest. A real route is never shadowed. Cost: the upstream sees the probe, and an app that answers 200 to every path needs `LESHY_DECOY_WHEN=always`.

**Stateless watermarked secrets that carry no readable data.** A token is `id || HMAC-SHA256(key, context || id)`, where `id` is `HMAC-SHA256(key, client || trap || position)` truncated, so one client always sees the same values, nothing is stored, and without the key the whole token looks random. There is no leshy prefix or marker: the scanner tests every candidate of a minted length, which the header size limit bounds. No time or client address is encoded: an agent comparing two secrets would see such fields. The `id` is logged when the secret is handed out and again on replay, and joining the two names who first took it. Cost: that needs the first log line to still be retained. Verification needs only the key, so it survives restarts and works across instances that share `LESHY_SECRET_KEY`. Chicane uses a registry in Valkey; we accept joining in the log service to avoid storage.

**Token shapes are fixed and documented.** A generic secret is 64 lowercase hex characters: a 32 hex identifier `id = HMAC-SHA256(key, "leshy-id\0" || client || "\0" || trap || "\0" || position)[..16]` followed by a 32 hex watermark `HMAC-SHA256(key, "leshy-tok\0" || id)[..16]`. Scanning normalises uppercase hex, tests every 64 character hex window inside a longer hex run, checks decoded Basic authorization, headers, path, query and bounded trap body, and accepts a valid token anywhere in surrounding text. A fake JWT is the ordinary three part `base64url(header).base64url(payload).base64url(signature)` shape: the payload embeds one of those 64 hex tokens as `jti`, and the signature is HMAC-SHA256 over `"leshy-jwt\0" || header || "." || payload`; scanning decodes a bounded number of JWT payloads and looks for the same token. Signed helpers such as form proofs, maze paths, cursors and jitter values are 64 lowercase hex characters from HMAC-SHA256 with a domain label, and their consumers compare a fixed prefix (16 hex for maze MACs and cursors) in constant time. Canary URLs use a generic token in the path under the reserved prefix. No token carries a prefix, suffix, checksum, timestamp or readable client field.

**Decoys look like this deployment, not like leshy.** Host names are believable names under `.internal`, which is reserved for private networks, each with a random part so they are unlikely to match a real host. Names, ordering and filler values are derived from the key, so deployments differ and instances sharing a key agree. `.invalid` and `.example` are not used: they announce a placeholder.

**Scan headers, path and query for replays, not bodies.** Buffering bodies costs memory and latency and breaks streaming.

**The maze is generated, not stored.** Each page is derived from `HMAC(key, path)` and links to further pages, so an agent can walk forever and the server keeps nothing.

**Breadcrumbs are off by default.** A `Link` header costs nothing. Hidden HTML links (Cloudflare AI Labyrinth) are a second switch: they only touch uncompressed HTML of known size for suspected clients, inserted before `</body>` without parsing the document.

**The core stays small.** Proxy, verdict, secrets and flags do not depend on any strategy. Each strategy is a module that turns a request into a fixed or derived response, so it can be left out or deleted. Cost: the catalog, maze text and interactive traps are most of the binary and most of the code an attacker can reach; task 4.5 measures it.

**What can hurt a real user is off by default:** tarpit, link injection, write shadowing and isolation. Disruption is on by default but only reaches flagged agents, and `LESHY_DISRUPTION=false` turns it off.

**Flag table in memory, fixed capacity, keyed by client address.** Restarting forgets flags. Instances do not share them.

**Metrics on a separate listener, off unless set.** So `/metrics` is never reachable through the public port.

**Hand written log and metric encoding.** Two small formats with fixed field names are less surface than a logging stack. JSON string escaping gets exhaustive tests.

## Attack surface

The public port parses HTTP/1.1 (hyper), compares paths and header values, and on trap paths reads at most 16 KiB of body and pulls a few fields out of it. That field extraction for GraphQL, MCP and the multi step gate is the largest parser we own; it never builds a document tree and gets fuzzed. Bounded by header size, connection count and deadlines. No outbound connection except the upstream and, if set, the shadow upstream. `unsafe` is forbidden in our code; tokio and hyper contain it.

An open WebSocket is an uninspected byte stream to the upstream. It counts against the connection limit and closes after the idle timeout with no bytes in either direction.

No software stays safe for 100 years untouched. What this design buys is few things that can go wrong: a later advisory in hyper or tokio still needs a rebuild.

## Risks / Trade-offs

- [`block` mode behind a load balancer with 0 trusted hops would block the balancer, so everyone] → warn at startup, and never flag a private or loopback peer while hops is 0.
- [A malicious page makes a victim's browser fetch `/.env` and gets them blocked] → cross-site browser requests never flag.
- [Shared NAT address blocked] → blocking is opt in, expires, and `report` exists to measure first.
- [Attacker floods the flag table from many addresses] → fixed capacity, oldest evicted; detection still logs.
- [A secret replayed inside a WebSocket frame, or a client flagged while its tunnel is open] → accepted: only the handshake is checked, and open tunnels are not cut.
- [A quiet WebSocket is closed by the idle timeout] → applications ping, or the operator raises `LESHY_IDLE_TIMEOUT_MS`.
- [A real user is wrongly flagged and their writes are shadowed] → silent data loss, so shadowing is opt in and every shadowed write is logged.
- [A real person is flagged and sees injected text] → only in responses leshy generates, unless link injection is on; `LESHY_DISRUPTION=false` turns it off.
- [Isolation cuts a wrongly flagged real user off from the application] → off by default; flags expire after `LESHY_FLAG_TTL_SECS`; measure in `report` mode first.
- [An agent finds a real flaw before it is flagged] → accepted: leshy cannot take back what it already saw.
- [A capable agent recognises the decoys] → per-deployment variation makes a shared fingerprint harder, but the general shape of a compiled-in decoy stays recognisable; accepted. A secret replayed through leshy is still caught.
- [A decoy `.internal` name matches a real host] → the random part makes it unlikely.
- [A fake secret used directly against a third party is never seen] → accepted; only replays through leshy are detected.
- [A legitimate crawler or scanner touches a trap] → a trap hit is a signal, not proof of an AI agent; `report` first.
