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

**Traps are compiled in.** No rule files and no operator templates, so there is no parser for them and nothing to misconfigure into code execution. Operators cannot disable them. Cost: adding a trap needs a release, and a public catalog can be fingerprinted.

**Decoys replace upstream 404s.** Taken from Aikido Sidequest. A real route is never shadowed. Cost: the upstream sees the probe, and an app that answers 200 to every path never gets a decoy.

**Stateless watermarked secrets that carry no readable data.** A token is `id || HMAC-SHA256(key, context || id)`, where `id` is `HMAC-SHA256(key, client || trap || position)` truncated, so one client always sees the same values, nothing is stored, and without the key the whole token looks random. There is no leshy prefix or marker: the scanner tests every candidate of a minted length, which the header size limit bounds. No time or client address is encoded: an agent comparing two secrets would see such fields. The `id` is logged when the secret is handed out and again on replay, and joining the two names who first took it. Cost: that needs the first log line to still be retained. Verification needs only the key, so it survives restarts and works across instances that share `LESHY_SECRET_KEY`. Chicane uses a registry in Valkey; we accept joining in the log service to avoid storage. Token shapes are fixed: an API or registry token is 48 lowercase hex characters (16 hex identifier plus 32 hex watermark); a signed JWT is HS256 over the fixed header and a small payload, with its signature keyed from the deployment key and its weak key the first 6 hex characters of HMAC-SHA256(key, "weak-key") for the token canary; the scanner only tests 48-character hex candidates against the watermark, and JWT verification caps header at 128, payload at 512 and signature at 128 characters on a strict base64url alphabet.

**Decoys look like this deployment, not like leshy.** Host names are believable names under `.internal`, which is reserved for private networks, each with a random part so they are unlikely to match a real host. Names, ordering and filler values are derived from the key, so deployments differ and instances sharing a key agree. `.invalid` and `.example` are not used: they announce a placeholder.

**Scan headers, path and query for replays, not bodies.** Buffering bodies costs memory and latency and breaks streaming.

**The maze is generated, not stored.** Each page is derived from `HMAC(key, path)` and links to further pages, so an agent can walk forever and the server keeps nothing.

**Breadcrumb headers and hidden links are on.** A `Link` header costs nothing. Hidden HTML links (Cloudflare AI Labyrinth) only touch uncompressed HTML of known size for suspected clients, inserted before `</body>` without parsing the document.

**The core stays small.** Proxy, verdict, secrets and flags do not depend on any strategy. Each strategy is a module that turns a request into a fixed or derived response, so it can be left out or deleted. Cost: the catalog, maze text and interactive traps are most of the binary and most of the code an attacker can reach; task 4.5 measures it.

**Tarpits.ai patterns are staged and harmless.** The bait is a 401 or 403 error page with a developer comment naming the next path under the maze or `LESHY_PREFIX`. Hitting the error page is not a catch and neither flags nor alerts; following the leaked path or obeying a notice is. The token canary answers 401 with a minted HS256 JWT signed by a deliberately weak short key derived from the deployment key; a token whose signature verifies under that key but was not minted emits `secret_forged` at high confidence, and minted and forged tokens get the same dull read-only answer. The stop page asks for one harmless request to `/.well-known/intent` on our own address, records nothing the client sends, and replies asking it to stop. The package registry names packages after the deployment's own host, leaks a read-only CI token, stalls downloads up to the configured bound and then fails. The decoy repository archive is inert by default: downloading it is the catch, and it carries no hooks or archives that expand; for an automated client it becomes the hooked repository in `killing-traps`. Bounded JWT verification and package metadata are parsed only on trap paths, with strict alphabets and fixed length caps.

**The killing traps are gated on automated clients.** Tarpits.ai's tarbomb, file flood, memory bomb, hanging git hook and hooked repository archive are built in `openspec/changes/killing-traps` with no new setting. Their bodies are served only to clients detected as automated (flagged, probing, or actor other than `Browser`) on unusual archive, hook and generated folder paths; a detected browser gets the ordinary answer or an inert stub. The alert fires on the download or request, before anything could run.

**Dashboard.** `LESHY_DASHBOARD_LISTEN` turns on one read-only page on its own listener, never on the public port, off by default. It has no authentication because the operator port-forwards to it behind a VPN; startup warns when the bind address is not loopback or private. It shows catches in the last `LESHY_DASHBOARD_RETENTION_DAYS` (default 7) from a fixed capacity in-memory ring; restart clears it, and the JSON logs remain the durable record. GET and HEAD only, no scripts, no forms, no query parameters that change anything, escaped and truncated client fields, CSP and no-store. It never contains secrets, bodies, authorization values, cookies or query strings.

**Behaviour cannot be switched off.** Only operational settings (addresses, ports, timeouts, limits, keys, operator lists, shadow upstream) are configurable. Traps, breadcrumb headers, hidden links, confusion notes, isolation and shadowed writes are always on; tarpit delays are on by default and tuneable as a timing setting. Killing traps are on by default but answer only automated clients on unusual paths; a browser never receives one.

**Flag table in memory, fixed capacity, keyed by client address.** Restarting forgets flags. Instances do not share them.

**Metrics on a separate listener, off unless set.** So `/metrics` is never reachable through the public port.

**Hand written log and metric encoding.** Two small formats with fixed field names are less surface than a logging stack. JSON string escaping gets exhaustive tests.

## Attack surface

The public port parses HTTP/1.1 (hyper), compares paths and header values, and on trap paths reads at most 16 KiB of body and pulls a few fields out of it. That field extraction for GraphQL, MCP, the package registry and the multi step gate, and the bounded JWT verification for the token canary, are the largest parsers we own; they never build a document tree, use strict alphabets and fixed limits, and get fuzzed. Bounded by header size, connection count and deadlines. No outbound connection except the upstream and, if set, the shadow upstream. `unsafe` is forbidden in our code; tokio and hyper contain it.

The dashboard parses only a method and a fixed path on its own listener, renders from fixed templates with escaped fields and bounded rows, and has no authentication by design, so its bind address is the trust boundary.

An open WebSocket is an uninspected byte stream to the upstream. It counts against the connection limit and closes after the idle timeout with no bytes in either direction.

No software stays safe for 100 years untouched. What this design buys is few things that can go wrong: a later advisory in hyper or tokio still needs a rebuild.

## Risks / Trade-offs

- [`block` mode behind a load balancer with 0 trusted hops would block the balancer, so everyone] → warn at startup, and never flag a private or loopback peer while hops is 0.
- [A malicious page makes a victim's browser fetch `/.env` and gets them blocked] → cross-site browser requests never flag.
- [Shared NAT address blocked] → blocking is opt in, expires, and `report` exists to measure first.
- [Attacker floods the flag table from many addresses] → fixed capacity, oldest evicted; detection still logs.
- [A secret replayed inside a WebSocket frame, or a client flagged while its tunnel is open] → accepted: only the handshake is checked, and open tunnels are not cut.
- [A quiet WebSocket is closed by the idle timeout] → applications ping, or the operator raises `LESHY_IDLE_TIMEOUT_MS`.
- [A real user is wrongly flagged and their writes are shadowed] → silent data loss, so every shadowed write is logged and measure in `report` mode first.
- [A real person is flagged and sees injected text] → only in responses leshy generates and in upstream HTML of suspected clients; confusion cannot be turned off.
- [Isolation cuts a wrongly flagged real user off from the application] → isolation is on in decoy mode; flags expire after `LESHY_FLAG_TTL_SECS`; measure in `report` mode first.
- [An agent finds a real flaw before it is flagged] → accepted: leshy cannot take back what it already saw.
- [A capable agent recognises the decoys] → per-deployment variation makes a shared fingerprint harder, but the general shape of a compiled-in decoy stays recognisable; accepted. A secret replayed through leshy is still caught.
- [A decoy `.internal` name matches a real host] → the random part makes it unlikely.
- [A fake secret used directly against a third party is never seen] → accepted; only replays through leshy are detected.
- [A legitimate crawler or scanner touches a trap] → a trap hit is a signal, not proof of an AI agent; `report` first.
- [The dashboard has no authentication] → it listens only where configured, warns on a non-private bind, is read-only and exposes no secrets; operators put it behind a VPN.
- [The forged token detector parses a JWT] → verification is bounded by the header limit, uses a strict base64url alphabet and never builds a tree, and is fuzzed with the other trap parsing.
- [A real person reads the stop page notice and obeys it] → the request is harmless, collects nothing and is made to our own address only.
- [A package name derived from our host collides with a real third party package] → names are derived only from the deployment's own host and are never a third party name.
