---
name: attack-surface
description: Review rules that keep leshy from becoming a target. Use before adding a dependency, parsing anything a client sends, touching forwarding, headers, timeouts, decoys or logging, and when reviewing a diff that does.
---

# Attack surface

Assume every byte from a client is hostile, and that nobody will patch this binary for years.

## Ask of every change

1. Does it add a parser? Prefer not to parse. Match raw bytes exactly.
2. Does it allocate in proportion to client input? Cap it first.
3. Does it keep state per client? The table is fixed size with eviction.
4. Does it wait on the client or the upstream? Every wait has a deadline.
5. Does it make an outbound connection other than to the configured upstream? Not allowed.
6. Does it accept input that changes behaviour at runtime (admin API, reload, rule language)? Not allowed.
7. Does client input reach a log line, header or decoy body? Escape it for that sink, and truncate it.

## Forwarding

- Let hyper frame messages. Never build or splice HTTP by hand.
- Strip hop-by-hop headers and every header named in `Connection`, then set the forwarding headers yourself.
- Trust only the rightmost `LESHY_TRUSTED_PROXY_HOPS` entries of `X-Forwarded-For`.

## Decoys

- Static or derived from an HMAC. No reflection of request content.
- No real company names, people or credentials. Host names are generated under `.internal` with a random part; never `.invalid` or `.example`, which give the decoy away.
- Nothing readable inside a fake secret: no time, address or counter.
- Always `Cache-Control: no-store`.
- Never a payload that runs code on, or damages, the visitor's machine.

## Dependencies

The allowlist in `scripts/checks.sh` is the whole list. Adding to it needs the human, default features off, and a sentence in the change's design saying why writing it ourselves is worse. Do not hand-roll cryptography to avoid a dependency.
