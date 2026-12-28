---
name: attack-surface
description: Review rules that keep leshy from becoming a target. Use before adding a dependency, parsing anything a client sends, touching forwarding, headers, timeouts, decoys or logging, and when reviewing a diff that does.
---

# Attack surface

Assume every byte from a client is hostile, and that nobody will patch this binary for years.

## Ask of every change

1. Does it add a parser? Prefer not to parse. Match raw bytes exactly. The only bodies read are on trap paths, capped at 16 KiB.
2. Does it allocate in proportion to client input? Cap it first.
3. Does it keep state per client? The table is fixed size with eviction.
4. Does it wait on the client or the upstream? Every wait has a deadline.
5. Does it make an outbound connection other than to the configured upstream or shadow upstream? Not allowed.
6. Does it accept input that changes behaviour at runtime (admin API, reload, rule language)? Not allowed.
7. Does client input reach a log line, header or decoy body? Escape it for that sink, and truncate it.

## Forwarding

- Let hyper frame messages. Never build or splice HTTP by hand.
- Strip hop-by-hop headers and every header named in `Connection`, then set the forwarding headers yourself.
- Trust only the rightmost `LESHY_TRUSTED_PROXY_HOPS` entries of `X-Forwarded-For`.

## Decoys

- Static or derived from an HMAC. No reflection of request content beyond a checked protocol identifier.
- No leshy name, header or secret prefix anywhere a client can see.
- Text addressed to agents may confuse, stall or stop them. Never ask them to run, fetch, change or delete anything, or to send anything about themselves (`playbook.md`).
- No real company names, people or credentials. Host names are generated under `.internal` with a random part; never `.invalid` or `.example`, which give the decoy away.
- Nothing readable inside a fake secret: no time, address or counter.
- Always `Cache-Control: no-store`.
- Never a payload that runs code on, or damages, the visitor's machine, except the killing trap families in `killing-traps`: keep those static, bounded, on unusual paths and served only to automated clients, never to a detected browser.

## Dashboard

- Off unless `LESHY_DASHBOARD_LISTEN` is set and never on the public port.
- Read only: GET and HEAD, no auth, no forms, no query parameters that change anything, no mutations.
- Escaped and truncated client fields, fixed templates, bounded rows, CSP with no scripts, `no-store`.
- No secrets, bodies, cookies or query strings in the ring.

## Dependencies

The allowlist in `scripts/checks.sh` is the whole list. Adding to it needs the human, default features off, and a sentence in the change's design saying why writing it ourselves is worse. Do not hand-roll cryptography to avoid a dependency.
