## Design

Every byte from a client remains hostile. The fixes keep the existing pure core and IO edge split and add no parser tree, outbound destination or dependency.

## Request framing and headers

Hyper still frames HTTP/1.1 messages. Hyper itself rejects malformed or differing Content-Length and Transfer-Encoding framing and normalizes conflicting Content-Length with Transfer-Encoding and duplicate identical Content-Length by dropping Content-Length before the handler runs; the handler also rejects CONNECT, an HTTP/1.1 request with no Host or more than one Host, and malformed or conflicting framing if it ever reaches the handler. Request header sanitisation removes `http2-settings`, the standard and vendor forwarding identity headers (`Forwarded`, `X-Real-IP`, `X-Forwarded-Proto`, `X-Forwarded-Host`, `X-Forwarded-Port`, `X-Forwarded-Prefix`, `X-Forwarded-Server`, `X-Forwarded-Scheme`, `X-Forwarded-SSL`, `X-Original-Forwarded-For`) along with the existing hop-by-hop and Connection-nominated headers, then sets the forwarding headers itself. `X-Forwarded-For` receives the normalized peer address so a client cannot choose what the next hop trusts from the right.

## Client identity

`resolve_client` splits every `X-Forwarded-For` value on commas, keeps invalid entries in place, falls back to the peer when fewer entries than trusted hops exist or the selected entry is invalid, and normalises IPv4-mapped IPv6 addresses. CIDR matching and private/loopback detection use the normalised address. Private and loopback client addresses are never flagged, even when trusted hops are configured, so a proxy that omits or corrupts the forwarded address cannot cause every user behind it to be blocked, isolated or shadowed.

## Deadlines and connection accounting

Trap body reads wrap the bounded body read in the idle timeout and answer 408 on timeout. The public connection permit is moved into a spawned WebSocket tunnel so an upgraded tunnel keeps occupying a connection slot until it closes. The accept loop reaps completed connection tasks as they finish so a long-lived process does not accumulate one completed task per connection. Delayed response slots use a drop guard so a cancelled sleep releases the slot.

## Bounded state

The sequence tracker stores only paths named by configured rules, the detector stops growing per-client or per-fingerprint lists past their threshold, and the catch ring truncates each client field before storing it. Form-proof cookies are added only on successful or redirect responses and only when the upstream has not already set `session_proof`, checked by cookie name rather than by the presence of any Set-Cookie header.

## Reflection

Path values placed into JSON are restricted to a safe alphabet and length, and path values placed into HTML attributes are escaped. The form-proof cookie and headers remain validated by the HTTP header types.

## Attack surface and false positives

No dependency, endpoint, outbound call or runtime configuration is added. Rejecting malformed framing stops request smuggling; escaped fields stop content injection; private peer handling and specific cookie-name checks stop ordinary users behind a proxy from being flagged or losing their proof cookie. Tunnels and slow trap bodies now count against configured limits.
