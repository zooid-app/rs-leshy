# Design

## Context

See proposal.md for motivation and the route-ownership, configuration, decoys, interactive-traps and attack-detection specs for behavior. The current proxy classifies paths with `Trap::for_path_with_prefix` before forwarding, answers paths under `LESHY_PREFIX` and `LESHY_DECOY_WHEN=always` locally, and swaps upstream 404s for catalog traps. Detection, verdict and body capture all run before the upstream request.

The constraints are priorities from AGENTS.md: no new attack surface, no harm to real users, small and fast, better traps. IO remains in `proxy.rs`, `main.rs` and `telemetry.rs`; route matching and pattern parsing stay pure. No `unsafe`, indexing, panics or `#[allow]`. `serde_json` is the only new direct dependency and is added to the allowlist in `scripts/checks.sh` with the human's agreement.

## Goals / Non-Goals

**Goals:**

- Resolve route ownership from configured patterns and a private OpenAPI document without exposing that document.
- Keep the route table fresh with bounded background refresh and no per-path response cache.
- Forward every candidate trap path upstream first and preserve every response for routes the upstream owns.
- Keep body forwarding correct for owned large uploads and bounded for trap rendering.

**Non-Goals:**

- Method-level route matching, OpenAPI validation, schema generation, authentication or TLS fetching.
- Shared route or detection state across instances.
- Hiding an OpenAPI document that the main app itself serves publicly on its own port.
- Auto-discovering routes from upstream responses beyond the route table refresh.

## Decisions

### Route table is a pure, precompiled matcher

Add a pure module for route patterns and matching. Config patterns support exact segments, `{name}` single non-empty segment parameters and a trailing `/*` tail wildcard; OpenAPI `paths` keys are compiled with `{name}` parameters. Patterns are validated and compiled at startup with caps on length and count. Matching operates on the raw request path (query excluded, no percent decoding) so it agrees with `Trap::for_path` and is not a second decoder. The table groups patterns by first literal segment so common paths do not scan every route, and it only reads one immutable snapshot per request.

Alternatives considered: regex patterns (heavier and easy to make pathological), full URL glob matching (more syntax to validate), and percent-decoding paths (would create a second interpretation of the path and parser attack surface).

### Route table state and refresh

`Runtime` holds config patterns and an atomic snapshot of the OpenAPI routes behind a mutex, always read into a cloned `Arc<RouteTable>`. The table is authoritative when configured patterns are non-empty or an OpenAPI document with at least one valid path has loaded. If `LESHY_OPENAPI_URL` is configured but has never loaded, behavior falls back to the existing catalog rules.

A background task started by `proxy::run` fetches `LESHY_OPENAPI_URL` directly on startup and every `LESHY_OPENAPI_REFRESH_SECS`. It uses a dedicated HTTP client, a timeout from `LESHY_REQUEST_TIMEOUT_MS`, accepts only HTTP 200, reads at most 2 MiB, parses with `serde_json`, accepts at most 4096 valid `paths` keys, and installs the new table atomically. Fetch or parse failure keeps the last good table and writes one warning to stderr without printing the document. The task never accepts input from clients and never routes a public request to the OpenAPI host. The URL is validated at startup as an absolute `http://` URI without userinfo; it may use a different host and port from `LESHY_UPSTREAM`.

Alternatives considered: fetching through `LESHY_UPSTREAM` only (forces the document onto the public app), fetching on every request (attacker can amplify outbound traffic and add latency), caching per-path 200/404 outcomes (dynamic resources such as `/api/users/123` change and would be remembered incorrectly), and a custom JSON parser (more attack surface than `serde_json`).

### Ownership resolves the 404 ambiguity

`inspect_request` asks the route table before trap matching:

- `Some(true)` (owned): `trap` is cleared so no trap-path signal, trap event, breadcrumb or fallback decoy applies. The path is forwarded normally.
- `Some(false)` (unmatched with authoritative table): catalog trap matching still selects a tailored decoy for known probe paths; otherwise the path is only trap-eligible on upstream 404 and uses `Trap::Fallback`. It is not marked as a trap-path signal unless the catalog matched.
- `None` (no authoritative table): existing catalog trap matching, with the reserved-prefix and `always` local short-circuits removed.

`verdict::decide` always returns `Action::Forward` for trap candidates rather than `Action::Local`. `decoy_on_not_found` carries the trap to use if the upstream answers 404. Known routes get no `decoy_on_not_found` even when flagged or in `always` mode; `fake_error` substitution on 404 is also skipped for known routes. Explicit operator actions still apply: block lists, decoy hosts, shadow upstream, isolation, shadow writes and secret replays are unchanged and opt-in.

`finish_forward` remains the single 404 swap point. `forward_real` handles upstream connection failures: known routes return the normal 502 or 504; trap-eligible paths in non-report mode serve the trap as fallback.

Alternatives considered: trusting every upstream 404 as proof of an unknown route (breaks real routes with missing resources), keeping the reserved prefix local (blocks apps that use the same paths), and sending unknown paths straight to a trap (hides new routes until the next refresh and conflicts with real-time adaptation).

### Body forwarding for trap candidates

Trap candidate paths still capture a bounded prefix of the request body before the upstream check because local GraphQL, MCP, gate and auth traps need it if the upstream answers 404. `read_body_bounded` returns either the complete bytes or, when the limit is crossed, the captured prefix plus the remaining `Incoming` stream. `ProxyBody` gains a prefixed variant that emits the captured bytes first and then streams the rest, so owned endpoints receive the complete body unchanged. When the upstream answers 404, the trap renders from the bounded capture only; oversized bodies use the existing fixed trap response without reflecting the excess. Known routes skip capture entirely and stream the body unchanged.

Alternatives considered: buffering the entire body (unbounded memory), reading only 16 KiB and truncating uploads (corrupts real requests), and streaming first without capture (loses the body needed by interactive traps after a 404).

### OpenAPI exposure and attack surface

The OpenAPI URL is operator configuration only; no request header, query or path causes a fetch. The fetch destination is fixed, bounded by request timeout and 2 MiB, parsed by `serde_json`, and never logged or returned. Public traffic continues to use only `LESHY_UPSTREAM`; a separate internal port or host is the recommended deployment so attackers cannot see the route list. The new parser surface is limited to a bounded upstream document, and all client-facing path matching is a linear, allocation-light segment comparison against a precompiled table.

False positive impact: an owned route, including a dynamic template such as `/api/users/{id}` with a missing resource, keeps the app's exact 404 or error response and is not treated as a trap path. An unmatched path is forwarded first, so a new real route that returns non-404 is still proxied. If a real app route is missing from both configured patterns and OpenAPI and returns 404, a real client receives a trap; operators should include all frontend, static and API routes in the table or keep the route table disabled. Upstream failures on owned routes return 502 or 504 rather than a decoy.

## Risks / Trade-offs

- [OpenAPI refresh lags route deployment] -> Unknown paths are still forwarded first, so new non-404 routes work immediately; only 404s on routes missing from the table are trapped until refresh.
- [A stale OpenAPI document keeps a removed route in the table] -> Its upstream 404 is proxied unchanged for up to one refresh interval, favoring real-user safety over trapping that path.
- [Operator sets an empty or wrong OpenAPI URL] -> Startup continues, the last good table or configured patterns remain, and a warning is printed without exposing the document.
- [Extra outbound connection goes to the OpenAPI host] -> Destination is fixed operator HTTP config, fetched on a bounded schedule with a timeout and response cap, never driven by client input.
- [A real client hits a typo or asset missing from the route table and receives a decoy] -> Route completeness is the operator contract; documented route-table setup and existing trap disable/allow-path controls provide mitigation.
- [OpenAPI document served on the main app port remains visible] -> The design never publishes the internal document; deployments should bind it to a separate host or port, and a public app route remains the app's decision.

## Migration Plan

- Existing deployments with no new settings keep catalog behavior except that candidate trap paths are now checked upstream first; a catalog path the app really serves is no longer shadowed and a trap path costs one upstream request.
- `LESHY_DECOY_WHEN=always` now only widens 404 eligibility for non-table paths and no longer avoids the upstream check.
- Deployments using the reserved prefix should confirm the app does not own those paths, or add them to the route table.
- To adopt the route table, set `LESHY_APP_PATHS` and/or point `LESHY_OPENAPI_URL` at an internal host/port; rollback is removing those settings, which returns to catalog-only upstream-first behavior.
- Update the deployment example, README, demo and verification script alongside the binary; archive the OpenSpec change after `make gates` and real-upstream verification pass.
