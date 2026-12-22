# Proposal

## Why

Leshy's compiled-in trap paths can collide with real application routes and a 404 on a real route can mean a missing resource rather than a missing route. Real clients must keep the app's real response, while agents probing paths the app does not own should still meet traps. A route table learned from a private OpenAPI document or configured patterns, combined with forwarding every candidate path upstream first, removes the path conflict without caching dynamic resource state.

## What Changes

- Add `LESHY_APP_PATHS` to declare upstream-owned path patterns, including exact paths, `{param}` single-segment templates and a trailing `/*` prefix wildcard.
- Add `LESHY_OPENAPI_URL` and `LESHY_OPENAPI_REFRESH_SECS` to fetch an OpenAPI document from a separate internal host or port directly from leshy, never through the public listener. Only the `paths` keys become route patterns; the document is never exposed to clients.
- Add a bounded route table refresher that updates patterns atomically, keeps the last good table on failure, and never caches per-request 200 or 404 outcomes. Unknown paths are still checked against the upstream on every request.
- Change trap handling to forward first for every candidate path, including catalog paths, the reserved `LESHY_PREFIX` and `LESHY_DECOY_WHEN=always`. A non-404 upstream response is proxied unchanged. Known route templates keep their upstream 404 semantics. An unowned or unmatched path that returns 404 becomes a trap.
- Keep upstream-failure fallback to a decoy for trap candidates, while known routes return the upstream error.
- **BREAKING**: `LESHY_DECOY_WHEN=always` no longer answers a trap path locally before checking the upstream; it widens 404 trap eligibility to non-catalog paths, but never shadows a non-404 response or a route in the route table.
- Add `serde_json` to the dependency allowlist for bounded, standard OpenAPI parsing.
- Update unit and end-to-end tests, README, measurements or deployment docs, the demo, and `scripts/verify.sh`.

Out of scope: shared detection state across instances, method-level route matching, authenticated or HTTPS OpenAPI fetching, watching the app process for route changes, and hiding an OpenAPI document that the application itself deliberately serves on its public port.

## Capabilities

### New Capabilities

- `route-ownership`: Configured patterns and an internal OpenAPI document define the routes the upstream owns, with bounded refresh and no per-request path caching.

### Modified Capabilities

- `configuration`: New route table, OpenAPI URL and refresh settings, plus revised `LESHY_DECOY_WHEN` semantics.
- `decoys`: Forward candidate traps first, preserve known-route 404s, and trap unmatched 404s.
- `interactive-traps`: Bounded body capture still applies to trap responses, while the full body reaches the upstream when ownership is checked.
- `attack-detection`: A path confirmed as an upstream route is not treated as a trap-path probe.

## Impact

Affected code: `src/config.rs`, `src/verdict.rs`, `src/proxy.rs`, new route table logic, `Cargo.toml`, `Cargo.lock`, `scripts/checks.sh`, `tests/proxy_e2e.rs`, `scripts/verify.sh`, `scripts/bench.py` if config coverage requires it, README, demo and deployment docs. New direct dependency: `serde_json` for OpenAPI JSON parsing. No database, admin API or third-party service is added, and the only new outbound destination is the operator-configured `LESHY_OPENAPI_URL` on the internal network.
