# Tasks

## 1. Dependency, configuration and route patterns

- [x] 1.1 Add `serde_json` to Cargo.toml and Cargo.lock, add it to the dependency allowlist in `scripts/checks.sh`, and verify `./scripts/checks.sh` and `cargo check --locked` pass.
- [x] 1.2 Add a pure route pattern module with exact segments, `{name}` parameters and a trailing `/*` tail, bounded pattern length/count and first-segment indexing, plus unit tests for matching, validation and invalid patterns; verify with `cargo test --locked routes`.
- [x] 1.3 Add `LESHY_APP_PATHS`, `LESHY_OPENAPI_URL` and `LESHY_OPENAPI_REFRESH_SECS` to Config with validation, redefine `LESHY_DECOY_WHEN=always` semantics, add config unit tests for valid and invalid values, and document the new variables in README; verify config tests and `make gates`.

## 2. OpenAPI route discovery

- [x] 2.1 Implement bounded OpenAPI path extraction with `serde_json` that takes only top-level `paths` keys, ignores other fields, rejects invalid JSON and caps document size at 2 MiB and paths at 4096, with unit tests for valid templates, invalid documents and caps; verify with `cargo test --locked openapi`.
- [x] 2.2 Add the runtime route table snapshot and background refresher in `src/proxy.rs` that fetches `LESHY_OPENAPI_URL` directly on its configured host and port, applies the request timeout, accepts only HTTP 200, updates atomically, keeps the last good table on failure and refreshes every configured interval; verify with a tokio test origin that returns an OpenAPI document and then changes it.
- [x] 2.3 Add an end-to-end test proving a separate OpenAPI port is fetched without exposing the document or routing public requests there, plus tests for a failed refresh keeping the previous table; verify with `cargo test --locked`.

## 3. Upstream-first trap handling

- [x] 3.1 Update request inspection and verdict logic so owned routes clear trap matching and decoy-on-404, authoritative route-table misses become trap candidates, reserved-prefix and `always` local short-circuits are removed, and explicit block/decoy-host/isolation/shadow-write/shadow-upstream/replay actions remain; extend verdict unit tests and verify with `cargo test --locked`.
- [x] 3.2 Change bounded body capture to preserve a prefix plus remaining stream, add a prefixed body variant, forward complete bodies for owned endpoints and oversized trap requests, and skip capture for known routes; add tests for a large body reaching a real endpoint and an oversized trap body reflecting no excess; verify with `cargo test --locked`.
- [x] 3.3 Make `forward_real` fall back to a decoy only for trap-eligible paths when the upstream is unreachable, return 502/504 for known routes, and route all upstream 404 swaps through the new eligibility rules; add tests and verify with `cargo test --locked`.
- [x] 3.4 Add end-to-end tests for upstream-first catalog paths, reserved-prefix paths owned by the app, `LESHY_DECOY_WHEN=always` never shadowing non-404 or owned routes, known route 404 preservation including OpenAPI templates, unmatched 404 trapping for all clients, no per-path caching when a path toggles 404/200/404, disabled trap behavior, and upstream failure fallback; update existing tests affected by upstream-first semantics; verify with `cargo test --locked`.

## 4. Documentation, demo and verification

- [x] 4.1 Update README configuration, route-ownership and deployment sections, docs/demo README and demo setup, any affected deployment examples and measurements or benchmark notes; verify no hard-wrapped Markdown or em dashes with `./scripts/checks.sh` and `git diff --check`.
- [x] 4.2 Extend `scripts/verify.sh` with real-upstream checks for a configured route, a route-table miss with 404 trap, a dynamic path template preserving 404, and a separate OpenAPI source not exposed publicly; verify the script passes against the release binary.
- [x] 4.3 Run `make gates`, `make bench` budget checks and `./scripts/verify.sh` against a real upstream, then verify the release binary against a real upstream with route-ownership settings as required by the verify skill.

## Workflow follow-up

- Sync the delta specs into `openspec/specs`, validate with `openspec validate --specs --strict`, and archive `route-aware-traps` after implementation and verification.
