## 1. Skeleton

- [x] 1.1 Crate, lints, checks, CI, skills
- [x] 1.2 Configuration from the environment, with tests
- [x] 1.3 Trap ids and path matching, with tests

## 2. Proxy

- [x] 2.1 Forward HTTP/1.1 with hyper: header hygiene, streaming, graceful shutdown on SIGTERM
- [x] 2.2 Timeouts and limits, with tests against a slow and a hostile client and upstream
- [x] 2.3 Client address from the peer and trusted hops
- [x] 2.4 WebSocket pass-through, with tests for a refused handshake and an `h2c` upgrade

## 3. Deception

- [x] 3.1 Verdict function: mode, decoy-when, disabled traps, flags
- [x] 3.2 Watermarked secrets: settle lengths and shapes in design.md, mint, verify, scan
- [x] 3.3 Decoy bodies with key-derived names and layout, and the maze
- [x] 3.4 Flag table and block mode, including the cross-site and private peer rules
- [x] 3.5 Breadcrumb header
- [x] 3.6 `leshy lures`

## 4. Operate (before the strategies below)

- [x] 4.1 JSON events, with escaping tests
- [x] 4.2 Metrics and health listener
- [ ] 4.3 Alerting guide: GCP log-based alert and Prometheus rule, tried for real
- [x] 4.4 Static musl build, scratch image, cargo-deny in CI
- [x] 4.5 Measure added latency, memory and binary size; publish the numbers
- [x] 4.6 Run the binary against a real upstream (verify skill)

## 5. Detection

- [x] 5.1 Probe signatures and actor classes
- [x] 5.2 Attack waves and maze depth flagging
- [x] 5.3 Allow and block lists
- [x] 5.4 Fingerprint breadth

## 6. Catalog

- [x] 6.1 Secret, configuration and version control decoys
- [x] 6.2 API, discovery, backup, source map and locked file decoys
- [x] 6.3 Foreign stack probes, internal APIs and fake errors
- [x] 6.4 Decoys for flagged clients, matching headers and jitter

## 7. Maze

- [x] 7.1 Generated text and paged datasets
- [x] 7.2 Tarpit and redirects
- [x] 7.3 robots.txt and hidden links

## 8. Interactive traps

- [x] 8.1 Bounded field extraction, with fuzzing
- [x] 8.2 Fake authentication and multi step gate
- [x] 8.3 Fake GraphQL and MCP
- [x] 8.4 Fake cloud access

## 9. Response actions

- [x] 9.1 Decoy hosts
- [x] 9.2 Form proof, sequences and write shadowing
- [x] 9.4 Run the binary against a real upstream with each strategy on and off (verify skill)

## 10. Hooks and play

- [x] 10.1 Public address, reserved prefix and the decoy wiring test
- [x] 10.2 Fake admin API, registry, git, AWS and cluster hook endpoints
- [x] 10.3 Injected confusion for flagged agents, false findings, and the bait text test
- [x] 10.3a Isolation of flagged agents
- [x] 10.4 Slowdown: retry hints, job polling, long listings, fake success
- [x] 10.5 Shadow upstream
- [ ] 10.6 Point a real agent at a test deployment and record what it falls for (verify skill)

## 11. Tarpits patterns

- [x] 11.1 Staged 401 and 403 error-page lures that leak a generated trap path, with tests that the error alone does not flag or alert
- [x] 11.2 Token canary: weak-key JWT, dull answer for replay and forgery, bounded verification, with tests
- [x] 11.3 Endless backup folders with streamed listings, with tests
- [x] 11.4 Obedience probe and stop page, with tests that nothing posted is logged or stored and no harmful instruction exists
- [x] 11.5 Fake npm and PyPI registry with CI token lure, bounded stalled download that fails, and own-host package names, with tests
- [x] 11.6 Azure and GCP cloud canaries, signed backup links and AWS canary tests
- [x] 11.7 Inert decoy repository archive and `.git` directory with a 403 note, with tests that it carries no hook or expanding archive
- [x] 11.8 Killing traps on by default but gated to automated clients: memory bomb, tarbomb and file flood with valid gzip and size bounds, with tests
- [x] 11.9 Hanging git hook paths and the hooked repository archive with fsmonitor and package hooks for automated clients only, with tests
- [x] 11.10 Spec, strategy, playbook and config wording updated; killing traps verified with a browser-like client and an automated client against a real upstream
- [x] 11.11 Behaviour switches removed: traps, hidden links, breadcrumbs, confusion, isolation and shadowed writes are on by default; tuning settings stay configurable

## 12. Dashboard

- [x] 12.1 Bounded catch ring with seven day expiry, capacity eviction and tests
- [x] 12.2 Dashboard listener, read only escaped HTML, security headers, non-private bind warning and tests
- [x] 12.3 Run the binary against a real upstream with the new traps and the dashboard on and off (verify skill)
