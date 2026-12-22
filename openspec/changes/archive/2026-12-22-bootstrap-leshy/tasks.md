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
- [x] 4.3 Alerting guide: GCP log-based alert and Prometheus rule, tried for real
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
- [x] 10.6 Point a real agent at a test deployment and record what it falls for (verify skill)
