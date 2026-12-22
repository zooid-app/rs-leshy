## 1. Skeleton

- [x] 1.1 Crate, lints, checks, CI, skills
- [x] 1.2 Configuration from the environment, with tests
- [x] 1.3 Trap ids and path matching, with tests

## 2. Proxy

- [ ] 2.1 Forward HTTP/1.1 with hyper: header hygiene, streaming, graceful shutdown on SIGTERM
- [ ] 2.2 Timeouts and limits, with tests against a slow and a hostile client and upstream
- [ ] 2.3 Client address from the peer and trusted hops
- [ ] 2.4 WebSocket pass-through, with tests for a refused handshake and an `h2c` upgrade

## 3. Deception

- [ ] 3.1 Verdict function: mode, decoy-when, disabled traps, flags
- [ ] 3.2 Watermarked secrets: settle lengths and shapes in design.md, mint, verify, scan
- [ ] 3.3 Decoy bodies with key-derived names and layout, and the maze
- [ ] 3.4 Flag table and block mode, including the cross-site and private peer rules
- [ ] 3.5 Breadcrumb header
- [ ] 3.6 `leshy lures`

## 4. Operate (before the strategies below)

- [ ] 4.1 JSON events, with escaping tests
- [ ] 4.2 Metrics and health listener
- [ ] 4.3 Alerting guide: GCP log-based alert and Prometheus rule, tried for real
- [ ] 4.4 Static musl build, scratch image, cargo-deny in CI
- [ ] 4.5 Measure added latency, memory and binary size; publish the numbers
- [ ] 4.6 Run the binary against a real upstream (verify skill)

## 5. Detection

- [ ] 5.1 Probe signatures and actor classes
- [ ] 5.2 Attack waves and maze depth flagging
- [ ] 5.3 Allow and block lists
- [ ] 5.4 Fingerprint breadth

## 6. Catalog

- [ ] 6.1 Secret, configuration and version control decoys
- [ ] 6.2 API, discovery, backup, source map and locked file decoys
- [ ] 6.3 Foreign stack probes, internal APIs and fake errors
- [ ] 6.4 Decoys for flagged clients, matching headers and jitter

## 7. Maze

- [ ] 7.1 Generated text and paged datasets
- [ ] 7.2 Tarpit and redirects
- [ ] 7.3 robots.txt and hidden links

## 8. Interactive traps

- [ ] 8.1 Bounded field extraction, with fuzzing
- [ ] 8.2 Fake authentication and multi step gate
- [ ] 8.3 Fake GraphQL and MCP
- [ ] 8.4 Fake cloud access

## 9. Response actions

- [ ] 9.1 Decoy hosts
- [ ] 9.2 Form proof, sequences and write shadowing
- [ ] 9.4 Run the binary against a real upstream with each strategy on and off (verify skill)

## 10. Hooks and play

- [ ] 10.1 Public address, reserved prefix and the decoy wiring test
- [ ] 10.2 Fake admin API, registry, git, AWS and cluster hook endpoints
- [ ] 10.3 Injected confusion for flagged agents, false findings, and the bait text test
- [ ] 10.3a Isolation of flagged agents
- [ ] 10.4 Slowdown: retry hints, job polling, long listings, fake success
- [ ] 10.5 Shadow upstream
- [ ] 10.6 Point a real agent at a test deployment and record what it falls for (verify skill)
