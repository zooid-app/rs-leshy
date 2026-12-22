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

## 4. Operate

- [ ] 4.1 JSON events, with escaping tests
- [ ] 4.2 Metrics and health listener
- [ ] 4.3 Alerting guide: GCP log-based alert and Prometheus rule, tried for real
- [ ] 4.4 Static musl build, scratch image, cargo-deny in CI
- [ ] 4.5 Measure added latency, memory and binary size; publish the numbers
- [ ] 4.6 Run the binary against a real upstream (verify skill)
