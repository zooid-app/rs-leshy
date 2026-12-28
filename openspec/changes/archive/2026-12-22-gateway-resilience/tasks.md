# Tasks

- [x] Add reverse-proxy and detection-response resilience requirements and scenarios
- [x] Fix duplicate form-proof cookie and gate it to successful or redirect responses
- [x] Preserve exact body size framing on trap-path forwarding
- [x] Remove redundant header wrappers and unconditional form-proof path matching
- [x] Reject or normalize ambiguous framing, strip h2c upgrade headers, send origin-form WebSocket targets and never flag private or loopback clients
- [x] Build a 370-scenario deterministic suite and wire `make scenarios` into `make gates`
- [x] Update docs and run gates, verification, scenarios, benchmark, review and archive
