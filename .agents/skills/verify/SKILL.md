---
name: verify
description: Prove a change to leshy works by running the binary between a client and a real upstream. Use after any change to the request path, configuration, decoys, flags or telemetry, before calling it done.
---

# Verify

Run the binary between a client and a real upstream and check both sides of every switch you touched. `scripts/verify.sh` automates the full matrix below with a temporary `python3 -I -m http.server` upstream; run it first:

```sh
cargo build --release --locked
./scripts/verify.sh
```

It checks that a real path is unchanged, `/.env` becomes a decoy, replaying a decoy secret logs an ERROR `secret_replay` with its id and no whole secret, `/metrics` works only on the metrics listener, `/healthz` answers, robots and lures replay, slowdown polls and trophy, disabled traps, `report` mode changes nothing, allow lists, `block` mode and its zero-hops warning, decoy hosts, breadcrumbs, hidden links, tarpit timing, form proof and write shadowing, sequences, isolation and disruption, and shadow upstream with hooks staying local.

For a manual check:

1. Start an upstream you own: `python3 -I -m http.server 3000 --bind 127.0.0.1 --directory <empty temp dir>`.
2. Start leshy: `LESHY_UPSTREAM=http://127.0.0.1:3000 LESHY_LISTEN=127.0.0.1:8080 LESHY_METRICS_LISTEN=127.0.0.1:9464 LESHY_SECRET_KEY=<32 bytes> cargo run --release`.
3. With `curl -i`, check a real path is unchanged; `/.env` returns a decoy; replaying a 64 hex value from it logs a replay; the private `/metrics` counts both while public `/metrics` reaches the upstream.
4. Change behaviour under test with the matching `LESHY_*` variable and check both the default (off) and configured (on) response. Use public `X-Forwarded-For` with `LESHY_TRUSTED_PROXY_HOPS=1` when a test needs a client that can be flagged.
5. Stop only the processes you started. Report the commands and what came back, including anything that did not match the specification.

For an end-to-end strategy demo with a scripted agent, run `python3 scripts/agent-run.py`; the latest transcript and a live agent report are in `docs/agent-run.md`. Run `make gates` before calling any change done.
