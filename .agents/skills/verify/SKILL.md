---
name: verify
description: Prove a change to leshy works by running the binary between a client and a real upstream. Use after any change to the request path, configuration, decoys, flags or telemetry, before calling it done.
---

# Verify

The proxy is not implemented yet (`openspec/changes/bootstrap-leshy/tasks.md`). Until task 2 lands, `make gates` is all there is to verify.

1. Start an upstream you own: `python3 -I -m http.server 3000 --bind 127.0.0.1 --directory <empty temp dir>`.
2. `LESHY_UPSTREAM=http://127.0.0.1:3000 LESHY_LISTEN=127.0.0.1:8080 LESHY_METRICS_LISTEN=127.0.0.1:9464 cargo run --release`
3. With `curl -i`, check: a real path is unchanged; `/.env` returns a decoy; replaying a value from it logs a replay; `/metrics` counts both.
4. Change behaviour under test with the matching `LESHY_*` variable and check both sides of it.
5. Report the commands and what came back. Stop only the processes you started.
