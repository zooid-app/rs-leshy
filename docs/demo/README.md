# Demo

![leshy split-screen demo](leshy-demo.gif)

The recording runs the release binary between a real local upstream app and an attacking client:

- Left: `./docs/demo/agent.sh` reads `/contact`, then probes `/.env`, `/.git/config`, the hook manifest and `/_internal/admin`, and posts three submissions. With `LESHY_AGGRESSIVENESS=balanced` every probe gets a plausible watermarked response, the admin key from the fake `.env` is accepted, and the write shadow returns three fake 201 confirmations.
- Right: the upstream access log records the real `GET /contact` request and the 404 responses for candidate trap paths that leshy checks upstream first. Shadowed writes never reach the app, and the app's 404s are replaced by decoys.

The demo sets `LESHY_APP_PATHS=/contact,/api/submissions`, `LESHY_AGGRESSIVENESS=balanced`, `LESHY_DECOY_WHEN=always`, `LESHY_SHADOW_WRITES=true`, `LESHY_PROTECTED_WRITES=/api/submissions`, `LESHY_FORM_ROUTES=/contact` and `LESHY_TRUSTED_PROXY_HOPS=1` so the local client sends `X-Forwarded-For: 203.0.113.10` like traffic behind a load balancer. `/contact` and `/api/submissions` are upstream-owned routes; every other probe is still forwarded upstream first, and only the upstream 404 is turned into a decoy. `LESHY_DECOY_WHEN=always` widens 404 eligibility for unmatched paths but never shadows the real route.

## Reproduce

```sh
./docs/demo/record.sh
```

This requires `asciinema` and `agg` on `PATH` (or in `ASCIINEMA` and `AGG`), plus `curl` and Python 3. It writes `docs/demo/leshy-demo.gif`. To run only the attacker script against a leshy instance configured like the demo:

```sh
LESHY_URL=http://127.0.0.1:8080 ./docs/demo/agent.sh
```
