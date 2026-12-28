# Proposal

## Why

The route-aware change made trap paths upstream-first, but the default still serves realistic fake files for every catalog probe. A truly safe default should avoid fabricating content on common credential probes, keep real app responses untouched, and only guide suspected agents toward a small honeypot surface where fake tokens can be replayed.

## What Changes

- Add `LESHY_AGGRESSIVENESS` with `safe` (default), `balanced` and `aggressive`.
- In `safe` mode, only a small curated set of common credential paths (`.env` variants, `.service-account`, cloud configs, SSH keys and `.git/config`) is considered. Matching paths are forwarded upstream first; an upstream 404 is returned as 404 with a `Link` header to the honeypot sign-in page, never replaced by fake file contents.
- Non-safe paths pass through untouched in `safe` mode unless an explicit operator action applies. `balanced` restores catalog decoys on upstream 404; `aggressive` also treats unmatched 404s as trap-eligible.
- Add a local honeypot sign-in endpoint under `LESHY_PREFIX` (`/login` and `/signin`) with an HTML form that accepts a token or credentials and logs replayed fake secrets.
- Add the honeypot sign-in URL to planted lure files and document the setting and mode differences.

## Capabilities

### New Capabilities

- `aggressiveness`: Configurable deception levels with a safe 404-plus-honeypot default and a token sign-in page.

### Modified Capabilities

- `configuration`: Add `LESHY_AGGRESSIVENESS` with validation and a safe default.
- `decoys`: Safe default preserves common-probe 404s with a honeypot link instead of fake files; balanced and aggressive restore broader decoys.
- `interactive-traps`: Add the honeypot sign-in form that accepts fake tokens and replays them.
- `lure-hooks`: Planted lures include the honeypot sign-in URL.

## Impact

Affected code: `src/config.rs`, `src/trap.rs`, `src/verdict.rs`, `src/proxy.rs`, `src/interactive.rs`, `src/hooks.rs`, tests, `scripts/verify.sh`, `scripts/agent-run.py`, README and demo docs. No new dependency; no new outbound destination.
