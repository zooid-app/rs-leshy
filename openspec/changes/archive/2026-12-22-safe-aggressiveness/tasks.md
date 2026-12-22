# Tasks

## 1. Configuration and trap inventory

- [x] 1.1 Add `LESHY_AGGRESSIVENESS` with `safe` default, validation and config unit tests; verify config tests.
- [x] 1.2 Add curated safe probe matching, `.service-account` catalog support and the `honeypot` trap family with unit tests; verify route/trap tests.

## 2. Safe proxy behavior and honeypot

- [x] 2.1 Update verdict and proxy inspection for safe, balanced and aggressive behavior, including safe 404 Link headers and replay handling.
- [x] 2.2 Render the honeypot sign-in form, detect submitted tokens and add the sign-in URL to planted lures.
- [x] 2.3 Add and update end-to-end tests for safe default 404s, owned safe probes, honeypot token replay, balanced opt-in and aggressive widening.

## 3. Documentation and verification

- [x] 3.1 Update README, demo and verification configuration for balanced opt-in and document aggressiveness and the safe default.
- [x] 3.2 Extend `scripts/verify.sh` with safe-default checks, update `scripts/agent-run.py`, and run `make gates`, `make bench` and `scripts/verify.sh`.
- [x] 3.3 Sync delta specs, validate, archive this change, review, commit and push.

## Workflow follow-up

- Sync the delta specs into `openspec/specs`, validate with `openspec validate --specs --strict`, and archive `safe-aggressiveness` after verification.
