# Design

## Context

See proposal.md and the aggressiveness, configuration, decoys, interactive-traps and lure-hooks specs. The route-aware implementation forwards candidate trap paths upstream first and preserves owned routes including 404s. The remaining default risk is that every catalog probe receives a realistic fake file even when the app has no such route.

## Goals / Non-Goals

**Goals:**

- Make the default safe: common credential probes return the app's 404 with a link to a honeypot sign-in page, not fabricated secret files.
- Keep the aggressiveness level explicit, validated and small.
- Give fake tokens a plausible input surface where replay is detected without storage.
- Preserve route ownership, upstream-first behavior and all explicit opt-ins.

**Non-Goals:**

- Changing the catalog decoy content used by balanced or aggressive modes.
- Shared detection state, authentication of the honeypot, or HTTPS.
- Defining a general path allow or deny rule language.

## Decisions

### Aggressiveness levels

`LESHY_AGGRESSIVENESS` is `safe` by default, with `balanced` and `aggressive` opt-ins. In safe mode, request inspection only matches the curated safe probe paths and reserved-prefix traps. Balanced keeps the catalog behavior introduced earlier. Aggressive additionally treats unmatched 404s as fallback trap candidates. `LESHY_DECOY_WHEN=always` remains an explicit widening opt-in.

### Safe probes always 404

The safe probe list covers `.env` and its common variants, `.service-account` and `.service-account.json`, cloud credential files, SSH private keys and `.git/config`. Owned routes keep their exact upstream responses. For a safe probe whose upstream answers 404, leshy preserves the 404 status and body and adds `Link: <{public}{prefix}/login>; rel="sign-in"`. Disabled trap families behave as before. Safe mode skips fake error substitution and non-prefix replay substitution.

### Honeypot sign-in

Add a `honeypot` trap family for `{prefix}/login` and `{prefix}/signin`. GET renders a form with credential and token fields; POST returns a plausible signed-in page with a watermarked session token. The existing bounded body capture and secret scanner detect a submitted fake token and emit a replay event. The endpoint is upstream-first and route-table owned paths still win. Planted lure files include the login URL.

## Risks / Trade-offs

- [Safe mode does not catch broad probes in fake files] -> Operators can opt into `balanced` or `aggressive`; honeypot links and lures still lead agents to token intake.
- [A real app owns a safe probe path] -> The route table and upstream-first response preserve it; an owned route never gets the safe link.
- [An agent ignores a nested link] -> Existing lure files and discovery paths still name hooks where tokens are accepted.
