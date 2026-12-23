# Anti-learning variation

## Why

Generated decoys and bait should not expose stable markers that let an agent fingerprint leshy, predict the next note, or reuse values learned from another deployment. A review found fixed trap identifiers in a generic page, a linear bait rotation over a small set, fixed backup archive names and cloud account identifiers, and fixed hidden-link labels.

## What Changes

- Remove internal trap identifiers from generated decoy comments and replace fixed values such as backup archive names, cloud account identifiers, MCP resource URIs, maze archive references, fake-error trace IDs and canary response IDs with key-derived values.
- Expand the derived story vocabularies for organisation, environment, region and user names while preserving coherence per key.
- Expand the built-in bait texts and select each note with a keyed permutation per client and path so consecutive requests differ without an obvious fixed rotation.
- Vary hidden-link labels and comments per client and request while keeping every generated link a valid maze path.
- Add Rust and scenario tests proving key separation, client separation, request variation, deterministic replay of the same path and absence of internal trap markers.

## Out of Scope

Changing the coherent deployment story required by the decoys spec, changing token formats, adding randomness from the clock or external entropy, or altering route ownership, aggressiveness defaults and opt-in actions.

## Impact

No new dependencies. Affected specs: decoys, agent-confusion. Affected code: `src/confusion.rs`, `src/catalog.rs`, `src/maze.rs`, `src/hooks.rs`, `src/interactive.rs`, tests and `scripts/scenarios.py`.
