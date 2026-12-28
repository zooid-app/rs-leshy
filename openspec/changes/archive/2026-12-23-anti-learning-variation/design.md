# Design

## Keyed variation, not ephemeral noise

All generated variation stays deterministic for a given key so the same path and key still reproduce the same page and the same secrets, as the existing specs require. Values that were fixed constants become HMAC-derived values or keyed permutations, so two deployments, two clients and two requests do not share one static fingerprint.

## Bait selection

The bait text set grows to 32 safe texts. Selection uses a keyed odd-step permutation per client and path, so consecutive requests cannot repeat the same text and an observer cannot infer the next text from the current index alone. The existing safety test checks every text against harmful instructions.

## Identifiers and hidden links

Generic page comments carry a keyed build marker instead of a trap ID. Backup archive links, locked archive next links, maze archive references, AWS account and user identifiers, MCP resource URIs, fake-error trace IDs and canary response IDs derive from the key and relevant path or client. Story selection draws from wider organisation, environment, region and user vocabularies while staying coherent for one key. Hidden-link labels and comments derive from the key, client and request sequence, while the link itself remains a validated maze path.

## Attack surface and false positives

The change adds no dependency, outbound destination, endpoint or stored state. Values remain bounded and generated from the same HMAC key already used for tokens and maze seeds. False positives are unchanged: real traffic is not touched, and only decoy or trap responses change.
