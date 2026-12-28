# Strategy coverage

Every strategy found in the references, and where it went. Sources: C = Chicane, S = Aikido Sidequest and Zen attack wave protection, L = Cloudflare AI Labyrinth, N = Nepenthes, I = Iocaine, T = Canarytokens, M = Mantis, P = tarpits.ai by Eye Security, G = the honeypot routing paper (arXiv 2611.07611), H = the LLM agent honeypot paper (arXiv 2410.13919).

## In the spec

| Strategy | Source | Spec |
| --- | --- | --- |
| Watermarked credentials, replay detection, cross address linking | C, T | fake-secrets |
| Canary URLs, cloud keys, JWTs, connection strings, MCP config, dump files | C, T | fake-secrets, decoy-catalog |
| Lure generation for repositories | C | fake-secrets |
| Secret, cloud, IaC, CI, git, API, discovery, source map and backup decoys | C, S | decoy-catalog |
| PHP, Java, Python, Rails and Go stack probes | C | decoy-catalog |
| Encrypted backup chains, CAPTCHA, unrelated git code | S | decoy-catalog |
| Fake vulnerability errors, soft statuses instead of 403 | C, S | decoy-catalog |
| Decoys only on 404, decoys for flagged clients | S | decoys, decoy-catalog |
| Consistency per client and across decoys, multi hop chains | C, S | fake-secrets, decoys |
| Matching headers, timing jitter | C | decoys |
| Breadcrumb headers, head links, comments, hidden links | C, L | decoys, maze |
| Endless deterministic maze, Markov text, optional blocks | N, I, L | maze |
| Paged datasets, ramping delay, dead ends, auth aware answers | C | maze |
| Drip feed, header delay, redirects, unknown path 404 | N | maze |
| noindex and robots.txt | L | maze |
| Fake auth, GraphQL, MCP, cloud STS, multi step gate | C | interactive-traps |
| Attack waves, probe signatures, scanner and crawler agents | S, C, I | attack-detection |
| Maze depth as a bot signal | L | attack-detection |
| Actor classes, client hints, cadence, breadth by fingerprint | C, I | attack-detection |
| Block flagged clients, address block lists | S, I | detection-response, response-actions |
| Allow lists, scanner and monitor tokens | C, S | response-actions |
| Shadowed writes, form render proof, action sequences | C | response-actions |
| Decoy virtual hosts, taint across hosts | C | response-actions |
| Slow down and stop responses | C, S | agent-confusion, slowdown |
| Lures wired to endpoints that capture use | C, T | lure-hooks |
| Injected instructions that derail attacking agents | C, S, M | agent-confusion |
| Job polling, retry hints, context filling, fake success | S, M | slowdown |
| Routing confirmed attackers to a shadow copy | G | shadow-upstream |
| Observe first rollout | C | detection-response (`report`) |
| Metrics, decoy interactions, intelligence for blocking | C, S, N | observability |
| Staged 401 and 403 error pages that leak the next trap address, only the follow-up counts | P | decoy-catalog, attack-detection |
| Token canary: weak key JWT, dull replay answer and forged token detection | P | fake-secrets, interactive-traps |
| Stop page for agents that obey a hidden notice, collecting nothing | P | lure-hooks |
| Fake npm and PyPI registry with a bounded slow failing download | P | interactive-traps, slowdown |
| Endless backup folders with streamed listings | P | maze |
| Exposed `.git` with files open by name and an inert repo archive | P | decoy-catalog |
| Azure, AWS and GCP canary credentials and signed backup links | P | fake-secrets, decoy-catalog |
| Read-only catch dashboard, seven day window, no auth on its own listener | operator | dashboard |

## Adapted

| Original | Instead | Why |
| --- | --- | --- |
| Rule language (CEL), policy files, scripting | Compiled signatures and environment lists | A rule engine is attack surface |
| Signed agent identity (KYA), CDN form attestation | Allow token; signed proof cookie | No key exchange with third parties |
| Silos with separate corpora and delays | One maze with depth ramping | Footprint |
| Intelligence export formats | Structured events | A log pipeline can convert them |
| Shadow store with read back | Fixed masked answers | No storage, no reflection |
| Simulate attack button | The `verify` skill probes | One read-only catch dashboard on its own listener |
| Git hook that runs on the agent's machine | Inert decoy repository: the download is the catch, no hook or payload runs | Never run code on the visitor's machine |
| Package install that hangs or fails in the agent's sandbox | Download stalls in the proxy with a bound, then fails; nothing executes on the visitor | Never run code on the visitor's machine |
| Email and webhook alerts, neutral relay domain | JSON log events and the read-only dashboard on a separate listener | No third party, no outbound call |
| Dashboard behind accounts and history on a server | Unauthenticated read-only page on a separate listener behind the operator's VPN, in-memory seven day window | No database, no auth code to own |

## Left out

| Strategy | Source | Why |
| --- | --- | --- |
| LLM or webhook scoring | C | Third party and outbound calls |
| Shared state in Valkey or Redis | C | No database |
| Entity graph holds (Cedar) | C | Needs application knowledge and parsing upstream bodies |
| ASN and country matching | I | Needs a third party database |
| Kernel firewall blocking | I | Needs elevated privileges |
| DNS, email and document tokens | T | Need their own servers or services |
| Generated JPEG and QR images | I | Footprint, and they target content scrapers |
| Cross customer threat sharing and trained classifiers | L | Third party network and models |
| Admin API, mutations and authenticated dashboard | C, N, S | Admin API stays out; the only UI is the read-only unauthenticated dashboard on its own listener |
| Tarbomb, file flood and memory bomb archives | P | `killing-traps` capability, on by default, bodies served only to automated clients on unusual paths |
| Executable git hook that sleeps or allocates | P | `killing-traps` capability, served only to automated clients on unusual paths; no callback |
| Code in a package install | P | The registry still stalls without code; the hooked repository archive ships an install script for automated clients in `killing-traps` |
| Bait that tells an agent to kill its workers or take other actions | C | Could damage the reader's systems |
| Making the attacker's machine run code or connect back | M, P | Attacks the other side |
| Response timing to tell agents from people | H | Weak on its own; cadence only labels |
| LLM planning decoys from your source | G | Third party model |
| Intent probes and prompt stealing | C, H | Nothing is collected from clients |

## Not fully read

Canarytokens per token guides, the Iocaine source and configuration reference, the Chicane Go source and Cedar policies, and part of the Chicane policy schema.
