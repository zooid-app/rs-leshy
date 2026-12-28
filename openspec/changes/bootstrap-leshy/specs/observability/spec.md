## ADDED Requirements

### Requirement: Security events are structured log lines
The system SHALL write one JSON object per line to stdout with `severity`, `message`, `time`, `httpRequest`, `event` (`trap_hit`, `secret_replay`, `secret_forged`, `obedience_probe` or `blocked`), `trap` where it applies, `token_ids` for every fake secret handed out or replayed, `client_ip`, `confidence` (`high` or `medium`) for catches, `progress` (a short derived stage such as maze depth, downloaded or stopped) and `signals` with plain reasons, with `secret_replay` and `secret_forged` at severity `ERROR` and `trap_hit` at `WARNING`.

#### Scenario: Alerting on replay
- **WHEN** a fake secret is replayed
- **THEN** a log service can alert on `event="secret_replay"` without parsing text

#### Scenario: Progress and confidence
- **WHEN** a client is caught 14 levels deep in the maze
- **THEN** the event records depth 14, confidence and the plain reasons

### Requirement: Catch confidence is set by what the client did
The system SHALL record high confidence when a client follows a leaked path, obeys an obedience notice or forges a token, and medium confidence when it replays a minted secret or requests a trap path directly.

#### Scenario: Follow the note
- **WHEN** a client requests the path leaked in a 403 note
- **THEN** the catch has high confidence

#### Scenario: Direct probe
- **WHEN** a client requests a trap path directly without the note
- **THEN** the catch has medium confidence

### Requirement: Logs cannot be forged or leak secrets
The system SHALL escape and truncate client supplied values and SHALL NOT log authorization values, cookies, query strings or whole secrets.

#### Scenario: Newline in user agent
- **WHEN** a client value contains quotes or control characters
- **THEN** the event is still exactly one valid JSON line

### Requirement: Metrics are private by default
The system SHALL serve Prometheus metrics and `/healthz` only on `LESHY_METRICS_LISTEN`, and not at all when unset. Metric labels SHALL NOT contain client supplied values.

#### Scenario: Public port
- **WHEN** a client requests `/metrics` on the public port
- **THEN** the request is forwarded to the upstream

### Requirement: Deception is measurable
The system SHALL count requests by verdict, decoys served and follow up interactions by family, replays, attack waves, shadowed writes, delayed responses and actor classes, without client supplied label values.

#### Scenario: Follow up
- **WHEN** a client uses something it got from a decoy
- **THEN** the interaction counter increases

### Requirement: Events can drive external blocking
The system SHALL include in events the client address, signals, confidence and first seen time, so a log pipeline can build firewall or WAF block lists.

#### Scenario: Block list
- **WHEN** replay events are filtered from the log
- **THEN** their addresses are directly usable
