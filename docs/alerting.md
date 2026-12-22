# Alerting

leshy writes one JSON object per line to stdout using the field names Google Cloud Logging maps automatically (`severity`, `message`, `time`, `httpRequest`, `jsonPayload`). Every security event has a fixed `event` field:

- `secret_replay` at `severity=ERROR` with `token_ids`: a watermarked secret was presented back to the proxy.
- `trap_hit` and `blocked` at `severity=WARNING`, with `trap`, `client_ip`, `signals`, `confidence`, `first_seen_time` and `actor_class` where they apply.
- `wave`, `maze_depth`, `form_proof_missing` at `severity=WARNING`.
- `probe`, `breadth`, `sequence`, `shadow_write`, `shadowed`, `delayed` at `severity=INFO`.

`token_ids` holds the 32 hex identifiers, never the whole secret. Authorization headers, cookies and query strings are never logged. Client supplied values are escaped and truncated, so every event is exactly one valid JSON line.

## Google Cloud Logging alert

On GKE, Cloud Run or any VM that forwards stdout to Cloud Logging, `severity`, `message` and `httpRequest` are recognised as structured logging fields. Create the log-based alert policy from `deploy/gcp/secret-replay-alert.json` after replacing the notification channel placeholder:

```sh
gcloud alpha monitoring policies create \
  --policy-from-file=deploy/gcp/secret-replay-alert.json
```

The policy condition is:

```text
severity>=WARNING AND jsonPayload.event="secret_replay"
```

To test it on a live project, first trigger a replay (request `/.env`, copy a 64 hex value from the response, send it back as `Authorization: Bearer <value>`), then read the event back:

```sh
gcloud logging read 'jsonPayload.event="secret_replay"' --limit=10 --format=json
```

To see who originally received a replayed secret, search the same project for the identifier:

```sh
gcloud logging read 'jsonPayload.event="trap_hit" AND jsonPayload.token_ids:"<id>"' --limit=10 --format=json
```

A local check of the JSON contract is in `tests/proxy_e2e.rs` (`events_metrics_and_replay`), which asserts the exact field names, one-line JSON framing, severity, identifier handling and that the whole secret and query string never appear. This workspace has no Google Cloud project or credentials, so the policy was validated as JSON and against the emitted event shape rather than applied to a live project.

## Prometheus alert

Run leshy with `LESHY_METRICS_LISTEN=127.0.0.1:9091` (never on the public port), scrape that listener, and load `deploy/prometheus/leshy-rules.yml`:

```yaml
scrape_configs:
  - job_name: leshy
    static_configs:
      - targets: ["127.0.0.1:9091"]
rule_files:
  - deploy/prometheus/leshy-rules.yml
```

The rules alert on `increase(leshy_secret_replays_total[5m]) > 0`, attack waves, blocked bursts and shadowed writes. Metric labels only contain built-in verdicts, trap families and actor classes, never client supplied values. Validate the rule file with:

```sh
promtool check rules deploy/prometheus/leshy-rules.yml
```

The e2e suite exercises the metrics listener, `/healthz` and the counter names. The rule file was checked with `promtool` 3.17.0 (`SUCCESS: 4 rules found`).
