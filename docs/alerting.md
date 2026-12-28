# Alerting

Every security event is one JSON object per line on stdout. The fields `severity`, `message` and `httpRequest` match Google Cloud Logging's structured log field names, so the lines are directly searchable there and in any other JSON log pipeline. `client_ip`, `signals`, `confidence` and `first_seen_ms` are included so a log pipeline can build a firewall or WAF block list without parsing free text.

Alert on these two event names, which are emitted at severity `ERROR`:

- `secret_replay`: a minted secret was used again, so somebody took it from a decoy.
- `secret_forged`: a token was signed with the token canary's weak key but was not minted by leshy.

## Google Cloud Logging alert

In Cloud Logging, create a log-based alert with this filter (replace the resource fields with the values for your deployment, for example a Compute Engine instance or GKE container):

```
resource.type="gce_instance"
AND severity>=ERROR
AND jsonPayload.event="secret_replay"
```

To also catch forged token canaries in the same policy, use:

```
resource.type="gce_instance"
AND severity>=ERROR
AND (jsonPayload.event="secret_replay" OR jsonPayload.event="secret_forged")
```

Set the aggregation window to 1 minute and alert on a count above 0. Group by `jsonPayload.client_ip` if you want one incident per address, and include `jsonPayload.trap`, `jsonPayload.confidence` and `jsonPayload.token_ids` in the notification body; never include the raw secret itself because it is not logged. The same filter works from `gcloud` when creating a log-based alert policy, or in a Log Router sink that forwards to a SIEM.

For a WAF block list, filter `severity>=ERROR AND jsonPayload.event=("secret_replay" OR "secret_forged")` and extract `jsonPayload.client_ip`; those addresses are usable directly as deny entries.

## Prometheus rule

Scrape `LESHY_METRICS_LISTEN` at `/metrics`. Metric labels never contain client supplied values. A minimal rule file:

```yaml
groups:
  - name: leshy
    rules:
      - alert: LeshySecretReplay
        expr: increase(leshy_secret_replays_total[5m]) > 0
        for: 0m
        labels:
          severity: critical
        annotations:
          summary: A fake secret minted by leshy was replayed
      - alert: LeshySecretForgery
        expr: increase(leshy_secret_forgeries_total[5m]) > 0
        for: 0m
        labels:
          severity: critical
        annotations:
          summary: A token canary was forged with the weak key
      - alert: LeshyBlockOrIsolation
        expr: increase(leshy_requests_total{verdict=~"block|shadow"}[15m]) > 0
        for: 0m
        labels:
          severity: warning
        annotations:
          summary: leshy is blocking or shadowing traffic
      - alert: LeshyAttackWaves
        expr: increase(leshy_attack_waves_total[15m]) > 3
        for: 0m
        labels:
          severity: warning
        annotations:
          summary: Repeated attack waves are flagging clients
```

Also useful are `leshy_trap_hits_total`, `leshy_decoys_total`, `leshy_followups_total`, `leshy_shadowed_writes_total`, `leshy_delayed_responses_total`, `leshy_actors_total` and `leshy_requests_total`. The JSON log lines remain the durable record; metrics are per-process counters and reset on restart.

Note: the alert filter and rule expressions were checked against the field names and metric names emitted by the binary in local verification, but they were not deployed against a live Google Cloud project or a live Prometheus server in this environment.
