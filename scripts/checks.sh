#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
failed=0

if git grep -n --untracked $'\xe2\x80\x94' -- . ':!.agents/skills'; then
  echo "checks: no em-dashes; use a colon, comma or full stop" >&2
  failed=1
fi

allowed=" bytes getrandom hmac http http-body-util hyper hyper-util serde_json sha2 tokio "
deps=$(awk '/^\[/{on = ($0 == "[dependencies]"); next} on && /^[A-Za-z0-9_-]+/{split($0, a, /[ =.]/); print a[1]}' Cargo.toml)
for dep in $deps; do
  if [[ "$allowed" != *" $dep "* ]]; then
    echo "checks: dependency '$dep' is not on the allowlist; see .agents/skills/attack-surface" >&2
    failed=1
  fi
done

exit "$failed"
