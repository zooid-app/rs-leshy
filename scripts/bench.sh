#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
export PATH="$HOME/.cargo/bin:$HOME/.npm-global/bin:$PATH"
BIN="${LESHY_BIN:-target/release/leshy}"
UPSTREAM_BIN="${BENCH_UPSTREAM_BIN:-target/release/examples/bench_upstream}"
if [[ "${BENCH_SKIP_BUILD:-0}" != "1" ]]; then
  cargo build --release --locked
  cargo build --release --locked --example bench_upstream
fi
python3 scripts/bench.py "$BIN" "$UPSTREAM_BIN" "$@"
