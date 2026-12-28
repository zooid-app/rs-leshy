#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../.."
export PATH="$HOME/.cargo/bin:$HOME/.npm-global/bin:$PATH"
ASCIINEMA="${ASCIINEMA:-$(command -v asciinema || true)}"
AGG="${AGG:-$(command -v agg || true)}"
if [[ -z "$ASCIINEMA" || -z "$AGG" ]]; then
  echo "record.sh needs asciinema and agg on PATH (or ASCIINEMA and AGG set)" >&2
  exit 1
fi
BINARY="${LESHY_BIN:-target/release/leshy}"
if [[ ! -x "$BINARY" ]]; then
  cargo build --release --locked
fi
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT
"$ASCIINEMA" rec --headless --quiet --overwrite --window-size 156x34 \
  --title "leshy deception proxy demo" \
  --command "python3 docs/demo/record-demo.py --binary $BINARY" \
  "$TMP/demo.cast"
"$AGG" --theme github-dark --font-size 15 --line-height 1.3 \
  --last-frame-duration 3 "$TMP/demo.cast" docs/demo/leshy-demo.gif
echo "wrote docs/demo/leshy-demo.gif"
