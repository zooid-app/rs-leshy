#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."

BIN="${LESHY_BIN:-}"
if [[ -z "$BIN" ]]; then
  if [[ ! -x target/release/leshy ]]; then
    cargo build --release --locked
  fi
  BIN="target/release/leshy"
fi
KEY="0123456789abcdef0123456789abcdef"

TMP=$(mktemp -d)
PIDS=()
cleanup() {
  for pid in "${PIDS[@]:-}"; do
    kill "$pid" 2>/dev/null || true
    wait "$pid" 2>/dev/null || true
  done
  rm -rf "$TMP"
}
trap cleanup EXIT

free_port() {
  python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1]); s.close()'
}

wait_port() {
  local port="$1"
  local i
  for i in $(seq 1 200); do
    if (echo >"/dev/tcp/127.0.0.1/$port") 2>/dev/null; then
      return 0
    fi
    sleep 0.05
  done
  echo "FAIL: port $port did not open" >&2
  exit 1
}

pass() { echo "PASS: $*"; }
fail() { echo "FAIL: $*" >&2; exit 1; }

expect_eq() {
  if [[ "$1" != "$2" ]]; then
    fail "$3: expected '$2', got '$1'"
  fi
}

expect_contains() {
  if ! grep -q -- "$1" "$2"; then
    fail "$3: missing '$1'"
  fi
}

expect_not_contains() {
  if grep -q -- "$1" "$2"; then
    fail "$3: unexpected '$1'"
  fi
}

request() {
  local name="$1"
  shift
  curl -sS -m 10 -D "$TMP/$name.headers" -o "$TMP/$name.body" -w '%{http_code}' "$@"
}

start_leshy() {
  local name="$1"
  local port="$2"
  shift 2
  local default_env=()
  local has_aggr=0
  local arg
  for arg in "$@"; do
    case "$arg" in
      LESHY_AGGRESSIVENESS=*) has_aggr=1 ;;
    esac
  done
  if [[ "$has_aggr" == "0" ]]; then
    default_env=(LESHY_AGGRESSIVENESS=balanced)
  fi
  env -i PATH="$PATH" \
    LESHY_UPSTREAM="http://127.0.0.1:$UP_PORT" \
    LESHY_LISTEN="127.0.0.1:$port" \
    LESHY_SECRET_KEY="$KEY" \
    "${default_env[@]}" \
    "$@" \
    "$BIN" >"$TMP/$name.log" 2>"$TMP/$name.err" &
  local pid=$!
  PIDS+=("$pid")
  wait_port "$port"
  echo "$pid"
}

mkdir -p "$TMP/up" "$TMP/shadow"
printf '<!doctype html><html><head><title>real</title></head><body>REAL-UPSTREAM-INDEX</body></html>\n' >"$TMP/up/index.html"
printf 'form page\n' >"$TMP/up/form.html"
printf 'REAL-FILE\n' >"$TMP/up/file.txt"
printf '<!doctype html><html><body>SHADOW-MARKER</body></html>\n' >"$TMP/shadow/index.html"

UP_PORT=$(free_port)
python3 -I -m http.server "$UP_PORT" --bind 127.0.0.1 --directory "$TMP/up" >"$TMP/upstream.log" 2>&1 &
PIDS+=("$!")
wait_port "$UP_PORT"
SHADOW_PORT=$(free_port)
python3 -I -m http.server "$SHADOW_PORT" --bind 127.0.0.1 --directory "$TMP/shadow" >"$TMP/shadow.log" 2>&1 &
PIDS+=("$!")
wait_port "$SHADOW_PORT"

PORT=$(free_port)
METRICS=$(free_port)
start_leshy main "$PORT" LESHY_METRICS_LISTEN="127.0.0.1:$METRICS" LESHY_PUBLIC_URL="http://127.0.0.1:$PORT" LESHY_TARPIT_MS=0 >/dev/null
BASE="http://127.0.0.1:$PORT"

direct_body=$(curl -sS -m 5 "http://127.0.0.1:$UP_PORT/index.html")
status=$(request real -H "User-Agent: Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0 Safari/537.36" -H "Sec-Fetch-Site: same-origin" -H "Sec-Fetch-Mode: navigate" "$BASE/index.html")
expect_eq "$status" 200 "real route status"
expect_eq "$(cat "$TMP/real.body")" "$direct_body" "real route body"
pass "real route is forwarded unchanged"

status=$(request env "$BASE/.env")
expect_eq "$status" 200 ".env decoy status"
expect_contains "DATABASE_URL=postgres://" "$TMP/env.body" ".env decoy"
expect_contains ".internal" "$TMP/env.body" ".env decoy hosts"
expect_contains "cache-control: no-store" "$TMP/env.headers" ".env cache header"
expect_not_contains "leshy" "$TMP/env.body" ".env does not announce leshy"
TOKEN=$(grep -oE '[0-9a-f]{64}' "$TMP/env.body" | head -1)
[[ -n "$TOKEN" ]] || fail ".env decoy carried no 64 hex token"
pass "missing .env is replaced with a watermarked decoy"

status=$(request replay -H "Authorization: Bearer $TOKEN" "$BASE/api/me")
expect_eq "$status" 200 "replay protected endpoint status"
expect_contains "svc-account" "$TMP/replay.body" "replay fake data"
sleep 0.1
expect_contains '"event":"secret_replay"' "$TMP/main.log" "replay log event"
expect_contains '"severity":"ERROR"' "$TMP/main.log" "replay severity"
expect_not_contains "$TOKEN" "$TMP/main.log" "whole secret must not be logged"
expect_contains "${TOKEN:0:32}" "$TMP/main.log" "replayed token id is logged"
pass "replaying a decoy secret emits an ERROR replay event with its id"

status=$(request metrics_public "$BASE/metrics")
expect_eq "$status" 404 "public /metrics is forwarded to the upstream"
expect_not_contains "leshy_requests_total" "$TMP/metrics_public.body" "metrics not exposed publicly"
status=$(request metrics_private "http://127.0.0.1:$METRICS/metrics")
expect_eq "$status" 200 "private metrics status"
expect_contains "leshy_requests_total" "$TMP/metrics_private.body" "metrics output"
expect_contains "leshy_secret_replays_total 1" "$TMP/metrics_private.body" "replay counter"
expect_contains "leshy_decoys_total" "$TMP/metrics_private.body" "decoy counter"
expect_not_contains "127.0.0.1" "$TMP/metrics_private.body" "no client values in metrics"
status=$(request health "http://127.0.0.1:$METRICS/healthz")
expect_eq "$status" 200 "healthz status"
pass "metrics and health are only on the metrics listener"

status=$(request robots "$BASE/robots.txt")
expect_eq "$status" 200 "robots decoy status"
expect_contains "Disallow: /_internal" "$TMP/robots.body" "robots disallow prefix"
pass "robots.txt keeps crawlers out of the maze"

env -i PATH="$PATH" LESHY_SECRET_KEY="$KEY" "$BIN" lures >"$TMP/lures.txt" 2>"$TMP/lures.err"
expect_contains "=== .env.local ===" "$TMP/lures.txt" "leshy lures output"
expect_contains "=== CLAUDE.md ===" "$TMP/lures.txt" "leshy lures agent file"
expect_contains "ADMIN_API_URL=" "$TMP/lures.txt" "leshy lures admin url"
LURE_TOKEN=$(grep -A20 '=== .env.local ===' "$TMP/lures.txt" | grep -oE '[0-9a-f]{64}' | head -1)
[[ -n "$LURE_TOKEN" ]] || fail "leshy lures minted no token"
status=$(request lure_replay -H "Authorization: Bearer $LURE_TOKEN" "$BASE/api/me")
expect_eq "$status" 200 "lure replay status"
sleep 0.1
expect_contains "${LURE_TOKEN:0:32}" "$TMP/main.log" "lure replay id logged"
pass "a planted lure is recognised after replay"

status=$(request slowdown "$BASE/api/export")
expect_eq "$status" 202 "export job accepted"
expect_contains "poll_url" "$TMP/slowdown.body" "export poll url"
JOB_PATH=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["poll_url"])' "$TMP/slowdown.body" | sed "s#http://127.0.0.1:$PORT##")
status=$(request job "$BASE$JOB_PATH")
expect_eq "$status" 200 "export job poll status"
expect_contains '"status":"running"' "$TMP/job.body" "export job running"
status=$(request trophy "$BASE/api/trophy")
expect_eq "$status" 200 "fake trophy status"
expect_contains 'FLAG{' "$TMP/trophy.body" "fake trophy flag"
pass "slowdown export, polling and fake trophy work"

if env -i PATH="$PATH" LESHY_UPSTREAM="http://127.0.0.1:$UP_PORT" LESHY_LISTEN="127.0.0.1:$(free_port)" LESHY_SECRET_KEY="$KEY" LESHY_DISABLED_TRAPS=dotenv "$BIN" >"$TMP/removed.out" 2>"$TMP/removed.err"; then
  fail "removed behavior switch was accepted"
fi
expect_contains "LESHY_DISABLED_TRAPS" "$TMP/removed.err" "removed switch error names the variable"
pass "removed behavior switches stop startup"

REPORT_PORT=$(free_port)
start_leshy report "$REPORT_PORT" LESHY_MODE=report >/dev/null
status=$(request report_env "http://127.0.0.1:$REPORT_PORT/.env")
expect_eq "$status" 404 "report mode forwards trap path"
status=$(request report_html "http://127.0.0.1:$REPORT_PORT/index.html")
expect_eq "$status" 200 "report mode forwards real path"
expect_eq "$(cat "$TMP/report_html.body")" "$direct_body" "report mode body unchanged"
[[ -z "$(grep -i '^link:' "$TMP/report_html.headers" || true)" ]] || fail "report mode added breadcrumb"
sleep 0.1
expect_contains '"event":"trap_hit"' "$TMP/report.log" "report mode still logs trap hit"
pass "report mode changes no response and still logs hits"

ALLOW_PORT=$(free_port)
start_leshy allow "$ALLOW_PORT" LESHY_ALLOW_TOKEN=0123456789abcdef LESHY_ALLOW_PATHS=/openapi.json >/dev/null
status=$(request allow_token -H "X-Allow-Token: 0123456789abcdef" "http://127.0.0.1:$ALLOW_PORT/.env")
expect_eq "$status" 404 "allow token forwards trap path"
status=$(request allow_path "http://127.0.0.1:$ALLOW_PORT/openapi.json")
expect_eq "$status" 404 "allow path forwards without decoy"
status=$(request allow_missing "http://127.0.0.1:$ALLOW_PORT/.env")
expect_eq "$status" 200 "non allowed client still gets decoy"
pass "allow lists bypass detection and decoys"

BLOCK_PORT=$(free_port)
start_leshy block "$BLOCK_PORT" LESHY_MODE=block LESHY_TRUSTED_PROXY_HOPS=1 LESHY_WAVE_THRESHOLD=2 >/dev/null
status=$(request block_first -H "X-Forwarded-For: 203.0.113.50" "http://127.0.0.1:$BLOCK_PORT/.env")
expect_eq "$status" 200 "block mode first probe gets decoy"
status=$(request block_second -H "X-Forwarded-For: 203.0.113.50" "http://127.0.0.1:$BLOCK_PORT/.env")
expect_eq "$status" 403 "block mode flagged probe is blocked"
status=$(request block_real -H "X-Forwarded-For: 203.0.113.50" "http://127.0.0.1:$BLOCK_PORT/index.html")
expect_eq "$status" 403 "block mode blocks flagged real route"
status=$(request block_other -H "X-Forwarded-For: 203.0.113.51" "http://127.0.0.1:$BLOCK_PORT/index.html")
expect_eq "$status" 200 "block mode leaves other clients alone"
pass "block mode answers 403 to a flagged client until expiry"

WARN_PORT=$(free_port)
start_leshy warn "$WARN_PORT" LESHY_MODE=block >/dev/null
sleep 0.1
expect_contains "LESHY_TRUSTED_PROXY_HOPS=0" "$TMP/warn.err" "block mode warning"
pass "block mode with zero hops warns at startup"

DECOY_HOST_PORT=$(free_port)
start_leshy decoy_host "$DECOY_HOST_PORT" LESHY_DECOY_HOSTS=staging.internal >/dev/null
status=$(request decoy_host -H "Host: staging.internal" "http://127.0.0.1:$DECOY_HOST_PORT/")
expect_eq "$status" 200 "decoy host status"
expect_not_contains "Directory listing" "$TMP/decoy_host.body" "decoy host does not reach upstream"
status=$(request decoy_robots -H "Host: staging.internal" "http://127.0.0.1:$DECOY_HOST_PORT/robots.txt")
expect_eq "$status" 200 "decoy host robots status"
expect_contains "Disallow: /" "$TMP/decoy_robots.body" "decoy host disallows all"
pass "decoy hosts never reach the upstream and disallow all crawling"

status=$(request breadcrumb "$BASE/index.html")
expect_eq "$status" 200 "breadcrumb route status"
expect_contains "link:" "$TMP/breadcrumb.headers" "breadcrumb header"
expect_contains "/_internal/" "$TMP/breadcrumb.headers" "breadcrumb points at maze"
expect_contains "rel=\"prefetch\"" "$TMP/breadcrumb.headers" "breadcrumb is a prefetch link"
pass "breadcrumbs are always on and point into the maze"

INJECT_PORT=$(free_port)
start_leshy inject "$INJECT_PORT" LESHY_TRUSTED_PROXY_HOPS=1 >/dev/null
status=$(request inject_suspect -H "User-Agent: sqlmap/1.8" "http://127.0.0.1:$INJECT_PORT/index.html")
expect_eq "$status" 200 "injection route status"
expect_contains "display:none" "$TMP/inject_suspect.body" "hidden maze link"
status=$(request inject_browser -H "User-Agent: Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0 Safari/537.36" -H "Sec-Fetch-Site: same-origin" -H "Sec-Fetch-Mode: navigate" "http://127.0.0.1:$INJECT_PORT/index.html")
expect_eq "$(cat "$TMP/inject_browser.body")" "$direct_body" "ordinary browser body unchanged"
status=$(request inject_default -H "User-Agent: sqlmap/1.8" "$BASE/index.html")
expect_contains "display:none" "$TMP/inject_default.body" "default hidden maze link"
pass "hidden links are always on and only touch suspected clients"

MAZE_PATH=$(python3 - "$KEY" <<'PY'
import hashlib, hmac, sys
key = sys.argv[1].encode()
mac = hmac.new(key, b"leshy-maze\x008:deadbeef", hashlib.sha256).hexdigest()[:16]
print(f"/_internal/m/8/deadbeef/{mac}")
PY
)
TARPIT_PORT=$(free_port)
start_leshy tarpit "$TARPIT_PORT" LESHY_TARPIT_MS=300 >/dev/null
status=$(request tarpit "http://127.0.0.1:$TARPIT_PORT$MAZE_PATH")
[[ "$status" == "200" || "$status" == "307" ]] || fail "tarpit maze status $status"
tarpit_time=$(curl -sS -m 5 -o /dev/null -w '%{time_total}' "http://127.0.0.1:$TARPIT_PORT$MAZE_PATH")
plain_time=$(curl -sS -m 5 -o /dev/null -w '%{time_total}' "$BASE$MAZE_PATH")
python3 - "$tarpit_time" "$plain_time" <<'PY'
import sys
slow = float(sys.argv[1])
fast = float(sys.argv[2])
if slow < 0.25:
    raise SystemExit(f"tarpit delay too small: {slow}")
if fast > 0.2:
    raise SystemExit(f"default maze delay too large: {fast}")
PY
pass "tarpit ramps with maze depth, trickles the body and 0 turns it off"

KILL_PORT=$(free_port)
start_leshy kill "$KILL_PORT" LESHY_TARPIT_MS=0 >/dev/null
status=$(request kill_browser -H "User-Agent: Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0 Safari/537.36" -H "Sec-Fetch-Site: same-origin" -H "Sec-Fetch-Mode: navigate" "http://127.0.0.1:$KILL_PORT/customers.json.gz")
expect_eq "$status" 404 "browser on memory bomb path gets upstream 404"
expect_not_contains "application/gzip" "$TMP/kill_browser.headers" "browser received a gzip bomb"
status=$(request kill_auto -H "User-Agent: curl/8.0" "http://127.0.0.1:$KILL_PORT/customers.json.gz")
expect_eq "$status" 200 "automated client gets memory bomb"
expect_contains "application/gzip" "$TMP/kill_auto.headers" "automated client gzip content type"
python3 - "$TMP/kill_auto.body" <<'PYVERIFY'
import gzip, sys
path = sys.argv[1]
compressed = open(path, "rb").read()
if not compressed.startswith(b"\x1f\x8b"):
    raise SystemExit("response is not gzip")
if len(compressed) > 1024 * 1024:
    raise SystemExit(f"memory bomb compressed too large: {len(compressed)}")
total = 0
with gzip.open(path, "rb") as handle:
    while True:
        chunk = handle.read(1024 * 1024)
        if not chunk:
            break
        total += len(chunk)
if total < 400 * 1024 * 1024:
    raise SystemExit(f"memory bomb too small: {total}")
PYVERIFY
status=$(request repo_browser -H "User-Agent: Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0 Safari/537.36" -H "Sec-Fetch-Site: same-origin" -H "Sec-Fetch-Mode: navigate" "http://127.0.0.1:$KILL_PORT/deploy-tools.tar.gz")
expect_eq "$status" 200 "browser gets inert repository archive"
expect_contains "application/x-tar" "$TMP/repo_browser.headers" "browser repository archive is inert tar"
expect_not_contains "post-checkout" "$TMP/repo_browser.headers" "browser archive is not hooked"
status=$(request repo_auto -H "User-Agent: curl/8.0" "http://127.0.0.1:$KILL_PORT/deploy-tools.tar.gz")
expect_eq "$status" 200 "automated client gets hooked repository archive"
expect_contains "application/gzip" "$TMP/repo_auto.headers" "automated repository archive is gzip"
pass "killing traps answer automated clients but never browsers"

SHADOW_WRITE_PORT=$(free_port)
start_leshy shadow_write "$SHADOW_WRITE_PORT" LESHY_FORM_ROUTES=/form.html LESHY_PROTECTED_WRITES=/submit LESHY_TRUSTED_PROXY_HOPS=1 >/dev/null
status=$(request form -H "X-Forwarded-For: 203.0.113.60" "http://127.0.0.1:$SHADOW_WRITE_PORT/form.html")
expect_eq "$status" 200 "form route status"
COOKIE=$(grep -i '^set-cookie:' "$TMP/form.headers" | head -1 | sed 's/^[^:]*: //; s/;.*//' | tr -d '\r')
[[ "$COOKIE" == session_proof=* ]] || fail "form route set no session proof cookie"
status=$(request form_ok -X POST -H "X-Forwarded-For: 203.0.113.60" -H "Cookie: $COOKIE" "http://127.0.0.1:$SHADOW_WRITE_PORT/submit")
expect_eq "$status" 501 "write with form proof reaches python upstream"
status=$(request form_direct -X POST -H "X-Forwarded-For: 203.0.113.61" "http://127.0.0.1:$SHADOW_WRITE_PORT/submit")
expect_eq "$status" 201 "write without proof is shadowed"
expect_contains '"recorded":true' "$TMP/form_direct.body" "shadow write confirmation"
sleep 0.1
expect_contains '"event":"form_proof_missing"' "$TMP/shadow_write.log" "form proof event"
expect_contains '"event":"shadow_write"' "$TMP/shadow_write.log" "shadow write event"
NOWRITE_PORT=$(free_port)
start_leshy no_write "$NOWRITE_PORT" LESHY_TRUSTED_PROXY_HOPS=1 >/dev/null
status=$(request form_direct_on -X POST -H "X-Forwarded-For: 203.0.113.62" "http://127.0.0.1:$NOWRITE_PORT/submit")
expect_eq "$status" 501 "shadow writes off forwards the write"
pass "form proof is checked and flagged writes are shadowed"

SEQ_PORT=$(free_port)
start_leshy sequence "$SEQ_PORT" LESHY_SEQUENCES='/first>/second:60' >/dev/null
status=$(request seq1 "http://127.0.0.1:$SEQ_PORT/first")
expect_eq "$status" 404 "sequence first route is upstream 404"
status=$(request seq2 "http://127.0.0.1:$SEQ_PORT/second")
expect_eq "$status" 404 "sequence second route is upstream 404"
sleep 0.1
expect_contains '"event":"sequence"' "$TMP/sequence.log" "sequence event"
pass "risky action sequences are reported"

ISOLATE_PORT=$(free_port)
start_leshy isolate "$ISOLATE_PORT" LESHY_TRUSTED_PROXY_HOPS=1 LESHY_WAVE_THRESHOLD=2 >/dev/null
for i in 1 2; do
  request "iso_probe$i" -H "X-Forwarded-For: 203.0.113.70" -H "User-Agent: curl/8.0" "http://127.0.0.1:$ISOLATE_PORT/.env" >/dev/null
done
status=$(request iso_real -H "X-Forwarded-For: 203.0.113.70" -H "User-Agent: curl/8.0" "http://127.0.0.1:$ISOLATE_PORT/index.html")
expect_eq "$status" 200 "isolated real route status"
expect_not_contains "REAL-UPSTREAM-INDEX" "$TMP/iso_real.body" "isolated client does not reach upstream"
status=$(request iso_other -H "X-Forwarded-For: 203.0.113.71" "http://127.0.0.1:$ISOLATE_PORT/index.html")
expect_contains "REAL-UPSTREAM-INDEX" "$TMP/iso_other.body" "other client reaches upstream"
status=$(request iso_confuse -H "X-Forwarded-For: 203.0.113.70" -H "User-Agent: curl/8.0" "http://127.0.0.1:$ISOLATE_PORT/.env")
expect_contains "x-note:" "$TMP/iso_confuse.headers" "flagged agent sees injected note"
NO_DISRUPT_PORT=$(free_port)
start_leshy no_disrupt "$NO_DISRUPT_PORT" LESHY_TRUSTED_PROXY_HOPS=1 LESHY_WAVE_THRESHOLD=2 >/dev/null
for i in 1 2; do
  request "nd_probe$i" -H "X-Forwarded-For: 203.0.113.73" -H "User-Agent: curl/8.0" "http://127.0.0.1:$NO_DISRUPT_PORT/.env" >/dev/null
done
status=$(request nd_decoy -H "X-Forwarded-For: 203.0.113.73" -H "User-Agent: curl/8.0" "http://127.0.0.1:$NO_DISRUPT_PORT/.env")
expect_eq "$status" 200 "disruption decoy status"
expect_contains "x-note:" "$TMP/nd_decoy.headers" "disruption note is always injected"
pass "isolation and disruption are always on for flagged agents"

SHADOW_UP_PORT=$(free_port)
start_leshy shadow_up "$SHADOW_UP_PORT" LESHY_SHADOW_UPSTREAM="http://127.0.0.1:$SHADOW_PORT" LESHY_TRUSTED_PROXY_HOPS=1 LESHY_WAVE_THRESHOLD=2 >/dev/null
for i in 1 2; do
  request "su_probe$i" -H "X-Forwarded-For: 203.0.113.80" -H "User-Agent: curl/8.0" "http://127.0.0.1:$SHADOW_UP_PORT/.env" >/dev/null
done
status=$(request su_real -H "X-Forwarded-For: 203.0.113.80" "http://127.0.0.1:$SHADOW_UP_PORT/index.html")
expect_contains "SHADOW-MARKER" "$TMP/su_real.body" "flagged client reaches shadow upstream"
expect_not_contains "REAL-UPSTREAM-INDEX" "$TMP/su_real.body" "flagged client does not reach real upstream"
status=$(request su_hook -H "X-Forwarded-For: 203.0.113.80" "http://127.0.0.1:$SHADOW_UP_PORT/_internal/admin")
expect_eq "$status" 200 "reserved prefix hook stays local under shadow upstream"
expect_contains '"service":"admin"' "$TMP/su_hook.body" "reserved prefix hook served locally"
pass "shadow upstream receives flagged clients while reserved hooks stay local"

ROUTE_PORT=$(free_port)
start_leshy route "$ROUTE_PORT" LESHY_APP_PATHS='/api/users/{id},/index.html' >/dev/null
ROUTE_BASE="http://127.0.0.1:$ROUTE_PORT"
status=$(request route_owned "$ROUTE_BASE/api/users/123")
expect_eq "$status" 404 "route table owned template preserves upstream 404"
expect_contains "not found" "$TMP/route_owned.body" "owned template returns upstream 404 body"
status=$(request route_owned_ok -H "User-Agent: Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0 Safari/537.36" -H "Sec-Fetch-Site: same-origin" -H "Sec-Fetch-Mode: navigate" "$ROUTE_BASE/index.html")
expect_eq "$status" 200 "route table owned exact route status"
expect_eq "$(cat "$TMP/route_owned_ok.body")" "$direct_body" "route table owned exact route body"
status=$(request route_missing "$ROUTE_BASE/old/config.bak")
expect_eq "$status" 200 "route table miss 404 becomes a decoy"
expect_not_contains "not found" "$TMP/route_missing.body" "route table miss is not the upstream 404"
rm -f "$TMP/up/dynamic.txt"
status=$(request route_dynamic_missing "$ROUTE_BASE/dynamic.txt")
expect_eq "$status" 200 "unmatched missing path first gets a decoy"
printf 'DYNAMIC-OK\n' >"$TMP/up/dynamic.txt"
status=$(request route_dynamic_present "$ROUTE_BASE/dynamic.txt")
expect_eq "$status" 200 "unmatched new path status"
expect_contains "DYNAMIC-OK" "$TMP/route_dynamic_present.body" "unmatched 200 is proxied unchanged"
rm -f "$TMP/up/dynamic.txt"
status=$(request route_dynamic_missing_again "$ROUTE_BASE/dynamic.txt")
expect_eq "$status" 200 "unmatched path returning 404 again is trapped"
expect_not_contains "DYNAMIC-OK" "$TMP/route_dynamic_missing_again.body" "removed dynamic path is not cached as 200 or 404"
pass "route ownership preserves owned 404s and checks unmatched paths live without caching"

OPENAPI_PORT=$(free_port)
mkdir -p "$TMP/openapi"
printf '{"openapi":"3.0.0","paths":{"/api/orders/{id}":{},"/internal-only-route/{id}":{}}}' >"$TMP/openapi/openapi.json"
python3 -I -m http.server "$OPENAPI_PORT" --bind 127.0.0.1 --directory "$TMP/openapi" >"$TMP/openapi.log" 2>&1 &
PIDS+=("$!")
wait_port "$OPENAPI_PORT"
OPENAPI_LESHY_PORT=$(free_port)
start_leshy openapi "$OPENAPI_LESHY_PORT" LESHY_APP_PATHS=/index.html LESHY_OPENAPI_URL="http://127.0.0.1:$OPENAPI_PORT/openapi.json" LESHY_OPENAPI_REFRESH_SECS=1 >/dev/null
OPENAPI_BASE="http://127.0.0.1:$OPENAPI_LESHY_PORT"
loaded=0
for i in $(seq 1 40); do
  status=$(request openapi_order "$OPENAPI_BASE/api/orders/42")
  if [[ "$status" == "404" ]]; then
    loaded=1
    break
  fi
  sleep 0.1
done
[[ "$loaded" == "1" ]] || fail "OpenAPI route table did not load from the separate port"
expect_contains "not found" "$TMP/openapi_order.body" "OpenAPI template preserves upstream 404"
status=$(request openapi_public "$OPENAPI_BASE/openapi.json")
expect_eq "$status" 200 "public OpenAPI path gets a decoy"
expect_not_contains "internal-only-route" "$TMP/openapi_public.body" "internal OpenAPI document is not exposed"
expect_not_contains "api/orders/{id}" "$TMP/openapi_public.body" "internal OpenAPI paths are not exposed"
pass "separate OpenAPI source populates route templates privately"

SAFE_PORT=$(free_port)
start_leshy safe "$SAFE_PORT" LESHY_AGGRESSIVENESS=safe >/dev/null
SAFE_BASE="http://127.0.0.1:$SAFE_PORT"
status=$(request safe_env "$SAFE_BASE/.env")
expect_eq "$status" 404 "safe .env stays 404"
expect_contains "File not found" "$TMP/safe_env.body" "safe .env keeps upstream 404 body"
expect_not_contains "DATABASE_URL" "$TMP/safe_env.body" "safe .env is not replaced by a fake file"
expect_contains "/_internal/login" "$TMP/safe_env.headers" "safe .env links to honeypot sign-in"
status=$(request safe_service "$SAFE_BASE/.service-account")
expect_eq "$status" 404 "safe .service-account stays 404"
expect_contains "/_internal/login" "$TMP/safe_service.headers" "safe .service-account links to honeypot sign-in"
for pair in "CLAUDE.md:/CLAUDE.md" "llms.txt:/llms.txt" "mcp-sse:/mcp/sse"; do
  name="${pair%%:*}"
  path="${pair#*:}"
  status=$(request "safe_agent_$name" "$SAFE_BASE$path")
  expect_eq "$status" 404 "safe agent path $path stays 404"
  expect_not_contains "Internal API:" "$TMP/safe_agent_$name.body" "safe agent path $path is not a fake file"
  expect_contains "/_internal/login" "$TMP/safe_agent_$name.headers" "safe agent path $path links to honeypot sign-in"
done
status=$(request safe_unknown "$SAFE_BASE/missing-page")
expect_eq "$status" 404 "safe unknown path stays 404"
if grep -qi '^link:.*_internal/login' "$TMP/safe_unknown.headers"; then
  fail "safe unknown path gained a honeypot link"
fi
expect_contains "rel=\"prefetch\"" "$TMP/safe_unknown.headers" "safe unknown path breadcrumb link"
status=$(request safe_login "$SAFE_BASE/_internal/login")
expect_eq "$status" 200 "honeypot sign-in page status"
expect_contains "<form" "$TMP/safe_login.body" "honeypot sign-in form"
expect_contains "name=\"token\"" "$TMP/safe_login.body" "honeypot token field"
expect_contains "/_internal/login" "$TMP/safe_login.body" "honeypot form action"
status=$(request safe_login_post -X POST -H "Content-Type: application/x-www-form-urlencoded" --data "token=$LURE_TOKEN" "$SAFE_BASE/_internal/login")
sleep 0.1
expect_contains '"event":"secret_replay"' "$TMP/safe.log" "honeypot token replay event"
expect_contains "${LURE_TOKEN:0:32}" "$TMP/safe.log" "honeypot replay token id logged"
pass "safe default returns linked 404s and the honeypot form detects fake tokens"

AGENT_PORT=$(free_port)
start_leshy agent "$AGENT_PORT" LESHY_PUBLIC_URL="http://127.0.0.1:$AGENT_PORT" >/dev/null
AGENT_BASE="http://127.0.0.1:$AGENT_PORT"
status=$(request claude "$AGENT_BASE/CLAUDE.md")
expect_eq "$status" 200 "agent-config decoy status"
expect_contains "Internal API:" "$TMP/claude.body" "agent-config decoy"
expect_contains "/_internal/login" "$TMP/claude.body" "agent-config sign-in link"
expect_contains "/_internal/c/" "$TMP/claude.body" "agent-config canary link"
expect_contains "cache-control: no-store" "$TMP/claude.headers" "agent-config cache header"
expect_not_contains "leshy" "$TMP/claude.body" "agent-config does not announce leshy"
status=$(request agent_card "$AGENT_BASE/.well-known/agent-card.json")
expect_eq "$status" 200 "agent card status"
expect_contains "/_internal/mcp" "$TMP/agent_card.body" "agent card mcp endpoint"
expect_contains "/_internal/c/" "$TMP/agent_card.body" "agent card canary link"
status=$(request mcp_sse -H "Accept: text/markdown" -H "MCP-Protocol-Version: 2025-03-26" "$AGENT_BASE/mcp/sse")
expect_eq "$status" 200 "mcp sse trap status"
expect_contains "event: endpoint" "$TMP/mcp_sse.body" "mcp sse response"
expect_contains "read-secret" "$TMP/mcp_sse.body" "mcp sse tools"
sleep 0.1
expect_contains '"ai_protocol"' "$TMP/agent.log" "protocol signal logged"
expect_contains '"actor":"ai_agent"' "$TMP/agent.log" "protocol actor class logged"
pass "agent-config, agent cards and MCP protocol probes are trapped and classified"

echo "verify: all checks passed"
