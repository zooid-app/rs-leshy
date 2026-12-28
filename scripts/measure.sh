#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
BIN="${LESHY_BIN:-target/release/leshy}"
if [[ ! -x "$BIN" ]]; then
  cargo build --release --locked
fi
python3 - "$BIN" <<'PY'
import http.client
import json
import os
import socket
import subprocess
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

BIN = sys.argv[1]
KEY = "0123456789abcdef0123456789abcdef"


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    disable_nagle_algorithm = True

    def log_message(self, *_args):
        pass

    def do_GET(self):
        body = b"REAL-UPSTREAM-INDEX\n"
        status = 200 if self.path.startswith("/index.html") else 404
        self.send_response(status)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class Server(ThreadingHTTPServer):
    daemon_threads = True


server = Server(("127.0.0.1", 0), Handler)
upstream_port = server.server_address[1]
threading.Thread(target=server.serve_forever, daemon=True).start()


def free_port():
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    return port


def wait_port(port, timeout=10.0):
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                return
        except OSError:
            time.sleep(0.05)
    raise RuntimeError("leshy did not start")


def rss_kb(pid):
    with open(f"/proc/{pid}/status") as handle:
        for line in handle:
            if line.startswith("VmRSS:"):
                return int(line.split()[1])
    return 0


def bench(port, count=500):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    conn.connect()
    conn.sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    for _ in range(30):
        conn.request("GET", "/index.html")
        response = conn.getresponse()
        response.read()
    samples = []
    for _ in range(count):
        started = time.perf_counter()
        conn.request("GET", "/index.html")
        response = conn.getresponse()
        response.read()
        samples.append((time.perf_counter() - started) * 1000.0)
    conn.close()
    samples.sort()
    return {
        "count": count,
        "mean_ms": round(sum(samples) / len(samples), 3),
        "median_ms": round(samples[len(samples) // 2], 3),
        "p95_ms": round(samples[int(len(samples) * 0.95)], 3),
    }


leshy_port = free_port()
metrics_port = free_port()
env = {
    "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
    "LESHY_UPSTREAM": f"http://127.0.0.1:{upstream_port}",
    "LESHY_LISTEN": f"127.0.0.1:{leshy_port}",
    "LESHY_METRICS_LISTEN": f"127.0.0.1:{metrics_port}",
    "LESHY_SECRET_KEY": KEY,
}
leshy = subprocess.Popen([BIN], env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
try:
    wait_port(leshy_port)
    time.sleep(0.2)
    startup_rss = rss_kb(leshy.pid)
    direct = bench(upstream_port)
    through = bench(leshy_port)
    after_rss = rss_kb(leshy.pid)
    result = {
        "binary": BIN,
        "binary_bytes": os.path.getsize(BIN),
        "musl_binary_bytes": os.path.getsize("target/x86_64-unknown-linux-musl/release/leshy")
        if os.path.exists("target/x86_64-unknown-linux-musl/release/leshy")
        else None,
        "rss_startup_kb": startup_rss,
        "rss_after_530_requests_kb": after_rss,
        "direct": direct,
        "through_leshy": through,
        "added_mean_ms": round(through["mean_ms"] - direct["mean_ms"], 3),
        "added_median_ms": round(through["median_ms"] - direct["median_ms"], 3),
    }
    print(json.dumps(result, indent=2))
finally:
    leshy.terminate()
    try:
        leshy.wait(timeout=3)
    except subprocess.TimeoutExpired:
        leshy.kill()
    server.shutdown()
PY
