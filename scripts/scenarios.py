#!/usr/bin/env python3
"""Deterministic gateway resilience scenario suite for leshy."""

import hashlib
import http
import json
import os
import re
import socket
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
BINARY = ROOT / "target" / "release" / "leshy"
KEY = "0123456789abcdef0123456789abcdef"
KEY_ALT = "fedcba9876543210fedcba9876543210"
TOKEN_RE = re.compile(r"[0-9a-f]{64}")
SCENARIOS = []
F = {}
UPSTREAMS = []
LESHYS = []
TMP = None


def free_port():
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    return port


def wait_port(port, timeout=5.0):
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.1):
                return True
        except OSError:
            time.sleep(0.02)
    return False


def add(name, fn):
    SCENARIOS.append((name, fn))


def need(condition, message):
    if not condition:
        raise AssertionError(message)


def poll_until(predicate, timeout=5.0, interval=0.05):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            if predicate():
                return True
        except Exception:
            pass
        time.sleep(interval)
    return False


class Resp:
    def __init__(self, status, headers, body):
        self.status = status
        self.headers = headers
        self.body = body

    def header(self, name):
        for key, value in self.headers:
            if key == name.lower():
                return value
        return None

    def all(self, name):
        return [value for key, value in self.headers if key == name.lower()]

    def text(self):
        return self.body.decode("utf-8", "replace")


def decode_chunked(data):
    out = bytearray()
    rest = data
    while True:
        idx = rest.find(b"\r\n")
        if idx < 0:
            return bytes(out)
        line = rest[:idx].split(b";", 1)[0].strip()
        try:
            size = int(line, 16)
        except ValueError:
            return bytes(out)
        rest = rest[idx + 2 :]
        if size == 0:
            return bytes(out)
        if len(rest) < size:
            out.extend(rest)
            return bytes(out)
        out.extend(rest[:size])
        rest = rest[size:]
        if rest.startswith(b"\r\n"):
            rest = rest[2:]


def parse_response(raw):
    while raw.startswith(b"HTTP/"):
        idx = raw.find(b"\r\n\r\n")
        if idx < 0:
            break
        first = raw[:idx].split(b"\r\n", 1)[0].decode("latin1")
        parts = first.split(" ", 2)
        if len(parts) >= 2 and parts[1].startswith("1"):
            raw = raw[idx + 4 :]
            continue
        break
    idx = raw.find(b"\r\n\r\n")
    if idx < 0:
        return Resp(0, [], raw)
    head = raw[:idx].decode("latin1")
    rest = raw[idx + 4 :]
    lines = head.split("\r\n")
    parts = lines[0].split(" ", 2)
    try:
        status = int(parts[1])
    except (IndexError, ValueError):
        status = 0
    headers = []
    for line in lines[1:]:
        if ":" not in line:
            continue
        key, value = line.split(":", 1)
        headers.append((key.strip().lower(), value.strip()))
    chunked = any(k == "transfer-encoding" and "chunked" in v.lower() for k, v in headers)
    lengths = [v for k, v in headers if k == "content-length"]
    if status in (204, 304):
        body = b""
    elif chunked:
        body = decode_chunked(rest)
    elif lengths:
        try:
            length = int(lengths[0])
        except ValueError:
            length = len(rest)
        body = rest[:length]
    else:
        body = rest
    return Resp(status, headers, body)


def raw_request(port, data, timeout=3.0):
    sock = socket.create_connection(("127.0.0.1", port), timeout=timeout)
    sock.settimeout(timeout)
    try:
        sock.sendall(data)
        chunks = []
        while True:
            try:
                chunk = sock.recv(65536)
            except socket.timeout:
                break
            if not chunk:
                break
            chunks.append(chunk)
        return b"".join(chunks)
    finally:
        sock.close()


def request(
    port,
    method="GET",
    path="/",
    headers=None,
    body=b"",
    version="HTTP/1.1",
    host=None,
    timeout=3.0,
):
    headers = list(headers or [])
    if isinstance(body, str):
        body = body.encode()
    lower = {key.lower() for key, _ in headers}
    wire = f"{method} {path} {version}\r\n".encode()
    if host is None and version != "HTTP/1.0" and "host" not in lower:
        host = f"127.0.0.1:{port}"
    if host is not None and "host" not in lower:
        wire += f"Host: {host}\r\n".encode()
    if "connection" not in lower:
        wire += b"Connection: close\r\n"
    for key, value in headers:
        wire += f"{key}: {value}\r\n".encode()
    if body and "content-length" not in lower and "transfer-encoding" not in lower:
        wire += f"Content-Length: {len(body)}\r\n".encode()
    wire += b"\r\n" + body
    return parse_response(raw_request(port, wire, timeout))


def maze_links(body):
    return re.findall(r'href="([^"]*/m/[^"]+)"', body)


def follow_maze(instance, path="/_internal/"):
    response = instance.req(path=path)
    for _ in range(6):
        if response.status != 307:
            return response
        location = response.header("location")
        need(location, "maze redirect lacked a location")
        response = instance.req(path=location)
    return response


def chunked_body(chunks):
    out = bytearray()
    for chunk in chunks:
        if isinstance(chunk, str):
            chunk = chunk.encode()
        out += f"{len(chunk):x}\r\n".encode() + chunk + b"\r\n"
    out += b"0\r\n\r\n"
    return bytes(out)


class Upstream:
    def __init__(self, label="main", fallback_echo=False, default_status=404):
        self.label = label
        self.fallback_echo = fallback_echo
        self.default_status = default_status
        self.port = free_port()
        self.hits = []
        self.lock = threading.Lock()
        self.openapi = None
        self.stop_flag = False
        self.sock = socket.socket()
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", self.port))
        self.sock.listen(128)
        self.thread = threading.Thread(target=self._serve, daemon=True)
        self.thread.start()
        UPSTREAMS.append(self)

    def reset(self):
        with self.lock:
            self.hits.clear()

    def hit_count(self):
        with self.lock:
            return len(self.hits)

    def last_hit(self):
        with self.lock:
            return self.hits[-1] if self.hits else None

    def close(self):
        self.stop_flag = True
        try:
            self.sock.close()
        except OSError:
            pass

    def _serve(self):
        while not self.stop_flag:
            try:
                conn, _ = self.sock.accept()
            except OSError:
                return
            threading.Thread(target=self._handle, args=(conn,), daemon=True).start()

    def _handle(self, conn):
        try:
            req = self._read_request(conn)
            if req is None:
                return
            with self.lock:
                self.hits.append(req)
            self._dispatch(conn, req)
        except (BrokenPipeError, ConnectionResetError, OSError, ValueError):
            pass
        finally:
            try:
                conn.close()
            except OSError:
                pass

    def _read_request(self, conn):
        data = b""
        while b"\r\n\r\n" not in data:
            chunk = conn.recv(65536)
            if not chunk:
                return None
            data += chunk
        head, rest = data.split(b"\r\n\r\n", 1)
        lines = head.split(b"\r\n")
        parts = lines[0].decode("latin1").split(" ")
        if len(parts) < 3:
            return None
        method, target, version = parts[0], parts[1], parts[2]
        headers = []
        for line in lines[1:]:
            if b":" not in line:
                continue
            key, value = line.split(b":", 1)
            headers.append((key.decode("latin1").lower(), value.decode("latin1").strip()))
        hmap = {}
        for key, value in headers:
            hmap.setdefault(key, []).append(value)
        body = b""
        if any("chunked" in v.lower() for v in hmap.get("transfer-encoding", [])):
            buf = rest
            out = bytearray()
            while True:
                while b"\r\n" not in buf:
                    chunk = conn.recv(65536)
                    if not chunk:
                        break
                    buf += chunk
                if b"\r\n" not in buf:
                    break
                line, buf = buf.split(b"\r\n", 1)
                size = int(line.split(b";", 1)[0].strip() or b"0", 16)
                if size == 0:
                    break
                while len(buf) < size + 2:
                    chunk = conn.recv(65536)
                    if not chunk:
                        break
                    buf += chunk
                out.extend(buf[:size])
                buf = buf[size + 2 :]
            body = bytes(out)
        elif "content-length" in hmap:
            try:
                expected = int(hmap["content-length"][0])
            except ValueError:
                expected = 0
            body = rest
            while len(body) < expected:
                chunk = conn.recv(65536)
                if not chunk:
                    break
                body += chunk
            body = body[:expected]
        origin_target = target
        if target.startswith("http://") or target.startswith("https://"):
            after_scheme = target.split("://", 1)[1]
            slash = after_scheme.find("/")
            origin_target = after_scheme[slash:] if slash >= 0 else "/"
        path = origin_target.split("?", 1)[0]
        query = origin_target.split("?", 1)[1] if "?" in origin_target else ""
        return {
            "method": method,
            "target": target,
            "path": path,
            "query": query,
            "version": version,
            "headers": headers,
            "hmap": hmap,
            "body": body,
        }

    def _send(self, conn, status, body=b"", headers=None, include_body=True):
        if isinstance(body, str):
            body = body.encode()
        headers = list(headers or [])
        names = {k.lower() for k, _ in headers}
        try:
            reason = http.HTTPStatus(status).phrase
        except ValueError:
            reason = "Status"
        head = f"HTTP/1.1 {status} {reason}\r\n"
        chunked = any(
            k.lower() == "transfer-encoding" and "chunked" in v.lower()
            for k, v in headers
        )
        no_body = status in (204, 304) or not include_body
        if not chunked and "content-length" not in names and not no_body:
            headers.append(("Content-Length", str(len(body))))
        if "connection" not in names:
            headers.append(("Connection", "close"))
        for key, value in headers:
            head += f"{key}: {value}\r\n"
        head += "\r\n"
        conn.sendall(head.encode("latin1"))
        if not no_body:
            if chunked:
                for start in range(0, len(body), 4096):
                    part = body[start : start + 4096]
                    if part:
                        conn.sendall(f"{len(part):x}\r\n".encode() + part + b"\r\n")
                conn.sendall(b"0\r\n\r\n")
            elif body:
                conn.sendall(body)

    def _echo(self, req, label=None, status=200):
        h = req["hmap"]
        payload = {
            "label": label or self.label,
            "method": req["method"],
            "target": req["target"],
            "path": req["path"],
            "query": req["query"],
            "version": req["version"],
            "headers": [[k, v] for k, v in req["headers"]],
            "body_len": len(req["body"]),
            "body_sha256": hashlib.sha256(req["body"]).hexdigest(),
            "body_head": req["body"][:80].decode("latin1"),
        }
        body = json.dumps(payload).encode()
        return self._send(
            conn=req["conn"],
            status=status,
            body=body,
            headers=[("Content-Type", "application/json")],
        )

    def _dispatch(self, conn, req):
        req["conn"] = conn
        method = req["method"]
        path = req["path"]
        hmap = req["hmap"]
        if path == "/openapi.json":
            if self.openapi is None:
                self._send(conn, 404, b"openapi-missing")
            else:
                self._send(conn, 200, self.openapi, [("Content-Type", "application/json")])
            return
        if path == "/close":
            return
        if path == "/malformed":
            conn.sendall(b"not http\r\n\r\n")
            return
        if path == "/slow-headers":
            time.sleep(1.2)
            self._send(conn, 200, b"late")
            return
        if path == "/slow-body":
            conn.sendall(
                b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 9\r\n"
                b"Connection: close\r\n\r\nabc"
            )
            time.sleep(1.2)
            try:
                conn.sendall(b"defghi")
            except OSError:
                pass
            return
        if path == "/truncated":
            conn.sendall(
                b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 100\r\n"
                b"Connection: close\r\n\r\n0123456789"
            )
            return
        if path == "/bad-chunk":
            conn.sendall(
                b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\nZZ\r\n"
            )
            return
        if path.startswith("/status/"):
            try:
                code = int(path.split("/")[2])
            except (IndexError, ValueError):
                code = 500
            body = b"" if code in (204, 304) else f"status-{code}".encode()
            headers = [("Content-Type", "text/plain")]
            if 300 <= code < 400:
                headers.append(("Location", "/elsewhere"))
            if code == 401:
                headers.append(("WWW-Authenticate", "Basic realm=\"app\""))
            if code == 405:
                headers.append(("Allow", "GET"))
            if code == 503:
                headers.append(("Retry-After", "1"))
            self._send(conn, code, body, headers, include_body=method != "HEAD")
            return
        if path == "*":
            self._send(conn, 200, b"options-star")
            return
        if path == "/real":
            label = self.label
            body = b"real-ok" if label == "main" else f"{label}-ok".encode()
            self._send(
                conn,
                200,
                body,
                [("Content-Type", "text/plain"), ("X-Upstream-Label", label)],
                include_body=method != "HEAD",
            )
            return
        if path == "/real-404":
            self._send(conn, 404, b"upstream-404")
            return
        if path == "/form-cookie":
            self._send(
                conn,
                200,
                b"form",
                [
                    ("Content-Type", "text/html"),
                    ("Set-Cookie", "session_proof=realapp; Path=/"),
                ],
            )
            return
        if path == "/form-error":
            self._send(conn, 500, b"form-error")
            return
        if path == "/html":
            html = b"<!doctype html><html><head><title>app</title></head><body><p>hello</p></body></html>"
            self._send(
                conn,
                200,
                html,
                [
                    ("Content-Type", "text/html"),
                    ("Content-Security-Policy", "default-src 'self'"),
                    ("X-Content-Type-Options", "nosniff"),
                    ("Server", "app-server/1.2"),
                ],
                include_body=method != "HEAD",
            )
            return
        if path == "/html-chunked":
            html = b"<!doctype html><p>chunked-html</p>"
            self._send(
                conn,
                200,
                html,
                [("Content-Type", "text/html"), ("Transfer-Encoding", "chunked")],
                include_body=method != "HEAD",
            )
            return
        if path == "/gzip":
            raw = b"\x1f\x8b\x08\x00fakegzipbytes"
            self._send(
                conn,
                200,
                raw,
                [("Content-Type", "text/plain"), ("Content-Encoding", "gzip")],
            )
            return
        if path == "/multi":
            self._send(
                conn,
                200,
                b"ok",
                [
                    ("Content-Type", "text/plain"),
                    ("Set-Cookie", "a=1; Path=/"),
                    ("Set-Cookie", "b=2; Path=/"),
                    ("X-Dup", "one"),
                    ("X-Dup", "two"),
                ],
            )
            return
        if path == "/nominated":
            self._send(
                conn,
                200,
                b"ok",
                [
                    ("Content-Type", "text/plain"),
                    ("Connection", "x-hidden"),
                    ("X-Hidden", "response-secret"),
                ],
            )
            return
        if path == "/redirect":
            self._send(conn, 302, b"", [("Location", "/elsewhere")])
            return
        if path == "/nocontent":
            self._send(conn, 204, b"")
            return
        if path == "/notmod":
            self._send(conn, 304, b"", [("ETag", "\"x\"")])
            return
        if path == "/headbody":
            self._send(
                conn,
                200,
                b"BODY!",
                [("Content-Type", "text/plain")],
                include_body=True,
            )
            return
        if path == "/large":
            body = b"L" * 100000
            self._send(conn, 200, body, [("Content-Type", "application/octet-stream")])
            return
        if path == "/ws":
            upgrade = ",".join(hmap.get("upgrade", [])).lower()
            connection = ",".join(hmap.get("connection", [])).lower()
            if upgrade == "websocket" and "upgrade" in connection:
                conn.sendall(
                    b"HTTP/1.1 101 Switching Protocols\r\n"
                    b"Upgrade: websocket\r\n"
                    b"Connection: Upgrade\r\n"
                    b"Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n"
                )
                conn.settimeout(2.0)
                try:
                    data = conn.recv(4096)
                    if data:
                        conn.sendall(data)
                        time.sleep(0.05)
                        more = conn.recv(4096)
                        if more:
                            conn.sendall(more)
                except OSError:
                    pass
                return
            self._send(conn, 400, b"upgrade-required")
            return
        if path == "/ws-refuse":
            self._send(conn, 403, b"refused")
            return
        if path == "/api/export" and "x-test-real" not in hmap:
            self._send(conn, self.default_status, b"upstream-404")
            return
        if path == "/echo" or path.startswith("/echo/"):
            self._echo(req)
            return
        forced = hmap.get("x-upstream-status", [None])[0]
        if forced is not None:
            try:
                code = int(forced)
            except ValueError:
                code = 500
            self._echo(req, status=code)
            return
        if "x-test-real" in hmap:
            self._echo(req)
            return
        if self.fallback_echo:
            self._echo(req)
            return
        self._send(conn, self.default_status, b"upstream-404")


class Leshy:
    def __init__(self, name, upstream_port, env=None, extra_base=None):
        self.name = name
        self.port = free_port()
        self.log_path = os.path.join(TMP, f"{name}.log")
        self.out = open(self.log_path, "wb")
        base = {
            "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
            "LESHY_UPSTREAM": f"http://127.0.0.1:{upstream_port}",
            "LESHY_LISTEN": f"127.0.0.1:{self.port}",
            "LESHY_SECRET_KEY": KEY,
            "LESHY_PUBLIC_URL": f"http://127.0.0.1:{self.port}",
            "LESHY_REQUEST_TIMEOUT_MS": "500",
            "LESHY_HEADER_TIMEOUT_MS": "300",
            "LESHY_IDLE_TIMEOUT_MS": "600",
        }
        if extra_base:
            base.update(extra_base)
        if env:
            base.update(env)
        self.env = base
        self.proc = subprocess.Popen(
            [str(BINARY)],
            env=base,
            stdout=self.out,
            stderr=subprocess.STDOUT,
        )
        LESHYS.append(self)
        need(wait_port(self.port, 5.0), f"{name} failed to listen")
        need(self.proc.poll() is None, f"{name} exited early")

    def log(self):
        self.out.flush()
        return Path(self.log_path).read_text(errors="replace")

    def stop(self):
        if self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait(timeout=3)
        self.out.close()

    def req(self, *args, **kwargs):
        return request(self.port, *args, **kwargs)


def run_config_failure(name, env, expected):
    port = free_port()
    full_env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin")}
    full_env.update(env)
    if "LESHY_LISTEN" not in full_env and name != "leshy upstream missing":
        full_env["LESHY_LISTEN"] = f"127.0.0.1:{port}"
    if "LESHY_UPSTREAM" not in full_env and name != "leshy upstream missing":
        full_env["LESHY_UPSTREAM"] = "http://127.0.0.1:9"
    result = subprocess.run(
        [str(BINARY)],
        env=full_env,
        capture_output=True,
        text=True,
        timeout=5,
    )
    output = result.stdout + result.stderr
    need(result.returncode != 0, f"{name}: expected failure, got {result.returncode} {output!r}")
    need(expected in output, f"{name}: expected {expected!r} in {output!r}")


def register_config_scenarios():
    failures = [
        ("leshy upstream missing", {}, "LESHY_UPSTREAM"),
        ("bad upstream scheme", {"LESHY_UPSTREAM": "https://app:443"}, "LESHY_UPSTREAM"),
        ("bad upstream no port", {"LESHY_UPSTREAM": "http://app"}, "LESHY_UPSTREAM"),
        ("bad upstream userinfo", {"LESHY_UPSTREAM": "http://u@app:1"}, "LESHY_UPSTREAM"),
        ("bad upstream path", {"LESHY_UPSTREAM": "http://app:1/x"}, "LESHY_UPSTREAM"),
        ("bad mode", {"LESHY_MODE": "loud"}, "LESHY_MODE"),
        ("bad decoy when", {"LESHY_DECOY_WHEN": "sometimes"}, "LESHY_DECOY_WHEN"),
        ("bad aggressiveness", {"LESHY_AGGRESSIVENESS": "loud"}, "LESHY_AGGRESSIVENESS"),
        ("bad listen", {"LESHY_LISTEN": "nope"}, "LESHY_LISTEN"),
        ("bad metrics listen", {"LESHY_METRICS_LISTEN": "nope"}, "LESHY_METRICS_LISTEN"),
        ("bad trusted hops", {"LESHY_TRUSTED_PROXY_HOPS": "-1"}, "LESHY_TRUSTED_PROXY_HOPS"),
        ("bad ja4 header", {"LESHY_JA4_HEADER": "bad header"}, "LESHY_JA4_HEADER"),
        ("bad public url", {"LESHY_PUBLIC_URL": "ftp://x"}, "LESHY_PUBLIC_URL"),
        ("bad prefix relative", {"LESHY_PREFIX": "internal"}, "LESHY_PREFIX"),
        ("bad prefix root", {"LESHY_PREFIX": "/"}, "LESHY_PREFIX"),
        ("bad shadow upstream", {"LESHY_SHADOW_UPSTREAM": "ftp://x:1"}, "LESHY_SHADOW_UPSTREAM"),
        ("bad decoy hosts", {"LESHY_DECOY_HOSTS": "*"}, "LESHY_DECOY_HOSTS"),
        ("bad request timeout", {"LESHY_REQUEST_TIMEOUT_MS": "0"}, "LESHY_REQUEST_TIMEOUT_MS"),
        ("bad header timeout", {"LESHY_HEADER_TIMEOUT_MS": "0"}, "LESHY_HEADER_TIMEOUT_MS"),
        ("bad idle timeout", {"LESHY_IDLE_TIMEOUT_MS": "0"}, "LESHY_IDLE_TIMEOUT_MS"),
        ("bad max connections", {"LESHY_MAX_CONNECTIONS": "0"}, "LESHY_MAX_CONNECTIONS"),
        ("bad max header bytes", {"LESHY_MAX_HEADER_BYTES": "8191"}, "LESHY_MAX_HEADER_BYTES"),
        ("bad flag ttl", {"LESHY_FLAG_TTL_SECS": "0"}, "LESHY_FLAG_TTL_SECS"),
        ("bad flag capacity", {"LESHY_FLAG_CAPACITY": "0"}, "LESHY_FLAG_CAPACITY"),
        ("bad allow cidrs", {"LESHY_ALLOW_CIDRS": "not-a-cidr"}, "LESHY_ALLOW_CIDRS"),
        ("bad allow paths", {"LESHY_ALLOW_PATHS": "relative"}, "LESHY_ALLOW_PATHS"),
        ("bad block cidrs", {"LESHY_BLOCK_CIDRS": "bad"}, "LESHY_BLOCK_CIDRS"),
        ("bad wave threshold", {"LESHY_WAVE_THRESHOLD": "0"}, "LESHY_WAVE_THRESHOLD"),
        ("bad wave window", {"LESHY_WAVE_WINDOW_SECS": "0"}, "LESHY_WAVE_WINDOW_SECS"),
        ("bad disabled traps", {"LESHY_DISABLED_TRAPS": "nope"}, "LESHY_DISABLED_TRAPS"),
        ("bad breadcrumbs", {"LESHY_BREADCRUMBS": "maybe"}, "LESHY_BREADCRUMBS"),
        ("bad inject links", {"LESHY_INJECT_LINKS": "maybe"}, "LESHY_INJECT_LINKS"),
        ("bad disruption", {"LESHY_DISRUPTION": "maybe"}, "LESHY_DISRUPTION"),
        ("bad isolate", {"LESHY_ISOLATE": "maybe"}, "LESHY_ISOLATE"),
        ("bad tarpit", {"LESHY_TARPIT_MS": "0"}, "LESHY_TARPIT_MS"),
        ("bad app paths open brace", {"LESHY_APP_PATHS": "/bad/{"}, "LESHY_APP_PATHS"),
        ("bad app paths whitespace", {"LESHY_APP_PATHS": "/bad path"}, "LESHY_APP_PATHS"),
        ("bad openapi url", {"LESHY_OPENAPI_URL": "https://x/openapi.json"}, "LESHY_OPENAPI_URL"),
        ("bad openapi refresh", {"LESHY_OPENAPI_REFRESH_SECS": "0"}, "LESHY_OPENAPI_REFRESH_SECS"),
        ("bad shadow writes", {"LESHY_SHADOW_WRITES": "maybe"}, "LESHY_SHADOW_WRITES"),
        ("bad protected writes", {"LESHY_PROTECTED_WRITES": "relative"}, "LESHY_PROTECTED_WRITES"),
        ("bad form routes", {"LESHY_FORM_ROUTES": "relative"}, "LESHY_FORM_ROUTES"),
        ("bad sequences", {"LESHY_SEQUENCES": "/a>/b:0"}, "LESHY_SEQUENCES"),
        ("bad secret key", {"LESHY_SECRET_KEY": "short"}, "LESHY_SECRET_KEY"),
        ("bad allow token", {"LESHY_ALLOW_TOKEN": "short"}, "LESHY_ALLOW_TOKEN"),
        ("unknown setting", {"LESHY_MOED": "block"}, "LESHY_MOED"),
    ]
    for label, env, expected in failures:
        add(f"config rejects {label}", lambda env=env, expected=expected, label=label: run_config_failure(label, env, expected))

    def minimal_start():
        probe = Leshy("minimal", F["up"].port, env={})
        try:
            r = probe.req(method="GET", path="/real")
            need(r.status == 200 and r.text() == "real-ok", f"minimal start: {r.status} {r.text()}")
        finally:
            probe.stop()

    add("config accepts minimal upstream and serves real traffic", minimal_start)

    lures_env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "LESHY_SECRET_KEY": KEY,
        "LESHY_PUBLIC_URL": "http://127.0.0.1:8080",
        "LESHY_UPSTREAM": "http://127.0.0.1:9",
    }
    result = subprocess.run(
        [str(BINARY), "lures"], env=lures_env, capture_output=True, text=True, timeout=5
    )
    lure_out = result.stdout
    need(result.returncode == 0, f"lures failed: {result.stderr}")
    for name, marker in [
        ("env", "=== .env.local ==="),
        ("mcp", "=== .mcp.json ==="),
        ("agent file", "=== CLAUDE.md ==="),
        ("cursor rules", "=== .cursorrules ==="),
        ("login link", "/_internal/login"),
        ("canary link", "/_internal/c/"),
    ]:
        add(f"lures CLI emits {name}", lambda marker=marker: need(marker in lure_out, f"missing {marker}"))


SAFE_PROBES = [
    "/.env", "/.env.local", "/.env.production", "/.env.prod", "/.env.development",
    "/.env.staging", "/.env.example", "/.env.bak", "/.env.backup",
    "/.env.production.local", "/.env.development.local", "/.env.staging.local",
    "/.env.test", "/.env.test.local",
    "/.service-account", "/.service-account.json", "/service-account",
    "/service-account.json", "/.aws/credentials", "/.aws/config", "/.kube/config",
    "/kubeconfig.yaml", "/.kube/config.yaml", "/.docker/config.json", "/.npmrc",
    "/.pypirc", "/id_rsa", "/id_ed25519", "/.ssh/id_rsa", "/.ssh/id_ed25519",
    "/.git/config",
    "/CLAUDE.md", "/claude.md", "/AGENTS.md", "/agents.md", "/.cursorrules",
    "/.cursor/rules", "/.cursor/rules/review.md", "/.windsurfrules",
    "/.aider.conf.yml", "/.aider.chat.history.md", "/.continue/config.json",
    "/.continue/config.yaml", "/.continue/rules/x.md", "/.github/copilot-instructions.md",
    "/.claude", "/.claude/settings.json", "/.claude/settings.local.json",
    "/.claude/commands/review.md", "/.claude.json", "/.codex/config.toml",
    "/.codex/prompts/a.md", "/.gemini/settings.json", "/.gemini/config.json",
    "/.junie/guidelines.md", "/.junie/context.md", "/.rules", "/agent-config.json",
    "/llms.txt", "/llms-full.txt", "/ai.txt", "/agents.txt", "/mcp.json", "/.mcp.json",
    "/.cursor/mcp.json", "/.vscode/mcp.json", "/claude_desktop_config.json",
    "/agent.json", "/.well-known/agent.json", "/.well-known/agent-card.json",
    "/.well-known/ai-plugin.json", "/.well-known/mcp", "/.well-known/mcp.json",
    "/.well-known/mcp/server-card.json", "/.well-known/agent-registration",
    "/.well-known/oauth-protected-resource",
    "/mcp", "/mcp/", "/mcp/v1", "/mcp/sse", "/mcp/messages", "/messages", "/sse",
    "/api/mcp",
]

BALANCED_TRAPS = [
    "/.env", "/.env.local", "/.aws/credentials", "/.service-account",
    "/terraform.tfstate", "/docker-compose.yml", "/.gitlab-ci.yml", "/.git/config",
    "/openapi.json", "/swagger.json", "/llms.txt", "/agent.json",
    "/.well-known/agent-card.json", "/CLAUDE.md", "/.cursorrules",
    "/.claude/settings.json", "/backup.sql", "/database.sql.gz", "/assets/app.js.map",
    "/backup.enc", "/download/backup.zip", "/captcha", "/actuator/env",
    "/wp-config.php", "/wp-login.php", "/phpinfo.php", "/composer.json",
    "/django-admin/login/", "/celery/status", "/config/database.yml",
    "/debug/pprof/heap", "/debug/token", "/api/internal/metadata",
    "/cgi-bin/", "/server-status", "/_internal/unknown/path", "/oauth/token",
    "/api/me", "/.well-known/openid-configuration", "/admin/gate", "/graphql",
    "/mcp", "/mcp/sse", "/api/mcp", "/sts", "/api/cloud/credentials",
    "/api/jobs", "/_internal/admin", "/_internal/token", "/_internal/c/test",
    "/_internal/mcp", "/_internal/login", "/_internal/signin",
    "/_internal/build/manifest.json", "/robots.txt",
]


def register_real_traffic_scenarios():
    methods = ["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"]
    for method in methods:
        def check(method=method):
            body = b"payload-" + method.encode() if method in ("POST", "PUT", "PATCH", "DELETE") else b""
            r = F["default"].req(
                method=method,
                path="/echo?a=1",
                headers=[("x-method-test", method)],
                body=body,
            )
            need(r.status == 200, f"{method}: status {r.status}")
            if method == "HEAD":
                need(r.body == b"", f"HEAD body {r.body!r}")
                hit = F["up"].last_hit()
                need(hit["method"] == "HEAD" and hit["path"] == "/echo", f"HEAD hit {hit}")
                return
            data = json.loads(r.text())
            need(data["method"] == method, f"{method}: echoed {data['method']}")
            need(data["target"] == "/echo?a=1", f"{method}: target {data['target']}")
            need(data["body_sha256"] == hashlib.sha256(body).hexdigest(), f"{method}: body mismatch")
            hdrs = {k.lower(): v for k, v in data["headers"]}
            need(hdrs.get("x-method-test") == method, f"{method}: header missing")
        add(f"real method {method} is forwarded and echoed unchanged", check)

    queries = [
        "a=1&b=two",
        "x=%2F%3F%26",
        "plus+space",
        "empty=",
        "dup=1&dup=2",
        "utf8=%E2%9C%93",
        "semi=1;x=2",
    ]
    for query in queries:
        def check(query=query):
            target = f"/echo?{query}"
            r = F["default"].req(path=target)
            need(r.status == 200, f"{query}: status {r.status}")
            data = json.loads(r.text())
            need(data["target"] == target, f"{query}: target {data['target']}")
            need(data["query"] == query, f"{query}: query {data['query']}")
        add(f"query string preserved: {query}", check)

    statuses = [200, 201, 202, 204, 206, 301, 302, 303, 307, 308, 400, 401, 403,
                404, 405, 409, 418, 422, 429, 500, 502, 503]
    for code in statuses:
        def check(code=code):
            r = F["default"].req(path=f"/status/{code}")
            need(r.status == code, f"status {code}: got {r.status}")
            if code not in (204, 304):
                need(r.text() == f"status-{code}", f"status {code}: body {r.text()!r}")
            else:
                need(r.body == b"", f"status {code}: body not empty")
            if code == 302:
                need(r.header("location") == "/elsewhere", "302 location missing")
            if code == 401:
                need("Basic realm" in (r.header("www-authenticate") or ""), "401 challenge missing")
            if code == 405:
                need(r.header("allow") == "GET", "405 allow missing")
            if code == 503:
                need(r.header("retry-after") == "1", "503 retry-after missing")
        add(f"upstream status {code} is preserved", check)

    def real_body():
        r = F["default"].req(path="/real")
        need(r.status == 200 and r.text() == "real-ok", f"real body {r.status} {r.text()!r}")
        need(r.header("x-upstream-label") == "main", "upstream label missing")
        need(r.header("set-cookie") is None, "real response gained cookie")
        need(r.header("link") is None, "real response gained link")

    add("ordinary real response keeps status body and headers with no deception mutation", real_body)

    def html_exact():
        expected = b"<!doctype html><html><head><title>app</title></head><body><p>hello</p></body></html>"
        r = F["default"].req(path="/html", headers=[("user-agent", "Mozilla/5.0 Chrome/120")])
        need(r.status == 200 and r.body == expected, f"html changed: {r.body!r}")
        need(r.header("content-security-policy") == "default-src 'self'", "csp changed")
        need(r.header("x-content-type-options") == "nosniff", "nosniff changed")
        need(r.header("server") == "app-server/1.2", "server changed")

    add("real HTML response is byte-for-byte unchanged for browsers", html_exact)

    def html_unflagged_script():
        expected = b"<!doctype html><html><head><title>app</title></head><body><p>hello</p></body></html>"
        r = F["default"].req(path="/html", headers=[("user-agent", "Mozilla/5.0")])
        need(r.status == 200 and r.body == expected, "unflagged HTML changed")
        need(r.header("link") is None, "unflagged HTML gained link")

    add("unflagged browser HTML has no injected links or comments", html_unflagged_script)

    def gzip_exact():
        expected = b"\x1f\x8b\x08\x00fakegzipbytes"
        r = F["default"].req(path="/gzip")
        need(r.status == 200 and r.body == expected, f"gzip body changed: {r.body!r}")
        need(r.header("content-encoding") == "gzip", "content-encoding changed")

    add("compressed upstream body passes through byte-for-byte", gzip_exact)

    def multi_headers():
        r = F["default"].req(path="/multi")
        need(r.status == 200 and r.text() == "ok", "multi status/body")
        cookies = r.all("set-cookie")
        need(cookies == ["a=1; Path=/", "b=2; Path=/"], f"cookies {cookies}")
        need(r.all("x-dup") == ["one", "two"], f"dup headers {r.all('x-dup')}")

    add("duplicate upstream headers and Set-Cookie values are preserved", multi_headers)

    def redirect():
        r = F["default"].req(path="/redirect")
        need(r.status == 302 and r.header("location") == "/elsewhere", f"redirect {r.status}")

    add("redirect status and location are preserved", redirect)

    def chunked_html():
        r = F["default"].req(path="/html-chunked")
        need(r.status == 200 and b"chunked-html" in r.body, f"chunked html {r.status} {r.body!r}")

    add("chunked upstream response is decoded and forwarded intact", chunked_html)

    def large_body():
        r = F["default"].req(path="/large", timeout=5)
        need(r.status == 200 and len(r.body) == 100000, f"large {r.status} {len(r.body)}")
        need(r.body == b"L" * 100000, "large body mismatch")

    add("large upstream response body is preserved", large_body)

    def head_no_body():
        r = F["default"].req(method="HEAD", path="/headbody")
        need(r.status == 200, f"head status {r.status}")
        need(r.header("content-length") == "5", f"head content-length {r.header('content-length')}")
        need(r.body == b"", "HEAD response carried a body")

    add("HEAD response keeps headers and sends no body", head_no_body)

    def no_content():
        r = F["default"].req(path="/nocontent")
        need(r.status == 204 and r.body == b"", f"204 {r.status} {r.body!r}")

    add("204 response stays empty", no_content)

    def not_modified():
        r = F["default"].req(path="/notmod")
        need(r.status == 304 and r.header("etag") == '"x"' and r.body == b"", f"304 {r.status}")

    add("304 response keeps ETag and stays empty", not_modified)

    def trap_real_get():
        r = F["default"].req(path="/api/export", headers=[("x-test-real", "1")])
        need(r.status == 200, f"trap real get {r.status}")
        need(json.loads(r.text())["path"] == "/api/export", "trap real path")

    add("trap-named path returning upstream 200 keeps the real response", trap_real_get)

    def trap_real_env():
        r = F["default"].req(path="/.env", headers=[("x-test-real", "1")])
        need(r.status == 200 and b"upstream-404" not in r.body, "safe probe upstream 200 overridden")
        need(r.header("link") is None, "safe probe 200 gained honeypot link")

    add("safe probe returning upstream 200 keeps upstream response", trap_real_env)

    def trap_large_body():
        body = b"A" * 20000
        r = F["default"].req(
            method="POST", path="/api/export", headers=[("x-test-real", "1")], body=body
        )
        need(r.status == 200, f"large trap body status {r.status}")
        data = json.loads(r.text())
        need(data["body_len"] == 20000, f"large body len {data['body_len']}")
        need(data["body_sha256"] == hashlib.sha256(body).hexdigest(), "large body hash")
        hdrs = {k.lower(): v for k, v in data["headers"]}
        need(hdrs.get("content-length") == "20000", f"large body length header {hdrs}")

    add("large body on trap candidate forwards all 20000 bytes with length framing", trap_large_body)

    def trap_chunked_body():
        chunks = [b"hello", b" ", b"world"]
        wire = (
            b"POST /api/export HTTP/1.1\r\nHost: x\r\nX-Test-Real: 1\r\n"
            b"Transfer-Encoding: chunked\r\nConnection: close\r\n\r\n" + chunked_body(chunks)
        )
        r = parse_response(raw_request(F["default"].port, wire))
        need(r.status == 200, f"chunked trap status {r.status}")
        data = json.loads(r.text())
        need(data["body_len"] == 11 and data["body_head"] == "hello world", f"chunked body {data}")
        hdrs = {k.lower(): v for k, v in data["headers"]}
        te = hdrs.get("transfer-encoding")
        need(te is None or te == "chunked", f"upstream got bad transfer-encoding {hdrs}")

    add("chunked body on trap candidate forwards decoded bytes exactly once", trap_chunked_body)

    def body_small_trap():
        body = b"B" * 100
        r = F["default"].req(
            method="POST", path="/api/export", headers=[("x-test-real", "1")], body=body
        )
        data = json.loads(r.text())
        need(data["body_len"] == 100 and data["body_sha256"] == hashlib.sha256(body).hexdigest(), "small body")

    add("small body on trap candidate forwards unchanged", body_small_trap)

    def report_real():
        r = F["report"].req(path="/real")
        need(r.status == 200 and r.text() == "real-ok", "report real")
        need(r.header("link") is None and r.header("set-cookie") is None, "report added header")

    add("report mode real response is exact", report_real)

    def report_html():
        expected = b"<!doctype html><html><head><title>app</title></head><body><p>hello</p></body></html>"
        r = F["report"].req(path="/html", headers=[("user-agent", "sqlmap/1.8")])
        need(r.status == 200 and r.body == expected, "report rewrote HTML")
        need(r.header("link") is None, "report added link")

    add("report mode never rewrites HTML even for suspicious user agents", report_html)

    def report_trap():
        for path in ["/.env", "/CLAUDE.md", "/mcp/sse", "/api/export", "/backup.sql"]:
            r = F["report"].req(path=path)
            need(r.status == 404, f"report {path} status {r.status}")
            need(r.text() == "upstream-404", f"report {path} body {r.text()!r}")
            need(r.header("link") is None, f"report {path} link")
        return None

    add("report mode forwards trap paths unchanged without links", report_trap)

    def report_post():
        body = b"email=user%40example.invalid"
        r = F["report"].req(method="POST", path="/echo", body=body)
        need(r.status == 200, f"report post {r.status}")
        data = json.loads(r.text())
        need(data["body_sha256"] == hashlib.sha256(body).hexdigest(), "report post body")
        need(r.header("link") is None, "report post link")

    add("report mode preserves POST body and ignores all configured strategies", report_post)

    def report_form_cookie():
        r = F["report"].req(path="/form-cookie")
        need(r.status == 200, "report form status")
        cookies = r.all("set-cookie")
        need(cookies == ["session_proof=realapp; Path=/"], f"report cookies {cookies}")

    add("report mode leaves upstream form cookies untouched", report_form_cookie)

    def default_no_link_unknown():
        r = F["default"].req(path="/missing")
        need(r.status == 404 and r.text() == "upstream-404", "unknown safe path")
        need(r.header("link") is None, "unknown safe path gained link")

    add("safe default does not link unknown paths", default_no_link_unknown)

    def default_real_404():
        r = F["default"].req(path="/real-404")
        need(r.status == 404 and r.text() == "upstream-404", "real 404")
        need(r.header("link") is None, "real 404 gained link")

    add("safe default preserves ordinary upstream 404 without link", default_real_404)

    def default_no_cookie():
        r = F["default"].req(path="/echo")
        need(r.status == 200 and r.header("set-cookie") is None, "default echoed cookie")

    add("default request gains no Set-Cookie header", default_no_cookie)

    def default_fast():
        started = time.time()
        r = F["default"].req(path="/real")
        elapsed = time.time() - started
        need(r.status == 200 and elapsed < 0.5, f"default real latency {elapsed:.3f}")

    add("default real request has no artificial delay", default_fast)


def register_protocol_and_header_scenarios():
    def http10():
        r = F["default"].req(version="HTTP/1.0", path="/real", host=None)
        need(r.status == 200 and r.text() == "real-ok", f"http10 {r.status} {r.text()}")

    add("HTTP/1.0 request with no Host is forwarded", http10)

    def http10_host():
        r = F["default"].req(version="HTTP/1.0", path="/echo", host="legacy.local")
        need(r.status == 200, f"http10 host {r.status}")
        hdrs = {k.lower(): v for k, v in json.loads(r.text())["headers"]}
        need(hdrs.get("host") == "legacy.local", f"http10 host header {hdrs}")

    add("HTTP/1.0 Host header is preserved", http10_host)

    def absolute_form():
        r = F["default"].req(path="http://example.test/echo?abs=1", host="example.test")
        need(r.status == 200, f"absolute status {r.status}")
        data = json.loads(r.text())
        need(data["target"] == "/echo?abs=1", f"absolute target {data['target']}")
        hdrs = {k.lower(): v for k, v in data["headers"]}
        need(hdrs.get("host") == "example.test", f"absolute host {hdrs}")

    add("absolute-form request target is converted to origin-form for upstream", absolute_form)

    def options_star():
        r = F["default"].req(method="OPTIONS", path="*")
        need(r.status == 200, f"options star {r.status}")

    add("OPTIONS asterisk is forwarded and answered", options_star)

    def keepalive_two():
        sock = socket.create_connection(("127.0.0.1", F["default"].port), timeout=3)
        try:
            sock.sendall(
                b"GET /real HTTP/1.1\r\nHost: x\r\n\r\n"
                b"GET /echo?second=1 HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n"
            )
            sock.settimeout(2)
            data = b""
            while True:
                try:
                    part = sock.recv(65536)
                except socket.timeout:
                    break
                if not part:
                    break
                data += part
            need(data.count(b"HTTP/1.1 200 OK") >= 2, f"keepalive responses {data[:200]!r}")
            need(b"second=1" in data, "second keepalive response missing")
        finally:
            sock.close()

    add("persistent connection serves multiple sequential requests", keepalive_two)

    def expect_continue():
        sock = socket.create_connection(("127.0.0.1", F["default"].port), timeout=3)
        try:
            sock.sendall(
                b"POST /echo HTTP/1.1\r\nHost: x\r\nExpect: 100-continue\r\n"
                b"Content-Length: 5\r\nConnection: close\r\n\r\n"
            )
            sock.settimeout(1)
            first = b""
            while b"\r\n\r\n" not in first:
                first += sock.recv(4096)
            need(b"100 Continue" in first, f"no 100 continue: {first!r}")
            sock.sendall(b"hello")
            rest = b""
            sock.settimeout(2)
            while True:
                part = sock.recv(65536)
                if not part:
                    break
                rest += part
            r = parse_response(first + rest)
            need(r.status == 200, f"expect final {r.status}")
            need(json.loads(r.text())["body_head"] == "hello", "expect body")
        finally:
            sock.close()

    add("Expect 100-continue is answered before body forwarding", expect_continue)

    def expect_trap():
        body = b"hello"
        wire = (
            b"POST /api/export HTTP/1.1\r\nHost: x\r\nX-Test-Real: 1\r\n"
            b"Expect: 100-continue\r\nContent-Length: 5\r\nConnection: close\r\n\r\n"
        )
        sock = socket.create_connection(("127.0.0.1", F["default"].port), timeout=3)
        try:
            sock.sendall(wire)
            sock.settimeout(1)
            first = b""
            while b"\r\n\r\n" not in first:
                first += sock.recv(4096)
            need(b"100 Continue" in first, f"trap no 100: {first!r}")
            sock.sendall(body)
            rest = b""
            sock.settimeout(2)
            while True:
                part = sock.recv(65536)
                if not part:
                    break
                rest += part
            r = parse_response(first + rest)
            need(r.status == 200 and json.loads(r.text())["body_len"] == 5, "trap expect body")
        finally:
            sock.close()

    add("Expect 100-continue works on a trap candidate with body forwarding", expect_trap)

    def chunked_request():
        wire = (
            b"POST /echo HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n"
            b"Connection: close\r\n\r\n" + chunked_body([b"abc", b"def"])
        )
        r = parse_response(raw_request(F["default"].port, wire))
        need(r.status == 200, f"chunked req status {r.status}")
        data = json.loads(r.text())
        need(data["body_len"] == 6 and data["body_head"] == "abcdef", f"chunked req {data}")

    add("chunked client request body is decoded and forwarded", chunked_request)

    def duplicate_request_headers():
        r = F["default"].req(
            path="/echo",
            headers=[("x-dup-req", "one"), ("x-dup-req", "two")],
        )
        hdrs = json.loads(r.text())["headers"]
        values = [v for k, v in hdrs if k.lower() == "x-dup-req"]
        need(values == ["one", "two"], f"duplicate request headers {values}")

    add("duplicate client request headers are forwarded", duplicate_request_headers)

    def connection_nominated():
        r = F["default"].req(
            path="/echo",
            headers=[("connection", "x-secret, close"), ("x-secret", "shh"), ("x-keep", "yes")],
        )
        need(r.status == 200, f"nominated status {r.status}")
        data = json.loads(r.text())
        hdrs = {k.lower(): v for k, v in data["headers"]}
        need("x-secret" not in hdrs and "connection" not in hdrs, f"nominated leaked {hdrs}")
        need(hdrs.get("x-keep") == "yes", f"x-keep missing {hdrs}")

    add("Connection-nominated request header is stripped before upstream", connection_nominated)

    for header_name in ["keep-alive", "proxy-authenticate", "proxy-authorization",
                        "proxy-connection", "te", "trailer", "transfer-encoding", "upgrade"]:
        def check(name=header_name):
            value = {
                "keep-alive": "timeout=5",
                "proxy-authenticate": "Basic",
                "proxy-authorization": "Basic abc",
                "proxy-connection": "keep-alive",
                "te": "trailers",
                "trailer": "X-Trailer",
                "transfer-encoding": "chunked",
                "upgrade": "h2c",
            }[name]
            headers = [(name, value)]
            if name == "transfer-encoding":
                # why: hyper needs a valid chunked body to accept this framing probe.
                wire = (
                    b"POST /echo HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n"
                    b"Connection: close\r\n\r\n5\r\nhello\r\n0\r\n\r\n"
                )
                r = parse_response(raw_request(F["default"].port, wire))
                data = json.loads(r.text())
                hdrs = {k.lower(): v for k, v in data["headers"]}
                need(hdrs.get("transfer-encoding") in (None, "chunked"), f"TE corrupted {hdrs}")
                need(data["body_len"] == 5, "chunked body lost after TE strip")
                return
            r = F["default"].req(path="/echo", headers=headers)
            need(r.status == 200, f"{name} status {r.status}")
            data = json.loads(r.text())
            hdrs = {k.lower(): v for k, v in data["headers"]}
            need(name not in hdrs, f"hop-by-hop {name} leaked {hdrs}")
            if name == "upgrade":
                need("connection" not in hdrs, "upgrade request kept connection")
        add(f"hop-by-hop request header {header_name} is stripped", check)

    def xff_ignored_without_hops():
        r = F["default"].req(path="/echo", headers=[("x-forwarded-for", "203.0.113.5")])
        hdrs = {k.lower(): v for k, v in json.loads(r.text())["headers"]}
        need(hdrs.get("x-forwarded-for") == "203.0.113.5, 127.0.0.1", f"xff {hdrs}")

    add("forwarded-for is appended to a denied spoof without trusted hops", xff_ignored_without_hops)

    def xff_forwarding_overwrites():
        r = F["default"].req(
            path="/echo",
            headers=[("x-forwarded-proto", "https"), ("x-forwarded-host", "evil.test")],
        )
        hdrs = {k.lower(): v for k, v in json.loads(r.text())["headers"]}
        need(hdrs.get("x-forwarded-proto") == "http", f"proto {hdrs}")
        need(hdrs.get("x-forwarded-host") is not None, f"host {hdrs}")
        need(hdrs.get("x-forwarded-host") != "evil.test", f"forwarded host spoof {hdrs}")

    add("client forwarded-proto and forwarded-host are overwritten", xff_forwarding_overwrites)

    def host_preserved():
        r = F["default"].req(path="/echo", host="app.example:8443")
        hdrs = {k.lower(): v for k, v in json.loads(r.text())["headers"]}
        need(hdrs.get("host") == "app.example:8443", f"host changed {hdrs}")

    add("Host header is preserved upstream", host_preserved)

    def response_nominated():
        r = F["default"].req(path="/nominated")
        need(r.status == 200 and r.text() == "ok", f"nominated response {r.status}")
        need(r.header("x-hidden") is None, f"x-hidden leaked: {r.headers}")

    add("Connection-nominated response header is stripped", response_nominated)

    def no_leshy_banner():
        r = F["default"].req(path="/real")
        text = r.text().lower()
        need("leshy" not in text, "leshy marker in real body")
        need(not any("leshy" in k.lower() or "leshy" in v.lower() for k, v in r.headers), "leshy marker in real headers")

    add("real response has no leshy banner", no_leshy_banner)

    def allow_token_bypass():
        r = F["allow"].req(
            path="/.env",
            headers=[("x-forwarded-for", "198.51.100.10"), ("x-allow-token", "1234567890abcdef")],
        )
        need(r.status == 404 and r.text() == "upstream-404", f"allow token {r.status} {r.text()!r}")
        need(r.header("link") is None, "allow token gained link")

    add("allow token bypasses decoy and link", allow_token_bypass)

    def allow_cidr_bypass():
        r = F["allow"].req(path="/.env", headers=[("x-forwarded-for", "203.0.113.20")])
        need(r.status == 404 and r.text() == "upstream-404", f"allow cidr {r.status}")

    add("allow CIDR bypasses decoy and link", allow_cidr_bypass)

    def allow_path_bypass():
        r = F["allow"].req(path="/allowed/.env", headers=[("x-forwarded-for", "198.51.100.11")])
        need(r.status == 404 and r.text() == "upstream-404", f"allow path {r.status}")

    add("allow path bypasses decoy and link", allow_path_bypass)

    def no_allow_decoy():
        r = F["allow"].req(path="/.env", headers=[("x-forwarded-for", "198.51.100.12")])
        need(r.status == 200 and "DATABASE_URL" in r.text(), f"no allow expected decoy {r.status}")

    add("non-allowed client still receives a decoy", no_allow_decoy)

    def allow_real():
        r = F["allow"].req(path="/real", headers=[("x-forwarded-for", "198.51.100.13")])
        need(r.status == 200 and r.text() == "real-ok", "allow real")

    add("allow configuration leaves real routes untouched", allow_real)

    def block_cidr():
        r = F["block_cidr"].req(path="/real", headers=[("x-forwarded-for", "203.0.113.20")])
        need(r.status == 403, f"block cidr {r.status}")

    add("block CIDR answers 403 before forwarding", block_cidr)

    def block_cidr_outside():
        r = F["block_cidr"].req(path="/real", headers=[("x-forwarded-for", "198.51.100.20")])
        need(r.status == 200 and r.text() == "real-ok", f"outside block cidr {r.status}")

    add("block CIDR leaves clients outside the range untouched", block_cidr_outside)


def register_safe_probe_scenarios():
    for path in SAFE_PROBES:
        def check(path=path):
            r = F["default"].req(path=path)
            need(r.status == 404, f"{path}: status {r.status}")
            need(r.text() == "upstream-404", f"{path}: body {r.text()!r}")
            link = r.header("link") or ""
            need("/_internal/login" in link, f"{path}: link {link}")
            need("DATABASE_URL" not in r.text(), f"{path}: fake file served")
            need("leshy" not in r.text().lower(), f"{path}: leshy marker")
        add(f"safe probe {path} stays upstream 404 with honeypot link", check)

    def safe_unknown():
        r = F["default"].req(path="/definitely-missing")
        need(r.status == 404 and r.header("link") is None, "unknown safe path link")

    add("safe default unknown path has no honeypot link", safe_unknown)

    def safe_owned():
        r = F["owned"].req(path="/.env")
        need(r.status == 404 and r.text() == "upstream-404", "owned env changed")
        need(r.header("link") is None, "owned env gained link")

    add("route-table owned safe probe preserves upstream 404 without link", safe_owned)

    def safe_owned_agent():
        r = F["owned"].req(path="/CLAUDE.md")
        need(r.status == 404 and r.text() == "upstream-404", "owned agent file changed")
        need(r.header("link") is None, "owned agent file gained link")

    add("route-table owned agent probe preserves upstream 404 without link", safe_owned_agent)

    def safe_disabled():
        for path in ["/.env", "/CLAUDE.md", "/llms.txt", "/mcp/sse", "/_internal/login"]:
            r = F["disabled"].req(path=path)
            need(r.status == 404 and r.text() == "upstream-404", f"disabled {path}: {r.status} {r.text()!r}")
            need(r.header("link") is None, f"disabled {path}: gained link")
        return None

    add("disabled traps forward without decoys or honeypot links", safe_disabled)

    def safe_disabled_enabled_still():
        r = F["disabled"].req(path="/backup.sql")
        need(r.status != 404 and "upstream-404" not in r.text(), f"enabled trap {r.status}")

    add("disabled trap list leaves other families active", safe_disabled_enabled_still)


def register_balanced_scenarios():
    for path in BALANCED_TRAPS:
        def check(path=path):
            r = F["balanced"].req(path=path)
            need("upstream-404" not in r.text(), f"{path}: upstream body not replaced")
            need(r.text() != "", f"{path}: empty decoy")
            need(r.header("cache-control") == "no-store", f"{path}: cache-control {r.header('cache-control')}")
            need("leshy" not in r.text().lower(), f"{path}: leshy marker")
        add(f"balanced trap {path} replaces upstream 404 with a decoy", check)

    def watermark_env():
        r = F["balanced"].req(path="/.env")
        need(TOKEN_RE.search(r.text()) is not None, "env decoy has no watermark token")
        need(r.header("cache-control") == "no-store", "env decoy cache-control")

    add("env decoy carries a watermarked token", watermark_env)

    def watermark_agent():
        r = F["balanced"].req(path="/CLAUDE.md")
        need(TOKEN_RE.search(r.text()) is not None, "agent decoy has no token")
        need("/_internal/c/" in r.text(), "agent decoy has no canary")
        need("/_internal/login" in r.text(), "agent decoy has no login link")

    add("agent config decoy carries token canary and sign-in link", watermark_agent)

    def watermark_backup():
        r = F["balanced"].req(path="/backup.sql")
        need(TOKEN_RE.search(r.text()) is not None, "backup decoy has no token")
        need("/_internal/admin" in r.text(), "backup decoy has no hook link")

    add("backup decoy carries token and hook link", watermark_backup)

    def watermark_openapi():
        r = F["balanced"].req(path="/openapi.json")
        need(r.status == 200 and "upstream-404" not in r.text() and r.text() != "", "openapi decoy")

    add("openapi decoy replaces the upstream 404", watermark_openapi)

    def deterministic_decoy():
        first = F["balanced"].req(path="/CLAUDE.md").body
        second = F["balanced"].req(path="/CLAUDE.md").body
        need(first == second and first != b"", "trap decoy not deterministic")

    add("decoy is deterministic for the same client and path", deterministic_decoy)

    def no_path_reflection():
        marker = "REFLECTED_MARKER_XYZ"
        r = F["balanced"].req(path=f"/cgi-bin/{marker}?q={marker}")
        need(marker.encode() not in r.body, "decoy reflected request marker")

    add("decoy response never reflects request path or query", no_path_reflection)

    def no_header_reflection():
        marker = "REFLECTED_HEADER_XYZ"
        r = F["balanced"].req(
            path="/cgi-bin/", headers=[("x-test-marker", marker), ("user-agent", marker)]
        )
        need(marker.encode() not in r.body, "decoy reflected header marker")

    add("decoy response never reflects client headers", no_header_reflection)

    def fake_errors():
        r = F["balanced"].req(path="/missing?q=1%20union%20select%20password")
        need(r.status != 404 and "upstream-404" not in r.text(), f"fake error {r.status}")

    add("injection query on a 404 triggers fake error decoy", fake_errors)

    def aggressive_unknown():
        r = F["aggressive"].req(path="/not-a-trap-anywhere")
        need(r.status != 404 and "upstream-404" not in r.text(), f"aggressive {r.status}")

    add("aggressive fallback decoys unknown 404 paths", aggressive_unknown)

    def aggressive_real():
        r = F["aggressive"].req(path="/real")
        need(r.status == 200 and r.text() == "real-ok", "aggressive real changed")

    add("aggressive mode preserves real 200 responses", aggressive_real)

    def balanced_unknown():
        r = F["balanced"].req(path="/not-a-trap-anywhere")
        need(r.status == 404 and r.text() == "upstream-404", f"balanced unknown {r.status}")

    add("balanced mode leaves ordinary unknown 404s alone", balanced_unknown)

    def disabled_enabled():
        r = F["disabled"].req(path="/backup.sql")
        need(r.status == 200 or r.status != 404, "backup decoy disabled unexpectedly")

    add("disabled lists only the selected families", disabled_enabled)

    def owned_template_404():
        r = F["owned"].req(path="/owned/123")
        need(r.status == 404 and r.text() == "upstream-404", f"owned template {r.status}")

    add("owned route template preserves upstream 404", owned_template_404)

    def owned_exact_real():
        r = F["owned"].req(path="/echo?x=1")
        need(r.status == 200 and json.loads(r.text())["target"] == "/echo?x=1", "owned exact real")

    add("owned exact route forwards real response", owned_exact_real)

    def owned_real_404():
        r = F["owned"].req(path="/real-404")
        need(r.status == 404 and r.text() == "upstream-404", "owned real 404")

    add("owned exact route preserves upstream 404", owned_real_404)

    def owned_mcp():
        r = F["owned"].req(path="/mcp/sse")
        need(r.status == 404 and r.text() == "upstream-404" and r.header("link") is None, "owned mcp")

    add("owned MCP path preserves upstream 404", owned_mcp)

    def owned_export():
        r = F["owned"].req(path="/api/export")
        need(r.status == 404 and r.text() == "upstream-404", "owned export")

    add("owned starvation trap path preserves upstream 404", owned_export)

    def owned_export_real():
        r = F["owned"].req(path="/api/export", headers=[("x-test-real", "1")])
        need(r.status == 200 and json.loads(r.text())["path"] == "/api/export", "owned trap real")

    add("owned trap path forwards upstream 200", owned_export_real)

    def owned_missing_decoy():
        r = F["owned"].req(path="/backup.sql")
        need(r.status != 404 and "upstream-404" not in r.text(), f"owned missing {r.status}")

    add("unowned trap path still decoys under route table", owned_missing_decoy)

    def owned_unknown_decoy():
        r = F["owned"].req(path="/unowned-missing")
        need(r.status != 404 and "upstream-404" not in r.text(), f"owned unknown {r.status}")

    add("decoy_when always turns unowned 404 into fallback decoy", owned_unknown_decoy)

    def owned_real_200():
        r = F["owned"].req(path="/real")
        need(r.status == 200 and r.text() == "real-ok", "owned real 200")

    add("owned real 200 stays untouched even with decoy_when always", owned_real_200)

    def openapi_owned():
        r = F["openapi"].req(path="/.env")
        need(
            r.status == 404 and r.text() == "upstream-404" and r.header("link") is None,
            f"openapi owned trap path {r.status} {r.text()!r} {r.header('link')}",
        )
        r2 = F["openapi"].req(path="/owned-openapi/42")
        need(r2.status == 404 and r2.text() == "upstream-404", f"openapi owned template {r2.status}")

    add("OpenAPI owned trap path and template preserve upstream 404 without link", openapi_owned)

    def openapi_trap():
        r = F["openapi"].req(path="/backup.sql")
        need(r.status != 404 and "upstream-404" not in r.text(), f"openapi trap {r.status}")

    add("OpenAPI route table leaves unowned trap paths decoy-eligible", openapi_trap)

    def openapi_bad_keeps_last_good():
        original = F["openapi_up"].openapi
        baseline = F["openapi_up"].hit_count()
        try:
            F["openapi_up"].openapi = b"{not json"
            need(
                poll_until(lambda: F["openapi_up"].hit_count() > baseline),
                "invalid OpenAPI refresh was never fetched",
            )
            for _ in range(5):
                r = F["openapi"].req(path="/.env")
                need(
                    r.status == 404 and r.text() == "upstream-404" and r.header("link") is None,
                    f"openapi kept {r.status} {r.text()!r}",
                )
                time.sleep(0.02)
            r2 = F["openapi"].req(path="/backup.sql")
            need(r2.status != 404 and "upstream-404" not in r2.text(), "openapi trap changed after bad refresh")
        finally:
            F["openapi_up"].openapi = original

    add("unreachable or invalid OpenAPI refresh keeps the last good route table", openapi_bad_keeps_last_good)

    def openapi_new_path():
        original = F["openapi_up"].openapi
        baseline = F["openapi_up"].hit_count()
        try:
            doc = {
                "openapi": "3.0.0",
                "paths": {"/new-owned/{id}": {}, "/backup.sql": {}},
            }
            F["openapi_up"].openapi = json.dumps(doc).encode()

            def new_trap_route_owned():
                if F["openapi_up"].hit_count() <= baseline:
                    return False
                r = F["openapi"].req(path="/backup.sql")
                return r.status == 404 and r.text() == "upstream-404" and r.header("link") is None

            need(poll_until(new_trap_route_owned), "new OpenAPI trap route did not become owned")
            r = F["openapi"].req(path="/new-owned/5")
            need(r.status == 404 and r.text() == "upstream-404", f"openapi new path {r.status}")
        finally:
            F["openapi_up"].openapi = original

    add("valid OpenAPI refresh adds new owned routes including trap paths", openapi_new_path)

    def openapi_unavailable_startup():
        original = F["openapi_up"].openapi
        try:
            F["openapi_up"].openapi = None
            probe = Leshy(
                "openapi_missing",
                F["up"].port,
                env={
                    "LESHY_APP_PATHS": "/fallback-owned/{id}",
                    "LESHY_OPENAPI_URL": f"http://127.0.0.1:{F['openapi_up'].port}/openapi.json",
                    "LESHY_OPENAPI_REFRESH_SECS": "5",
                    "LESHY_AGGRESSIVENESS": "balanced",
                },
            )
            try:
                r = probe.req(path="/fallback-owned/1")
                need(r.status == 404 and r.text() == "upstream-404", f"fallback paths {r.status}")
                r2 = probe.req(path="/backup.sql")
                need(r2.status != 404 and "upstream-404" not in r2.text(), "fallback trap")
            finally:
                probe.stop()
        finally:
            F["openapi_up"].openapi = original

    add("failed OpenAPI startup keeps configured app paths and serves traffic", openapi_unavailable_startup)

    def prefix_custom():
        r = F["prefix"].req(path="/reserved/admin")
        need(r.status in (200, 401), f"custom prefix hook {r.status}")
        r2 = F["prefix"].req(path="/reserved/login")
        need(r2.status == 200 and "<form" in r2.text(), f"custom prefix login {r2.status}")
        r3 = F["prefix"].req(path="/_internal/admin")
        need(r3.status == 404 and r3.text() == "upstream-404", f"old prefix {r3.status}")

    add("custom prefix relocates hooks and traps without capturing old paths", prefix_custom)

    def prefix_mcp():
        r = F["prefix"].req(path="/reserved/mcp", method="POST", headers=[("content-type", "application/json")], body=b'{"jsonrpc":"2.0","id":1,"method":"ping"}')
        need(r.status == 200 and "jsonrpc" in r.text(), f"prefix mcp {r.status} {r.text()[:100]!r}")

    add("custom prefix MCP endpoint still answers JSON-RPC", prefix_mcp)

    def decoy_host():
        r = F["decoy_host"].req(path="/real", host="decoy.test")
        need(r.status != 200 or r.text() != "real-ok", f"decoy host reached upstream: {r.status} {r.text()!r}")

    add("configured decoy host is trapped instead of reaching upstream", decoy_host)

    def decoy_host_normal():
        r = F["decoy_host"].req(path="/real", host="app.test")
        need(r.status == 200 and r.text() == "real-ok", "normal host altered")

    add("normal host on a decoy-host instance reaches upstream", decoy_host_normal)

    def controlled_prefix_unknown():
        r = F["prefix"].req(path="/reserved/")
        need(r.status in (200, 307), f"prefix maze {r.status}")

    add("reserved prefix unknown path enters the maze trap", controlled_prefix_unknown)


def register_optional_strategy_scenarios():
    def block_flow():
        ip = "203.0.113.201"
        first = F["block"].req(path="/.env", headers=[("x-forwarded-for", ip)])
        need(first.status == 200, f"block first probe {first.status}")
        F["block"].req(path="/.env", headers=[("x-forwarded-for", ip)])
        r = F["block"].req(path="/real", headers=[("x-forwarded-for", ip)])
        need(r.status == 403, f"flagged block {r.status}")
        r2 = F["block"].req(path="/real", headers=[("x-forwarded-for", "203.0.113.202")])
        need(r2.status == 200 and r2.text() == "real-ok", f"unflagged block {r2.status}")

    add("block mode returns 403 to a flagged client and leaves others untouched", block_flow)

    def block_cross_site():
        ip = "203.0.113.203"
        for _ in range(3):
            F["block"].req(
                path="/.env",
                headers=[("x-forwarded-for", ip), ("sec-fetch-site", "cross-site")],
            )
        r = F["block"].req(path="/real", headers=[("x-forwarded-for", ip)])
        need(r.status == 200 and r.text() == "real-ok", f"cross-site flagged {r.status}")

    add("cross-site browser requests cannot get a client flagged", block_cross_site)

    def block_loopback():
        for _ in range(3):
            F["block"].req(path="/.env")
        r = F["block"].req(path="/real")
        need(r.status == 200 and r.text() == "real-ok", f"loopback blocked {r.status}")

    add("loopback clients are not flagged even with trusted proxy hops configured", block_loopback)

    def block_ttl():
        ip = "203.0.113.204"
        for _ in range(2):
            F["block_ttl"].req(path="/.env", headers=[("x-forwarded-for", ip)])
        need(F["block_ttl"].req(path="/real", headers=[("x-forwarded-for", ip)]).status == 403, "ttl not blocked")
        time.sleep(1.2)
        r = F["block_ttl"].req(path="/real", headers=[("x-forwarded-for", ip)])
        need(r.status == 200 and r.text() == "real-ok", f"ttl expired {r.status}")

    add("block flag expires after the configured TTL", block_ttl)

    def shadow_flow():
        ip = "203.0.113.210"
        for _ in range(2):
            F["shadow"].req(path="/.env", headers=[("x-forwarded-for", ip)])
        r = F["shadow"].req(path="/real", headers=[("x-forwarded-for", ip)])
        need(r.status == 200 and r.text() == "shadow-ok", f"shadow {r.status} {r.text()!r}")
        r2 = F["shadow"].req(path="/real", headers=[("x-forwarded-for", "203.0.113.211")])
        need(r2.status == 200 and r2.text() == "real-ok", f"unflagged shadow {r2.text()!r}")

    add("shadow upstream receives flagged clients while unflagged clients stay real", shadow_flow)

    def shadow_reserved():
        ip = "203.0.113.212"
        for _ in range(2):
            F["shadow"].req(path="/.env", headers=[("x-forwarded-for", ip)])
        r = F["shadow"].req(path="/_internal/admin", headers=[("x-forwarded-for", ip)])
        need("shadow-ok" not in r.text(), "shadow upstream served reserved hook")

    add("shadow upstream never services reserved-prefix hooks", shadow_reserved)

    def features_form_cookie():
        r = F["features"].req(path="/echo")
        need(r.status == 200, "features echo status")
        cookies = r.all("set-cookie")
        need(any(c.startswith("session_proof=") for c in cookies), f"no proof cookie {cookies}")

    add("configured form route receives a signed session_proof cookie", features_form_cookie)

    def features_form_error_no_cookie():
        r = F["features"].req(path="/form")
        need(r.status == 404 and r.header("set-cookie") is None, "form error got cookie")

    add("form route upstream error receives no form-proof cookie", features_form_error_no_cookie)

    def features_form_cookie_no_collision():
        r = F["features"].req(path="/form-cookie")
        need(r.status == 200, "form cookie collision status")
        cookies = r.all("set-cookie")
        need(cookies == ["session_proof=realapp; Path=/"], f"cookie collision {cookies}")

    add("form-proof cookie never duplicates an upstream session_proof cookie", features_form_cookie_no_collision)

    def features_shadow_write():
        ip = "203.0.113.220"
        before = F["up"].hit_count()
        r = F["features"].req(
            method="POST", path="/submit", headers=[("x-forwarded-for", ip)], body=b"x=1"
        )
        need(r.status == 201 and '"recorded":true' in r.text(), f"shadow write {r.status} {r.text()!r}")
        need(F["up"].hit_count() == before, "shadow write reached upstream")

    add("unproven write to protected route is shadowed for flagged clients", features_shadow_write)

    def features_write_forwarded_with_proof():
        ip = "203.0.113.221"
        form = F["features"].req(
            path="/echo", headers=[("x-forwarded-for", ip)]
        )
        cookie = None
        for c in form.all("set-cookie"):
            if c.startswith("session_proof="):
                cookie = c.split(";", 1)[0]
                break
        need(cookie is not None, "no proof cookie for write test")
        r = F["features"].req(
            method="POST",
            path="/submit",
            headers=[("x-forwarded-for", ip), ("cookie", cookie)],
            body=b"x=1",
        )
        need(r.status == 404 and r.text() == "upstream-404", f"proof write {r.status} {r.text()!r}")

    add("write with a valid form proof reaches upstream", features_write_forwarded_with_proof)

    def features_isolate():
        ip = "203.0.113.222"
        for _ in range(2):
            F["features"].req(
                path="/.env",
                headers=[("x-forwarded-for", ip), ("user-agent", "curl/8.0")],
            )
        r = F["features"].req(
            path="/real",
            headers=[("x-forwarded-for", ip), ("user-agent", "curl/8.0")],
        )
        need(r.status == 200, f"isolated status {r.status}")
        need(r.text() != "real-ok", "isolated client reached upstream")

    add("isolation traps flagged agents on real routes", features_isolate)

    def features_isolate_unflagged():
        r = F["features"].req(path="/real", headers=[("x-forwarded-for", "203.0.113.223")])
        need(r.status == 200 and r.text() == "real-ok", "unflagged isolated")

    add("isolation leaves unflagged clients on the real route", features_isolate_unflagged)

    def features_tarpit_maze():
        r = F["features"].req(path="/_internal/")
        need(r.status in (200, 307) and "upstream-404" not in r.text(), f"maze tarpit {r.status}")

    add("maze path returns a trap under tarpit configuration", features_tarpit_maze)

    def features_breadcrumb():
        r = F["features"].req(path="/real")
        need(r.status == 200 and "rel=\"prefetch\"" in (r.header("link") or ""), f"breadcrumb {r.headers}")

    add("configured breadcrumb adds only a Link header to real responses", features_breadcrumb)

    def features_inject_links_unflagged():
        r = F["features"].req(path="/html", headers=[("x-forwarded-for", "203.0.113.230")])
        need(r.status == 200 and b"display:none" not in r.body, "unflagged HTML injected")

    add("link injection never alters unflagged real HTML", features_inject_links_unflagged)

    def features_inject_links_flagged():
        ip = "203.0.113.231"
        for _ in range(2):
            F["features"].req(
                path="/.env",
                headers=[("x-forwarded-for", ip), ("user-agent", "curl/8.0")],
            )
        r = F["features"].req(
            path="/html",
            headers=[("x-forwarded-for", ip), ("user-agent", "curl/8.0")],
        )
        need(r.status == 200, f"inject links status {r.status}")
        need(b"display:none" in r.body or b"<!--" in r.body, "no link injection for flagged agent")

    add("link injection reaches flagged agents only", features_inject_links_flagged)

    def features_sequence():
        r1 = F["features"].req(path="/seq/a", headers=[("x-forwarded-for", "203.0.113.240")])
        r2 = F["features"].req(path="/seq/b", headers=[("x-forwarded-for", "203.0.113.240")])
        need(r1.status == 404 and r2.status == 404, f"sequence changed responses {r1.status} {r2.status}")

    add("risky sequence detection never changes real response status", features_sequence)

    def features_tarpit_real():
        started = time.time()
        r = F["features"].req(path="/real", headers=[("x-forwarded-for", "203.0.113.241")])
        elapsed = time.time() - started
        need(r.status == 200 and r.text() == "real-ok" and elapsed < 0.4, f"tarpit real {elapsed:.3f}")

    add("tarpit configuration does not delay real responses", features_tarpit_real)

    def metrics_health():
        r = req_metrics(F["metrics"].mport, "/healthz")
        need(r.status == 200 and r.text().strip() == "ok", f"health {r.status} {r.text()!r}")

    add("metrics listener health check responds without touching upstream", metrics_health)

    def metrics_page():
        r = req_metrics(F["metrics"].mport, "/metrics")
        need(r.status == 200 and "leshy_requests_total" in r.text(), "metrics missing counters")

    add("metrics listener exposes Prometheus counters", metrics_page)

    def metrics_isolated():
        r = F["metrics"].req(path="/metrics")
        need(r.status == 404 and r.text() == "upstream-404", f"main metrics {r.status}")
        r2 = F["metrics"].req(path="/healthz")
        need(r2.status == 404 and r2.text() == "upstream-404", f"main health {r2.status}")

    add("metrics and health are not served on the public listener", metrics_isolated)

    def unreachable_upstream():
        r = F["unreachable"].req(path="/real")
        need(r.status == 502, f"unreachable {r.status} {r.text()!r}")

    add("unreachable upstream returns 502", unreachable_upstream)

    def malformed_upstream():
        r = F["default"].req(path="/malformed")
        need(r.status == 502, f"malformed upstream {r.status}")

    add("malformed upstream response returns 502", malformed_upstream)

    def closed_upstream():
        r = F["default"].req(path="/close")
        need(r.status == 502, f"closed upstream {r.status}")

    add("closed upstream connection returns 502", closed_upstream)

    def timeout_upstream():
        started = time.time()
        r = F["limits"].req(path="/slow-headers", timeout=3)
        elapsed = time.time() - started
        need(r.status == 504, f"timeout status {r.status}")
        need(elapsed < 2.0, f"timeout took {elapsed:.2f}")

    add("slow upstream header response returns 504 within deadline", timeout_upstream)

    def truncated_upstream():
        started = time.time()
        r = F["limits"].req(path="/truncated", timeout=3)
        elapsed = time.time() - started
        need(r.status in (200, 502), f"truncated status {r.status}")
        need(elapsed < 2.0, f"truncated took {elapsed:.2f}")

    add("truncated upstream body does not hang the client", truncated_upstream)

    def slow_body_upstream():
        started = time.time()
        r = F["limits"].req(path="/slow-body", timeout=3)
        elapsed = time.time() - started
        need(r.status in (200, 502), f"slow body status {r.status}")
        need(elapsed < 2.0, f"slow body took {elapsed:.2f}")

    add("stalled upstream body does not hang the client", slow_body_upstream)

    def upstream_recovery():
        r = F["default"].req(path="/real")
        need(r.status == 200 and r.text() == "real-ok", "proxy failed after upstream errors")

    add("proxy continues serving normal traffic after upstream failures", upstream_recovery)

    def oversized_headers():
        before = F["up"].hit_count()
        big = "A" * 9000
        wire = f"GET /echo HTTP/1.1\r\nHost: x\r\nX-Big: {big}\r\nConnection: close\r\n\r\n".encode()
        r = parse_response(raw_request(F["limits"].port, wire))
        need(r.status == 431, f"oversized header {r.status}")
        need(F["up"].hit_count() == before, "oversized header reached upstream")

    add("oversized request headers receive 431 and never reach upstream", oversized_headers)

    def stalled_headers():
        sock = socket.create_connection(("127.0.0.1", F["limits"].port), timeout=2)
        started = time.time()
        sock.sendall(b"GET /real HTTP/1.1\r\nHost: x\r\n")
        sock.settimeout(1.5)
        try:
            data = sock.recv(4096)
        except socket.timeout:
            data = b""
        finally:
            sock.close()
        elapsed = time.time() - started
        need(elapsed < 1.2, f"stalled headers not closed: {elapsed:.2f}")
        need(data == b"", f"stalled headers responded unexpectedly {data!r}")

    add("stalled request headers are closed by the header timeout", stalled_headers)

    def bad_version():
        r = parse_response(raw_request(F["limits"].port, b"GET /real HTTP/9.9\r\nHost: x\r\n\r\n"))
        need(r.status == 400, f"bad version {r.status}")

    add("invalid HTTP version receives 400", bad_version)

    def bad_request_line():
        r = parse_response(raw_request(F["limits"].port, b"NOT A REQUEST\r\n\r\n"))
        need(r.status == 400, f"bad request line {r.status}")

    add("malformed request line receives 400", bad_request_line)

    def missing_host():
        r = parse_response(raw_request(F["limits"].port, b"GET /real HTTP/1.1\r\nConnection: close\r\n\r\n"))
        need(r.status == 400, f"missing host {r.status}")

    add("HTTP/1.1 request without Host receives 400", missing_host)

    def duplicate_host():
        wire = b"GET /real HTTP/1.1\r\nHost: a\r\nHost: b\r\nConnection: close\r\n\r\n"
        r = parse_response(raw_request(F["limits"].port, wire))
        need(r.status == 400, f"duplicate host {r.status}")

    add("duplicate Host headers receive 400", duplicate_host)

    def conflicting_length():
        wire = (
            b"POST /echo HTTP/1.1\r\nHost: x\r\nContent-Length: 5\r\n"
            b"Transfer-Encoding: chunked\r\nConnection: close\r\n\r\n0\r\n\r\n"
        )
        r = parse_response(raw_request(F["limits"].port, wire))
        need(r.status in (200, 400), f"conflicting length {r.status}")
        if r.status == 200:
            data = json.loads(r.text())
            hdrs = {k.lower(): v for k, v in data["headers"]}
            need("content-length" not in hdrs, f"conflicting CL leaked {hdrs}")
            need(hdrs.get("transfer-encoding") in (None, "chunked"), f"conflicting TE {hdrs}")
            need(data["body_len"] == 0, "conflicting body framing")

    add("conflicting Content-Length and Transfer-Encoding is rejected or normalized", conflicting_length)

    def bad_header_name():
        wire = b"GET /real HTTP/1.1\r\nHost: x\r\nBad Header: x\r\nConnection: close\r\n\r\n"
        r = parse_response(raw_request(F["limits"].port, wire))
        need(r.status == 400, f"bad header name {r.status}")

    add("invalid request header name receives 400", bad_header_name)

    def recover_after_malformed():
        r = F["limits"].req(path="/real")
        need(r.status == 200 and r.text() == "real-ok", f"recovery after malformed {r.status}")

    add("proxy serves normal traffic after malformed client requests", recover_after_malformed)

    def bad_chunk_request():
        wire = (
            b"POST /echo HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n"
            b"Connection: close\r\n\r\nZZ\r\n"
        )
        r = parse_response(raw_request(F["limits"].port, wire))
        need(r.status in (400, 502), f"bad client chunk {r.status}")

    add("malformed chunked client body is rejected without hanging", bad_chunk_request)

    def body_idle_timeout():
        sock = socket.create_connection(("127.0.0.1", F["limits"].port), timeout=2)
        try:
            sock.sendall(
                b"POST /echo HTTP/1.1\r\nHost: x\r\nContent-Length: 100\r\n"
                b"Connection: close\r\n\r\nx"
            )
            sock.settimeout(10)
            started = time.time()
            data = b""
            try:
                while True:
                    part = sock.recv(65536)
                    if not part:
                        break
                    data += part
            except socket.timeout:
                pass
            elapsed = time.time() - started
            need(elapsed < 2.0, f"body idle timeout hung {elapsed:.2f}")
            r = parse_response(data)
            need(r.status in (0, 408, 502, 504), f"body idle status {r.status}")
        finally:
            sock.close()

    add("stalled client request body is closed by the idle timeout", body_idle_timeout)

    def client_disconnect_mid_body():
        sock = socket.create_connection(("127.0.0.1", F["limits"].port), timeout=2)
        try:
            sock.sendall(
                b"POST /echo HTTP/1.1\r\nHost: x\r\nContent-Length: 100\r\n"
                b"Connection: close\r\n\r\npartial"
            )
            sock.close()
        finally:
            pass
        time.sleep(0.1)
        r = F["limits"].req(path="/real")
        need(r.status == 200 and r.text() == "real-ok", "proxy failed after client disconnect")

    add("client disconnect mid-body does not break later requests", client_disconnect_mid_body)

    def websocket_accept():
        sock = socket.create_connection(("127.0.0.1", F["default"].port), timeout=3)
        try:
            sock.sendall(
                b"GET /ws HTTP/1.1\r\nHost: x\r\nUpgrade: websocket\r\n"
                b"Connection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
                b"Sec-WebSocket-Version: 13\r\n\r\n"
            )
            sock.settimeout(2)
            data = b""
            while b"\r\n\r\n" not in data:
                data += sock.recv(4096)
            need(b"101 Switching Protocols" in data, f"ws handshake {data!r}")
            hit = F["up"].last_hit()
            need(hit["target"] == "/ws", f"ws upstream target {hit['target']}")
            sock.sendall(b"ping")
            echo = sock.recv(4096)
            need(echo == b"ping", f"ws echo {echo!r}")
        finally:
            sock.close()

    add("WebSocket upgrade is accepted and bytes tunnel bidirectionally", websocket_accept)

    def websocket_refuse():
        sock = socket.create_connection(("127.0.0.1", F["default"].port), timeout=3)
        try:
            sock.sendall(
                b"GET /ws-refuse HTTP/1.1\r\nHost: x\r\nUpgrade: websocket\r\n"
                b"Connection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
                b"Sec-WebSocket-Version: 13\r\n\r\n"
            )
            sock.settimeout(2)
            data = b""
            while True:
                part = sock.recv(65536)
                if not part:
                    break
                data += part
            r = parse_response(data)
            need(r.status == 403 and r.text() == "refused", f"ws refusal {r.status} {r.text()!r}")
        finally:
            sock.close()

    add("refused WebSocket handshake preserves upstream status", websocket_refuse)

    def h2c_upgrade_stripped():
        r = F["default"].req(
            path="/echo",
            headers=[("upgrade", "h2c"), ("connection", "upgrade, close"), ("http2-settings", "x")],
        )
        need(r.status == 200, f"h2c status {r.status}")
        hdrs = {k.lower(): v for k, v in json.loads(r.text())["headers"]}
        need("upgrade" not in hdrs and "http2-settings" not in hdrs, f"h2c leaked {hdrs}")

    add("non-WebSocket upgrade request is forwarded without upgrade headers", h2c_upgrade_stripped)

    def websocket_silent():
        sock = socket.create_connection(("127.0.0.1", F["limits"].port), timeout=3)
        try:
            sock.sendall(
                b"GET /ws HTTP/1.1\r\nHost: x\r\nUpgrade: websocket\r\n"
                b"Connection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
                b"Sec-WebSocket-Version: 13\r\n\r\n"
            )
            sock.settimeout(2)
            data = b""
            while b"\r\n\r\n" not in data:
                data += sock.recv(4096)
            need(b"101 Switching Protocols" in data, "silent ws no handshake")
            sock.settimeout(1.5)
            try:
                tail = sock.recv(4096)
            except socket.timeout:
                tail = None
            need(tail in (b"", None), f"silent ws stayed open: {tail!r}")
        finally:
            sock.close()

    add("silent WebSocket tunnel closes after the idle timeout", websocket_silent)

    def concurrent_real():
        errors = []
        def worker():
            try:
                r = F["default"].req(path="/real", timeout=5)
                if r.status != 200 or r.text() != "real-ok":
                    errors.append(f"{r.status} {r.text()!r}")
            except Exception as exc:
                errors.append(repr(exc))
        threads = [threading.Thread(target=worker) for _ in range(16)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        need(not errors, f"concurrent errors {errors}")

    add("sixteen concurrent real requests all succeed", concurrent_real)

    def concurrent_echo():
        errors = []
        def worker(index):
            body = f"body-{index}".encode()
            try:
                r = F["default"].req(method="POST", path="/echo", body=body, timeout=5)
                data = json.loads(r.text())
                if r.status != 200 or data["body_sha256"] != hashlib.sha256(body).hexdigest():
                    errors.append(f"{index}: {r.status}")
            except Exception as exc:
                errors.append(f"{index}: {exc!r}")
        threads = [threading.Thread(target=worker, args=(i,)) for i in range(12)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        need(not errors, f"concurrent echo errors {errors}")

    add("concurrent POST bodies remain isolated per request", concurrent_echo)

    def agent_protocol_trap():
        r = F["balanced"].req(
            path="/CLAUDE.md",
            headers=[("accept", "text/markdown"), ("mcp-protocol-version", "2025-03-26")],
        )
        need(r.status == 200 and TOKEN_RE.search(r.text()) is not None, "protocol trap decoy")

    add("AI protocol headers on an agent trap receive the decoy", agent_protocol_trap)

    def mcp_ping():
        r = F["balanced"].req(
            method="POST",
            path="/mcp",
            headers=[("content-type", "application/json")],
            body=b'{"jsonrpc":"2.0","id":1,"method":"ping"}',
        )
        need(r.status == 200 and '"result":{}' in r.text(), f"mcp ping {r.status} {r.text()[:120]!r}")

    add("MCP ping on a trap returns a JSON-RPC result", mcp_ping)

    def honeypot_login():
        r = F["balanced"].req(path="/_internal/login")
        need(r.status == 200 and "<form" in r.text() and 'name="token"' in r.text(), "login form")

    add("honeypot sign-in form is served", honeypot_login)

    def login_token_replay():
        pages = F["balanced"].req(path="/.env")
        token = TOKEN_RE.search(pages.text())
        need(token is not None, "no token to replay")
        r = F["balanced"].req(
            method="POST",
            path="/_internal/login",
            headers=[("content-type", "application/x-www-form-urlencoded")],
            body=f"token={token.group(0)}",
        )
        need(r.status == 200 and "Signed in" in r.text(), f"replay login {r.status}")
        need(token.group(0) not in r.text(), "submitted token reflected in login response")

    add("honeypot accepts fake token without reflecting it", login_token_replay)


def register_variation_scenarios():
    def backup_variant():
        first = F["balanced"].req(path="/backup-manifest.json")
        again = F["balanced"].req(path="/backup-manifest.json")
        other = F["alt"].req(path="/backup-manifest.json")
        need(first.status == 200 and other.status == 200, f"backup status {first.status} {other.status}")
        need(first.text() == again.text(), "same key backup decoy changed")
        need(first.text() != other.text(), "different keys produced the same backup decoy")
        need("/backups/archive-" in first.text(), "backup decoy has no keyed archive link")
        need("archive-1.enc" not in first.text(), "backup decoy kept a fixed archive name")

    add("keyed backup archives differ between deployments and stay stable", backup_variant)

    def archive_followable():
        body = F["balanced"].req(path="/backup-manifest.json").text()
        archive = re.search(r"/backups/(archive-[0-9a-f]+\.enc)", body)
        need(archive is not None, f"no keyed archive in {body[:120]}")
        r = F["balanced"].req(path="/backups/" + archive.group(1))
        need(r.status == 200 and "ARCHIVE FORMAT" in r.text(), f"derived archive {r.status}")

    add("keyed archive names remain valid locked-archive traps", archive_followable)

    def client_tokens_differ():
        def env_for(client):
            return F["allow"].req(
                path="/.env", headers=[("x-forwarded-for", client)]
            ).text()

        first = env_for("198.51.100.31")
        second = env_for("198.51.100.32")
        again = env_for("198.51.100.31")
        need("DATABASE_URL" in first and "DATABASE_URL" in second, "env decoys missing")
        need(first == again, "same client and path got different decoy")
        need(first != second, "different clients got the same decoy tokens")

    add("stacked clients receive different watermarked decoy tokens", client_tokens_differ)

    def maze_deployments_differ():
        first = follow_maze(F["balanced"])
        second = follow_maze(F["alt"])
        need(first.status == 200 and second.status == 200, f"maze status {first.status} {second.status}")
        links_first = maze_links(first.text())
        links_second = maze_links(second.text())
        need(links_first and links_second, "maze pages lacked generated links")
        need(links_first != links_second, "different keys produced the same maze links")
        need("archive-" in first.text(), "maze page has no archive reference")

    add("maze links and archive references are keyed per deployment", maze_deployments_differ)

    def maze_guessed_path():
        r = F["balanced"].req(path="/_internal/m/1/deadbeef/0000000000000000")
        need(r.status == 404 and r.text() == "not found\n", f"guessed maze path {r.status} {r.text()!r}")

    add("guessed maze path is rejected without the key", maze_guessed_path)

    def hidden_links_vary():
        headers = [("x-forwarded-for", "198.51.100.41"), ("user-agent", "sqlmap/1.8")]
        first = F["vary"].req(path="/html", headers=headers)
        second = F["vary"].req(path="/html", headers=headers)
        other = F["vary"].req(
            path="/html",
            headers=[("x-forwarded-for", "198.51.100.42"), ("user-agent", "sqlmap/1.8")],
        )
        for r in (first, second, other):
            need(r.status == 200, f"html status {r.status}")
        first_links = maze_links(first.text())
        second_links = maze_links(second.text())
        other_links = maze_links(other.text())
        need(first_links and second_links and other_links, "hidden links missing")
        need(first_links != second_links, "hidden links repeated across requests")
        need(first_links != other_links, "hidden links repeated across clients")

    add("hidden maze links vary per client and request", hidden_links_vary)

    def bait_notes_vary():
        client = [("x-forwarded-for", "198.51.100.51"), ("user-agent", "sqlmap/1.8")]
        for _ in range(2):
            F["features"].req(path="/.env", headers=client)
        first = F["features"].req(path="/.env", headers=client)
        second = F["features"].req(path="/.env", headers=client)
        need(first.status == 200 and second.status == 200, "flagged decoy status")
        first_note = first.header("x-note")
        second_note = second.header("x-note")
        need(first_note is not None and second_note is not None, "bait note header missing")
        need(first_note != second_note, "bait notes did not vary between requests")
        need(first_note in first.text() and second_note in second.text(), "bait note missing from decoy body")

    add("bait notes vary between consecutive flagged requests", bait_notes_vary)

    def no_internal_markers():
        for path in ["/.env", "/CLAUDE.md", "/openapi.json", "/backup.sql"]:
            body = F["balanced"].req(path=path).text().lower()
            for marker in [
                "dotenv",
                "cloud-config",
                "agent-config",
                "backup-dump",
                "locked-archive",
                "internal-api",
                "leshy",
            ]:
                need(marker not in body, f"{path} exposed marker {marker}")

    add("decoy bodies do not expose internal trap identifiers", no_internal_markers)


def req_metrics(port, path):
    return request(port, method="GET", path=path)


def build_fixtures():
    global TMP
    TMP = tempfile.mkdtemp(prefix="leshy-scenarios-")
    F["up"] = Upstream("main")
    F["shadow_up"] = Upstream("shadow", fallback_echo=True)
    F["openapi_up"] = Upstream("openapi")
    F["openapi_up"].openapi = json.dumps(
        {"openapi": "3.0.0", "paths": {"/.env": {}, "/owned-openapi/{id}": {}, "/app/{id}": {}}}
    ).encode()

    F["default"] = Leshy("default", F["up"].port)
    F["balanced"] = Leshy(
        "balanced", F["up"].port, env={"LESHY_AGGRESSIVENESS": "balanced"}
    )
    F["alt"] = Leshy(
        "alt",
        F["up"].port,
        env={"LESHY_AGGRESSIVENESS": "balanced", "LESHY_SECRET_KEY": KEY_ALT},
    )
    F["vary"] = Leshy(
        "vary",
        F["up"].port,
        env={
            "LESHY_AGGRESSIVENESS": "balanced",
            "LESHY_INJECT_LINKS": "true",
            "LESHY_DISRUPTION": "true",
            "LESHY_TRUSTED_PROXY_HOPS": "1",
            "LESHY_WAVE_THRESHOLD": "50",
        },
    )
    F["aggressive"] = Leshy(
        "aggressive", F["up"].port, env={"LESHY_AGGRESSIVENESS": "aggressive"}
    )
    F["report"] = Leshy(
        "report",
        F["up"].port,
        env={
            "LESHY_MODE": "report",
            "LESHY_AGGRESSIVENESS": "balanced",
            "LESHY_DECOY_WHEN": "always",
            "LESHY_INJECT_LINKS": "true",
            "LESHY_DISRUPTION": "true",
            "LESHY_ISOLATE": "true",
            "LESHY_SHADOW_WRITES": "true",
            "LESHY_PROTECTED_WRITES": "/submit",
            "LESHY_FORM_ROUTES": "/echo,/form-cookie",
            "LESHY_SEQUENCES": "/seq/a>/seq/b:60",
            "LESHY_TARPIT_MS": "100",
            "LESHY_BREADCRUMBS": "true",
            "LESHY_TRUSTED_PROXY_HOPS": "1",
            "LESHY_WAVE_THRESHOLD": "2",
        },
    )
    F["owned"] = Leshy(
        "owned",
        F["up"].port,
        env={
            "LESHY_AGGRESSIVENESS": "balanced",
            "LESHY_DECOY_WHEN": "always",
            "LESHY_APP_PATHS": "/owned/{id},/echo,/real,/real-404,/html,/status/*,/.env,/CLAUDE.md,/llms.txt,/mcp/sse,/api/export",
        },
    )
    F["allow"] = Leshy(
        "allow",
        F["up"].port,
        env={
            "LESHY_AGGRESSIVENESS": "balanced",
            "LESHY_TRUSTED_PROXY_HOPS": "1",
            "LESHY_ALLOW_PATHS": "/allowed,/echo",
            "LESHY_ALLOW_TOKEN": "1234567890abcdef",
            "LESHY_ALLOW_CIDRS": "203.0.113.0/24",
        },
    )
    F["block"] = Leshy(
        "block",
        F["up"].port,
        env={
            "LESHY_MODE": "block",
            "LESHY_AGGRESSIVENESS": "balanced",
            "LESHY_TRUSTED_PROXY_HOPS": "1",
            "LESHY_WAVE_THRESHOLD": "2",
            "LESHY_WAVE_WINDOW_SECS": "60",
        },
    )
    F["block_ttl"] = Leshy(
        "block_ttl",
        F["up"].port,
        env={
            "LESHY_MODE": "block",
            "LESHY_AGGRESSIVENESS": "balanced",
            "LESHY_TRUSTED_PROXY_HOPS": "1",
            "LESHY_WAVE_THRESHOLD": "2",
            "LESHY_FLAG_TTL_SECS": "1",
        },
    )
    F["block_cidr"] = Leshy(
        "block_cidr",
        F["up"].port,
        env={
            "LESHY_TRUSTED_PROXY_HOPS": "1",
            "LESHY_BLOCK_CIDRS": "203.0.113.0/24",
        },
    )
    F["features"] = Leshy(
        "features",
        F["up"].port,
        env={
            "LESHY_AGGRESSIVENESS": "balanced",
            "LESHY_INJECT_LINKS": "true",
            "LESHY_DISRUPTION": "true",
            "LESHY_ISOLATE": "true",
            "LESHY_SHADOW_WRITES": "true",
            "LESHY_PROTECTED_WRITES": "/submit",
            "LESHY_FORM_ROUTES": "/echo,/form,/form-cookie",
            "LESHY_SEQUENCES": "/seq/a>/seq/b:60",
            "LESHY_TRUSTED_PROXY_HOPS": "1",
            "LESHY_WAVE_THRESHOLD": "2",
            "LESHY_TARPIT_MS": "100",
            "LESHY_BREADCRUMBS": "true",
        },
    )
    F["shadow"] = Leshy(
        "shadow",
        F["up"].port,
        env={
            "LESHY_AGGRESSIVENESS": "balanced",
            "LESHY_SHADOW_UPSTREAM": f"http://127.0.0.1:{F['shadow_up'].port}",
            "LESHY_TRUSTED_PROXY_HOPS": "1",
            "LESHY_WAVE_THRESHOLD": "2",
        },
    )
    F["disabled"] = Leshy(
        "disabled",
        F["up"].port,
        env={
            "LESHY_AGGRESSIVENESS": "balanced",
            "LESHY_DISABLED_TRAPS": "dotenv,agent-config,discovery,mcp,honeypot,openapi",
        },
    )
    F["prefix"] = Leshy(
        "prefix",
        F["up"].port,
        env={"LESHY_AGGRESSIVENESS": "balanced", "LESHY_PREFIX": "/reserved"},
    )
    F["decoy_host"] = Leshy(
        "decoy_host",
        F["up"].port,
        env={"LESHY_AGGRESSIVENESS": "balanced", "LESHY_DECOY_HOSTS": "decoy.test"},
    )
    F["limits"] = Leshy(
        "limits",
        F["up"].port,
        env={
            "LESHY_MAX_HEADER_BYTES": "8192",
            "LESHY_HEADER_TIMEOUT_MS": "250",
            "LESHY_IDLE_TIMEOUT_MS": "400",
            "LESHY_REQUEST_TIMEOUT_MS": "400",
            "LESHY_MAX_CONNECTIONS": "8",
        },
    )
    F["unreachable"] = Leshy("unreachable", free_port())
    F["metrics"] = Leshy(
        "metrics",
        F["up"].port,
        env={"LESHY_METRICS_LISTEN": f"127.0.0.1:{free_port()}"},
    )
    F["metrics"].mport = int(F["metrics"].env["LESHY_METRICS_LISTEN"].split(":")[1])
    F["openapi"] = Leshy(
        "openapi",
        F["up"].port,
        env={
            "LESHY_AGGRESSIVENESS": "balanced",
            "LESHY_OPENAPI_URL": f"http://127.0.0.1:{F['openapi_up'].port}/openapi.json",
            "LESHY_OPENAPI_REFRESH_SECS": "1",
        },
    )
    need(
        poll_until(
            lambda: (
                (lambda r: r.status == 404 and r.text() == "upstream-404" and r.header("link") is None)(
                    F["openapi"].req(path="/.env")
                )
            )
        ),
        "OpenAPI initial route table did not load",
    )
    F["up"].reset()


def cleanup():
    for leshy in LESHYS:
        try:
            leshy.stop()
        except Exception:
            pass
    for up in UPSTREAMS:
        up.close()
    if TMP:
        try:
            import shutil
            shutil.rmtree(TMP, ignore_errors=True)
        except Exception:
            pass


def main():
    if not BINARY.exists():
        sys.exit(f"missing {BINARY}; run `cargo build --release --locked` first")
    register_config_scenarios()
    register_real_traffic_scenarios()
    register_protocol_and_header_scenarios()
    register_safe_probe_scenarios()
    register_balanced_scenarios()
    register_optional_strategy_scenarios()
    register_variation_scenarios()
    if "--list" in sys.argv:
        for index, (name, _) in enumerate(SCENARIOS, 1):
            print(f"{index:03d} {name}")
        print(f"{len(SCENARIOS)} scenarios")
        need(len(SCENARIOS) >= 250, f"only {len(SCENARIOS)} scenarios")
        return
    need(len(SCENARIOS) >= 250, f"only {len(SCENARIOS)} scenarios")
    build_fixtures()
    failures = []
    try:
        for index, (name, fn) in enumerate(SCENARIOS, 1):
            try:
                fn()
                print(f"PASS {index:03d} {name}")
            except Exception as exc:
                failures.append((name, exc))
                print(f"FAIL {index:03d} {name}: {exc}")
    finally:
        cleanup()
    print(f"\n{len(SCENARIOS) - len(failures)} passed, {len(failures)} failed, {len(SCENARIOS)} scenarios")
    if failures:
        for name, exc in failures:
            print(f"FAILED: {name}: {exc}")
        sys.exit(1)


if __name__ == "__main__":
    main()
