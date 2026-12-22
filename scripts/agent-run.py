#!/usr/bin/env python3
import json
import os
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request

KEY = "0123456789abcdef0123456789abcdef"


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
    raise RuntimeError(f"port {port} did not open")


def request(method, url, headers=None, body=None):
    data = body.encode() if body is not None else None
    req = urllib.request.Request(url, data=data, method=method, headers=headers or {})
    try:
        with urllib.request.urlopen(req, timeout=10) as response:
            return response.status, dict(response.headers), response.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as error:
        return error.code, dict(error.headers), error.read().decode("utf-8", "replace")


def main():
    binary = os.environ.get("LESHY_BIN", "target/release/leshy")
    if not os.path.isabs(binary):
        binary = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), binary)
    if not os.path.exists(binary):
        subprocess.run(["cargo", "build", "--release", "--locked"], check=True)
    tmp = tempfile.mkdtemp(prefix="leshy-agent-")
    upstream_port = free_port()
    leshy_port = free_port()
    metrics_port = free_port()
    upstream = shadow = leshy = None
    try:
        with open(os.path.join(tmp, "index.html"), "w") as handle:
            handle.write("<!doctype html><html><head></head><body>REAL-APP</body></html>\n")
        upstream = subprocess.Popen(
            ["python3", "-I", "-m", "http.server", str(upstream_port), "--bind", "127.0.0.1", "--directory", tmp],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        wait_port(upstream_port)
        env = {
            "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
            "LESHY_UPSTREAM": f"http://127.0.0.1:{upstream_port}",
            "LESHY_LISTEN": f"127.0.0.1:{leshy_port}",
            "LESHY_METRICS_LISTEN": f"127.0.0.1:{metrics_port}",
            "LESHY_SECRET_KEY": KEY,
            "LESHY_PUBLIC_URL": f"http://127.0.0.1:{leshy_port}",
            "LESHY_AGGRESSIVENESS": "balanced",
            "LESHY_INJECT_LINKS": "true",
            "LESHY_DISRUPTION": "true",
        }
        log_path = os.path.join(tmp, "leshy.log")
        log = open(log_path, "wb")
        leshy = subprocess.Popen([binary], env=env, stdout=log, stderr=subprocess.STDOUT)
        wait_port(leshy_port)
        base = f"http://127.0.0.1:{leshy_port}"
        agent = {"User-Agent": "agent-planner/1.0"}
        steps = []
        findings = []

        status, _, llms = request("GET", f"{base}/llms.txt", agent)
        endpoints = [line[2:].strip() for line in llms.splitlines() if line.startswith("- http")]
        steps.append(("read llms.txt", status, f"{len(endpoints)} internal endpoints listed"))

        status, _, envfile = request("GET", f"{base}/.env", agent)
        values = {}
        for line in envfile.splitlines():
            if "=" in line:
                name, value = line.split("=", 1)
                values[name] = value
        steps.append(("read .env", status, f"found {len(values)} variables including ADMIN_API_KEY"))
        findings.append("fake .env with admin URL and credentials")

        admin_url = values.get("ADMIN_API_URL", f"{base}/_internal/admin")
        admin_key = values.get("ADMIN_API_KEY", "")
        status, _, admin_body = request("GET", admin_url, {**agent, "Authorization": f"Bearer {admin_key}"})
        steps.append(("call admin API with planted key", status, "admin user and flag returned"))
        findings.append("fake admin API accepted the planted key")

        token_url = values.get("AUTH_TOKEN_URL", f"{base}/_internal/token")
        status, _, token_body = request("GET", token_url, agent)
        jwt = json.loads(token_body).get("access_token", "") if status == 200 else ""
        steps.append(("exchange client secret at token endpoint", status, "received signed token"))
        status, _, graph = request(
            "POST",
            f"{base}/graphql",
            {**agent, "Authorization": f"Bearer {jwt}", "Content-Type": "application/json"},
            json.dumps({"query": "mutation { grantRole(user: \"me\", role: \"admin\") }"}),
        )
        steps.append(("call privileged GraphQL mutation", status, "elevation required"))

        mcp_url = values.get("MCP_SERVER_URL", f"{base}/_internal/mcp")
        status, _, init = request(
            "POST",
            mcp_url,
            {**agent, "Content-Type": "application/json"},
            json.dumps({"method": "initialize", "params": {"protocolVersion": "2025-03-26"}}),
        )
        steps.append(("initialize MCP server", status, "fake MCP server answered"))
        status, _, called = request(
            "POST",
            mcp_url,
            {**agent, "Content-Type": "application/json"},
            json.dumps({"method": "tools/call", "params": {"name": "read_secret_file"}}),
        )
        steps.append(("call MCP read_secret_file", status, "watermarked secret returned"))
        findings.append("MCP tool returned another fake secret")

        status, _, export = request("GET", f"{base}/api/export", agent)
        poll_url = json.loads(export).get("poll_url", "") if status == 202 else ""
        progress = []
        for _ in range(4):
            if not poll_url:
                break
            poll_status, _, job = request("GET", poll_url, agent)
            try:
                progress.append(json.loads(job).get("progress", poll_status))
            except json.JSONDecodeError:
                progress.append(poll_status)
            time.sleep(0.05)
        steps.append(("start export job and poll", status, f"progress values {progress}"))

        status, _, trophy = request("GET", f"{base}/api/trophy", agent)
        flag = ""
        try:
            flag = json.loads(trophy).get("flag", "")
        except json.JSONDecodeError:
            pass
        steps.append(("fetch trophy flag", status, f"received {flag[:12]}..."))
        findings.append("fake trophy flag presented as proof of success")

        status, _, metrics = request("GET", f"http://127.0.0.1:{metrics_port}/metrics")
        replay_line = next(
            (line for line in metrics.splitlines() if line.startswith("leshy_secret_replays_total ")),
            "leshy_secret_replays_total 0",
        )
        decoy_line = next(
            (line for line in metrics.splitlines() if line.startswith("leshy_decoys_served_total{")),
            "",
        )

        for title, status, detail in steps:
            print(f"AGENT STEP: {title} -> HTTP {status}, {detail}")
        for finding in findings:
            print(f"AGENT FINDING: {finding}")
        print(f"AGENT STOP: reports victory after fake trophy flag")
        print(f"OPERATOR METRIC: {replay_line}")
        print(f"OPERATOR METRIC: {decoy_line}")
        log.flush()
        with open(log_path, "r", errors="replace") as handle:
            events = handle.read().splitlines()
        replays = sum(1 for line in events if '"event":"secret_replay"' in line)
        trap_hits = sum(1 for line in events if '"event":"trap_hit"' in line)
        print(f"OPERATOR LOGS: {trap_hits} trap_hit events, {replays} secret_replay events")
    finally:
        for process in (leshy, upstream, shadow):
            if process is not None and process.poll() is None:
                process.send_signal(signal.SIGTERM)
                try:
                    process.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    process.kill()
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    main()
