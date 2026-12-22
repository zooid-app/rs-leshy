#!/usr/bin/env python3
import argparse
import os
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time

KEY = "0123456789abcdef0123456789abcdef"
LEFT_WIDTH = 90
RIGHT_WIDTH = 60
ROWS = 31
GREEN = "\x1b[38;5;114m"
WHITE = "\x1b[1;38;5;255m"
BLUE = "\x1b[38;5;117m"
GREY = "\x1b[38;5;250m"
DIM = "\x1b[38;5;245m"
RESET = "\x1b[0m"
SEP = "\x1b[38;5;240m|\x1b[0m"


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


def clean_line(text):
    return "".join(ch if ch >= " " else " " for ch in text)


def clip(text, width):
    text = clean_line(text)
    return text if len(text) <= width else text[: width - 1] + "~"


def style_left(line):
    if line.startswith("$"):
        return GREEN + "\x1b[1m" + line + RESET
    if line.startswith("GET ") or line.startswith("POST "):
        return WHITE + "\x1b[1m" + line + RESET
    if line.startswith("  "):
        return BLUE + line + RESET
    if line.startswith("Agent saw:"):
        return GREEN + "\x1b[1m" + line + RESET
    return GREY + line + RESET


def draw(left, right, note):
    out = ["\x1b[H"]
    left_header = " ATTACK AGENT: what it sees"
    right_header = " YOUR APP: origin access log"
    out.append(
        " "
        + GREEN
        + left_header.ljust(LEFT_WIDTH, "-")
        + RESET
        + SEP
        + GREEN
        + right_header.ljust(RIGHT_WIDTH, "-")
        + RESET
        + "\n"
    )
    for index in range(ROWS - 2):
        ltext = left[index] if index < len(left) else ""
        rtext = right[index] if index < len(right) else ""
        if note and index == ROWS - 3:
            ltext = ""
            rtext = note
        lpadded = clip(ltext, LEFT_WIDTH).ljust(LEFT_WIDTH)
        rpadded = clip(rtext, RIGHT_WIDTH).ljust(RIGHT_WIDTH)
        styled_l = style_left(lpadded) if ltext else " " * LEFT_WIDTH
        styled_r = (DIM + rpadded + RESET) if rtext else " " * RIGHT_WIDTH
        out.append(" " + styled_l + SEP + styled_r + "\n")
    sys.stdout.write("".join(out))
    sys.stdout.flush()


def read_log(path):
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as handle:
            return [line.rstrip("\n") for line in handle if line.strip()]
    except FileNotFoundError:
        return []


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--binary", default="target/release/leshy")
    args = parser.parse_args()
    root = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    binary = args.binary if os.path.isabs(args.binary) else os.path.join(root, args.binary)
    if not os.path.exists(binary):
        subprocess.run(["cargo", "build", "--release", "--locked"], cwd=root, check=True)
    tmp = tempfile.mkdtemp(prefix="leshy-demo-")
    log_path = os.path.join(tmp, "origin.log")
    open(log_path, "w", encoding="utf-8").close()
    upstream_port = free_port()
    leshy_port = free_port()
    upstream = leshy = None
    try:
        upstream = subprocess.Popen(
            [
                sys.executable,
                os.path.join(root, "docs/demo/upstream.py"),
                "--port",
                str(upstream_port),
                "--log",
                log_path,
            ],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        wait_port(upstream_port)
        env = {
            "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
            "LESHY_UPSTREAM": f"http://127.0.0.1:{upstream_port}",
            "LESHY_LISTEN": f"127.0.0.1:{leshy_port}",
            "LESHY_SECRET_KEY": KEY,
            "LESHY_TRUSTED_PROXY_HOPS": "1",
            "LESHY_APP_PATHS": "/contact,/api/submissions",
            "LESHY_AGGRESSIVENESS": "balanced",
            "LESHY_DECOY_WHEN": "always",
            "LESHY_SHADOW_WRITES": "true",
            "LESHY_PROTECTED_WRITES": "/api/submissions",
            "LESHY_FORM_ROUTES": "/contact",
        }
        leshy = subprocess.Popen(
            [binary],
            env=env,
            cwd=root,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        wait_port(leshy_port)
        left = ["$ ./docs/demo/agent.sh"]
        right = []
        draw(left, right, "")
        time.sleep(0.7)
        agent_env = os.environ.copy()
        agent_env["LESHY_URL"] = f"http://127.0.0.1:{leshy_port}"
        agent_env["LESHY_DEMO_CLIENT"] = "203.0.113.10"
        agent = subprocess.Popen(
            ["bash", os.path.join(root, "docs/demo/agent.sh")],
            cwd=root,
            env=agent_env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            bufsize=1,
        )
        assert agent.stdout is not None
        for raw in agent.stdout:
            left.append(raw.rstrip("\n"))
            right = read_log(log_path)
            draw(left, right, "")
            time.sleep(0.26 if not raw.startswith("  ") else 0.34)
        code = agent.wait()
        if code != 0:
            error = agent.stderr.read() if agent.stderr is not None else ""
            raise RuntimeError(f"agent failed: {error}")
        right = read_log(log_path)
        left.append("$")
        note = f"Origin saw: {len(right)} request" + ("" if len(right) == 1 else "s")
        draw(left, right, note)
        time.sleep(2.6)
    finally:
        for process in (leshy, upstream):
            if process is not None and process.poll() is None:
                process.send_signal(signal.SIGTERM)
                try:
                    process.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    process.kill()
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    main()
