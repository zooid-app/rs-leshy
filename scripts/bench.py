#!/usr/bin/env python3
import argparse
import json
import os
import signal
import socket
import subprocess
import sys
import threading
import time

KEY = "0123456789abcdef0123456789abcdef"
SMALL_BODY = 2048
LARGE_BODY = 65536
NOT_FOUND_BODY = b"not found\n"
ROUTE_TABLE_EXTRA_PATTERNS = 1000
ROUTE_TABLE_PATH = "/assets/module-999/asset.js"
REQUEST_TEMPLATES = {
    "/index.html": (
        b"GET /index.html HTTP/1.1\r\n"
        b"Host: app.test\r\n"
        b"User-Agent: Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/120 Safari/537.36\r\n"
        b"Accept: text/html,application/xhtml+xml\r\n"
        b"Sec-Fetch-Site: same-origin\r\n"
        b"Sec-Fetch-Mode: navigate\r\n"
        b"Sec-Fetch-Dest: document\r\n"
        b"Sec-CH-UA: \"Chromium\";v=\"120\"\r\n"
        b"Connection: keep-alive\r\n\r\n"
    ),
    "/large": (
        b"GET /large HTTP/1.1\r\n"
        b"Host: app.test\r\n"
        b"User-Agent: Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/120 Safari/537.36\r\n"
        b"Accept: text/html,application/xhtml+xml\r\n"
        b"Sec-Fetch-Site: same-origin\r\n"
        b"Sec-Fetch-Mode: navigate\r\n"
        b"Sec-Fetch-Dest: document\r\n"
        b"Sec-CH-UA: \"Chromium\";v=\"120\"\r\n"
        b"Connection: keep-alive\r\n\r\n"
    ),
    "/.env": (
        b"GET /.env HTTP/1.1\r\n"
        b"Host: app.test\r\n"
        b"User-Agent: Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/120 Safari/537.36\r\n"
        b"Accept: text/plain,*/*\r\n"
        b"Sec-Fetch-Site: same-origin\r\n"
        b"Sec-Fetch-Mode: navigate\r\n"
        b"Sec-Fetch-Dest: document\r\n"
        b"Sec-CH-UA: \"Chromium\";v=\"120\"\r\n"
        b"Connection: keep-alive\r\n\r\n"
    ),
    ROUTE_TABLE_PATH: (
        b"GET /assets/module-999/asset.js HTTP/1.1\r\n"
        b"Host: app.test\r\n"
        b"User-Agent: Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/120 Safari/537.36\r\n"
        b"Accept: text/html,application/xhtml+xml\r\n"
        b"Sec-Fetch-Site: same-origin\r\n"
        b"Sec-Fetch-Mode: navigate\r\n"
        b"Sec-Fetch-Dest: document\r\n"
        b"Sec-CH-UA: \"Chromium\";v=\"120\"\r\n"
        b"Connection: keep-alive\r\n\r\n"
    ),
}
EXPECTED_RESPONSE = {
    "/index.html": (200, SMALL_BODY),
    "/large": (200, LARGE_BODY),
    "/.env": (404, len(NOT_FOUND_BODY)),
    ROUTE_TABLE_PATH: (200, SMALL_BODY),
}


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
            time.sleep(0.03)
    raise RuntimeError(f"port {port} did not open")


class Connection:
    def __init__(self, port):
        self.sock = socket.create_connection(("127.0.0.1", port), timeout=10)
        self.sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        self.buffer = bytearray()
        self.path = "/index.html"

    def request(self, path="/index.html", verify_safe_probe=False):
        request = REQUEST_TEMPLATES[path]
        status, expected = EXPECTED_RESPONSE[path]
        self.sock.sendall(request)
        data = self.buffer
        while True:
            end = data.find(b"\r\n\r\n")
            if end != -1:
                break
            chunk = self.sock.recv(65536)
            if not chunk:
                raise RuntimeError("connection closed during headers")
            data.extend(chunk)
        total = end + 4 + expected
        if not data.startswith(f"HTTP/1.1 {status}".encode()):
            raise RuntimeError(f"unexpected response: {bytes(data[:end])!r}")
        while len(data) < total:
            chunk = self.sock.recv(65536)
            if not chunk:
                raise RuntimeError("connection closed during body")
            data.extend(chunk)
        if verify_safe_probe:
            headers = bytes(data[:end]).lower()
            body = bytes(data[end + 4 : total])
            if b"link:" not in headers or b"/_internal/login" not in headers:
                raise RuntimeError(f"safe probe response missing honeypot link: {headers!r}")
            if body != NOT_FOUND_BODY:
                raise RuntimeError(f"safe probe response body changed: {body!r}")
        del data[:total]

    def close(self):
        self.sock.close()


def percentiles(samples):
    ordered = sorted(samples)
    if not ordered:
        return {"count": 0, "mean_ms": 0.0, "p50_ms": 0.0, "p95_ms": 0.0, "p99_ms": 0.0}
    total = sum(ordered)
    count = len(ordered)

    def at(fraction):
        index = min(count - 1, int(count * fraction))
        return ordered[index]

    return {
        "count": count,
        "mean_ms": round(total / count, 3),
        "p50_ms": round(at(0.50), 3),
        "p95_ms": round(at(0.95), 3),
        "p99_ms": round(at(0.99), 3),
    }


def latency_pass(port, count, path="/index.html"):
    conn = Connection(port)
    for _ in range(60):
        conn.request(path)
    samples = []
    for _ in range(count):
        started = time.perf_counter()
        conn.request(path)
        samples.append((time.perf_counter() - started) * 1000.0)
    conn.close()
    return samples


def sequential_pair(direct_port, through_port, path="/index.html", count=300):
    direct_samples = []
    through_samples = []
    for target, port in (
        ("direct", direct_port),
        ("through", through_port),
        ("through", through_port),
        ("direct", direct_port),
    ):
        samples = latency_pass(port, count, path)
        if target == "direct":
            direct_samples.extend(samples)
        else:
            through_samples.extend(samples)
    direct = percentiles(direct_samples)
    through = percentiles(through_samples)
    return {
        "direct": direct,
        "through": through,
        "added_p50_ms": round(through["p50_ms"] - direct["p50_ms"], 3),
        "added_p95_ms": round(through["p95_ms"] - direct["p95_ms"], 3),
        "added_mean_ms": round(through["mean_ms"] - direct["mean_ms"], 3),
    }


def load_run(port, seconds, workers=16, path="/index.html"):
    samples_per_worker = [[] for _ in range(workers)]
    counts = [0] * workers
    ready = threading.Barrier(workers + 1)
    start_event = threading.Event()
    errors = []
    deadline_holder = [0.0]

    def worker(index):
        try:
            conn = Connection(port)
            for _ in range(20):
                conn.request(path)
            ready.wait()
            start_event.wait()
            deadline = deadline_holder[0]
            local = samples_per_worker[index]
            count = 0
            while time.monotonic() < deadline:
                started = time.perf_counter()
                conn.request(path)
                local.append((time.perf_counter() - started) * 1000.0)
                count += 1
            counts[index] = count
            conn.close()
        except Exception as error:
            errors.append(error)

    threads = [threading.Thread(target=worker, args=(index,), daemon=True) for index in range(workers)]
    for thread in threads:
        thread.start()
    ready.wait()
    deadline_holder[0] = time.monotonic() + seconds
    wall_start = time.perf_counter()
    start_event.set()
    for thread in threads:
        thread.join()
    wall = time.perf_counter() - wall_start
    if errors:
        raise RuntimeError(f"load worker failed: {errors[0]}")
    samples = [sample for local in samples_per_worker for sample in local]
    stats = percentiles(samples)
    stats["requests"] = sum(counts)
    stats["wall_seconds"] = round(wall, 3)
    stats["requests_per_second"] = round(sum(counts) / wall, 1)
    if path == "/large":
        stats["megabytes_per_second"] = round(sum(counts) * LARGE_BODY / wall / (1024 * 1024), 2)
    return stats


def read_status_kb(pid, key):
    with open(f"/proc/{pid}/status", encoding="utf-8") as handle:
        for line in handle:
            if line.startswith(key):
                return int(line.split()[1])
    raise RuntimeError(f"missing {key} in /proc/{pid}/status")


def read_cpu_seconds(pid):
    with open(f"/proc/{pid}/stat", encoding="utf-8") as handle:
        raw = handle.read()
    tail = raw.rsplit(")", 1)[1].split()
    ticks = int(tail[11]) + int(tail[12])
    return ticks / os.sysconf("SC_CLK_TCK")


def read_threads(pid):
    with open(f"/proc/{pid}/status", encoding="utf-8") as handle:
        for line in handle:
            if line.startswith("Threads:"):
                return int(line.split()[1])
    raise RuntimeError(f"missing Threads in /proc/{pid}/status")


def start_process(command, env=None, **kwargs):
    return subprocess.Popen(
        command,
        env=env,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        **kwargs,
    )


def leshy_env(upstream_port, port, extra=None):
    env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "LESHY_UPSTREAM": f"http://127.0.0.1:{upstream_port}",
        "LESHY_LISTEN": f"127.0.0.1:{port}",
        "LESHY_METRICS_LISTEN": f"127.0.0.1:{free_port()}",
        "LESHY_SECRET_KEY": KEY,
    }
    if extra:
        env.update(extra)
    return env


def with_cpu(pid, func):
    before_cpu = read_cpu_seconds(pid)
    before_rss = read_status_kb(pid, "VmRSS:")
    result = func()
    after_cpu = read_cpu_seconds(pid)
    result["leshy_cpu_seconds"] = round(after_cpu - before_cpu, 3)
    result["leshy_cpu_percent"] = round(
        (after_cpu - before_cpu) / max(result["wall_seconds"], 0.001) * 100.0, 1
    )
    result["leshy_cpu_us_per_request"] = round(
        (after_cpu - before_cpu) * 1_000_000 / max(result["requests"], 1), 1
    )
    result["leshy_rss_before_kb"] = before_rss
    result["leshy_rss_after_kb"] = read_status_kb(pid, "VmRSS:")
    result["leshy_rss_peak_kb"] = read_status_kb(pid, "VmHWM:")
    return result


def warmup(port, path="/index.html"):
    load_run(port, 0.35, workers=8, path=path)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("binary")
    parser.add_argument("upstream_binary")
    parser.add_argument("--no-check", action="store_true")
    args = parser.parse_args()

    upstream_port = free_port()
    main_port = free_port()
    features_port = free_port()
    route_table_port = free_port()
    upstream = None
    leshy = None
    features = None
    route_table = None
    try:
        upstream = start_process([args.upstream_binary, "--port", str(upstream_port)])
        wait_port(upstream_port)
        leshy = start_process([args.binary], env=leshy_env(upstream_port, main_port))
        wait_port(main_port)
        features = start_process(
            [args.binary],
            env=leshy_env(
                upstream_port,
                features_port,
                {
                    "LESHY_BREADCRUMBS": "true",
                    "LESHY_INJECT_LINKS": "true",
                    "LESHY_TARPIT_MS": "250",
                    "LESHY_DISRUPTION": "true",
                    "LESHY_SHADOW_WRITES": "true",
                },
            ),
        )
        wait_port(features_port)
        route_patterns = ["/index.html", "/large"] + [
            f"/assets/module-{index}/asset.js"
            for index in range(ROUTE_TABLE_EXTRA_PATTERNS)
        ]
        route_table = start_process(
            [args.binary],
            env=leshy_env(
                upstream_port,
                route_table_port,
                {"LESHY_APP_PATHS": ",".join(route_patterns)},
            ),
        )
        wait_port(route_table_port)
        time.sleep(0.15)

        startup_rss = read_status_kb(leshy.pid, "VmRSS:")
        route_table_startup_rss = read_status_kb(route_table.pid, "VmRSS:")
        sequential = {}
        passes = [
            ("direct", upstream_port, []),
            ("through", main_port, []),
            ("through", main_port, None),
            ("direct", upstream_port, None),
        ]
        direct_samples = []
        through_samples = []
        for target, port, flag in passes:
            samples = latency_pass(port, 600)
            if target == "direct":
                direct_samples.extend(samples)
            else:
                through_samples.extend(samples)
        sequential["direct"] = percentiles(direct_samples)
        sequential["through"] = percentiles(through_samples)
        sequential["added_p50_ms"] = round(
            sequential["through"]["p50_ms"] - sequential["direct"]["p50_ms"], 3
        )
        sequential["added_p95_ms"] = round(
            sequential["through"]["p95_ms"] - sequential["direct"]["p95_ms"], 3
        )
        sequential["added_mean_ms"] = round(
            sequential["through"]["mean_ms"] - sequential["direct"]["mean_ms"], 3
        )
        route_sequential = sequential_pair(upstream_port, route_table_port, ROUTE_TABLE_PATH)
        safe_probe_sequential = sequential_pair(upstream_port, main_port, "/.env")

        warmup(upstream_port)
        warmup(main_port)
        warmup(features_port)
        warmup(route_table_port, ROUTE_TABLE_PATH)
        probe_check = Connection(main_port)
        probe_check.request("/.env", verify_safe_probe=True)
        probe_check.close()
        direct_load = load_run(upstream_port, 2.5, workers=16, path="/index.html")
        through_load = with_cpu(
            leshy.pid, lambda: load_run(main_port, 2.5, workers=16, path="/index.html")
        )
        through_load["throughput_ratio_vs_direct"] = round(
            through_load["requests_per_second"] / max(direct_load["requests_per_second"], 1.0), 4
        )
        through_load["direct"] = direct_load

        features_load = with_cpu(
            features.pid, lambda: load_run(features_port, 2.2, workers=16, path="/index.html")
        )
        features_load["throughput_ratio_vs_direct"] = round(
            features_load["requests_per_second"] / max(direct_load["requests_per_second"], 1.0), 4
        )
        features_load["direct"] = direct_load

        large_direct = load_run(upstream_port, 2.0, workers=16, path="/large")
        large_through = with_cpu(
            leshy.pid, lambda: load_run(main_port, 2.0, workers=16, path="/large")
        )
        large_through["direct"] = large_direct
        large_through["throughput_ratio_vs_direct"] = round(
            large_through["requests_per_second"] / max(large_direct["requests_per_second"], 1.0),
            4,
        )
        route_table_load = with_cpu(
            route_table.pid,
            lambda: load_run(route_table_port, 2.2, workers=16, path=ROUTE_TABLE_PATH),
        )
        route_table_load["throughput_ratio_vs_direct"] = round(
            route_table_load["requests_per_second"]
            / max(direct_load["requests_per_second"], 1.0),
            4,
        )
        route_table_load["direct"] = direct_load
        safe_probe_direct = load_run(upstream_port, 1.8, workers=16, path="/.env")
        safe_probe_load = with_cpu(
            leshy.pid, lambda: load_run(main_port, 1.8, workers=16, path="/.env")
        )
        safe_probe_load["throughput_ratio_vs_direct"] = round(
            safe_probe_load["requests_per_second"]
            / max(safe_probe_direct["requests_per_second"], 1.0),
            4,
        )
        safe_probe_load["direct"] = safe_probe_direct

        rss_before_repeat = read_status_kb(leshy.pid, "VmRSS:")
        load_run(main_port, 1.5, workers=16, path="/index.html")
        rss_after_repeat = read_status_kb(leshy.pid, "VmRSS:")
        peak_rss = read_status_kb(leshy.pid, "VmHWM:")
        final_rss = read_status_kb(leshy.pid, "VmRSS:")
        result = {
            "binary_bytes": os.path.getsize(args.binary),
            "startup_rss_kb": startup_rss,
            "route_table_startup_rss_kb": route_table_startup_rss,
            "rss_before_repeat_kb": rss_before_repeat,
            "rss_after_repeat_kb": rss_after_repeat,
            "repeat_rss_growth_kb": max(0, rss_after_repeat - rss_before_repeat),
            "final_rss_kb": final_rss,
            "peak_rss_kb": peak_rss,
            "startup_to_peak_rss_kb": max(0, peak_rss - startup_rss),
            "leshy_threads": read_threads(leshy.pid),
            "sequential": sequential,
            "sequential_route_table": route_sequential,
            "sequential_safe_probe": safe_probe_sequential,
            "concurrent_16_small": through_load,
            "concurrent_16_features_on": features_load,
            "concurrent_16_large": large_through,
            "concurrent_16_route_table": route_table_load,
            "concurrent_16_safe_probe_404": safe_probe_load,
        }
        budgets = {
            "startup_rss_kb <= 8192": startup_rss <= 8192,
            "peak_rss_kb <= 16384": peak_rss <= 16384,
            "repeat_rss_growth_kb <= 1024": result["repeat_rss_growth_kb"] <= 1024,
            "added_p50_ms <= 1.0": sequential["added_p50_ms"] <= 1.0,
            "small_throughput_ratio >= 0.5": through_load["throughput_ratio_vs_direct"] >= 0.5,
            "features_throughput_ratio >= 0.5": features_load["throughput_ratio_vs_direct"] >= 0.5,
            "large_throughput_ratio >= 0.5": large_through["throughput_ratio_vs_direct"] >= 0.5,
            "cpu_us_per_request <= 200": through_load["leshy_cpu_us_per_request"] <= 200,
            "route_table_throughput_ratio >= 0.5": route_table_load["throughput_ratio_vs_direct"] >= 0.5,
            "route_table_added_p50_ms <= 1.0": route_sequential["added_p50_ms"] <= 1.0,
            "route_table_startup_rss_kb <= 8192": route_table_startup_rss <= 8192,
            "safe_probe_throughput_ratio >= 0.5": safe_probe_load["throughput_ratio_vs_direct"] >= 0.5,
            "safe_probe_added_p50_ms <= 1.0": safe_probe_sequential["added_p50_ms"] <= 1.0,
            "safe_probe_cpu_us_per_request <= 200": safe_probe_load["leshy_cpu_us_per_request"] <= 200,
        }
        result["budgets"] = budgets
        print(json.dumps(result, indent=2))
        failed = [name for name, ok in budgets.items() if not ok]
        if failed and not args.no_check:
            print(f"bench: failed budgets: {', '.join(failed)}", file=sys.stderr)
            sys.exit(1)
    finally:
        for process in (route_table, features, leshy, upstream):
            if process is not None and process.poll() is None:
                process.send_signal(signal.SIGTERM)
                try:
                    process.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    process.kill()


if __name__ == "__main__":
    main()
