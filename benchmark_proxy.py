#!/usr/bin/env python3
"""
CS 410: Computer Networks - HTTP Proxy Empirical Benchmarking Suite
File: benchmark_proxy.py

Runs the four required experiments against the base proxy (proxy_server.py):

  Exp 1  Cache latency: Cache Miss vs. Fresh Hit (<20 s) vs. Stale Hit (20-40 s) vs. Direct origin
  Exp 2  Concurrency: throughput (RPS) and latency for C = 1, 10, 25, 50, 100 clients
  Exp 3  Header overhead: bytes added/removed by X-Proxy-Auth and User-Agent stripping,
         SHA-256 cost per request, X-Proxy-Auth verification, and HTTP 403 interception
  Exp 4  Filter scaling: 10 / 1,000 / 100,000 keyword rule lists (end-to-end and in-process)

The script starts its own loopback origin server, so results do not depend on WAN
conditions. Experiment 1 can also be run against a real WAN origin with --wan-url.

Setup:
  Terminal 1:  python3 proxy_server.py                       (multi-threaded, set filter)
  Terminal 2:  python3 benchmark_proxy.py --label multi-set

Restart the proxy in other modes and label each run:
  python3 proxy_server.py --single-threaded  ->  python3 benchmark_proxy.py --experiments 2 --label single-threaded
  python3 proxy_server.py --linear-filter    ->  python3 benchmark_proxy.py --experiments 4 --label linear-filter

Run this script from the same folder as the proxy. Experiment 4 rewrites filters.txt
in that folder; the original file is backed up and restored afterwards.

Outputs go to ./benchmark_results/: CSV files per experiment, PNG plots, and benchmark_results.json.
Requires Python 3.8+ (standard library only). matplotlib is optional and only used for plots.
Note: Experiment 1 takes about 40 s, Experiment 2 scales with --exp2-requests, and
Experiment 4 waits about 11 s per filter size (plus the requests).
"""

import argparse
import collections
import csv
import hashlib
import json
import math
import os
import platform
import re
import socket
import statistics
import sys
import threading
import time
import urllib.parse
import uuid
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime

try:
    import matplotlib

    matplotlib.use("Agg")  # render to files; no display required
    import matplotlib.pyplot as plt
except ImportError:
    plt = None

# ==============================================================================
# CONFIGURATION (SHARED_SECRET and the cache/filter timings must match proxy_server.py)
# ==============================================================================
PROXY_HOST = "127.0.0.1"
PROXY_PORT = 8888              # overridden by --proxy-port
ORIGIN_HOST = "127.0.0.1"      # loopback origin started by this script
SHARED_SECRET = "CS410_NETWORKING_2026"
CACHE_TTL_FRESH = 20.0         # seconds
CACHE_TTL_STALE = 40.0         # seconds
STALE_PROBE_AGE = 25.0         # seconds after priming the stale set (inside the 20-40 s window)
FILTER_RELOAD_WAIT = 11.0      # the proxy reloads filters.txt every 10 s
FILTER_FILE = "filters.txt"
SENTINEL_KEYWORD = "forbidden-test-keyword"
SOCKET_TIMEOUT = 15.0
USER_AGENT = "CS410-Benchmark/1.0"
EXP3_SIZES = (1024, 102400)    # 1 KB and 100 KB response payloads
EXP1_STATES = ["Cache Miss", "Fresh Hit", "Stale Hit", "Direct"]


# ==============================================================================
# GENERAL HELPERS
# ==============================================================================
def now_str():
    return datetime.now().isoformat(timespec="seconds")


def sanitize(label):
    return re.sub(r"[^A-Za-z0-9_.-]+", "_", label).strip("_") or "run"


def nz(value):
    """Map None to NaN so matplotlib leaves a gap instead of failing."""
    return float("nan") if value is None else value


def percentile(sorted_values, pct):
    """Nearest-rank percentile of an already-sorted list."""
    rank = max(1, math.ceil(pct / 100.0 * len(sorted_values)))
    return sorted_values[rank - 1]


def summarize(values):
    """Mean, median, p95, standard deviation, and range of a list of latencies (ms)."""
    if not values:
        return {"n": 0, "mean_ms": None, "median_ms": None, "p95_ms": None,
                "std_dev_ms": None, "min_ms": None, "max_ms": None}
    s = sorted(values)
    return {
        "n": len(s),
        "mean_ms": statistics.fmean(s),
        "median_ms": statistics.median(s),
        "p95_ms": percentile(s, 95),
        "std_dev_ms": statistics.stdev(s) if len(s) > 1 else 0.0,
        "min_ms": s[0],
        "max_ms": s[-1],
    }


def fmt(value, digits=2):
    return "-" if value is None else f"{value:.{digits}f}"


def write_csv(path, rows):
    if not rows:
        return
    with open(path, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        writer.writeheader()
        writer.writerows(rows)
    print(f"  [saved] {path}")


def save_plot(fig, path):
    fig.tight_layout()
    # bbox_inches="tight" keeps long titles and labels from being clipped at the image edge
    fig.savefig(path, dpi=200, bbox_inches="tight")
    plt.close(fig)
    print(f"  [saved] {path}")


def check_proxy_running():
    try:
        with socket.create_connection((PROXY_HOST, PROXY_PORT), timeout=2.0):
            return True
    except OSError:
        return False


# ==============================================================================
# HTTP CLIENT
# ==============================================================================
def build_request(target, host, port):
    """Raw bytes of a client GET request (absolute-form for the proxy, origin-form for direct)."""
    host_header = host if port == 80 else f"{host}:{port}"
    head = (
        f"GET {target} HTTP/1.1\r\n"
        f"Host: {host_header}\r\n"
        f"User-Agent: {USER_AGENT}\r\n"
        "Accept: */*\r\n"
        "Connection: close\r\n\r\n"
    )
    return head.encode("utf-8")


def http_get(url, via_proxy):
    """
    Issues one GET and times it from connect() to EOF.
    Returns latency_ms, status (0 on transport error), byte counts, and an error string.
    """
    parts = urllib.parse.urlsplit(url)
    host, port = parts.hostname, parts.port or 80
    if via_proxy:
        target, dest = url, (PROXY_HOST, PROXY_PORT)
    else:
        target = (parts.path or "/") + (f"?{parts.query}" if parts.query else "")
        dest = (host, port)

    request = build_request(target, host, port)
    status, response, error = 0, b"", ""
    start = time.perf_counter()
    try:
        with socket.create_connection(dest, timeout=SOCKET_TIMEOUT) as sock:
            sock.sendall(request)
            chunks = []
            while True:
                chunk = sock.recv(65536)
                if not chunk:
                    break
                chunks.append(chunk)
        response = b"".join(chunks)
        fields = response.split(b"\r\n", 1)[0].decode("latin-1").split()
        if len(fields) >= 2 and fields[1].isdigit():
            status = int(fields[1])
    except OSError as exc:
        error = f"{type(exc).__name__}: {exc}"
    return {
        "latency_ms": (time.perf_counter() - start) * 1000.0,
        "status": status,
        "bytes_sent": len(request),
        "bytes_received": len(response),
        "error": error,
    }


# ==============================================================================
# LOOPBACK ORIGIN SERVER (started by this script)
# ==============================================================================
class LocalOrigin:
    """
    Loopback origin server with a fixed service delay. It returns `size` bytes
    (from the ?size=N query parameter) and keeps the raw request bytes so
    Experiment 3 can inspect exactly what the proxy sent upstream.
    """

    def __init__(self, delay_ms):
        self.delay = delay_ms / 1000.0
        self.captured = collections.deque(maxlen=5000)
        self.lock = threading.Lock()
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind((ORIGIN_HOST, 0))          # 0 = pick a free port
        self.sock.listen(256)
        self.port = self.sock.getsockname()[1]
        self.base_url = f"http://{ORIGIN_HOST}:{self.port}/"
        threading.Thread(target=self._accept_loop, daemon=True).start()

    def _accept_loop(self):
        while True:
            try:
                conn, _ = self.sock.accept()
            except OSError:
                return
            threading.Thread(target=self._handle, args=(conn,), daemon=True).start()

    def _handle(self, conn):
        with conn:
            conn.settimeout(SOCKET_TIMEOUT)
            try:
                data = b""
                while b"\r\n\r\n" not in data:
                    chunk = conn.recv(4096)
                    if not chunk:
                        break
                    data += chunk
                with self.lock:
                    self.captured.append(data)

                request_line = data.split(b"\r\n", 1)[0].decode("latin-1").split()
                target = request_line[1] if len(request_line) > 1 else "/"
                query = urllib.parse.urlsplit(target).query
                size = int(urllib.parse.parse_qs(query).get("size", ["256"])[0])
                size = max(0, min(size, 10_000_000))

                time.sleep(self.delay)
                body = b"x" * size
                head = (
                    "HTTP/1.1 200 OK\r\n"
                    "Content-Type: application/octet-stream\r\n"
                    f"Content-Length: {len(body)}\r\n"
                    "Connection: close\r\n\r\n"
                ).encode("latin-1")
                conn.sendall(head + body)
            except (OSError, ValueError, IndexError):
                pass

    def find_capture(self, token):
        """Most recent raw request whose request line contains `token`."""
        needle = token.encode("utf-8")
        with self.lock:
            for raw in reversed(self.captured):
                if needle in raw.split(b"\r\n", 1)[0]:
                    return raw
        return None

    def close(self):
        self.sock.close()


# ==============================================================================
# EXPERIMENT 1: CACHE LATENCY
# ==============================================================================
def experiment1(origin_base, trials, run_id):
    print(f"\n[Exp 1] Cache latency via origin {origin_base} ({trials} requests per state)")
    samples = []

    def record(state, trial, result, age, valid):
        samples.append({
            "state": state,
            "trial": trial,
            "latency_ms": round(result["latency_ms"], 4),
            "status": result["status"],
            "age_s": "" if age is None else round(age, 3),
            "valid": valid,
            "error": result["error"],
        })

    def url_for(tag, i):
        return f"{origin_base}?size=1024&exp1={tag}&run={run_id}&i={i}"

    print("  -> Direct origin requests (bypassing proxy)")
    for i in range(trials):
        r = http_get(url_for("direct", i), via_proxy=False)
        record("Direct", i, r, None, r["status"] == 200)
        time.sleep(0.05)

    print("  -> Cache misses (set A primed through proxy)")
    primed_a = []
    for i in range(trials):
        url = url_for("a", i)
        r = http_get(url, via_proxy=True)
        primed_a.append((url, time.time()))
        record("Cache Miss", i, r, None, r["status"] == 200)
        time.sleep(0.05)

    print("  -> Fresh hits (set A, right after priming; must be < 20 s old)")
    for i, (url, t_primed) in enumerate(primed_a):
        age = time.time() - t_primed
        r = http_get(url, via_proxy=True)
        record("Fresh Hit", i, r, age, r["status"] == 200 and age < CACHE_TTL_FRESH)
        time.sleep(0.05)

    print("  -> Priming set B for the stale probe")
    primed_b = []
    for i in range(trials):
        url = url_for("b", i)
        http_get(url, via_proxy=True)
        primed_b.append((url, time.time()))
        time.sleep(0.05)

    wait = (primed_b[-1][1] + STALE_PROBE_AGE) - time.time()
    if wait > 0:
        print(f"  -> Waiting {wait:.1f} s so every set-B entry ages into the stale window")
        time.sleep(wait)

    print("  -> Stale hits (set B; must be 20-40 s old, served with async revalidation)")
    for i, (url, t_primed) in enumerate(primed_b):
        age = time.time() - t_primed
        r = http_get(url, via_proxy=True)
        record("Stale Hit", i, r, age,
               r["status"] == 200 and CACHE_TTL_FRESH <= age < CACHE_TTL_STALE)
        time.sleep(0.05)

    return samples


def summarize_exp1(samples):
    rows = []
    for state in EXP1_STATES:
        group = [s for s in samples if s["state"] == state]
        valid = [s["latency_ms"] for s in group if s["valid"]]
        rows.append({"state": state, "requested": len(group),
                     "invalid": len(group) - len(valid), **summarize(valid)})
    return rows


def print_exp1_table(summary):
    print(f"  {'State':<12}{'n':>5}{'mean ms':>10}{'median ms':>11}{'p95 ms':>10}{'std ms':>10}{'invalid':>9}")
    for r in summary:
        print(f"  {r['state']:<12}{r['n']:>5}{fmt(r['mean_ms']):>10}{fmt(r['median_ms']):>11}"
              f"{fmt(r['p95_ms']):>10}{fmt(r['std_dev_ms']):>10}{r['invalid']:>9}")


def plot_exp1(samples, path, title):
    if plt is None:
        return
    groups = [(state, [s["latency_ms"] for s in samples if s["state"] == state and s["valid"]])
              for state in EXP1_STATES]
    groups = [(state, values) for state, values in groups if values]
    if not groups:
        return
    fig, ax = plt.subplots(figsize=(8, 5))
    ax.boxplot([values for _, values in groups], patch_artist=True,
               boxprops=dict(facecolor="#D9E1F2", color="#1F497D"),
               medianprops=dict(color="#C65911", linewidth=2),
               whiskerprops=dict(color="#1F497D"), capprops=dict(color="#1F497D"))
    ax.set_xticks(range(1, len(groups) + 1))
    ax.set_xticklabels([state for state, _ in groups])
    ax.set_yscale("log")
    ax.set_xlabel("Cache state", fontweight="bold")
    ax.set_ylabel("End-to-end latency (ms, log scale)", fontweight="bold")
    ax.set_title(title, fontweight="bold")
    ax.grid(axis="y", linestyle="--", alpha=0.7)
    save_plot(fig, path)


# ==============================================================================
# EXPERIMENT 2: CONCURRENCY AND THROUGHPUT
# ==============================================================================
def experiment2(origin_base, levels, requests, mode, run_id):
    print(f"\n[Exp 2] Concurrency scaling (mode={mode}, {requests} requests per level)")
    rows = []
    for c in levels:
        base = f"{origin_base}?size=1024&exp2=c{c}&run={run_id}"
        if mode == "hit":
            http_get(base, via_proxy=True)       # warm the cache: measure the cache-hit path
            urls = [base] * requests
        else:
            urls = [f"{base}&r={idx}" for idx in range(requests)]   # every request misses

        start = time.perf_counter()
        with ThreadPoolExecutor(max_workers=c) as pool:
            results = list(pool.map(lambda u: http_get(u, via_proxy=True), urls))
        wall = time.perf_counter() - start

        ok = [r["latency_ms"] for r in results if r["status"] == 200]
        stats = summarize(ok)
        rps = len(ok) / wall if wall > 0 else 0.0
        row = {
            "concurrency": c,
            "requests": requests,
            "succeeded": len(ok),
            "failed": requests - len(ok),
            "wall_s": round(wall, 4),
            "rps": round(rps, 3),
            "mean_ms": stats["mean_ms"],
            "median_ms": stats["median_ms"],
            "p95_ms": stats["p95_ms"],
            "std_dev_ms": stats["std_dev_ms"],
        }
        rows.append(row)
        print(f"  C={c:3d} | RPS {rps:8.2f} | mean {fmt(stats['mean_ms'])} ms | "
              f"p95 {fmt(stats['p95_ms'])} ms | failed {row['failed']}")
    return rows


def find_knees(rows):
    """
    throughput_saturation_c: first C where RPS gains less than 10% over the previous level.
    latency_knee_c: first C where mean latency reaches 2x the C=1 mean (queuing blow-up).
    """
    throughput_knee, latency_knee = None, None
    base_mean = rows[0]["mean_ms"] if rows else None
    for prev, cur in zip(rows, rows[1:]):
        if throughput_knee is None and prev["rps"] > 0:
            if (cur["rps"] - prev["rps"]) / prev["rps"] < 0.10:
                throughput_knee = cur["concurrency"]
        if latency_knee is None and base_mean and cur["mean_ms"] is not None:
            if cur["mean_ms"] >= 2 * base_mean:
                latency_knee = cur["concurrency"]
    return {"throughput_saturation_c": throughput_knee, "latency_knee_c": latency_knee}


def plot_exp2(rows, path, title):
    if plt is None or not rows:
        return
    x = list(range(len(rows)))
    labels = [str(r["concurrency"]) for r in rows]
    fig, ax1 = plt.subplots(figsize=(8, 5))
    ax1.plot(x, [r["rps"] for r in rows], marker="o", color="#1F497D", linewidth=2)
    ax1.set_xticks(x)
    ax1.set_xticklabels(labels)
    ax1.set_xlabel("Concurrent clients (C)", fontweight="bold")
    ax1.set_ylabel("Throughput (requests/s)", color="#1F497D", fontweight="bold")
    ax1.tick_params(axis="y", labelcolor="#1F497D")
    ax1.grid(axis="y", linestyle="--", alpha=0.7)

    ax2 = ax1.twinx()
    ax2.plot(x, [nz(r["mean_ms"]) for r in rows], marker="s", linestyle="--",
             color="#C65911", linewidth=2)
    ax2.set_ylabel("Mean latency (ms)", color="#C65911", fontweight="bold")
    ax2.tick_params(axis="y", labelcolor="#C65911")

    ax1.set_title(title, fontweight="bold")
    save_plot(fig, path)


# ==============================================================================
# EXPERIMENT 3: HEADER OVERHEAD AND SHA-256 COST
# ==============================================================================
def auth_digest(uri, timestamp):
    """Same formula as proxy_server.compute_auth_header: SHA256(uri + timestamp + secret)."""
    return hashlib.sha256(f"{uri}{timestamp}{SHARED_SECRET}".encode("utf-8")).hexdigest()


def inspect_origin_request(raw, url):
    """Checks the request exactly as the origin received it."""
    head = raw.split(b"\r\n\r\n", 1)[0].decode("latin-1")
    headers = {}
    for line in head.split("\r\n")[1:]:
        if ":" in line:
            key, value = line.split(":", 1)
            headers.setdefault(key.strip().lower(), value.strip())

    ua_stripped = "user-agent" not in headers
    auth = headers.get("x-proxy-auth", "")
    auth_ok = False
    if ":" in auth:
        ts, digest = auth.split(":", 1)
        auth_ok = (ts.isdigit() and digest == auth_digest(url, ts)
                   and abs(time.time() - int(ts)) < 120)
    return ua_stripped, auth_ok, auth


def experiment3(origin, run_id):
    print("\n[Exp 3] Header overhead and SHA-256 cost")

    # CPU cost of computing the X-Proxy-Auth digest (fixed timestamp isolates the hash)
    sample_url = f"{origin.base_url}?size=1024&hash=probe"
    reps = 20000
    start = time.perf_counter()
    for _ in range(reps):
        auth_digest(sample_url, "1700000000")
    hash_us = (time.perf_counter() - start) / reps * 1e6
    print(f"  SHA-256 X-Proxy-Auth computation: {hash_us:.3f} us per request")

    rows = []
    for size in EXP3_SIZES:
        token = f"exp3={size}&run={run_id}"
        url = f"{origin.base_url}?size={size}&{token}"
        r = http_get(url, via_proxy=True)
        raw = origin.find_capture(token)
        if raw is None or r["status"] != 200:
            print(f"  [WARN] {size} B payload: no successful proxied exchange (status {r['status']})")
            continue

        ua_stripped, auth_ok, auth_value = inspect_origin_request(raw, url)
        client_len = r["bytes_sent"]         # request as the client sent it to the proxy
        proxy_len = len(raw)                 # request as the origin received it
        response_len = r["bytes_received"]   # response bytes returned to the client
        delta = proxy_len - client_len
        overhead_pct = 100.0 * delta / (client_len + response_len)

        rows.append({
            "payload_bytes": size,
            "client_request_bytes": client_len,
            "proxy_request_bytes": proxy_len,
            "request_delta_bytes": delta,
            "response_bytes": response_len,
            "exchange_overhead_pct": round(overhead_pct, 4),
            "sha256_us_per_request": round(hash_us, 3),
            "user_agent_stripped": ua_stripped,
            "x_proxy_auth_valid": auth_ok,
            "x_proxy_auth_header": auth_value,
        })

    # HTTP 403 interception check (uses the local origin, so it never touches the internet)
    block_url = f"{origin.base_url}?q={SENTINEL_KEYWORD}&run={run_id}"
    blocked_status = http_get(block_url, via_proxy=True)["status"]
    blocked = blocked_status == 403
    return rows, hash_us, blocked, blocked_status


def print_exp3_table(rows):
    header = (f"  {'Payload':>9}{'Client req':>12}{'Proxy req':>11}{'Delta B':>9}"
              f"{'Response':>10}{'Overhead%':>11}{'Auth ok':>9}{'UA gone':>9}")
    print(header)
    for r in rows:
        print(f"  {r['payload_bytes']:>9}{r['client_request_bytes']:>12}{r['proxy_request_bytes']:>11}"
              f"{r['request_delta_bytes']:>9}{r['response_bytes']:>10}"
              f"{r['exchange_overhead_pct']:>11.3f}{str(r['x_proxy_auth_valid']):>9}"
              f"{str(r['user_agent_stripped']):>9}")


# ==============================================================================
# EXPERIMENT 4: KEYWORD FILTER SCALING
# ==============================================================================
def make_filter_file(path, count):
    """Writes count-1 synthetic keywords followed by the sentinel on the last line."""
    with open(path, "w", encoding="utf-8") as f:
        for i in range(1, count):
            f.write(f"blocked-domain-{i:06d}.example.net\n")
        f.write(f"{SENTINEL_KEYWORD}\n")


def filter_microbench(count):
    """
    In-process cost of one keyword check, using the same expression as proxy_server.is_url_blocked:
    any(kw in url for kw in keywords). The URL matches nothing, so every keyword is scanned.
    Returns milliseconds per check for a list and for a set.
    """
    keywords = [f"blocked-domain-{i:06d}.example.net" for i in range(1, count)] + [SENTINEL_KEYWORD]
    as_set = set(keywords)
    url = "http://example.com/some/non-matching/path?q=benchmark"
    reps = max(10, min(2000, 2_000_000 // count))
    timings = {}
    for name, container in (("list", keywords), ("set", as_set)):
        start = time.perf_counter()
        for _ in range(reps):
            any(kw in url for kw in container)
        timings[name] = (time.perf_counter() - start) / reps * 1000.0
    return timings


def experiment4(origin_base, sizes, requests, filter_file, run_id):
    print(f"\n[Exp 4] Keyword filter scaling (sizes={sizes}, {requests} requests per size)")
    original = None
    if os.path.exists(filter_file):
        with open(filter_file, "rb") as f:
            original = f.read()

    rows = []
    try:
        for count in sizes:
            print(f"  -> {count:,} rules: writing {filter_file}, waiting {FILTER_RELOAD_WAIT:.0f} s for proxy reload")
            make_filter_file(filter_file, count)
            time.sleep(FILTER_RELOAD_WAIT)

            latencies, unexpected = [], 0
            for idx in range(requests):
                # Non-matching URL, unique each time, so every request reaches the proxy's filter check
                url = f"{origin_base}?size=256&exp4={count}&run={run_id}&r={idx}"
                r = http_get(url, via_proxy=True)
                if r["status"] == 200:
                    latencies.append(r["latency_ms"])
                else:
                    unexpected += 1

            stats = summarize(latencies)
            micro = filter_microbench(count)
            rows.append({
                "rule_count": count,
                "e2e_n": stats["n"],
                "e2e_mean_ms": stats["mean_ms"],
                "e2e_median_ms": stats["median_ms"],
                "e2e_p95_ms": stats["p95_ms"],
                "e2e_std_dev_ms": stats["std_dev_ms"],
                "unexpected_status": unexpected,
                "filter_list_ms_per_check": micro["list"],
                "filter_set_ms_per_check": micro["set"],
            })
            print(f"     end-to-end mean {fmt(stats['mean_ms'])} ms, p95 {fmt(stats['p95_ms'])} ms | "
                  f"in-process list {micro['list']:.4f} ms, set {micro['set']:.4f} ms")
            if unexpected:
                print(f"     [WARN] {unexpected} requests did not return 200 (check filters.txt contents)")
    finally:
        if original is None:
            if os.path.exists(filter_file):
                os.remove(filter_file)
        else:
            with open(filter_file, "wb") as f:
                f.write(original)
        print(f"  [restored] {filter_file} to its original state")
    return rows


def plot_exp4(rows, path, label):
    if plt is None or not rows:
        return
    x = [r["rule_count"] for r in rows]
    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(12, 5))

    ax1.plot(x, [nz(r["e2e_mean_ms"]) for r in rows], marker="o", color="#1F497D", linewidth=2, label="mean")
    ax1.plot(x, [nz(r["e2e_p95_ms"]) for r in rows], marker="s", linestyle="--", color="#C65911", linewidth=2, label="p95")
    ax1.set_xscale("log")
    ax1.set_xlabel("Rules in filters.txt (log scale)", fontweight="bold")
    ax1.set_ylabel("End-to-end latency per request (ms)", fontweight="bold")
    ax1.set_title(f"Through the proxy ({label})", fontweight="bold")
    ax1.grid(linestyle="--", alpha=0.7)
    ax1.legend()

    ax2.plot(x, [r["filter_list_ms_per_check"] for r in rows], marker="o", color="#1F497D", linewidth=2, label="linear list")
    ax2.plot(x, [r["filter_set_ms_per_check"] for r in rows], marker="s", linestyle="--", color="#C65911", linewidth=2, label="set")
    ax2.set_xscale("log")
    ax2.set_yscale("log")
    ax2.set_xlabel("Rules in filters.txt (log scale)", fontweight="bold")
    ax2.set_ylabel("Filter check time per request (ms, log scale)", fontweight="bold")
    ax2.set_title("In-process keyword check", fontweight="bold")
    ax2.grid(linestyle="--", alpha=0.7)
    ax2.legend()
    save_plot(fig, path)


# ==============================================================================
# MAIN
# ==============================================================================
def main():
    global PROXY_PORT

    parser = argparse.ArgumentParser(description="CS 410 HTTP proxy benchmark suite (Experiments 1-4)")
    parser.add_argument("--experiments", default="1,2,3,4",
                        help="Comma-separated experiments to run (default: 1,2,3,4)")
    parser.add_argument("--label", default="proxy",
                        help="Run label for output filenames, e.g. multi-set, single-threaded, linear-filter")
    parser.add_argument("--proxy-port", type=int, default=8888, help="Port the proxy listens on (default: 8888)")
    parser.add_argument("--origin-delay-ms", type=float, default=30.0,
                        help="Simulated service time of the loopback origin (default: 30 ms)")
    parser.add_argument("--wan-url", default=None,
                        help="Optional real origin URL, e.g. http://httpbin.org/get; adds a WAN run of Exp 1")
    parser.add_argument("--exp1-trials", type=int, default=50, help="Requests per cache state (default: 50)")
    parser.add_argument("--exp2-levels", default="1,10,25,50,100", help="Concurrency levels (default: 1,10,25,50,100)")
    parser.add_argument("--exp2-requests", type=int, default=300, help="Requests per concurrency level (default: 300)")
    parser.add_argument("--exp2-mode", choices=["hit", "miss"], default="hit",
                        help="hit: all requests served from cache; miss: every request reaches the origin")
    parser.add_argument("--exp4-sizes", default="10,1000,100000", help="Rule counts (default: 10,1000,100000)")
    parser.add_argument("--exp4-requests", type=int, default=100, help="Requests per rule count (default: 100)")
    parser.add_argument("--filter-file", default=FILTER_FILE,
                        help="filters.txt path; must be the same file the proxy reads (default: filters.txt)")
    parser.add_argument("--output-dir", default="benchmark_results", help="Output folder (default: benchmark_results)")
    args = parser.parse_args()

    PROXY_PORT = args.proxy_port
    try:
        experiments = sorted({int(x) for x in args.experiments.split(",") if x.strip()})
        levels = [int(x) for x in args.exp2_levels.split(",") if x.strip()]
        sizes = [int(x) for x in args.exp4_sizes.split(",") if x.strip()]
    except ValueError:
        parser.error("list options take comma-separated integers")
    if not experiments or any(e not in (1, 2, 3, 4) for e in experiments):
        parser.error("--experiments must be a list drawn from 1,2,3,4")

    if not check_proxy_running():
        print(f"[ERROR] No proxy is listening on {PROXY_HOST}:{PROXY_PORT}.\n"
              f"        Start it in another terminal first:  python3 proxy_server.py", file=sys.stderr)
        return 1

    label = sanitize(args.label)
    out_dir = args.output_dir
    os.makedirs(out_dir, exist_ok=True)
    run_id = uuid.uuid4().hex[:8]

    origin = LocalOrigin(args.origin_delay_ms)
    report = {
        "metadata": {
            "label": label,
            "run_id": run_id,
            "started": now_str(),
            "python": platform.python_version(),
            "platform": platform.platform(),
            "proxy": f"{PROXY_HOST}:{PROXY_PORT}",
            "local_origin": origin.base_url,
            "origin_delay_ms": args.origin_delay_ms,
            "experiments": experiments,
        }
    }

    print(f"CS 410 Benchmark | label={label} | proxy={PROXY_HOST}:{PROXY_PORT} | origin={origin.base_url}")
    if plt is None:
        print("[NOTE] matplotlib not installed: data files are written, plots are skipped (pip install matplotlib)")

    try:
        if 1 in experiments:
            samples = experiment1(origin.base_url, args.exp1_trials, run_id)
            summary = summarize_exp1(samples)
            print_exp1_table(summary)
            write_csv(os.path.join(out_dir, f"exp1_samples_{label}.csv"), samples)
            write_csv(os.path.join(out_dir, f"exp1_summary_{label}.csv"), summary)
            plot_exp1(samples, os.path.join(out_dir, f"exp1_cache_latency_boxplot_{label}.png"),
                      f"Exp 1: Response time across cache states ({label})")
            report["experiment_1"] = {"local_origin": summary}

            if args.wan_url:
                print(f"\n[Exp 1 WAN] Repeating against {args.wan_url}")
                wan_samples = experiment1(args.wan_url, args.exp1_trials, run_id)
                wan_summary = summarize_exp1(wan_samples)
                print_exp1_table(wan_summary)
                write_csv(os.path.join(out_dir, f"exp1_samples_wan_{label}.csv"), wan_samples)
                write_csv(os.path.join(out_dir, f"exp1_summary_wan_{label}.csv"), wan_summary)
                plot_exp1(wan_samples, os.path.join(out_dir, f"exp1_wan_boxplot_{label}.png"),
                          f"Exp 1 (WAN origin): Response time across cache states ({label})")
                report["experiment_1"]["wan_origin"] = wan_summary

        if 2 in experiments:
            rows = experiment2(origin.base_url, levels, args.exp2_requests, args.exp2_mode, run_id)
            knees = find_knees(rows)
            print(f"  Throughput saturation at C={knees['throughput_saturation_c']} | "
                  f"latency knee (2x C=1) at C={knees['latency_knee_c']}")
            write_csv(os.path.join(out_dir, f"exp2_concurrency_{label}.csv"), rows)
            plot_exp2(rows, os.path.join(out_dir, f"exp2_throughput_concurrency_{label}.png"),
                      f"Exp 2: Proxy throughput & latency vs. concurrency ({label}, {args.exp2_mode} mode)")
            report["experiment_2"] = {"mode": args.exp2_mode, "rows": rows, **knees}

        if 3 in experiments:
            rows, hash_us, blocked, blocked_status = experiment3(origin, run_id)
            if rows:
                print_exp3_table(rows)
            print(f"  HTTP 403 interception: {'YES' if blocked else 'NO'} (status {blocked_status}). "
                  f"{'' if blocked else 'Add ' + repr(SENTINEL_KEYWORD) + ' to filters.txt and wait 10 s to verify.'}")
            write_csv(os.path.join(out_dir, f"exp3_header_overhead_{label}.csv"), rows)
            report["experiment_3"] = {"rows": rows, "sha256_us_per_request": hash_us,
                                      "blocked_403": blocked, "blocked_status": blocked_status}

        if 4 in experiments:
            rows = experiment4(origin.base_url, sizes, args.exp4_requests, args.filter_file, run_id)
            print("  NOTE: proxy_server.py tests `kw in url` for every keyword in BOTH modes, so the set mode "
                  "still scans all keywords. Compare the end-to-end numbers across proxy modes and the "
                  "in-process list/set columns to see how much the container type matters.")
            write_csv(os.path.join(out_dir, f"exp4_filter_scaling_{label}.csv"), rows)
            plot_exp4(rows, os.path.join(out_dir, f"exp4_filter_latency_{label}.png"), label)
            report["experiment_4"] = {"rows": rows}

    except KeyboardInterrupt:
        print("\n[INTERRUPTED] Partial results were written where available.", file=sys.stderr)
        return 130
    finally:
        origin.close()

    json_path = os.path.join(out_dir, f"benchmark_results_{label}.json")
    with open(json_path, "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2)
    print(f"\n[DONE] Summary written to {json_path}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
