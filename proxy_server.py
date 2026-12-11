#!/usr/bin/env python3
"""
CS 410: Computer Networks — Base HTTP Proxy Server
Supports:
  - Multi-threaded (default) and single-threaded (--single-threaded) execution
  - Stale-While-Revalidate in-memory caching (Fresh < 20s, Stale 20-40s, Expired >= 40s)
  - Custom X-Proxy-Auth SHA-256 header injection & User-Agent stripping
  - Dynamic keyword filtering via filters.txt (O(1) set lookup by default, or O(N) list via --linear-filter)

Usage:
  python3 proxy_server.py
  python3 proxy_server.py --single-threaded
  python3 proxy_server.py --port 8888 --linear-filter
"""

import argparse
import hashlib
import socket
import threading
import time
from urllib.parse import urlparse

# ==============================================================================
# CONFIGURATION CONSTANTS
# ==============================================================================
DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 8888
SHARED_SECRET = "CS410_NETWORKING_2026"
CACHE_TTL_FRESH = 20  # seconds
CACHE_TTL_STALE = 40  # seconds
FILTER_FILE = "filters.txt"
FILTER_RELOAD_INTERVAL = 10  # seconds
ORIGIN_TIMEOUT = 10.0  # seconds

# Global thread-safe cache: { url: {"data": bytes, "timestamp": float} }
cache = {}
cache_lock = threading.Lock()

# Global keyword filter container (set for O(1) or list for O(N))
blocked_keywords = set()
filter_lock = threading.Lock()


def load_filters(use_linear=False):
    """Periodically reloads blocked keywords from filters.txt."""
    global blocked_keywords
    while True:
        try:
            with open(FILTER_FILE, "r", encoding="utf-8") as f:
                if use_linear:
                    loaded = [line.strip().lower() for line in f if line.strip()]
                else:
                    loaded = {line.strip().lower() for line in f if line.strip()}
        except FileNotFoundError:
            loaded = [] if use_linear else set()

        with filter_lock:
            blocked_keywords = loaded

        time.sleep(FILTER_RELOAD_INTERVAL)


def is_url_blocked(url):
    """Checks if any blocked keyword appears in the target URL."""
    url_lower = url.lower()
    with filter_lock:
        keywords = blocked_keywords
    return any(kw in url_lower for kw in keywords)


def compute_auth_header(uri):
    """
    Computes SHA256(uri + timestamp_str + SHARED_SECRET) and returns
    the formatted X-Proxy-Auth header line.
    """
    timestamp_str = str(int(time.time()))
    payload = f"{uri}{timestamp_str}{SHARED_SECRET}".encode("utf-8")
    digest = hashlib.sha256(payload).hexdigest()
    return f"X-Proxy-Auth: {timestamp_str}:{digest}"


def parse_http_request(raw_request):
    """
    Parses a raw HTTP request into (method, full_url, host, port, path_and_query, headers_list).
    Returns None if the request is malformed or empty.
    """
    header_end = raw_request.find(b"\r\n\r\n")
    if header_end == -1:
        header_bytes = raw_request
        body = b""
    else:
        header_bytes = raw_request[:header_end]
        body = raw_request[header_end + 4:]

    lines = header_bytes.decode("utf-8", errors="ignore").split("\r\n")
    if not lines or not lines[0].strip():
        return None

    request_parts = lines[0].split()
    if len(request_parts) < 3:
        return None

    method, raw_target, version = request_parts[0], request_parts[1], request_parts[2]

    headers = []
    host_header = ""
    for line in lines[1:]:
        if ":" in line:
            key, val = line.split(":", 1)
            headers.append((key.strip(), val.strip()))
            if key.strip().lower() == "host":
                host_header = val.strip()

    parsed = urlparse(raw_target)
    if parsed.scheme and parsed.hostname:
        host = parsed.hostname
        port = parsed.port or 80
        path_and_query = parsed.path or "/"
        if parsed.query:
            path_and_query += f"?{parsed.query}"
        full_url = raw_target
    else:
        # Fallback for origin-form requests using Host header
        if ":" in host_header:
            host, port_str = host_header.rsplit(":", 1)
            port = int(port_str)
        else:
            host = host_header
            port = 80
        path_and_query = raw_target if raw_target.startswith("/") else f"/{raw_target}"
        full_url = f"http://{host_header}{path_and_query}"

    if not host:
        return None

    return method, full_url, host, port, path_and_query, version, headers, body


def build_origin_request(method, path_and_query, version, headers, body, full_url):
    """
    Reconstructs the HTTP request for the origin server:
      - Uses relative path + query in the request line
      - Strips the client's original User-Agent header
      - Injects X-Proxy-Auth: <timestamp>:<sha256>
      - Forces Connection: close so the origin closes the socket after responding
    """
    filtered_headers = []
    for key, val in headers:
        lower_key = key.lower()
        if lower_key in ("user-agent", "proxy-connection", "connection"):
            continue
        filtered_headers.append(f"{key}: {val}")

    filtered_headers.append(compute_auth_header(full_url))
    filtered_headers.append("Connection: close")

    request_head = f"{method} {path_and_query} {version}\r\n" + "\r\n".join(filtered_headers) + "\r\n\r\n"
    return request_head.encode("utf-8") + body


def fetch_from_origin(host, port, modified_request_bytes):
    """Connects to the origin server via TCP, sends the request, and reads the full response."""
    origin_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    origin_sock.settimeout(ORIGIN_TIMEOUT)
    try:
        origin_sock.connect((host, port))
        origin_sock.sendall(modified_request_bytes)

        response_chunks = bytearray()
        while True:
            chunk = origin_sock.recv(4096)
            if not chunk:
                break
            response_chunks.extend(chunk)
        return bytes(response_chunks)
    finally:
        origin_sock.close()


def async_revalidate(host, port, modified_request_bytes, url):
    """Background worker for Stale-While-Revalidate cache refresh."""
    try:
        new_response = fetch_from_origin(host, port, modified_request_bytes)
        if new_response:
            with cache_lock:
                cache[url] = {"data": new_response, "timestamp": time.time()}
            print(f"[REVALIDATED] Updated cache for {url}")
    except Exception as exc:
        print(f"[REVALIDATION ERROR] {url}: {exc}")


def build_error_response(status_line, message):
    """Constructs a local HTTP error response with an HTML body and timestamp."""
    timestamp_str = time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime())
    body = (
        f"<html><body>"
        f"<h1>{status_line}</h1>"
        f"<p>{message}</p>"
        f"<p><small>Timestamp: {timestamp_str}</small></p>"
        f"</body></html>"
    )
    body_bytes = body.encode("utf-8")
    headers = (
        f"HTTP/1.1 {status_line}\r\n"
        f"Content-Type: text/html; charset=utf-8\r\n"
        f"Content-Length: {len(body_bytes)}\r\n"
        f"Connection: close\r\n\r\n"
    ).encode("utf-8")
    return headers + body_bytes


def handle_client(client_socket):
    """Handles a single incoming client HTTP proxy connection."""
    try:
        raw_request = client_socket.recv(8192)
        if not raw_request:
            return

        parsed = parse_http_request(raw_request)
        if not parsed:
            err_resp = build_error_response("400 Bad Request", "Malformed HTTP request.")
            client_socket.sendall(err_resp)
            return

        method, full_url, host, port, path_and_query, version, headers, body = parsed

        if method.upper() == "CONNECT":
            err_resp = build_error_response(
                "501 Not Implemented",
                "HTTPS CONNECT tunneling is not supported by this HTTP proxy."
            )
            client_socket.sendall(err_resp)
            return

        # 1. Dynamic Keyword Filtering Check
        if is_url_blocked(full_url):
            print(f"[403 FORBIDDEN] Blocked URL: {full_url}")
            resp_403 = build_error_response(
                "403 Forbidden",
                "Intercepted by CS 410 Proxy: Requested URL matched a blocked keyword."
            )
            client_socket.sendall(resp_403)
            return

        # 2. Construct modified request with X-Proxy-Auth and stripped User-Agent
        origin_request_bytes = build_origin_request(
            method, path_and_query, version, headers, body, full_url
        )

        # 3. Stale-While-Revalidate Cache Inspection (for GET requests)
        now = time.time()
        cached_entry = None
        if method.upper() == "GET":
            with cache_lock:
                cached_entry = cache.get(full_url)

        if cached_entry is not None:
            age = now - cached_entry["timestamp"]
            if age < CACHE_TTL_FRESH:
                print(f"[CACHE HIT - FRESH] ({age:.1f}s) Serving {full_url}")
                client_socket.sendall(cached_entry["data"])
                return
            elif age < CACHE_TTL_STALE:
                print(f"[CACHE HIT - STALE] ({age:.1f}s) Serving {full_url} & revalidating")
                client_socket.sendall(cached_entry["data"])
                threading.Thread(
                    target=async_revalidate,
                    args=(host, port, origin_request_bytes, full_url),
                    daemon=True,
                ).start()
                return

        # 4. Cache Miss or Expired -> Synchronous Origin Fetch
        print(f"[CACHE MISS] Fetching from {host}:{port} -> {full_url}")
        origin_response = fetch_from_origin(host, port, origin_request_bytes)
        if method.upper() == "GET" and origin_response:
            with cache_lock:
                cache[full_url] = {"data": origin_response, "timestamp": time.time()}

        client_socket.sendall(origin_response)

    except socket.timeout:
        print("[ERROR] Origin connection timed out.")
        try:
            client_socket.sendall(build_error_response("504 Gateway Timeout", "Origin server timed out."))
        except Exception:
            pass
    except Exception as exc:
        print(f"[ERROR] {exc}")
        try:
            client_socket.sendall(build_error_response("502 Bad Gateway", f"Proxy error: {exc}"))
        except Exception:
            pass
    finally:
        try:
            client_socket.close()
        except Exception:
            pass


def main():
    parser = argparse.ArgumentParser(description="CS 410 Base HTTP Proxy Server")
    parser.add_argument("--host", default=DEFAULT_HOST, help=f"Bind host (default: {DEFAULT_HOST})")
    parser.add_argument("--port", type=int, default=DEFAULT_PORT, help=f"Bind port (default: {DEFAULT_PORT})")
    parser.add_argument(
        "--single-threaded",
        action="store_true",
        help="Run in single-threaded sequential mode (for Experiment 2 comparison)",
    )
    parser.add_argument(
        "--linear-filter",
        action="store_true",
        help="Use O(N) list lookup for filters.txt instead of O(1) set lookup (for Experiment 4)",
    )
    args = parser.parse_args()

    threading.Thread(target=load_filters, args=(args.linear_filter,), daemon=True).start()

    server_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server_socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server_socket.bind((args.host, args.port))
    server_socket.listen(256)

    mode_str = "SINGLE-THREADED" if args.single_threaded else "MULTI-THREADED"
    filter_str = "O(N) LIST" if args.linear_filter else "O(1) SET"
    print(f"[PROXY ACTIVE] Listening on {args.host}:{args.port} | Mode: {mode_str} | Filter: {filter_str}")

    try:
        while True:
            client_sock, _ = server_socket.accept()
            if args.single_threaded:
                handle_client(client_sock)
            else:
                threading.Thread(target=handle_client, args=(client_sock,), daemon=True).start()
    except KeyboardInterrupt:
        print("\n[PROXY SHUTDOWN] Stopping server...")
    finally:
        server_socket.close()


if __name__ == "__main__":
    main()
