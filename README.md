# CS 410: HTTP Proxy Empirical Benchmarking

This repository contains a base HTTP proxy server and a benchmark suite that measures its performance across four experiments:

| Experiment | What it measures |
|---|---|
| 1. Cache latency | Cache miss vs. fresh hit (under 20 s) vs. stale hit (20–40 s) vs. direct origin |
| 2. Concurrency | Throughput (requests/s) and latency for 1, 10, 25, 50, and 100 clients |
| 3. Header overhead | Bytes added by `X-Proxy-Auth`, bytes removed by User-Agent stripping, SHA-256 cost, and the HTTP 403 keyword block |
| 4. Filter scaling | Request latency with 10, 1,000, and 100,000 keyword rules |

| File | Purpose |
|---|---|
| `proxy_server.py` | The base proxy (port 8888 by default) |
| `benchmark_proxy.py` | The benchmark suite |

## Requirements

- **Python 3.8 or newer.** Check with `python3 --version`.
- **matplotlib**, for the PNG plots. It's optional: without it the benchmark still runs and writes all CSV and JSON files.
- **No internet connection is needed.** The benchmark starts its own local origin server. (The `--wan-url` option is the only part that uses the internet.)

Install matplotlib if you want plots:

```bash
pip3 install matplotlib
```

## Quick start

Open two terminals and run both commands from this folder.

**Step 1: Create `filters.txt`.** The 403 check in Experiment 3 needs this keyword in the filter file:

```bash
printf "forbidden-test-keyword\n" > filters.txt
```

**Step 2 (Terminal 1): Start the proxy and leave it running:**

```bash
python3 proxy_server.py
```

Wait about 10 seconds so the proxy loads `filters.txt`. You should see `[PROXY ACTIVE] Listening on 127.0.0.1:8888`.

**Step 3 (Terminal 2): Run the full benchmark:**

```bash
python3 benchmark_proxy.py --label multi-set
```

A full run takes about 2–3 minutes. Don't stop the proxy until the script prints `[DONE]`.

**Step 4: Check the results** in the `benchmark_results/` folder. Experiment 3 should report `HTTP 403 interception: YES`. If it says NO, the keyword is missing from `filters.txt`.

## Running the other proxy modes

To compare modes, stop the proxy with Ctrl+C in Terminal 1, restart it with a mode flag, and run the matching experiment with its own label:

```bash
python3 proxy_server.py --single-threaded
python3 benchmark_proxy.py --experiments 2 --label single-threaded
```

```bash
python3 proxy_server.py --linear-filter
python3 benchmark_proxy.py --experiments 4 --label linear-filter
```

Restart the proxy before each run so every experiment starts with an empty cache.

## Command reference

### `proxy_server.py`

| Option | Default | Description |
|---|---|---|
| `--host` | `127.0.0.1` | Address to bind |
| `--port` | `8888` | Port to listen on |
| `--single-threaded` | off | Handle one client at a time |
| `--linear-filter` | off | Use an O(N) list for keyword checks instead of a set |

### `benchmark_proxy.py`

| Option | Default | Description |
|---|---|---|
| `--experiments` | `1,2,3,4` | Which experiments to run, e.g. `2` or `1,3` |
| `--label` | `proxy` | Label added to output filenames |
| `--proxy-port` | `8888` | Port the proxy listens on (must match `--port`) |
| `--origin-delay-ms` | `30` | Simulated service time of the local origin |
| `--wan-url` | none | Also run Experiment 1 against a real URL, e.g. `http://httpbin.org/get` |
| `--exp1-trials` | `50` | Requests per cache state |
| `--exp2-levels` | `1,10,25,50,100` | Concurrency levels |
| `--exp2-requests` | `300` | Requests per concurrency level |
| `--exp2-mode` | `hit` | `hit` = served from cache; `miss` = every request reaches the origin |
| `--exp4-sizes` | `10,1000,100000` | Rule counts |
| `--exp4-requests` | `100` | Requests per rule count |
| `--filter-file` | `filters.txt` | Filter file path (must be the one the proxy reads) |
| `--output-dir` | `benchmark_results` | Where results are written |

Run `python3 benchmark_proxy.py --help` for the full list.

## Output files

Files are named with your `--label`. For example, `--label multi-set` produces:

- `exp1_samples_multi-set.csv`: every Experiment 1 request
- `exp1_summary_multi-set.csv` and `exp1_cache_latency_boxplot_multi-set.png`
- `exp2_concurrency_multi-set.csv` and `exp2_throughput_concurrency_multi-set.png`
- `exp3_header_overhead_multi-set.csv`
- `exp4_filter_scaling_multi-set.csv` and `exp4_filter_latency_multi-set.png`
- `benchmark_results_multi-set.json`: all results and run metadata

## Troubleshooting

- **`No proxy is listening on 127.0.0.1:8888`**: start `proxy_server.py` in another terminal first. If you started it on a different port, pass the same number to `--proxy-port`.
- **`Address already in use`** when starting the proxy: another program is using port 8888. Find it with `lsof -i :8888`, stop it, or use `python3 proxy_server.py --port 8889` and `--proxy-port 8889`.
- **Experiment 3 shows `403 ... NO`**: add `forbidden-test-keyword` to `filters.txt` and wait 10 seconds for the proxy to reload it.
- **Plots are missing**: install matplotlib (`pip3 install matplotlib`). The CSV and JSON files are still written.
- **Experiment 4 warns about non-200 responses**: `filters.txt` must be the same file in the same folder that the proxy reads. Run both from this folder.

## Notes on the results

`proxy_server.py` checks every keyword with `kw in url` in both modes. The "set" mode therefore still scans every keyword and is not O(1) for substring matching. The benchmark prints a note about this, and its in-process list and set timings show how much the container type matters.

Experiment 1 includes a 25-second wait so the stale-cache window is reached. A full run of Experiment 1 therefore takes about 45 seconds.
