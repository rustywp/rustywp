#!/usr/bin/env python3
"""Tiny load test: concurrent GETs, reports req/s + p50/p95/p99 per path.
Usage: load_test.py [base_url] [requests] [concurrency]"""
import sys, time, statistics, urllib.request
from concurrent.futures import ThreadPoolExecutor
base = sys.argv[1] if len(sys.argv) > 1 else "http://127.0.0.1:18099"
n = int(sys.argv[2]) if len(sys.argv) > 2 else 600
conc = int(sys.argv[3]) if len(sys.argv) > 3 else 24
paths = ["/", "/hello-rusty", "/wp-json/wp/v2/posts"]
def hit(path):
    t0 = time.perf_counter()
    try:
        with urllib.request.urlopen(base + path, timeout=10) as r:
            r.read(); code = r.status
    except Exception as e:
        code = getattr(e, "code", 0)
    return (time.perf_counter() - t0) * 1000, code
for path in paths:
    hit(path)  # warm
    t0 = time.perf_counter()
    with ThreadPoolExecutor(max_workers=conc) as ex:
        res = list(ex.map(hit, [path] * n))
    wall = time.perf_counter() - t0
    lat = sorted(x[0] for x in res); ok = sum(1 for x in res if x[1] == 200)
    pct = lambda p: lat[min(len(lat) - 1, int(len(lat) * p))]
    print(f"{path:28s} {n/wall:8.0f} req/s  p50 {pct(.5):6.1f}ms  p95 {pct(.95):6.1f}ms  p99 {pct(.99):6.1f}ms  ok {ok}/{n}")
