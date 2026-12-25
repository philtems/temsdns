#!/usr/bin/env python3
"""Générateur de charge DNS UDP simple, sans dépendance externe.

Exemples :
  python3 scripts/bench/loadtest.py --server 127.0.0.1 --port 53 \
      --domain example.test --duration 10 --concurrency 16
  python3 scripts/bench/loadtest.py --domain test.example --random-subdomains
"""

import argparse
import random
import socket
import statistics
import struct
import sys
import threading
import time
from collections import Counter


def encode_name(name: str) -> bytes:
    labels = [label for label in name.rstrip(".").split(".") if label]
    out = bytearray()
    for label in labels:
        encoded = label.encode("ascii")
        if len(encoded) > 63:
            raise ValueError("label too long")
        out.append(len(encoded))
        out.extend(encoded)
    out.append(0)
    return bytes(out)


def build_query(qid: int, name: str) -> bytes:
    header = struct.pack("!HHHHHH", qid, 0x0100, 1, 0, 0, 0)
    return header + encode_name(name) + struct.pack("!HH", 1, 1)


def worker(
    server: str,
    port: int,
    domain: str,
    duration: float,
    timeout: float,
    random_subdomains: bool,
    start_at: float,
    stop_at: float,
):
    family = socket.AF_INET6 if ":" in server else socket.AF_INET
    bind_addr = ("::", 0) if family == socket.AF_INET6 else ("0.0.0.0", 0)
    sock = socket.socket(family, socket.SOCK_DGRAM)
    sock.bind(bind_addr)
    sock.settimeout(timeout)
    destination = (server, port)

    latencies = []
    rcodes = Counter()
    total = 0
    timeouts = 0
    errors = 0
    malformed = 0

    while time.monotonic() < start_at:
        time.sleep(0.001)

    while time.monotonic() < stop_at:
        qid = random.randrange(0, 65536)
        name = f"{random.randrange(0, 0xFFFFFFFF):08x}.{domain}" if random_subdomains else domain
        packet = build_query(qid, name)
        started = time.perf_counter()
        total += 1
        try:
            sock.sendto(packet, destination)
            deadline = time.monotonic() + timeout
            while True:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    timeouts += 1
                    break
                sock.settimeout(remaining)
                data, _ = sock.recvfrom(4096)
                if len(data) < 12:
                    malformed += 1
                    continue
                rid, flags = struct.unpack("!HH", data[:4])
                if rid != qid:
                    continue
                if not (flags & 0x8000):
                    continue
                elapsed_ms = (time.perf_counter() - started) * 1000.0
                latencies.append(elapsed_ms)
                rcodes[flags & 0x000F] += 1
                break
        except socket.timeout:
            timeouts += 1
        except OSError:
            errors += 1

    sock.close()
    return {
        "total": total,
        "latencies": latencies,
        "rcodes": rcodes,
        "timeouts": timeouts,
        "errors": errors,
        "malformed": malformed,
    }


def percentile(sorted_values, pct):
    if not sorted_values:
        return 0.0
    if len(sorted_values) == 1:
        return sorted_values[0]
    rank = (len(sorted_values) - 1) * (pct / 100.0)
    low = int(rank)
    high = min(low + 1, len(sorted_values) - 1)
    fraction = rank - low
    return sorted_values[low] * (1 - fraction) + sorted_values[high] * fraction


def main():
    parser = argparse.ArgumentParser(description="Charge DNS UDP simple")
    parser.add_argument("--server", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=53)
    parser.add_argument("--domain", default="example.test")
    parser.add_argument("--duration", type=float, default=10.0)
    parser.add_argument("--concurrency", type=int, default=16)
    parser.add_argument("--timeout", type=float, default=1.0)
    parser.add_argument("--random-subdomains", action="store_true")
    parser.add_argument("--json", action="store_true", help="Sortie JSON")
    args = parser.parse_args()

    if args.concurrency < 1:
        parser.error("--concurrency must be >= 1")
    if args.duration <= 0:
        parser.error("--duration must be > 0")

    start_at = time.monotonic() + 0.05
    stop_at = start_at + args.duration
    results = [None] * args.concurrency
    threads = []

    for index in range(args.concurrency):
        thread = threading.Thread(
            target=lambda i=index: results.__setitem__(
                i,
                worker(
                    args.server,
                    args.port,
                    args.domain,
                    args.duration,
                    args.timeout,
                    args.random_subdomains,
                    start_at,
                    stop_at,
                ),
            )
        )
        thread.start()
        threads.append(thread)

    for thread in threads:
        thread.join()

    total = sum(r["total"] for r in results)
    latencies = [value for r in results for value in r["latencies"]]
    rcodes = Counter()
    for r in results:
        rcodes.update(r["rcodes"])
    timeouts = sum(r["timeouts"] for r in results)
    errors = sum(r["errors"] for r in results)
    malformed = sum(r["malformed"] for r in results)
    elapsed = max(stop_at - start_at, 0.001)
    latencies.sort()

    summary = {
        "server": f"{args.server}:{args.port}",
        "domain": args.domain,
        "random_subdomains": args.random_subdomains,
        "concurrency": args.concurrency,
        "duration_s": round(elapsed, 3),
        "total_queries": total,
        "qps": round(total / elapsed, 1),
        "responses": len(latencies),
        "timeouts": timeouts,
        "errors": errors,
        "malformed": malformed,
        "rcodes": dict(sorted(rcodes.items())),
        "latency_ms": {
            "min": round(min(latencies), 3) if latencies else 0,
            "avg": round(statistics.fmean(latencies), 3) if latencies else 0,
            "p50": round(percentile(latencies, 50), 3),
            "p95": round(percentile(latencies, 95), 3),
            "p99": round(percentile(latencies, 99), 3),
            "max": round(max(latencies), 3) if latencies else 0,
        },
    }

    if args.json:
        import json

        print(json.dumps(summary, indent=2, sort_keys=True))
    else:
        print(f"Server         : {summary['server']}")
        print(f"Domain         : {summary['domain']} (random_subdomains={summary['random_subdomains']})")
        print(f"Concurrency    : {summary['concurrency']}")
        print(f"Duration       : {summary['duration_s']} s")
        print(f"Queries        : {summary['total_queries']} ({summary['qps']} qps)")
        print(f"Responses      : {summary['responses']}")
        print(f"Timeouts       : {summary['timeouts']}")
        print(f"Errors         : {summary['errors']} (malformed={summary['malformed']})")
        print(f"RCODEs         : {summary['rcodes']}")
        l = summary["latency_ms"]
        print(
            "Latency (ms)   : "
            f"min={l['min']} avg={l['avg']} p50={l['p50']} p95={l['p95']} p99={l['p99']} max={l['max']}"
        )

    return 0


if __name__ == "__main__":
    sys.exit(main())
