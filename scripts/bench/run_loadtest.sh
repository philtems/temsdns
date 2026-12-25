#!/usr/bin/env bash
# Lance dnsperf s'il est installé, sinon bascule sur le script Python local.
#
# Usage:
#   scripts/bench/run_loadtest.sh [SERVER] [PORT] [DOMAIN] [DURATION_SECONDS] [CONCURRENCY]
set -euo pipefail

SERVER="${1:-127.0.0.1}"
PORT="${2:-53}"
DOMAIN="${3:-example.test}"
DURATION="${4:-10}"
CONCURRENCY="${5:-16}"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

if command -v dnsperf >/dev/null 2>&1; then
    QUERIES_FILE="$(mktemp)"
    trap 'rm -f "$QUERIES_FILE"' EXIT
    for _ in $(seq 1 1000); do
        printf '%s A\n' "$DOMAIN"
    done >"$QUERIES_FILE"
    dnsperf -s "$SERVER" -p "$PORT" -d "$QUERIES_FILE" -l "$DURATION" -c "$CONCURRENCY"
else
    echo "dnsperf introuvable, utilisation de scripts/bench/loadtest.py" >&2
    python3 "$SCRIPT_DIR/loadtest.py" \
        --server "$SERVER" \
        --port "$PORT" \
        --domain "$DOMAIN" \
        --duration "$DURATION" \
        --concurrency "$CONCURRENCY"
fi
