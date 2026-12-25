#!/bin/sh
# ---------------------------------------------------------------------------
# Local gate for the WebCheck Report CLI.
#
# Run every gate in a controlled environment and stop at the first failure.
# The script exits 0 only when tests, coverage, lint, types, dependency
# auditing, and the CLI smoke tests all pass.
#
# Usage:
#   sh scripts/verify.sh
#   sh scripts/verify.sh --format-only   # lint + format only
#
# This script requires uv and the test dependencies from pyproject.toml.
# The pip-audit step may download advisory data; it needs outbound network
# access once per cache directory.
# ---------------------------------------------------------------------------

set -eu

cd "$(dirname "$0")/.."
export PYTHONUNBUFFERED=1

if [ "${1:-}" = "--format-only" ]; then
  uv run ruff format --target-version py312 --check webcheck tests scripts
  uv run ruff check --fix webcheck tests scripts
  exit 0
fi

echo "==> [1/9] Python dependencies (locked, offline)"
uv sync --frozen

echo "==> [2/9] Unit tests"
uv run python -m unittest discover -s tests

echo "==> [3/9] Coverage threshold"
uv run coverage erase
uv run coverage run -m unittest discover -s tests
uv run coverage report --skip-covered
uv run coverage report --fail-under=80

echo "==> [4/9] Ruff lint (zero errors)"
uv run ruff check webcheck tests scripts

echo "==> [5/9] Ruff formatting (no changes)"
uv run ruff format --target-version py312 --check webcheck tests scripts

echo "==> [6/9] Type checking"
uv run mypy webcheck scripts

echo "==> [7/9] Security lint"
uv run bandit -r webcheck scripts -ll -q

echo "==> [8/9] Credential gate (secrets scan)"
uv run detect-secrets scan --no-verify \
  | uv run python scripts/check_credentials.py

echo "==> [9/9] Dependency audit (pip-audit)"
audit_cache="$HOME/.cache/pip-audit-cache"
mkdir -p "$audit_cache"
requirements="$(mktemp)"
trap 'rm -f "$requirements"' EXIT
uv export --frozen --no-emit-project --no-hashes >"$requirements"
uv run pip-audit --strict --cache-dir "$audit_cache" -r "$requirements"
rm -f "$requirements"
trap - EXIT

echo "==> CLI smoke tests"
tmp="$(mktemp -d)"
server_log="$tmp/server.log"
server_pid=""
cleanup() {
  [ -n "$server_pid" ] && kill "$server_pid" 2>/dev/null || true
  rm -rf "$tmp"
}
trap cleanup EXIT

# Version and help through both entry points.
uv run webcheck --version | grep -q '^webcheck '
uv run webcheck --help | grep -q 'webcheck scan'
uv run python -m webcheck --help | grep -q 'webcheck scan'

# Start a local mock HTTP server and wait for its port.
uv run python -c '
from http.server import BaseHTTPRequestHandler, HTTPServer
from threading import Thread

class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.end_headers()
        self.wfile.write(b"<html lang=en><head><title>smoke</title></head>"
                         b"<body><h1>smoke</h1></body></html>")
    def log_message(self, *args):
        pass

server = HTTPServer(("127.0.0.1", 0), Handler)
print(server.server_address[1], flush=True)
Thread(target=server.serve_forever, daemon=True).start()
import time
time.sleep(120)
' >"$tmp/port" 2>"$server_log" &
server_pid=$!

port=""
i=0
while [ "$i" -lt 50 ]; do
  port="$(head -n 1 "$tmp/port" 2>/dev/null || true)"
  [ -n "$port" ] && break
  sleep 0.2
  i=$((i + 1))
done
if [ -z "$port" ]; then
  echo "smoke server failed to start" >&2
  cat "$server_log" >&2 || true
  exit 1
fi
url="http://127.0.0.1:$port/"

uv run webcheck scan "$url" --allow-local --output "$tmp/report.html" >/dev/null
grep -q '<title>WebCheck report' "$tmp/report.html"
grep -q '>WebCheck Report<' "$tmp/report.html"
grep -q 'Overall assessment' "$tmp/report.html"

uv run webcheck scan "$url" --allow-local --format json \
  --output "$tmp/report.json" >/dev/null
grep -q '"schema": "webcheck-report/1.0"' "$tmp/report.json"

uv run webcheck scan "$url" --allow-local --format pdf \
  --output "$tmp/report.pdf" >/dev/null
head -c 4 "$tmp/report.pdf" | grep -q '%PDF'

uv run webcheck scan "$url" --allow-local --format sarif \
  --output "$tmp/report.sarif" >/dev/null
grep -q '"version": "2.1.0"' "$tmp/report.sarif"

# Localhost is denied without --allow-local (exit 2).
set +e
uv run webcheck scan "$url" >/dev/null 2>&1
denied=$?
set -e
if [ "$denied" -ne 2 ]; then
  echo "expected exit 2 without --allow-local, got $denied" >&2
  exit 1
fi

# Private ranges stay blocked even with --allow-local (exit 2).
set +e
uv run webcheck scan "http://192.168.1.1/" --allow-local >/dev/null 2>&1
private=$?
set -e
if [ "$private" -ne 2 ]; then
  echo "expected exit 2 for a private address, got $private" >&2
  exit 1
fi

echo
echo "All checks passed."
