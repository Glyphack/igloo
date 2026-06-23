#!/usr/bin/env bash
# Proxy is a utility to test a network environment that drops responses.
set -euo pipefail

cd "$(dirname "$0")/.."

SERVER_PORT="${SERVER_PORT:-5355}"
PROXY_PORT="${PROXY_PORT:-5354}"
ZONE="${ZONE:-limoo.lol}"

cargo build --release -p server -p proxy

cleanup() {
    trap - INT TERM EXIT
    [[ -n "${SERVER_PID:-}" ]] && kill "$SERVER_PID" 2>/dev/null || true
    [[ -n "${PROXY_PID:-}" ]] && kill "$PROXY_PID" 2>/dev/null || true
    wait 2>/dev/null || true
}
trap cleanup INT TERM EXIT

./target/release/server --port "$SERVER_PORT" --zone "$ZONE" &
SERVER_PID=$!

./target/release/proxy \
    --listen "127.0.0.1:$PROXY_PORT" \
    --upstream "127.0.0.1:$SERVER_PORT" \
    "$@" &
PROXY_PID=$!

while kill -0 "$SERVER_PID" 2>/dev/null && kill -0 "$PROXY_PID" 2>/dev/null; do
    sleep 1
done
