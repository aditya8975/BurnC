#!/bin/sh
set -eu

mkdir -p /tmp/tor /tmp/hs
chmod 700 /tmp/tor /tmp/hs

tor -f /app/torrc 2>&1 &
TOR_PID=$!

TRIES=0
MAX_TRIES=30
until [ -f /tmp/hs/hostname ]; do
  if ! kill -0 "$TOR_PID" 2>/dev/null; then
    echo "ERROR: Tor exited unexpectedly during startup." >&2
    exit 1
  fi
  TRIES=$((TRIES + 1))
  if [ "$TRIES" -ge "$MAX_TRIES" ]; then
    echo "ERROR: Timed out after ${MAX_TRIES}s waiting for Tor hidden service /tmp/hs/hostname." >&2
    kill "$TOR_PID" 2>/dev/null || true
    exit 1
  fi
  sleep 1
done

echo "Onion address (ephemeral unless /tmp/hs is persisted): http://$(cat /tmp/hs/hostname)"
exec node server.js
