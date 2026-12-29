#!/bin/sh
set -eu

mkdir -p /tmp/tor /tmp/hs
chmod 700 /tmp/tor /tmp/hs

# Restore permanent v3 .onion identity from Render/Docker secret env var if provided
if [ -n "${TOR_HS_TAR_B64:-}" ]; then
  echo "Restoring permanent Tor .onion identity from TOR_HS_TAR_B64..."
  echo "$TOR_HS_TAR_B64" | base64 -d | tar -xzf - -C /tmp/hs
  chmod 700 /tmp/hs
  chmod 600 /tmp/hs/* 2>/dev/null || true
fi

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
    echo "ERROR: Timed out after ${MAX_TRIES}s waiting for /tmp/hs/hostname." >&2
    kill "$TOR_PID" 2>/dev/null || true
    exit 1
  fi
  sleep 1
done

ONION="$(cat /tmp/hs/hostname)"
echo "================================================================"
echo "Permanent/Live Onion URL: http://${ONION}"
echo "================================================================"

if [ -z "${TOR_HS_TAR_B64:-}" ]; then
  B64_KEY="$(tar -czf - -C /tmp/hs hostname hs_ed25519_public_key hs_ed25519_secret_key | base64 | tr -d '\n')"
  echo "KEEP THIS .ONION FOREVER ON RENDER FREE TIER:"
  echo "Add this as a secret Environment Variable in Render (NEVER commit to GitHub):"
  echo "TOR_HS_TAR_B64=${B64_KEY}"
  echo "================================================================"
fi

exec node server.js
