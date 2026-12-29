# BurnLine (`anon-burn-chat-v2.1`)

Anonymous, RAM-only 1-on-1 ephemeral chat with 2–5 second per-message burn timers, 3 zero-URL long-distance pairing modes, PBKDF2-hardened rendezvous hashing, in-session DH re-keying, opt-in cover traffic (chaff), and a Live System & Network Inspector.

## Quick Start (Local)
```bash
npm install
npm run dev
# Open http://127.0.0.1:8080 in two browser tabs/windows
```

## Quick Start (Tor `.onion` Hidden Service — True IP Anonymity)
```bash
docker build -t burnline .
docker run --rm burnline
# Copy the printed .onion address and open in Tor Browser (Standard or Safer level)
```

## Tor on Free Hosts (Render Cold-Start Rotation)
If you deploy `render.yaml` on **Render's free tier**, the container spins down after ~15 minutes of inactivity and discards its ephemeral filesystem (`/tmp/hs`). On every cold start, Tor generates a **brand-new v3 `.onion` address**, invalidating any previous address.
- **Zero-cost option (ephemeral):** Treat the `.onion` address printed in the Render logs as **valid only for the current awake session**.
- **Stable `.onion` options:** Mount a persistent volume at `/tmp/hs` (paid disk on Render), or self-host the Docker container on a free persistent VM (e.g., Oracle Cloud Always Free ARM) with `-v burnline_hs:/tmp/hs`.

## Quick Start (Cloudflare Workers Free Plan)
```bash
npx wrangler dev
npx wrangler deploy
```

## Security & UX Highlights (v2.1)
- **Hardened Rendezvous Derivation:** Both `roomId` and `secret` are derived via 300,000-round `PBKDF2-SHA-256` + domain-separated `HKDF` (eliminating fast SHA-256 offline guessing against `roomId`).
- **3 Long-Distance Pairing Modes (Zero Clickable Links):**
  1. **Dead-Drop Code** (`47-ember-cedar-91` + required shared passphrase).
  2. **Public Knock ID** (`K7X2-9M4P`, 4-min TTL, DoS rate-limited): Safe to post publicly; strangers send an X25519 sealed knock and both auto-hop into an isolated private room upon approval.
  3. **Mutual Blind Phrase**: Zero-contact pairing with a **6+ random word floor** (~78 bits + 300k PBKDF2).
- **2–5s Per-Message Burn Timer Below Each Message:** Live shrinking bar + countdown (`2s / 3s / 4s / 5s`) under both received and sent bubbles, with focus-aware read triggering.
- **DoS-Hardened Relay:** `MAX_BEACONS = 200`, 4-min beacon TTL, 30s per-socket beacon cooldown, 3/60s beacon rate limit, 2-hour max room lifetime, and Intrusion Canary Tripwire.
- **Live System & Network Inspector:** Real-time visibility into relay endpoint, Tor/TLS transport, RTT ping, blinded room hash, TX/RX ratchet steps, keys zeroed, DH rekey count, opt-in cover traffic (10–22s jitter, ~1.5 MB/hr), and timestamped activity feed.
