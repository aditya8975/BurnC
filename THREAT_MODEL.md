# Threat Model (v2)

## What v2 Defends Against
- **Relay RAM/Disk Seizure:** The relay holds only in-memory sockets, blinded 32-hex room hashes, and temporary public Knock keys. Zero logs, zero database writes, zero IP persistence.
- **Passive Network Observers:** TLS/Tor transport + X25519 E2EE + 3072-byte random-padded fixed frames + optional randomized **chaff cover traffic** to obscure message lengths and timing bursts.
- **Long-Distance Stranger Discovery Without Leaking Secrets:** Public Knock IDs publish only a temporary X25519 public key; knocks use a sealed box to negotiate a brand-new private room that observers of the public ID cannot follow.
- **Mid-Session Key Exposure (Post-Compromise Security):** In-session **DH Re-keying** (automatic every 10 messages + manual "Rotate Keys" button) mixes fresh ephemeral X25519 entropy into both ratchet chains.
- **Room Hijacking / Link Probing:** **Canary Tripwire** immediately alerts both active peers if a 3rd party probes their room.
- **Peer Learning Your IP:** All traffic is relayed; WebRTC is never used.

## What NO Browser-Only Web App Can Fully Defend Against
- **Malicious or Compelled Web Host (Web-Served JS Risk):** Because the browser downloads `app.js` and `crypto.js` from the server, a compromised host can serve backdoored JavaScript. **Mitigation:** Distribute the frontend as a signed desktop app (Electron/Tauri) or verify hashes via `scripts/verify.js` from an independent network.
- **Clearnet IP Metadata at the Relay Host:** Deploying on Cloudflare or Render lets that host see client IPs. **Mitigation:** Host as a **Tor `.onion` hidden service** (included `Dockerfile` + `torrc`) and connect with Tor Browser, or add a 2-hop Oblivious Relay.
- **Compromised Endpoint / Screenshots / OS Swap:** A 2–5 second burn timer reduces shoulder-surfing and casual capture windows, but cannot stop screen recording, malware, or browser/OS memory swap.
- **Quantum "Harvest Now, Decrypt Later":** WebCrypto does not yet expose native ML-KEM-768; hybrid post-quantum key exchange requires a WASM ML-KEM module (e.g., `mlkem` / `liboqs-wasm`).
