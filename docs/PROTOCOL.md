# Protocol (v2)

## 1. Private Room Messages
- Client → Relay: `join{roomId}`, `signal{roomId,payload}`, `ciphertext{roomId,iv,ct}`, `burn{roomId,messageId}`, `leave{roomId}`, `ping{t}`
- Relay → Client: `joined{roomId,peers}`, `peer-joined{roomId}`, `signal{payload}`, `ciphertext{iv,ct}`, `burn{messageId}`, `intrusion-alert{roomId}`, `peer-left{roomId}`, `pong{t}`, `error{code,message}`

## 2. Public Beacon / Knock Pairing (Long-Distance Strangers)
- Host → Relay: `beacon-register{knockId,pubKey}` → Relay replies `beacon-ready{knockId}`
- Knocker → Relay: `beacon-lookup{knockId}` → Relay replies `beacon-found{knockId,pubKey}`
- Knocker → Relay: `beacon-knock{knockId,ephemPub,iv,ct}` (sealed X25519 + AES-GCM box containing fresh `{roomId, secret}`)
- Relay → Host: `incoming-knock{ephemPub,iv,ct}`
- On approval, Host calls `join{roomId}` (automatically closing their public beacon) and both peers run the standard X25519 + SAS handshake inside the isolated private room.

## 3. Encrypted Inner Envelopes (All padded to 3072 bytes + random noise)
- `{ kind: "confirm" }` — SAS confirmation
- `{ kind: "msg", text, ttl }` — Ephemeral message with sender-chosen `ttl` (2000–5000 ms)
- `{ kind: "chaff", pad }` — Indistinguishable dummy cover traffic frame
- `{ kind: "rekey-init", pub }` / `{ kind: "rekey-ack", pub }` — In-session X25519 DH re-key
