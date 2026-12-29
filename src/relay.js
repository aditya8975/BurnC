// RAM-only anonymous relay (v2.1): zero disk writes, zero logging, zero IP storage.
// Mitigations added in v2.1:
//  - Reduced MAX_BEACONS (200), shorter BEACON_TTL_MS (4 min), per-socket cooldown (30s) & rate limit (3/60s)
//  - Bounded MAX_ROOM_LIFETIME_MS (2 hours) so paired rooms cannot pin sockets indefinitely

const rooms = new Map();   // roomId (32 hex) -> Set<socket> (max 2)
const beacons = new Map(); // knockId (8 base32) -> { ws, pubKey, timer }

const HEX32 = /^[0-9a-f]{32}$/;
const KNOCK_ID = /^[A-Z2-9]{4}-[A-Z2-9]{4}$/;
const B64 = /^[A-Za-z0-9+/=]+$/;

const MAX_SOCKETS = 2000;
const MAX_ROOMS = 5000;
const MAX_BEACONS = 200;
const IDLE_TTL_MS = 600_000;            // 10 min for unpaired sockets
const BEACON_TTL_MS = 240_000;          // 4 min for public knock beacons
const MAX_ROOM_LIFETIME_MS = 7_200_000; // 2 hours max socket/session lifetime
const BEACON_COOLDOWN_MS = 30_000;      // 30s between beacon registrations per socket
const BEACON_MAX_PER_MIN = 3;           // max 3 beacon registrations per 60s per socket

const send = (ws, msg) => {
  try {
    ws.send(JSON.stringify(msg));
  } catch {
    // Socket already closed
  }
};

let sockets = 0;

export function handle(ws) {
  if (sockets >= MAX_SOCKETS) return ws.close(1013, "busy");
  sockets++;

  let open = true;
  let room = null;
  let myBeacon = null;
  let count = 0;
  let windowStart = Date.now();
  let lastBeaconAt = 0;
  let beaconWindowStart = Date.now();
  let beaconCount = 0;

  const clearBeacon = (notify = false) => {
    if (!myBeacon) return;
    const oldId = myBeacon;
    const entry = beacons.get(oldId);
    if (entry && entry.ws === ws) {
      clearTimeout(entry.timer);
      beacons.delete(oldId);
    }
    myBeacon = null;
    if (notify) send(ws, { type: "beacon-closed", knockId: oldId });
  };

  const leaveRoom = () => {
    if (!room) return;
    const set = rooms.get(room);
    if (set?.delete(ws)) {
      set.forEach(peer => send(peer, { type: "peer-left", roomId: room }));
      if (!set.size) rooms.delete(room);
    }
    room = null;
  };

  const fail = code => send(ws, { type: "error", code, message: code });

  ws.addEventListener("message", ({ data }) => {
    const now = Date.now();
    if (now - windowStart > 10_000) {
      count = 0;
      windowStart = now;
    }
    if (++count > 90) return fail("rate-limited");
    if (typeof data !== "string" || data.length > 10_240) return fail("too-large");

    let m;
    try {
      m = JSON.parse(data);
    } catch {
      return fail("bad-json");
    }

    // Live RTT ping for client background network inspector
    if (m?.type === "ping" && typeof m.t === "number") {
      return send(ws, { type: "pong", t: m.t });
    }

    // --- PUBLIC BEACON / KNOCK MODE (DoS-hardened, zero-secret discovery) ---
    if (m?.type === "beacon-register") {
      if (room || myBeacon || !KNOCK_ID.test(m.knockId) || !B64.test(m.pubKey)) {
        return fail("bad-beacon");
      }
      if (now - lastBeaconAt < BEACON_COOLDOWN_MS) {
        return fail("beacon-cooldown");
      }
      if (now - beaconWindowStart > 60_000) {
        beaconCount = 0;
        beaconWindowStart = now;
      }
      if (beaconCount >= BEACON_MAX_PER_MIN) {
        return fail("beacon-rate-limited");
      }
      if (beacons.size >= MAX_BEACONS || beacons.has(m.knockId)) {
        return fail("beacon-unavailable");
      }

      lastBeaconAt = now;
      beaconCount++;
      const bTimer = setTimeout(() => {
        if (beacons.get(m.knockId)?.ws === ws) {
          beacons.delete(m.knockId);
          myBeacon = null;
          send(ws, { type: "beacon-expired", knockId: m.knockId });
        }
      }, BEACON_TTL_MS);

      beacons.set(m.knockId, { ws, pubKey: m.pubKey, timer: bTimer });
      myBeacon = m.knockId;
      return send(ws, { type: "beacon-ready", knockId: m.knockId, ttlMs: BEACON_TTL_MS });
    }

    if (m?.type === "beacon-close") {
      clearBeacon(true);
      return;
    }

    if (m?.type === "beacon-lookup") {
      if (!KNOCK_ID.test(m.knockId)) return fail("bad-knock-id");
      const target = beacons.get(m.knockId);
      if (!target || target.ws === ws) return send(ws, { type: "beacon-not-found", knockId: m.knockId });
      return send(ws, { type: "beacon-found", knockId: m.knockId, pubKey: target.pubKey });
    }

    if (m?.type === "beacon-knock") {
      if (
        !KNOCK_ID.test(m.knockId) ||
        !B64.test(m.ephemPub) ||
        !B64.test(m.iv) ||
        !B64.test(m.ct)
      ) {
        return fail("bad-knock");
      }
      const target = beacons.get(m.knockId);
      if (!target || target.ws === ws) return send(ws, { type: "beacon-not-found", knockId: m.knockId });
      send(target.ws, {
        type: "incoming-knock",
        ephemPub: m.ephemPub,
        iv: m.iv,
        ct: m.ct
      });
      return send(ws, { type: "knock-delivered", knockId: m.knockId });
    }

    // --- PRIVATE EPHEMERAL ROOM MODE ---
    if (m?.type === "join") {
      if (room || !HEX32.test(m.roomId)) return fail("bad-join");
      clearBeacon(false); // Automatically close public beacon when hopping into a private room
      const set = rooms.get(m.roomId) ?? new Set();
      if (!set.size && rooms.size >= MAX_ROOMS) return fail("busy");
      if (set.size >= 2) {
        // Canary Tripwire: warn active peers that a 3rd party probed their room!
        set.forEach(p => send(p, { type: "intrusion-alert", roomId: m.roomId }));
        return fail("room-full");
      }
      set.add(ws);
      rooms.set((room = m.roomId), set);
      send(ws, { type: "joined", roomId: room, peers: set.size });
      if (set.size === 2) {
        set.forEach(p => send(p, { type: "peer-joined", roomId: room }));
      }
      return;
    }

    if (!room || m?.roomId !== room) return fail("not-joined");
    if (m.type === "leave") return leaveRoom();

    let out;
    if (m.type === "signal" && B64.test(m.payload)) {
      out = { type: "signal", payload: m.payload };
    } else if (m.type === "ciphertext" && B64.test(m.iv) && B64.test(m.ct)) {
      out = { type: "ciphertext", iv: m.iv, ct: m.ct };
    } else if (m.type === "burn" && Number.isSafeInteger(m.messageId)) {
      out = { type: "burn", messageId: m.messageId };
    } else {
      return fail("bad-message");
    }

    rooms.get(room)?.forEach(peer => {
      if (peer !== ws) send(peer, out);
    });
  });

  const release = () => {
    if (!open) return;
    open = false;
    sockets--;
    clearTimeout(idleTimer);
    clearTimeout(maxLifeTimer);
    clearBeacon(false);
    leaveRoom();
  };

  // Drop sockets still unpaired after 10 minutes
  const idleTimer = setTimeout(() => {
    if (room && rooms.get(room)?.size === 2) return;
    fail("expired");
    release();
    try {
      ws.close(1000, "expired");
    } catch {}
  }, IDLE_TTL_MS);

  // Hard cap on any socket/room lifetime (2 hours) to prevent permanent socket pinning DoS
  const maxLifeTimer = setTimeout(() => {
    fail("session-max-age");
    release();
    try {
      ws.close(1000, "session-max-age");
    } catch {}
  }, MAX_ROOM_LIFETIME_MS);

  ws.addEventListener("close", release);
  ws.addEventListener("error", release);
}
