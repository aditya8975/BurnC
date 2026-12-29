// BurnLine v3 Crypto Engine
// Ephemeral X25519 Sealed-Box Knock -> Isolated Private Room -> X25519 + HKDF-SHA256
// -> Directional HMAC-SHA256 Ratchet + Automatic DH Re-keying -> AES-256-GCM (3072B random-padded frames)

const te = new TextEncoder();
const td = new TextDecoder();

export const b64 = u => {
  let s = "";
  for (let i = 0; i < u.length; i++) s += String.fromCharCode(u[i]);
  return btoa(s);
};
export const unb64 = s => Uint8Array.from(atob(s), c => c.charCodeAt(0));
export const hex = u => [...u].map(x => x.toString(16).padStart(2, "0")).join("");
export const randHex = (bytes = 16) => hex(crypto.getRandomValues(new Uint8Array(bytes)));

const ADJ = "amber bold calm dusty early faint green hollow icy jolly keen late mild narrow odd pale".split(" ");
const NOUN = "anchor bridge cedar delta ember falcon garden harbor island jacket kettle lantern meadow needle orchard pebble".split(" ");
const EMOJIS = ["🦊", "🦉", "🐋", "🦋", "🌋", "🧭", "🔑", "🛡️", "⚡", "🌙", "🍀", "💎", "🛰️", "🧊", "🔥", "🎯"];
const KNOCK_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";

export const FRAME_BYTES = 3072;

async function hmac(key, byte) {
  const k = await crypto.subtle.importKey("raw", key, { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  return new Uint8Array(await crypto.subtle.sign("HMAC", k, new Uint8Array([byte])));
}

async function sha256(bytes) {
  return new Uint8Array(await crypto.subtle.digest("SHA-256", bytes));
}

function padFrame(text) {
  const raw = te.encode(text);
  if (raw.length > FRAME_BYTES - 2) throw new Error(`Payload exceeds ${FRAME_BYTES - 2} bytes`);
  const buf = new Uint8Array(FRAME_BYTES);
  crypto.getRandomValues(buf.subarray(2 + raw.length));
  buf[0] = (raw.length >> 8) & 0xff;
  buf[1] = raw.length & 0xff;
  buf.set(raw, 2);
  return buf;
}

function unpadFrame(buf) {
  if (buf.length < 2) throw new Error("corrupt-frame");
  const len = (buf[0] << 8) | buf[1];
  if (len > buf.length - 2) throw new Error("corrupt-length");
  return td.decode(buf.subarray(2, 2 + len));
}

export function generateKnockId() {
  const r = crypto.getRandomValues(new Uint8Array(8));
  let s = "";
  for (let i = 0; i < 8; i++) {
    if (i === 4) s += "-";
    s += KNOCK_ALPHABET[r[i] % KNOCK_ALPHABET.length];
  }
  return s;
}

// --- Sealed-Box Public Knock Crypto (Zero-secret discovery) ---
export async function createBeaconIdentity() {
  const pair = await crypto.subtle.generateKey({ name: "X25519" }, false, ["deriveBits"]);
  const pub = new Uint8Array(await crypto.subtle.exportKey("raw", pair.publicKey));
  const knockId = generateKnockId();
  return {
    knockId,
    pubKey: b64(pub),
    async openKnock({ ephemPub, iv, ct }) {
      const senderPubBytes = unb64(ephemPub);
      const senderPk = await crypto.subtle.importKey("raw", senderPubBytes, { name: "X25519" }, false, []);
      const shared = new Uint8Array(await crypto.subtle.deriveBits({ name: "X25519", public: senderPk }, pair.privateKey, 256));
      const ikm = await crypto.subtle.importKey("raw", shared, "HKDF", false, ["deriveBits"]);
      shared.fill(0);
      const keyBytes = new Uint8Array(
        await crypto.subtle.deriveBits(
          { name: "HKDF", hash: "SHA-256", salt: te.encode("burnline-v3:knock"), info: senderPubBytes },
          ikm,
          256
        )
      );
      const aesKey = await crypto.subtle.importKey("raw", keyBytes, "AES-GCM", false, ["decrypt"]);
      keyBytes.fill(0);
      const plain = new Uint8Array(await crypto.subtle.decrypt({ name: "AES-GCM", iv: unb64(iv) }, aesKey, unb64(ct)));
      const parsed = JSON.parse(td.decode(plain));
      plain.fill(0);
      const fpHash = await sha256(senderPubBytes);
      const fingerprint = [...fpHash.subarray(0, 4)].map(b => EMOJIS[b & 15]).join(" ");
      return { ...parsed, fingerprint };
    }
  };
}

export async function sealKnock(recipientPub64, payloadObj) {
  const ephem = await crypto.subtle.generateKey({ name: "X25519" }, false, ["deriveBits"]);
  const ephemPub = new Uint8Array(await crypto.subtle.exportKey("raw", ephem.publicKey));
  const recipPk = await crypto.subtle.importKey("raw", unb64(recipientPub64), { name: "X25519" }, false, []);
  const shared = new Uint8Array(await crypto.subtle.deriveBits({ name: "X25519", public: recipPk }, ephem.privateKey, 256));
  const ikm = await crypto.subtle.importKey("raw", shared, "HKDF", false, ["deriveBits"]);
  shared.fill(0);
  const keyBytes = new Uint8Array(
    await crypto.subtle.deriveBits(
      { name: "HKDF", hash: "SHA-256", salt: te.encode("burnline-v3:knock"), info: ephemPub },
      ikm,
      256
    )
  );
  const aesKey = await crypto.subtle.importKey("raw", keyBytes, "AES-GCM", false, ["encrypt"]);
  keyBytes.fill(0);
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = await crypto.subtle.encrypt({ name: "AES-GCM", iv }, aesKey, te.encode(JSON.stringify(payloadObj)));
  const fpHash = await sha256(ephemPub);
  const fingerprint = [...fpHash.subarray(0, 4)].map(b => EMOJIS[b & 15]).join(" ");
  return {
    ephemPub: b64(ephemPub),
    iv: b64(iv),
    ct: b64(new Uint8Array(ct)),
    fingerprint
  };
}

// --- E2EE Session with Automatic DH Re-keying ---
export async function createSession(secret) {
  let pair = await crypto.subtle.generateKey({ name: "X25519" }, false, ["deriveBits"]);
  const pub = new Uint8Array(await crypto.subtle.exportKey("raw", pair.publicKey));
  let sendChain = null;
  let recvChain = null;
  let sendN = 0;
  let recvN = 0;
  let rekeyCount = 0;
  let keysZeroed = 0;
  let dead = false;
  let isFirst = false;
  let pendingRekeyPair = null;

  async function step(chain) {
    const key = await hmac(chain, 1);
    const next = await hmac(chain, 2);
    chain.fill(0);
    return [key, next];
  }

  async function importAes(raw, use) {
    const k = await crypto.subtle.importKey("raw", raw, "AES-GCM", false, [use]);
    raw.fill(0);
    keysZeroed++;
    return k;
  }

  const gcmParams = (iv, n) => ({
    name: "AES-GCM",
    iv,
    additionalData: te.encode("burnline-v3:msg:" + n)
  });

  return {
    publicKey: b64(pub),
    getStats() {
      return { sendN, recvN, rekeyCount, keysZeroed, dead };
    },
    async connect(peer64) {
      const peer = unb64(peer64);
      const pk = await crypto.subtle.importKey("raw", peer, { name: "X25519" }, false, []);
      const shared = new Uint8Array(await crypto.subtle.deriveBits({ name: "X25519", public: pk }, pair.privateKey, 256));
      pair = null;

      isFirst = b64(pub) < peer64;
      const transcript = new Uint8Array([...(isFirst ? pub : peer), ...(isFirst ? peer : pub)]);
      const ikm = await crypto.subtle.importKey("raw", shared, "HKDF", false, ["deriveBits"]);
      shared.fill(0);

      const out = new Uint8Array(
        await crypto.subtle.deriveBits(
          { name: "HKDF", hash: "SHA-256", salt: te.encode(secret), info: transcript },
          ikm,
          768
        )
      );
      const a = out.slice(0, 32);
      const b = out.slice(32, 64);
      [sendChain, recvChain] = isFirst ? [a, b] : [b, a];

      const sasWords = [...out.slice(64, 70)].map(x => ADJ[x >> 4] + " " + NOUN[x & 15]).join(" · ");
      const sasEmojis = [...out.slice(70, 74)].map(x => EMOJIS[x & 15]).join(" ");
      out.fill(0);
      return { sasWords, sasEmojis };
    },

    async startRekey() {
      pendingRekeyPair = await crypto.subtle.generateKey({ name: "X25519" }, false, ["deriveBits"]);
      const rawPub = new Uint8Array(await crypto.subtle.exportKey("raw", pendingRekeyPair.publicKey));
      return b64(rawPub);
    },

    async finishRekey(peerPub64, amResponder = false) {
      let localPair = pendingRekeyPair;
      let replyPub64 = null;
      if (amResponder || !localPair) {
        localPair = await crypto.subtle.generateKey({ name: "X25519" }, false, ["deriveBits"]);
        const rawPub = new Uint8Array(await crypto.subtle.exportKey("raw", localPair.publicKey));
        replyPub64 = b64(rawPub);
      }
      pendingRekeyPair = null;

      const peerPub = unb64(peerPub64);
      const pk = await crypto.subtle.importKey("raw", peerPub, { name: "X25519" }, false, []);
      const shared = new Uint8Array(await crypto.subtle.deriveBits({ name: "X25519", public: pk }, localPair.privateKey, 256));

      const salt = new Uint8Array(64);
      salt.set(isFirst ? sendChain : recvChain, 0);
      salt.set(isFirst ? recvChain : sendChain, 32);

      const ikm = await crypto.subtle.importKey("raw", shared, "HKDF", false, ["deriveBits"]);
      shared.fill(0);
      const out = new Uint8Array(
        await crypto.subtle.deriveBits(
          { name: "HKDF", hash: "SHA-256", salt, info: te.encode("burnline-v3:rekey:" + (rekeyCount + 1)) },
          ikm,
          512
        )
      );
      salt.fill(0);
      sendChain.fill(0);
      recvChain.fill(0);

      const a = out.slice(0, 32);
      const b = out.slice(32, 64);
      [sendChain, recvChain] = isFirst ? [a, b] : [b, a];
      out.fill(0);
      rekeyCount++;
      return { rekeyCount, replyPub64 };
    },

    async encrypt(envelopeObj) {
      if (dead || !sendChain) throw new Error("burned");
      const [key, next] = await step(sendChain);
      sendChain = next;
      const n = sendN++;
      const iv = crypto.getRandomValues(new Uint8Array(12));
      const k = await importAes(key, "encrypt");
      const frame = padFrame(JSON.stringify(envelopeObj));
      const ct = await crypto.subtle.encrypt(gcmParams(iv, n), k, frame);
      frame.fill(0);
      if (dead) throw new Error("burned");
      return { n, iv: b64(iv), ct: b64(new Uint8Array(ct)), keyZeroed: key.every(x => !x) };
    },

    async decrypt({ iv, ct }) {
      if (dead || !recvChain) throw new Error("burned");
      const copy = recvChain.slice();
      const [key, next] = await step(copy);
      const k = await importAes(key, "decrypt");
      const plain = new Uint8Array(await crypto.subtle.decrypt(gcmParams(unb64(iv), recvN), k, unb64(ct)));
      if (dead) throw new Error("burned");
      recvChain.fill(0);
      recvChain = next;
      const rawJson = unpadFrame(plain);
      plain.fill(0);
      return { n: recvN++, envelope: JSON.parse(rawJson) };
    },

    burn() {
      dead = true;
      sendChain?.fill(0);
      recvChain?.fill(0);
      sendChain = null;
      recvChain = null;
      pair = null;
      pendingRekeyPair = null;
    }
  };
}
