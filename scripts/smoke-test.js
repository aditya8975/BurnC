// Run `npm run dev` (or `npx wrangler dev`), then `node scripts/smoke-test.js` (Node 22+)
import assert from "node:assert";
import WebSocket from "ws";
import { createSession, createBeaconIdentity, sealKnock, deriveRendezvous, randHex } from "../public/crypto.js";

const url = process.env.URL ?? "ws://127.0.0.1:8080/ws";

async function connectWs() {
  const ws = new WebSocket(url, { origin: url.replace(/^ws/, "http").replace("/ws", "") });
  const inbox = [];
  const waiting = [];
  ws.on("message", d => {
    const m = JSON.parse(d);
    waiting.length ? waiting.shift()(m) : inbox.push(m);
  });
  await new Promise(r => ws.once("open", r));
  return {
    ws,
    tx: m => ws.send(JSON.stringify(m)),
    next: () => (inbox.length ? Promise.resolve(inbox.shift()) : new Promise(r => waiting.push(r)))
  };
}

// 1. Test Public Beacon / Knock auto-hop + E2EE + DH Re-key + Canary Tripwire
const host = await connectWs();
const knocker = await connectWs();
const intruder = await connectWs();

const beacon = await createBeaconIdentity();
host.tx({ type: "beacon-register", knockId: beacon.knockId, pubKey: beacon.pubKey });
assert.equal((await host.next()).type, "beacon-ready");

knocker.tx({ type: "beacon-lookup", knockId: beacon.knockId });
const found = await knocker.next();
assert.equal(found.type, "beacon-found");

const privateRoomId = randHex(16);
const privateSecret = randHex(24);
const sealed = await sealKnock(found.pubKey, { roomId: privateRoomId, secret: privateSecret });
knocker.tx({ type: "beacon-knock", knockId: beacon.knockId, ephemPub: sealed.ephemPub, iv: sealed.iv, ct: sealed.ct });
assert.equal((await knocker.next()).type, "knock-delivered");

const incoming = await host.next();
assert.equal(incoming.type, "incoming-knock");
const opened = await beacon.openKnock(incoming);
assert.equal(opened.roomId, privateRoomId);
assert.equal(opened.secret, privateSecret);

// Both hop to private room
const sA = await createSession(opened.secret);
const sB = await createSession(privateSecret);
host.tx({ type: "join", roomId: privateRoomId });
assert.equal((await host.next()).type, "joined");
knocker.tx({ type: "join", roomId: privateRoomId });
assert.equal((await knocker.next()).type, "joined");
assert.equal((await host.next()).type, "peer-joined");
assert.equal((await knocker.next()).type, "peer-joined");

// Intruder triggers Canary Tripwire
intruder.tx({ type: "join", roomId: privateRoomId });
assert.equal((await intruder.next()).code, "room-full");
assert.equal((await host.next()).type, "intrusion-alert");
assert.equal((await knocker.next()).type, "intrusion-alert");

// X25519 Handshake + SAS match
host.tx({ type: "signal", roomId: privateRoomId, payload: sA.publicKey });
knocker.tx({ type: "signal", roomId: privateRoomId, payload: sB.publicKey });
const sasA = await sA.connect((await host.next()).payload);
const sasB = await sB.connect((await knocker.next()).payload);
assert.equal(sasA.sasWords, sasB.sasWords);
assert.equal(sasA.sasEmojis, sasB.sasEmojis);

// Encrypted message with 3s burn TTL + key wipe + replay rejection
const enc = await sA.encrypt({ kind: "msg", text: "Hello from 5000km away 🔒", ttl: 3000 });
assert.equal(enc.keyZeroed, true);
host.tx({ type: "ciphertext", roomId: privateRoomId, iv: enc.iv, ct: enc.ct });
const wireMsg = await knocker.next();
const dec = await sB.decrypt(wireMsg);
assert.equal(dec.envelope.text, "Hello from 5000km away 🔒");
assert.equal(dec.envelope.ttl, 3000);
await assert.rejects(sB.decrypt(wireMsg)); // Key destroyed!

// In-session DH Re-keying
const rkPub = await sA.startRekey();
const rkEnc = await sA.encrypt({ kind: "rekey-init", pub: rkPub });
host.tx({ type: "ciphertext", roomId: privateRoomId, iv: rkEnc.iv, ct: rkEnc.ct });
const rkRecv = await sB.decrypt(await knocker.next());
const { replyPub64 } = await sB.finishRekey(rkRecv.envelope.pub, true);
const rkAck = await sB.encrypt({ kind: "rekey-ack", pub: replyPub64 });
knocker.tx({ type: "ciphertext", roomId: privateRoomId, iv: rkAck.iv, ct: rkAck.ct });
const rkAckRecv = await sA.decrypt(await host.next());
await sA.finishRekey(rkAckRecv.envelope.pub, false);

// Post-rekey message works
const postEnc = await sB.encrypt({ kind: "msg", text: "Post-rekey verified", ttl: 2000 });
knocker.tx({ type: "ciphertext", roomId: privateRoomId, iv: postEnc.iv, ct: postEnc.ct });
const postDec = await sA.decrypt(await host.next());
assert.equal(postDec.envelope.text, "Post-rekey verified");

// 2. Test Dead-Drop deterministic derivation
const r1 = await deriveRendezvous("47-ember-cedar-91", "secret-pass");
const r2 = await deriveRendezvous("47-EMBER-CEDAR-91 ", "secret-pass");
assert.equal(r1.roomId, r2.roomId);
assert.equal(r1.secret, r2.secret);

console.log("ALL v2 TESTS PASSED (Beacon Knock + Canary + E2EE + UTF-8 Padding + DH Rekey + Dead-Drop)");
host.ws.close();
knocker.ws.close();
intruder.ws.close();
