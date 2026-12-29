import {
  createSession,
  createBeaconIdentity,
  sealKnock,
  deriveRendezvous,
  generateDeadDropCode,
  randHex,
  FRAME_BYTES
} from "./crypto.js";

const $ = id => document.getElementById(id);

// --- Runtime State (RAM only, zero localStorage/sessionStorage/cookies) ---
let ws = null;
let session = null;
let beacon = null;
let pendingKnock = null;
let currentRoomId = null;
let mineConfirmed = false;
let theirsConfirmed = false;
let chatLive = false;
let queue = Promise.resolve();
let chaffTimer = null;
let pingTimer = null;
let chaffSent = 0;
let realMsgSinceRekey = 0;
const pendingBurnQueue = []; // Received messages waiting for tab focus before 2-5s timer starts

// --- Telemetry & Live System Inspector ---
const isOnion = location.hostname.endsWith(".onion");
const wsUrl = location.origin.replace(/^http/, "ws") + "/ws";

$("tEndpoint").textContent = wsUrl;
$("transportBadge").textContent = isOnion ? "TOR .ONION" : location.protocol === "https:" ? "WSS TLS" : "LOCAL WS";
if (isOnion) {
  $("transportBadge").classList.add("tor");
  $("tPrivacy").textContent = "Tor Onion • IP Hidden";
} else {
  $("tPrivacy").textContent = "Relayed • No WebRTC (Use Tor for IP anonymity)";
}

function sysLog(tag, text) {
  const ul = $("sysFeed");
  const li = document.createElement("li");
  const ts = new Date().toTimeString().slice(0, 8);
  const badge = document.createElement("span");
  badge.className = `tag ${tag}`;
  badge.textContent = tag;
  li.append(document.createTextNode(`${ts} `), badge, document.createTextNode(text));
  ul.append(li);
  while (ul.children.length > 80) ul.firstChild.remove();
  ul.scrollTop = ul.scrollHeight;
}

function setStatus(msg, dotClass = "") {
  $("status").textContent = msg;
  $("netDot").className = "dot" + (dotClass ? ` ${dotClass}` : "");
}

function setPipeline(stepNum) {
  for (let i = 1; i <= 4; i++) {
    const el = $(`step${i}`);
    el.classList.remove("active", "done");
    if (i < stepNum) el.classList.add("done");
    else if (i === stepNum) el.classList.add("active");
  }
}

function setLivePill(label, cls = "") {
  const pill = $("liveStatePill");
  pill.textContent = label;
  pill.className = "pill" + (cls ? ` ${cls}` : "");
}

function syncCryptoTelemetry() {
  if (!session) return;
  const s = session.getStats();
  $("tRatchet").textContent = `${s.sendN} / ${s.recvN}`;
  $("tZeroed").textContent = `${s.keysZeroed} / ${s.rekeyCount}`;
}

function resetBeaconUI(label = "Not active") {
  beacon = null;
  pendingKnock = null;
  $("myKnockId").textContent = label;
  $("openBeaconBtn").disabled = false;
  $("copyKnockBtn").hidden = true;
  $("closeBeaconBtn").hidden = true;
  $("incomingKnockCard").hidden = true;
}

function setComposerReady(on) {
  $("text").disabled = !on;
  $("send").disabled = !on;
  $("rekeyBtn").hidden = !on;
  chatLive = on;
  if (on) {
    setPipeline(4);
    setLivePill("E2EE LIVE", "live");
    scheduleChaff();
  }
}

// --- WebSocket Connection Management ---
function ensureSocket() {
  if (ws && ws.readyState === WebSocket.OPEN) return Promise.resolve(ws);
  if (ws) {
    try { ws.close(); } catch {}
  }
  return new Promise((resolve, reject) => {
    sysLog("NET", `Opening WebSocket to ${wsUrl} (zero cookies, no storage)`);
    ws = new WebSocket(wsUrl);
    ws.onopen = () => {
      setStatus("Connected to RAM-only relay.", "live");
      setLivePill("CONNECTED", "live");
      sysLog("NET", "Relay WebSocket open. Starting live RTT monitor.");
      startPingLoop();
      resolve(ws);
    };
    ws.onmessage = e => {
      queue = queue
        .then(() => onRelayMessage(JSON.parse(e.data)))
        .catch(err => {
          sysLog("ALERT", `Crypto/protocol error: ${err?.message || "unknown"}`);
          endSession("Security check failed. Keys wiped and line closed.");
        });
    };
    ws.onerror = () => {
      sysLog("ALERT", "Relay WebSocket error.");
      reject(new Error("WebSocket connection failed"));
    };
    ws.onclose = () => {
      stopLoops();
      if (session) endSession("Disconnected from relay. Ephemeral keys destroyed.");
      else resetBeaconUI("Disconnected");
    };
  });
}

function tx(obj) {
  if (!ws || ws.readyState !== WebSocket.OPEN) return;
  ws.send(JSON.stringify(currentRoomId && !obj.type.startsWith("beacon-") && obj.type !== "ping"
    ? { ...obj, roomId: currentRoomId }
    : obj));
}

function startPingLoop() {
  clearInterval(pingTimer);
  const doPing = () => {
    if (ws?.readyState === WebSocket.OPEN) tx({ type: "ping", t: performance.now() });
  };
  doPing();
  pingTimer = setInterval(doPing, 5000);
}

function stopLoops() {
  clearInterval(pingTimer);
  clearTimeout(chaffTimer);
  pingTimer = null;
  chaffTimer = null;
}

// --- Cover Traffic (Chaff) Loop: Opt-in, 10-22s jitter (~1.5 MB/hr) ---
function scheduleChaff() {
  clearTimeout(chaffTimer);
  if (!chatLive || !session || !$("chaffToggle").checked) return;
  const delayMs = 10_000 + Math.floor(Math.random() * 12_000); // 10s - 22s jitter
  chaffTimer = setTimeout(() => {
    if (!chatLive || !session || !$("chaffToggle").checked) return;
    queue = queue.then(async () => {
      if (!chatLive || !session) return;
      const { iv, ct } = await session.encrypt({ kind: "chaff", pad: randHex(8) });
      tx({ type: "ciphertext", iv, ct });
      chaffSent++;
      $("tChaff").textContent = `${chaffSent} dummy frames`;
      syncCryptoTelemetry();
      sysLog("CHAFF", `Sent ${FRAME_BYTES}B dummy cover frame (masks typing/send timing)`);
      scheduleChaff();
    }).catch(() => {});
  }, delayMs);
}

// --- Per-Message 2-5s Burn Timer UI (Displayed Directly BELOW Each Message) ---
function appendEphemeralMessage(text, side, ttlMs, msgId) {
  const li = document.createElement("li");
  li.className = `msg-item ${side}`;
  if (msgId !== undefined) li.dataset.n = String(msgId);

  const bubble = document.createElement("div");
  bubble.className = "bubble";
  bubble.textContent = text;

  const timerWrap = document.createElement("div");
  timerWrap.className = "msg-timer-wrap";

  const meta = document.createElement("div");
  meta.className = "msg-timer-meta";

  const statusSpan = document.createElement("span");
  statusSpan.className = "msg-state";
  statusSpan.textContent = side === "me" ? "Sent • waiting for peer read" : `Reading • burns in ${(ttlMs / 1000).toFixed(1)}s`;

  const cdSpan = document.createElement("span");
  cdSpan.className = "countdown";
  cdSpan.textContent = side === "me" ? `${(ttlMs / 1000).toFixed(1)}s` : `🔥 ${(ttlMs / 1000).toFixed(1)}s`;

  meta.append(statusSpan, cdSpan);

  const track = document.createElement("div");
  track.className = "burn-track";
  const fill = document.createElement("div");
  fill.className = "burn-fill";
  track.append(fill);

  timerWrap.append(meta, track);
  li.append(bubble, timerWrap);
  $("log").append(li);
  li.scrollIntoView({ behavior: "smooth", block: "end" });

  const startCountdown = () => {
    if (li.dataset.burning === "1") return;
    li.dataset.burning = "1";
    const start = performance.now();
    statusSpan.textContent = side === "me" ? "Peer read • key destroyed" : "Key wiped • burning";

    const tick = () => {
      const elapsed = performance.now() - start;
      const remain = Math.max(0, ttlMs - elapsed);
      const pct = (remain / ttlMs) * 100;
      fill.style.width = `${pct.toFixed(1)}%`;
      cdSpan.textContent = `🔥 ${(remain / 1000).toFixed(1)}s`;
      if (remain <= 1500) cdSpan.classList.add("urgent");

      if (remain <= 0) {
        li.classList.add("burning-out");
        bubble.textContent = "";
        sysLog("BURN", `Message #${msgId ?? "?"} shredded from DOM after ${(ttlMs / 1000).toFixed(1)}s`);
        setTimeout(() => li.remove(), 360);
      } else {
        requestAnimationFrame(tick);
      }
    };
    requestAnimationFrame(tick);
  };

  if (side === "them") {
    if (document.hasFocus() && !document.hidden) {
      tx({ type: "burn", messageId: msgId });
      startCountdown();
    } else {
      statusSpan.textContent = "Focus window to read (timer paused)";
      pendingBurnQueue.push({ msgId, startCountdown });
    }
  }

  return { li, startCountdown };
}

function flushFocusedReads() {
  while (pendingBurnQueue.length && document.hasFocus() && !document.hidden) {
    const item = pendingBurnQueue.shift();
    tx({ type: "burn", messageId: item.msgId });
    item.startCountdown();
  }
}

// --- Entering a Private Ephemeral Room ---
async function enterPrivateRoom(roomId, secret, modeLabel) {
  resetBeaconUI("Closed (in room)");
  currentRoomId = roomId;
  mineConfirmed = false;
  theirsConfirmed = false;
  $("setup").hidden = true;
  $("incomingKnockCard").hidden = true;
  $("waitingCard").hidden = false;
  $("waitingText").textContent = "Waiting for peer to join encrypted room…";
  $("waitingDetail").textContent = `Mode: ${modeLabel} • Blinded Room Hash: ${roomId.slice(0, 12)}…`;
  $("tMode").textContent = modeLabel;
  $("tRoom").textContent = `${roomId.slice(0, 12)}…`;

  setPipeline(2);
  setLivePill("PAIRING", "warn");
  sysLog("CRYPTO", "Generating fresh ephemeral X25519 keypair in RAM");
  session = await createSession(secret);
  syncCryptoTelemetry();

  await ensureSocket();
  sysLog("PAIR", `Joining PBKDF2-blinded room ${roomId.slice(0, 12)}… (relay never sees code/phrase)`);
  tx({ type: "join", roomId });
}

// --- Relay Message Router ---
async function onRelayMessage(m) {
  if (m.type === "pong") {
    const rtt = Math.max(1, Math.round(performance.now() - m.t));
    $("tRtt").textContent = `${rtt} ms`;
    return;
  }

  // Public Beacon / Knock events
  if (m.type === "beacon-ready") {
    const mins = Math.round((m.ttlMs || 240_000) / 60_000);
    $("myKnockId").textContent = m.knockId;
    $("copyKnockBtn").hidden = false;
    $("closeBeaconBtn").hidden = false;
    setStatus(`Public Knock ID ${m.knockId} is live for ${mins} minutes.`, "live");
    setLivePill("BEACON LIVE", "live");
    sysLog("PAIR", `Public Knock ID ${m.knockId} registered in relay RAM (${mins}m TTL, public key only)`);
    return;
  }

  if (m.type === "beacon-closed") {
    resetBeaconUI("Closed");
    setStatus("Public Knock ID closed. You can create a new one after cooldown.", "");
    setLivePill("CONNECTED", "live");
    sysLog("PAIR", `Public Knock ID ${m.knockId} closed and wiped from relay RAM.`);
    return;
  }

  if (m.type === "beacon-expired") {
    resetBeaconUI("Expired");
    setStatus("Public Knock ID expired. Click Create to generate a new one.", "warn");
    setLivePill("CONNECTED", "live");
    sysLog("NET", `Public Knock ID ${m.knockId} expired and wiped from relay RAM.`);
    return;
  }

  if (m.type === "beacon-not-found") {
    setStatus(`Knock ID ${m.knockId} not found or expired.`, "warn");
    sysLog("ALERT", `Lookup failed: Knock ID ${m.knockId} not active on relay.`);
    return;
  }

  if (m.type === "beacon-found") {
    sysLog("PAIR", `Found Knock ID ${m.knockId} public key. Sealing private room invite via X25519…`);
    const privateRoomId = randHex(16);
    const privateSecret = randHex(24);
    const sealed = await sealKnock(m.pubKey, { roomId: privateRoomId, secret: privateSecret });
    tx({
      type: "beacon-knock",
      knockId: m.knockId,
      ephemPub: sealed.ephemPub,
      iv: sealed.iv,
      ct: sealed.ct
    });
    sysLog("CRYPTO", `Sent sealed knock envelope (fingerprint ${sealed.fingerprint}). Hopping to private room…`);
    await enterPrivateRoom(privateRoomId, privateSecret, `Public Knock (${m.knockId})`);
    $("waitingText").textContent = `Knock sent (${sealed.fingerprint}). Waiting for recipient to accept & hop…`;
    return;
  }

  if (m.type === "incoming-knock" && beacon) {
    const opened = await beacon.openKnock(m);
    pendingKnock = opened;
    $("knockerFp").textContent = opened.fingerprint;
    $("incomingKnockCard").hidden = false;
    setStatus("Incoming anonymous knock! Review and accept to hop.", "warn");
    sysLog("PAIR", `Decrypted incoming sealed knock (fingerprint ${opened.fingerprint}). Awaiting approval.`);
    return;
  }

  // Intrusion Canary Tripwire
  if (m.type === "intrusion-alert") {
    $("canaryAlert").hidden = false;
    setStatus("⚠️ Alert: 3rd party probed this room and was blocked!", "err");
    sysLog("ALERT", "CANARY TRIPWIRE: A 3rd socket attempted to join this occupied room and was rejected.");
    return;
  }

  // Recoverable beacon registration errors (do NOT kill session; re-enable button)
  if (m.type === "error" && ["beacon-cooldown", "beacon-rate-limited", "beacon-unavailable", "bad-beacon"].includes(m.code)) {
    resetBeaconUI("Not active");
    const friendly = {
      "beacon-cooldown": "Wait 30 seconds before creating another Public Knock ID.",
      "beacon-rate-limited": "Too many Knock IDs created recently. Wait a minute.",
      "beacon-unavailable": "Relay beacon pool is busy. Try again shortly.",
      "bad-beacon": "Could not register beacon."
    }[m.code];
    setStatus(friendly, "warn");
    sysLog("ALERT", `Beacon error (${m.code}): ${friendly}`);
    return;
  }

  // Private Room Handshake & Encrypted Traffic
  if (!session) return;

  if (m.type === "joined") {
    sysLog("NET", `Room joined (${m.peers}/2 peers present in relay RAM).`);
    return;
  }

  if (m.type === "peer-joined") {
    $("waitingText").textContent = "Peer joined! Performing X25519 key exchange…";
    sysLog("PAIR", "Peer connected! Sending ephemeral X25519 public key.");
    tx({ type: "signal", payload: session.publicKey });
    return;
  }

  if (m.type === "signal") {
    const { sasWords, sasEmojis } = await session.connect(m.payload);
    $("waitingCard").hidden = true;
    $("verify").hidden = false;
    $("sasEmojis").textContent = sasEmojis;
    $("sasWords").textContent = sasWords;
    setPipeline(3);
    setStatus("Compare verification codes with peer before chatting.", "warn");
    setLivePill("VERIFY SAS", "warn");
    sysLog("CRYPTO", `X25519 ECDH complete → HKDF-SHA256 derived directional ratchet keys + SAS (${sasEmojis})`);
    syncCryptoTelemetry();
    return;
  }

  if (m.type === "ciphertext") {
    const { n, envelope } = await session.decrypt(m);
    syncCryptoTelemetry();

    if (envelope.kind === "chaff") {
      sysLog("CHAFF", `Received & discarded ${FRAME_BYTES}B dummy cover frame (ratchet #${n})`);
      return;
    }

    if (envelope.kind === "confirm") {
      theirsConfirmed = true;
      sysLog("PAIR", "Peer confirmed verification code over encrypted channel.");
      tryUnlockChat();
      return;
    }

    if (envelope.kind === "rekey-init") {
      const { rekeyCount, replyPub64 } = await session.finishRekey(envelope.pub, true);
      const reply = await session.encrypt({ kind: "rekey-ack", pub: replyPub64 });
      tx({ type: "ciphertext", iv: reply.iv, ct: reply.ct });
      syncCryptoTelemetry();
      sysLog("CRYPTO", `DH Re-key #${rekeyCount} completed (post-compromise key refresh)`);
      return;
    }

    if (envelope.kind === "rekey-ack") {
      const { rekeyCount } = await session.finishRekey(envelope.pub, false);
      syncCryptoTelemetry();
      sysLog("CRYPTO", `DH Re-key #${rekeyCount} confirmed by peer (chains refreshed)`);
      return;
    }

    if (envelope.kind === "msg") {
      const ttl = Math.min(5000, Math.max(2000, Number(envelope.ttl) || 4000));
      sysLog("RX", `Decrypted ${FRAME_BYTES}B frame #${n} (key wiped) → burn timer ${(ttl / 1000).toFixed(1)}s`);
      appendEphemeralMessage(envelope.text, "them", ttl, n);
      return;
    }
  }

  if (m.type === "burn") {
    const el = $("log").querySelector(`.msg-item.me[data-n="${Number(m.messageId)}"]`);
    if (el && el._startBurn) {
      sysLog("BURN", `Peer confirmed read of msg #${m.messageId} → starting sender burn timer`);
      el._startBurn();
    }
    return;
  }

  if (m.type === "peer-left") {
    sysLog("NET", "Peer disconnected. Wiping all session keys from RAM.");
    endSession("Peer left. All keys wiped. Reload to start a new line.");
    return;
  }

  if (m.type === "error") {
    sysLog("ALERT", `Relay error: ${m.code}`);
    endSession(`Relay error: ${m.code}. Reload to start again.`);
  }
}

function tryUnlockChat() {
  if (!mineConfirmed || !theirsConfirmed) return;
  $("verify").hidden = true;
  setComposerReady(true);
  setStatus("Secure line verified. Messages auto-burn in 2–5 seconds.", "live");
  sysLog("CRYPTO", "Both peers confirmed. Encrypted burn chat unlocked.");
}

async function triggerRekey() {
  if (!session || !chatLive) return;
  const pub = await session.startRekey();
  const { iv, ct } = await session.encrypt({ kind: "rekey-init", pub });
  tx({ type: "ciphertext", iv, ct });
  realMsgSinceRekey = 0;
  sysLog("CRYPTO", "Initiated in-session X25519 DH Re-key for post-compromise security");
}

function endSession(msg) {
  stopLoops();
  setComposerReady(false);
  session?.burn();
  session = null;
  resetBeaconUI("Closed");
  currentRoomId = null;
  try { ws?.close(); } catch {}
  ws = null;
  setStatus(msg, "err");
  setLivePill("WIPED", "");
}

// --- UI Event Handlers ---
document.querySelectorAll(".tab").forEach(btn => {
  btn.onclick = () => {
    document.querySelectorAll(".tab").forEach(t => t.classList.remove("active"));
    btn.classList.add("active");
    const mode = btn.dataset.mode;
    ["deaddrop", "knock", "phrase"].forEach(m => {
      $(`panel-${m}`).hidden = m !== mode;
    });
  };
});

// Pre-fill a fresh Dead-Drop Code on load
$("ddCode").value = generateDeadDropCode();

$("genCodeBtn").onclick = () => {
  $("ddCode").value = generateDeadDropCode();
  sysLog("PAIR", "Generated fresh single-use Dead-Drop Code locally.");
};

$("copyCodeBtn").onclick = () => {
  navigator.clipboard.writeText($("ddCode").value.trim());
  sysLog("PAIR", "Copied Dead-Drop Code to clipboard (no URL or host leaked).");
};

$("startDeadDropBtn").onclick = async () => {
  const code = $("ddCode").value.trim();
  const pass = $("ddPass").value.trim();
  if (!code) return setStatus("Enter or generate a Dead-Drop Code first.", "warn");
  if (pass.length < 6) {
    return setStatus("Enter a shared passphrase (at least 6 characters) to prevent offline roomId guessing.", "warn");
  }
  $("ddPass").value = "";
  setStatus("Stretching code + passphrase via PBKDF2-SHA256 (300k rounds)…", "warn");
  sysLog("CRYPTO", "Deriving PBKDF2-hardened Room ID + secret locally (300,000 rounds)...");
  const { roomId, secret } = await deriveRendezvous(code, pass);
  await enterPrivateRoom(roomId, secret, "Dead-Drop Code");
};

$("openBeaconBtn").onclick = async () => {
  $("openBeaconBtn").disabled = true;
  try {
    sysLog("CRYPTO", "Generating ephemeral X25519 Public Beacon identity...");
    beacon = await createBeaconIdentity();
    await ensureSocket();
    tx({ type: "beacon-register", knockId: beacon.knockId, pubKey: beacon.pubKey });
  } catch (err) {
    resetBeaconUI("Not active");
    setStatus("Could not connect to relay for Public Knock ID.", "err");
  }
};

$("copyKnockBtn").onclick = () => {
  navigator.clipboard.writeText($("myKnockId").textContent.trim());
  sysLog("PAIR", "Copied Public Knock ID (contains zero secrets; safe to post publicly).");
};

$("closeBeaconBtn").onclick = () => {
  tx({ type: "beacon-close" });
  resetBeaconUI("Closed");
  sysLog("PAIR", "Requested relay to close Public Knock ID.");
};

$("sendKnockBtn").onclick = async () => {
  const target = $("targetKnockInput").value.trim().toUpperCase();
  if (!/^[A-Z2-9]{4}-[A-Z2-9]{4}$/.test(target)) {
    return setStatus("Knock ID must look like K7X2-9M4P.", "warn");
  }
  await ensureSocket();
  sysLog("PAIR", `Looking up public key for Knock ID ${target} on relay...`);
  tx({ type: "beacon-lookup", knockId: target });
};

$("acceptKnockBtn").onclick = async () => {
  if (!pendingKnock) return;
  const { roomId, secret, fingerprint } = pendingKnock;
  pendingKnock = null;
  sysLog("PAIR", `Accepted knock (${fingerprint}). Closing public beacon & hopping to private room.`);
  await enterPrivateRoom(roomId, secret, `Accepted Knock (${fingerprint})`);
};

$("rejectKnockBtn").onclick = () => {
  pendingKnock = null;
  $("incomingKnockCard").hidden = true;
  sysLog("PAIR", "Rejected incoming knock. Public Knock ID remains active.");
};

// Live 6-word floor indicator for Mutual Blind Phrase
$("blindPhrase").oninput = () => {
  const words = $("blindPhrase").value.trim().split(/\s+/).filter(Boolean).length;
  $("phraseCounter").textContent = `${words} / 6 words minimum`;
  $("phraseCounter").style.color = words >= 6 ? "var(--good)" : "var(--muted)";
};

$("startPhraseBtn").onclick = async () => {
  const phrase = $("blindPhrase").value.trim();
  const wordCount = phrase.split(/\s+/).filter(Boolean).length;
  if (wordCount < 6) {
    return setStatus(`Use at least 6 random words (currently ${wordCount}) to resist offline guessing.`, "warn");
  }
  $("blindPhrase").value = "";
  $("phraseCounter").textContent = "0 / 6 words minimum";
  setStatus("Deriving PBKDF2-hardened blind rendezvous locally (300k rounds)…", "warn");
  sysLog("CRYPTO", "Stretching 6+ word Mutual Phrase via PBKDF2-SHA256 (300k rounds)...");
  const { roomId, secret } = await deriveRendezvous(phrase, "");
  await enterPrivateRoom(roomId, secret, "Mutual Blind Phrase");
};

$("matchBtn").onclick = () => {
  $("matchBtn").disabled = true;
  queue = queue.then(async () => {
    if (!session) return;
    const { iv, ct } = await session.encrypt({ kind: "confirm" });
    tx({ type: "ciphertext", iv, ct });
    mineConfirmed = true;
    syncCryptoTelemetry();
    setStatus("Confirmed! Waiting for peer to confirm…", "warn");
    sysLog("PAIR", "Sent encrypted SAS confirmation to peer.");
    tryUnlockChat();
  }).catch(() => endSession("Confirmation failed. Line closed."));
};

$("composer").onsubmit = e => {
  e.preventDefault();
  const text = $("text").value.trim();
  const ttlMs = Number($("ttlSelect").value) || 4000;
  if (!text || !session || !chatLive) return;
  $("text").value = "";

  queue = queue.then(async () => {
    const { n, iv, ct, keyZeroed } = await session.encrypt({ kind: "msg", text, ttl: ttlMs });
    tx({ type: "ciphertext", iv, ct });
    syncCryptoTelemetry();
    sysLog("TX", `Padded to ${FRAME_BYTES}B → AES-256-GCM encrypted #${n} (keyZeroed=${keyZeroed}) • burn=${ttlMs / 1000}s`);
    const { li, startCountdown } = appendEphemeralMessage(text, "me", ttlMs, n);
    li._startBurn = startCountdown;

    if (++realMsgSinceRekey >= 10) {
      await triggerRekey();
    }
  }).catch(() => endSession("Send failed. Keys wiped."));
};

$("rekeyBtn").onclick = () => {
  queue = queue.then(() => triggerRekey()).catch(() => {});
};

$("chaffToggle").onchange = () => {
  if ($("chaffToggle").checked) {
    sysLog("CHAFF", "Cover traffic enabled (3KB dummy frames every 10–22s, ~1.5 MB/hr).");
    scheduleChaff();
  } else {
    clearTimeout(chaffTimer);
    sysLog("CHAFF", "Cover traffic paused.");
  }
};

$("toggleInspector").onclick = () => {
  const panel = $("inspector");
  const collapsed = panel.classList.toggle("collapsed");
  $("toggleInspector").setAttribute("aria-expanded", String(!collapsed));
};

$("clearFeedBtn").onclick = () => {
  $("sysFeed").replaceChildren();
};

$("burn").onclick = () => {
  endSession("Burned.");
  history.replaceState(null, "", "/");
  document.body.replaceChildren("🔥 All keys, memory, and messages burned. Close this tab.");
};

addEventListener("pagehide", () => {
  endSession("Closed.");
  document.body.replaceChildren("Closed. Keys destroyed.");
});

addEventListener("blur", () => document.body.classList.add("away"));
addEventListener("focus", () => {
  document.body.classList.remove("away");
  flushFocusedReads();
});
document.addEventListener("visibilitychange", () => {
  if (!document.hidden) flushFocusedReads();
});

// Initial telemetry boot log
sysLog("CRYPTO", "WebCrypto ready (X25519 + PBKDF2-300k + HKDF + AES-256-GCM). Zero storage mode active.");
sysLog("NET", `WebRTC disabled (no IP leak). Relay target: ${wsUrl}`);
