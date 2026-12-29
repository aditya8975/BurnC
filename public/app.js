import { createSession, createBeaconIdentity, sealKnock, randHex } from "./crypto.js";

const $ = id => document.getElementById(id);

let ws = null;
let session = null;
let beacon = null;
let pendingKnock = null;
let roomId = null;
let mineOk = false;
let theirsOk = false;
let live = false;
let ttlMode = "auto";
let queue = Promise.resolve();
let pingTimer = null;
let wmTimer = null;
let realSent = 0;
let peers = 0;
let baseRtt = null;
const unreadQueue = [];
const MAX_HOLD_MS = 20_000;

const isOnion = location.hostname.endsWith(".onion");
const wsUrl = location.origin.replace(/^http/, "ws") + "/ws";
$("sNet").textContent = isOnion ? "Tor .onion (IP hidden)" : `${location.host} (Relayed)`;

function log(text) {
  const li = document.createElement("li");
  li.textContent = `${new Date().toTimeString().slice(0, 8)} · ${text}`;
  $("sLog").append(li);
  while ($("sLog").children.length > 40) $("sLog").firstChild.remove();
  $("sLog").scrollTop = $("sLog").scrollHeight;
}

function setSafety(level, label) {
  const pill = $("safetyPill");
  pill.className = `safety-pill ${level}`;
  $("safetyLabel").textContent = label;
  $("sPeers").textContent = `${peers} / 2`;
  if (session) $("sKeys").textContent = String(session.getStats().keysZeroed);
}

function showOnly(viewId) {
  ["homeView", "knockView", "waitView", "verifyView"].forEach(id => {
    $(id).hidden = id !== viewId;
  });
}

function triggerDanger(reason) {
  setSafety("danger", "⚠️ Interference");
  $("dangerMsg").textContent = reason;
  $("danger").hidden = false;
  log(`DANGER: ${reason}`);
}

function showCurtain(title, msg, needBtn = false) {
  if (!live && !session) return;
  $("curtainTitle").textContent = title;
  $("curtainMsg").textContent = msg;
  $("resumeBtn").hidden = !needBtn;
  $("curtain").hidden = false;
}

function computeTtl(text) {
  if (ttlMode !== "auto") return Number(ttlMode) || 4000;
  const words = text.trim().split(/\s+/).filter(Boolean).length;
  return Math.min(45_000, Math.max(3000, Math.round((3000 + words * 250) / 500) * 500));
}

function resetCodeUI() {
  beacon = null;
  pendingKnock = null;
  $("myCode").hidden = true;
  $("copyBtn").hidden = true;
  $("cancelCodeBtn").hidden = true;
  $("codeHint").hidden = true;
  $("createBtn").hidden = false;
  $("createBtn").disabled = false;
}

function startWatermark() {
  clearInterval(wmTimer);
  $("watermark").hidden = false;
  const draw = () => {
    const t = `${(roomId || "BURN").slice(0, 6).toUpperCase()} · ${new Date().toTimeString().slice(0, 8)}`;
    $("watermark").textContent = Array(10).fill(`${t}     ${t}`).join("\n");
  };
  draw();
  wmTimer = setInterval(draw, 3000);
}

// --- WebSocket ---
function connectWs() {
  if (ws && ws.readyState === WebSocket.OPEN) return Promise.resolve(ws);
  if (ws) { try { ws.close(); } catch {} }
  return new Promise((resolve, reject) => {
    log(`Connecting to ${isOnion ? "Tor relay" : location.host}`);
    ws = new WebSocket(wsUrl);
    ws.onopen = () => {
      setSafety("safe", isOnion ? "Tor · Safe" : "Relay · Safe");
      clearInterval(pingTimer);
      const ping = () => ws?.readyState === WebSocket.OPEN && send({ type: "ping", t: performance.now() });
      ping();
      pingTimer = setInterval(ping, 4000);
      resolve(ws);
    };
    ws.onmessage = e => {
      queue = queue
        .then(() => onMsg(JSON.parse(e.data)))
        .catch(() => {
          triggerDanger("Message integrity failed. Possible tampering or replay attack.");
          teardown();
        });
    };
    ws.onerror = () => reject(new Error("ws-error"));
    ws.onclose = () => {
      clearInterval(pingTimer);
      clearInterval(wmTimer);
      peers = 0;
      if (session) {
        teardown();
        setSafety("warn", "Disconnected");
      } else {
        resetCodeUI();
      }
    };
  });
}

function send(obj) {
  if (!ws || ws.readyState !== WebSocket.OPEN) return;
  ws.send(JSON.stringify(
    roomId && !obj.type.startsWith("beacon-") && obj.type !== "ping"
      ? { ...obj, roomId }
      : obj
  ));
}

// --- Messages + Burn Timer Below Bubble + Hold-to-Pause ---
function addBubble(text, side, ttlMs, msgId) {
  const li = document.createElement("li");
  li.className = `msg ${side}`;
  if (msgId !== undefined) li.dataset.n = String(msgId);

  const b = document.createElement("div");
  b.className = "bubble";
  b.textContent = text;

  const wrap = document.createElement("div");
  wrap.className = "t-wrap";
  const meta = document.createElement("div");
  meta.className = "t-meta";
  const st = document.createElement("span");
  st.textContent = side === "me" ? "Sent" : "Hold to pause";
  const cd = document.createElement("span");
  cd.className = "t-cd";
  cd.textContent = `🔥 ${(ttlMs / 1000).toFixed(1)}s`;
  meta.append(st, cd);

  const bar = document.createElement("div");
  bar.className = "t-bar";
  const fill = document.createElement("div");
  fill.className = "t-fill";
  bar.append(fill);

  wrap.append(meta, bar);
  li.append(b, wrap);
  $("chat").append(li);
  li.scrollIntoView({ behavior: "smooth", block: "end" });

  let remain = ttlMs;
  let paused = false;
  let heldMs = 0;
  let last = 0;

  const holdStart = e => {
    if (li.dataset.burning !== "1" || heldMs >= MAX_HOLD_MS) return;
    if (e.cancelable) e.preventDefault();
    paused = true;
    li.classList.add("paused");
    cd.classList.add("paused");
    st.textContent = "Paused";
  };
  const holdEnd = () => {
    if (!paused) return;
    paused = false;
    li.classList.remove("paused");
    cd.classList.remove("paused");
    st.textContent = side === "me" ? "Read" : "Hold to pause";
  };
  b.addEventListener("pointerdown", holdStart);
  b.addEventListener("pointerup", holdEnd);
  b.addEventListener("pointercancel", holdEnd);
  b.addEventListener("pointerleave", holdEnd);

  const startBurn = () => {
    if (li.dataset.burning === "1") return;
    li.dataset.burning = "1";
    last = performance.now();
    st.textContent = side === "me" ? "Read" : "Hold to pause";

    const tick = now => {
      const dt = Math.max(0, now - last);
      last = now;
      if (paused) {
        heldMs += dt;
        if (heldMs >= MAX_HOLD_MS) holdEnd();
      } else {
        remain = Math.max(0, remain - dt);
      }
      fill.style.width = `${((remain / ttlMs) * 100).toFixed(1)}%`;
      cd.textContent = paused ? `⏸ ${(remain / 1000).toFixed(1)}s` : `🔥 ${(remain / 1000).toFixed(1)}s`;
      if (remain <= 1500 && !paused) cd.classList.add("urgent");

      if (remain <= 0) {
        li.classList.add("out");
        b.textContent = "";
        setTimeout(() => li.remove(), 320);
      } else {
        requestAnimationFrame(tick);
      }
    };
    requestAnimationFrame(tick);
  };

  if (side === "them") {
    if (document.hasFocus() && !document.hidden) {
      send({ type: "burn", messageId: msgId });
      startBurn();
    } else {
      st.textContent = "Focus to read";
      unreadQueue.push({ msgId, startBurn });
    }
  }
  return { li, startBurn };
}

function flushUnread() {
  while (unreadQueue.length && document.hasFocus() && !document.hidden) {
    const it = unreadQueue.shift();
    send({ type: "burn", messageId: it.msgId });
    it.startBurn();
  }
}

async function joinRoom(id, secret, waitTitle) {
  resetCodeUI();
  roomId = id;
  mineOk = false;
  theirsOk = false;
  peers = 1;
  showOnly("waitView");
  $("waitTitle").textContent = waitTitle;
  $("waitSub").textContent = "Exchanging encryption keys…";
  session = await createSession(secret);
  await connectWs();
  send({ type: "join", roomId });
  log("Entered isolated private room");
}

async function onMsg(m) {
  if (m.type === "pong") {
    const rtt = Math.max(1, Math.round(performance.now() - m.t));
    $("sPing").textContent = `${rtt} ms`;
    baseRtt = baseRtt === null ? rtt : Math.round(baseRtt * 0.8 + rtt * 0.2);
    if (live && rtt > 2000 && rtt > baseRtt * 3) {
      setSafety("warn", "Slow Network");
      log(`Latency spike: ${rtt}ms`);
    }
    return;
  }

  if (m.type === "beacon-ready") {
    $("myCode").textContent = m.knockId;
    $("myCode").hidden = false;
    $("copyBtn").hidden = false;
    $("cancelCodeBtn").hidden = false;
    $("codeHint").hidden = false;
    $("createBtn").hidden = true;
    log(`One-Time Code ${m.knockId} ready (4 min)`);
    return;
  }

  if (m.type === "beacon-closed" || m.type === "beacon-expired") {
    resetCodeUI();
    log(m.type === "beacon-expired" ? "Code expired" : "Code closed");
    return;
  }

  if (m.type === "beacon-not-found") {
    setSafety("warn", "Code Not Found");
    setTimeout(() => setSafety("safe", isOnion ? "Tor · Safe" : "Relay · Safe"), 2500);
    return;
  }

  if (m.type === "beacon-found") {
    const id = randHex(16);
    const sec = randHex(24);
    const sealed = await sealKnock(m.pubKey, { roomId: id, secret: sec });
    send({ type: "beacon-knock", knockId: m.knockId, ephemPub: sealed.ephemPub, iv: sealed.iv, ct: sealed.ct });
    await joinRoom(id, sec, "Waiting for acceptance…");
    return;
  }

  if (m.type === "incoming-knock" && beacon) {
    pendingKnock = await beacon.openKnock(m);
    $("knockEmoji").textContent = pendingKnock.fingerprint;
    showOnly("knockView");
    setSafety("warn", "Incoming Request");
    return;
  }

  if (m.type === "intrusion-alert") {
    triggerDanger("A 3rd person just tried to join your private chat and was blocked.");
    return;
  }

  if (m.type === "error" && ["beacon-cooldown", "beacon-rate-limited", "beacon-unavailable", "bad-beacon"].includes(m.code)) {
    resetCodeUI();
    setSafety("warn", m.code === "beacon-cooldown" ? "Wait 30s" : "Relay Busy");
    return;
  }

  if (!session) return;

  if (m.type === "peer-joined") {
    peers = 2;
    setSafety("safe", "2/2 · Handshaking");
    send({ type: "signal", payload: session.publicKey });
    return;
  }

  if (m.type === "signal") {
    const { sasEmojis } = await session.connect(m.payload);
    $("sasEmoji").textContent = sasEmojis;
    showOnly("verifyView");
    setSafety("warn", "Confirm Emojis");
    log("X25519 key exchange complete");
    return;
  }

  if (m.type === "ciphertext") {
    const { n, envelope } = await session.decrypt(m);
    $("sKeys").textContent = String(session.getStats().keysZeroed);

    if (envelope.kind === "capture-alert") {
      setSafety("danger", "⚠️ Capture Alert");
      log("Peer triggered screenshot/copy deterrent");
      return;
    }
    if (envelope.kind === "confirm") {
      theirsOk = true;
      tryStartChat();
      return;
    }
    if (envelope.kind === "rekey-init") {
      const { replyPub64 } = await session.finishRekey(envelope.pub, true);
      const ack = await session.encrypt({ kind: "rekey-ack", pub: replyPub64 });
      send({ type: "ciphertext", iv: ack.iv, ct: ack.ct });
      log("Keys rotated automatically");
      return;
    }
    if (envelope.kind === "rekey-ack") {
      await session.finishRekey(envelope.pub, false);
      log("Key rotation confirmed");
      return;
    }
    if (envelope.kind === "msg") {
      const ttl = Math.min(45_000, Math.max(2000, Number(envelope.ttl) || 4000));
      addBubble(envelope.text, "them", ttl, n);
    }
    return;
  }

  if (m.type === "burn") {
    const el = $("chat").querySelector(`.msg.me[data-n="${Number(m.messageId)}"]`);
    if (el && el._burn) el._burn();
    return;
  }

  if (m.type === "peer-left") {
    teardown();
    setSafety("warn", "Peer Left · Wiped");
    showOnly("waitView");
    $("waitTitle").textContent = "Chat Ended";
    $("waitSub").textContent = "The other person left. All keys were wiped.";
  }
}

function tryStartChat() {
  if (!mineOk || !theirsOk) return;
  showOnly("");
  live = true;
  $("composer").hidden = false;
  setSafety("safe", isOnion ? "Tor · 2/2 Safe" : "Safe · 2/2");
  startWatermark();
  $("msgInput").focus();
  log("Encrypted chat unlocked");
}

function teardown() {
  live = false;
  $("composer").hidden = true;
  clearInterval(pingTimer);
  clearInterval(wmTimer);
  $("watermark").hidden = true;
  session?.burn();
  session = null;
  roomId = null;
  peers = 0;
  resetCodeUI();
  try { ws?.close(); } catch {}
  ws = null;
}

function burnAll() {
  teardown();
  history.replaceState(null, "", "/");
  document.body.replaceChildren("🔥 Burned. Close this tab.");
}

function captureAlert(reason) {
  showCurtain("Capture Blocked", `${reason}. Screen hidden.`, true);
  setSafety("warn", "Capture Blocked");
  if (session && live) {
    queue = queue.then(async () => {
      const { iv, ct } = await session.encrypt({ kind: "capture-alert", reason });
      send({ type: "ciphertext", iv, ct });
    }).catch(() => {});
  }
}

// --- Copy / Paste / Screenshot Deterrents ---
["copy", "cut", "paste", "contextmenu", "dragstart"].forEach(ev => {
  document.addEventListener(ev, e => {
    if (e.target?.id === "joinInput") return;
    e.preventDefault();
  });
});

document.addEventListener("keydown", e => {
  const k = e.key?.toLowerCase();
  const mod = e.ctrlKey || e.metaKey;
  if (
    e.key === "PrintScreen" || e.key === "F12" ||
    (e.metaKey && e.shiftKey && ["3", "4", "5", "s"].includes(k)) ||
    (e.ctrlKey && e.shiftKey && ["i", "j", "c", "s"].includes(k)) ||
    (mod && ["p", "s", "u"].includes(k))
  ) {
    e.preventDefault();
    captureAlert("Screenshot shortcut detected");
    return;
  }
  if (live && mod && ["c", "v", "x", "a"].includes(k)) e.preventDefault();
});

addEventListener("blur", () => { if (live) showCurtain("Screen Hidden", "Return to this window to read.", false); });
addEventListener("focus", () => { if ($("resumeBtn").hidden) $("curtain").hidden = true; flushUnread(); });
document.addEventListener("visibilitychange", () => {
  if (document.hidden && live) showCurtain("Screen Hidden", "Return to this tab to read.", false);
  else if (!document.hidden) { if ($("resumeBtn").hidden) $("curtain").hidden = true; flushUnread(); }
});
$("resumeBtn").onclick = () => {
  $("curtain").hidden = true;
  if (live) setSafety("safe", isOnion ? "Tor · 2/2 Safe" : "Safe · 2/2");
};

// --- UI Actions ---
$("createBtn").onclick = async () => {
  $("createBtn").disabled = true;
  try {
    beacon = await createBeaconIdentity();
    await connectWs();
    send({ type: "beacon-register", knockId: beacon.knockId, pubKey: beacon.pubKey });
  } catch {
    resetCodeUI();
    setSafety("warn", "Offline");
  }
};

$("copyBtn").onclick = () => {
  navigator.clipboard.writeText($("myCode").textContent.trim());
  $("copyBtn").textContent = "Copied";
  setTimeout(() => ($("copyBtn").textContent = "Copy"), 1500);
};

$("cancelCodeBtn").onclick = () => {
  send({ type: "beacon-close" });
  resetCodeUI();
};

$("joinInput").oninput = e => {
  let v = e.target.value.toUpperCase().replace(/[^A-Z2-9]/g, "").slice(0, 8);
  if (v.length > 4) v = v.slice(0, 4) + "-" + v.slice(4);
  e.target.value = v;
};

$("joinBtn").onclick = async () => {
  const code = $("joinInput").value.trim().toUpperCase();
  if (!/^[A-Z2-9]{4}-[A-Z2-9]{4}$/.test(code)) {
    setSafety("warn", "Invalid Code");
    return;
  }
  await connectWs();
  send({ type: "beacon-lookup", knockId: code });
};

$("acceptBtn").onclick = async () => {
  if (!pendingKnock) return;
  const { roomId: id, secret } = pendingKnock;
  pendingKnock = null;
  await joinRoom(id, secret, "Opening private line…");
};

$("declineBtn").onclick = () => {
  pendingKnock = null;
  showOnly("homeView");
  setSafety("safe", isOnion ? "Tor · Safe" : "Relay · Safe");
};

$("unlockBtn").onclick = () => {
  $("unlockBtn").disabled = true;
  queue = queue.then(async () => {
    const { iv, ct } = await session.encrypt({ kind: "confirm" });
    send({ type: "ciphertext", iv, ct });
    mineOk = true;
    $("unlockBtn").textContent = "Waiting for peer…";
    tryStartChat();
  }).catch(burnAll);
};

$("mitmBtn").onclick = () => {
  triggerDanger("Emojis do not match! Possible Man-in-the-Middle attack. Burn everything now.");
};

document.querySelectorAll(".t-pill").forEach(btn => {
  btn.onclick = () => {
    document.querySelectorAll(".t-pill").forEach(b => b.classList.remove("active"));
    btn.classList.add("active");
    ttlMode = btn.dataset.ttl === "auto" ? "auto" : Number(btn.dataset.ttl);
  };
});

$("composer").onsubmit = e => {
  e.preventDefault();
  const text = $("msgInput").value.trim();
  if (!text || !session || !live) return;
  $("msgInput").value = "";
  const ttlMs = computeTtl(text);
  queue = queue.then(async () => {
    const { n, iv, ct } = await session.encrypt({ kind: "msg", text, ttl: ttlMs });
    send({ type: "ciphertext", iv, ct });
    const { li, startBurn } = addBubble(text, "me", ttlMs, n);
    li._burn = startBurn;
    if (++realSent >= 10) {
      realSent = 0;
      const pub = await session.startRekey();
      const rk = await session.encrypt({ kind: "rekey-init", pub });
      send({ type: "ciphertext", iv: rk.iv, ct: rk.ct });
    }
  }).catch(burnAll);
};

$("safetyPill").onclick = () => ($("statusSheet").hidden = false);
$("closeSheetBtn").onclick = () => ($("statusSheet").hidden = true);
$("statusSheet").onclick = e => { if (e.target === $("statusSheet")) $("statusSheet").hidden = true; };

$("burnBtn").onclick = burnAll;
$("dangerBurnBtn").onclick = burnAll;
$("dangerDismissBtn").onclick = () => ($("danger").hidden = true);
addEventListener("pagehide", teardown);
