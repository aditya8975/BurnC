import http from "node:http";
import { readFileSync } from "node:fs";
import { WebSocketServer } from "ws";
import { handle } from "./src/relay.js";

const types = {
  "index.html": "text/html",
  "app.js": "text/javascript",
  "crypto.js": "text/javascript",
  "styles.css": "text/css"
};

// Cache static assets in RAM at startup to eliminate per-request disk I/O
const assetCache = new Map(
  Object.keys(types).map(name => [name, readFileSync("public/" + name)])
);

const headers = Object.fromEntries(
  readFileSync("public/_headers", "utf8")
    .split("\n")
    .filter(l => l.startsWith("  "))
    .map(l => [l.slice(0, l.indexOf(":")).trim(), l.slice(l.indexOf(":") + 1).trim()])
);

const server = http.createServer((req, res) => {
  const name = req.url.split("?")[0].slice(1) || "index.html";
  if (!assetCache.has(name)) return res.writeHead(404).end();
  res
    .writeHead(200, { ...headers, "Content-Type": types[name] + "; charset=utf-8" })
    .end(assetCache.get(name));
});

const wss = new WebSocketServer({ noServer: true, maxPayload: 16384 });

// Note: HTTP security headers (_headers / CSP) apply to document/script responses above,
// not WebSocket 101 Switching Protocols upgrade responses.
server.on("upgrade", (req, sock, head) => {
  const origin = req.headers.origin || "";
  const host = req.headers.host || "";
  const validOrigin = origin === `http://${host}` || origin === `https://${host}`;
  if (req.url !== "/ws" || !validOrigin) return sock.destroy();
  wss.handleUpgrade(req, sock, head, handle);
});

const bindHost = process.env.BIND_HOST || "127.0.0.1";
const listenPort = Number(process.env.CHAT_PORT || 8080);
server.listen(listenPort, bindHost, () => {
  console.log(`anon-burn-chat-v2.1 listening on http://${bindHost}:${listenPort}`);
});

// Optional health-check stub for hosts like Render that require a public port when Tor handles chat
if (process.env.PORT && Number(process.env.PORT) !== listenPort) {
  http.createServer((_, r) => r.end("ok")).listen(process.env.PORT, "0.0.0.0");
}
