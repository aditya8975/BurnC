import { handle } from "./relay.js";

export default {
  fetch(req, env) {
    const url = new URL(req.url);
    if (url.pathname !== "/ws") return new Response("Not found", { status: 404 });
    if (req.headers.get("Upgrade") !== "websocket") return new Response(null, { status: 426 });
    if (req.headers.get("Origin") !== url.origin) return new Response(null, { status: 403 });
    return env.HUB.get(env.HUB.idFromName("hub")).fetch(req);
  }
};

export class ChatHub {
  fetch() {
    const [client, server] = Object.values(new WebSocketPair());
    server.accept(); // non-hibernating: rooms & beacons stay strictly in RAM
    handle(server);
    return new Response(null, { status: 101, webSocket: client });
  }
}
