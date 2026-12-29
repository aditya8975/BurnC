# BurnLine v3 (`anon-burn-chat-v3`)

Single-purpose, mobile-first anonymous ephemeral chat over Tor `.onion`.
One flow: **Create a One-Time ID** → **Connect** → **Chat with 2–5s auto-burn timers**.

## Permanent `.onion` Address on Free Render (Never Changes!)
Render's free tier wipes `/tmp/hs` on sleep/redeploy, which normally changes your `.onion` URL every time. BurnLine v3 solves this at **$0 cost** using a single secret environment variable:

1. Deploy `anon-burn-chat-v3` on Render (it uses `render.yaml` automatically).
2. Open Render **Logs** on your first boot and copy the printed line:
   ```text
   TOR_HS_TAR_B64=H4sIAAAAAAAAA...
   ```
3. In Render Dashboard → **Environment** → click **Add Environment Variable**:
   - **Key:** `TOR_HS_TAR_B64`
   - **Value:** *(paste the base64 string — treat this like a private key, NEVER commit it to GitHub)*
4. Save & redeploy. On every future restart or sleep/wake, `start.sh` restores `/tmp/hs` before starting Tor, so **your `.onion` URL stays permanent forever**.

## Keeping It Awake 24/7 for Multiple Users (Free)
- One BurnLine instance handles **up to 200 active One-Time IDs and 1,000 simultaneous private 1-on-1 rooms (2,000 users)** on the exact same permanent `.onion` URL.
- To prevent Render's free tier from sleeping after 15 minutes of idle time, add a free monitor on **UptimeRobot** or **cron-job.org** to ping your public health URL (`https://<your-app>.onrender.com`) every **10 minutes**. That URL only returns `"ok"` and never touches Tor or chat traffic.

## Local Quick Start
```bash
npm install
npm run dev
# Open http://127.0.0.1:8080 in two tabs
```
