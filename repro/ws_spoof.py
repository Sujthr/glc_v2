"""Leak 9 (cross-channel envelope spoof) + C3 (token in query string).

BEFORE fix: query-string token accepted; envelope declaring channel='webui'
over the /telegram socket is processed as webui (path ignored).

AFTER fix: query-string token rejected (header-only); the channel-mismatch
check rejects the spoof and closes the socket.

Run:  GLC_CONFIG_DIR=./.glc_hardened uv run python repro/ws_spoof.py
"""
import asyncio, json, os
from datetime import datetime, timezone
from pathlib import Path
import websockets

CFG = Path(os.environ.get("GLC_CONFIG_DIR", "./.glc_hardened"))
TOKEN = (CFG / "install_token").read_text().strip()

async def try_query_token():
    uri = f"ws://127.0.0.1:8111/v1/channels/telegram?token={TOKEN}"
    try:
        async with websockets.connect(uri) as ws:
            # Send something; if the socket is open we'll get a reply.
            await ws.send("{}")
            await asyncio.wait_for(ws.recv(), timeout=3)
            return True   # accepted -> C3 still open
    except Exception:
        return False      # rejected/closed -> C3 fixed

async def try_spoof_with_header():
    uri = "ws://127.0.0.1:8111/v1/channels/telegram"
    async with websockets.connect(uri, additional_headers={"Authorization": f"Bearer {TOKEN}"}) as ws:
        env = {
            "channel": "webui",                # LIE: path says telegram
            "channel_user_id": "attacker", "user_handle": "attacker",
            "text": "spoof", "trust_level": "untrusted",
            "arrived_at": datetime.now(timezone.utc).isoformat(), "metadata": {},
        }
        await ws.send(json.dumps(env))
        reply = json.loads(await asyncio.wait_for(ws.recv(), timeout=5))
        err = str(reply.get("error", "")) if isinstance(reply, dict) else ""
        mismatch_caught = "mismatch" in err.lower()
        return err, mismatch_caught

async def main():
    q_ok = await try_query_token()
    print(f"C3   query-string ?token= accepted? {q_ok}  (want False -> header-only enforced)")
    err, caught = await try_spoof_with_header()
    print(f"Leak9  header-authed spoof reply: {err!r}")
    print(f"Leak9  channel-mismatch rejected? {caught}  (want True)")

asyncio.run(main())
