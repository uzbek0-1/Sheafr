"""
Sheafr server — a blind relay.

What the server knows : room id, a hash of an auth token, who is connected, ciphertext in transit.
What the server never knows : the link key, the passphrase, the encryption key, any plaintext.
What the server never keeps : messages. They are forwarded and forgotten.
"""
import asyncio
import hashlib
import hmac
import json
import os
import re
import secrets
import sys
import time
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, Header, HTTPException, WebSocket, WebSocketDisconnect
from fastapi.responses import FileResponse, JSONResponse, Response

# ---------------------------------------------------------------- config
BASE_DIR = Path(getattr(sys, "_MEIPASS", Path(__file__).resolve().parent))

MAX_ROOMS = 20            # a host laptop is not a data centre
MAX_MEMBERS = 10          # admitted + pending, host included
MAX_FAILS = 5             # wrong passphrase attempts before the room locks
MAX_FRAME = 24_000        # bytes per websocket frame
MAX_CIPHERTEXT = 16_000   # chars per encrypted message
RATE_BURST, RATE_WINDOW = 8, 5.0   # 8 messages / 5 seconds per member
PENDING_TIMEOUT = 120     # seconds a guest may wait for host approval
HOST_GRACE = 30           # seconds the room survives without its host
ALLOWED_TTL_HOURS = (1, 6, 24)
FAIL_DELAY = 1.0          # seconds * attempt number, per wrong passphrase

ADMIN_TOKEN = os.environ.get("SHEAFR_ADMIN_TOKEN") or secrets.token_urlsafe(24)
B64URL_32 = re.compile(r"^[A-Za-z0-9_-]{43}$")   # 32 bytes, base64url, no padding

rooms: dict[str, dict] = {}


# ---------------------------------------------------------------- helpers
def sha256(s: str) -> bytes:
    return hashlib.sha256(s.encode()).digest()


def clean_name(raw, fallback="guest") -> str:
    name = re.sub(r"[\x00-\x1f\x7f\u202a-\u202e\u2066-\u2069]", "", str(raw or ""))
    return name.strip()[:24] or fallback


def require_admin(token: str | None):
    if not token or not hmac.compare_digest(token.encode(), ADMIN_TOKEN.encode()):
        raise HTTPException(status_code=403, detail="forbidden")


async def send(member: dict, obj: dict) -> bool:
    try:
        await member["ws"].send_text(json.dumps(obj))
        return True
    except Exception:
        return False


def admitted(room: dict):
    return [m for m in room["members"].values() if m["status"] == "admitted"]


async def broadcast(room: dict, obj: dict):
    for m in admitted(room):
        await send(m, obj)


def roster(room: dict) -> dict:
    return {
        "type": "roster",
        "members": [{"id": m["id"], "name": m["name"], "host": m["host"]} for m in admitted(room)],
    }


def host_of(room: dict):
    for m in room["members"].values():
        if m["host"]:
            return m
    return None


async def close_room(room_id: str, reason: str):
    room = rooms.pop(room_id, None)
    if not room:
        return
    for m in list(room["members"].values()):
        await send(m, {"type": "closed", "reason": reason})
        try:
            await m["ws"].close()
        except Exception:
            pass
    room["members"].clear()


def rate_ok(member: dict) -> bool:
    now = time.monotonic()
    stamps = [t for t in member["stamps"] if now - t < RATE_WINDOW]
    member["stamps"] = stamps
    if len(stamps) >= RATE_BURST:
        return False
    stamps.append(now)
    return True


# ---------------------------------------------------------------- app
@asynccontextmanager
async def lifespan(_app):
    async def reaper():
        while True:
            await asyncio.sleep(15)
            now = time.time()
            for rid in [r for r, room in rooms.items() if room["expires"] < now]:
                await close_room(rid, "expired")

    task = asyncio.create_task(reaper())
    yield
    task.cancel()


app = FastAPI(lifespan=lifespan, docs_url=None, redoc_url=None, openapi_url=None)
app.state.public_url = None   # set by launcher once a tunnel is up

CSP = (
    "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
    "connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
)


@app.middleware("http")
async def security_headers(request, call_next):
    response: Response = await call_next(request)
    response.headers["Content-Security-Policy"] = CSP
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Cache-Control"] = "no-store"
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    return response


def static(name: str, media: str):
    return FileResponse(BASE_DIR / name, media_type=media)


@app.get("/")
def index():
    return static("index.html", "text/html")


@app.get("/app.js")
def app_js():
    return static("app.js", "text/javascript")


@app.get("/style.css")
def style_css():
    return static("style.css", "text/css")


@app.get("/health")
def health():
    return {"status": "ok"}


@app.get("/api/info")
def info(x_sheafr_admin: str | None = Header(default=None)):
    require_admin(x_sheafr_admin)
    return {"public_url": app.state.public_url, "ttl_hours": list(ALLOWED_TTL_HOURS)}


@app.post("/api/rooms")
def create_room(body: dict, x_sheafr_admin: str | None = Header(default=None)):
    """Only the machine owner (holding the admin token) can open rooms."""
    require_admin(x_sheafr_admin)
    auth, ttl = body.get("auth"), body.get("ttl_hours")
    if not isinstance(auth, str) or not B64URL_32.match(auth):
        raise HTTPException(400, "bad auth token")
    if ttl not in ALLOWED_TTL_HOURS:
        raise HTTPException(400, "bad ttl")
    if len(rooms) >= MAX_ROOMS:
        raise HTTPException(429, "too many rooms")

    room_id = secrets.token_urlsafe(12)
    host_secret = secrets.token_urlsafe(32)
    rooms[room_id] = {
        "id": room_id,
        "auth_hash": sha256(auth),
        "host_hash": sha256(host_secret),
        "expires": time.time() + ttl * 3600,
        "locked": False,
        "fails": 0,
        "members": {},
        "next_id": 1,
        "host_timer": None,
    }
    return {"room_id": room_id, "host_secret": host_secret, "expires_in": ttl * 3600}


# ---------------------------------------------------------------- websocket
@app.websocket("/ws/{room_id}")
async def ws_endpoint(ws: WebSocket, room_id: str):
    await ws.accept()
    room = rooms.get(room_id)
    member = None
    try:
        hello = json.loads(await asyncio.wait_for(ws.receive_text(), 10))
        if not room or not isinstance(hello, dict) or hello.get("type") != "hello":
            await ws.send_text(json.dumps({"type": "error", "code": "no_room"}))
            return

        # ---------- authenticate
        if hello.get("role") == "host":
            secret = hello.get("host_secret")
            if not isinstance(secret, str) or not hmac.compare_digest(sha256(secret), room["host_hash"]):
                await ws.send_text(json.dumps({"type": "error", "code": "forbidden"}))
                return
            old = host_of(room)
            if old:
                await send(old, {"type": "closed", "reason": "host_reconnected"})
                room["members"].pop(old["id"], None)
            if room["host_timer"]:
                room["host_timer"].cancel()
                room["host_timer"] = None
            member = {"id": 0, "ws": ws, "name": clean_name(hello.get("name"), "host"),
                      "status": "admitted", "host": True, "stamps": []}
            room["members"][0] = member
            await send(member, {"type": "welcome", "id": 0, "host": True,
                                "expires_in": int(room["expires"] - time.time()),
                                "locked": room["locked"]})
            for m in room["members"].values():
                if m["status"] == "pending":
                    await send(member, {"type": "join_request", "id": m["id"], "name": m["name"]})
            await broadcast(room, roster(room))
        else:
            # lock check and verification run with no await between them, so parallel
            # guessers cannot slip extra attempts past the limit.
            if room["locked"] or room["fails"] >= MAX_FAILS:
                await ws.send_text(json.dumps({"type": "error", "code": "locked"}))
                return
            token = hello.get("token")
            good = isinstance(token, str) and hmac.compare_digest(sha256(token), room["auth_hash"])
            if not good:
                room["fails"] += 1
                fails = room["fails"]
                if fails >= MAX_FAILS:
                    room["locked"] = True
                h = host_of(room)
                if h:
                    await send(h, {"type": "auth_failed", "count": fails, "max": MAX_FAILS,
                                   "locked": room["locked"]})
                await asyncio.sleep(min(fails, 5) * FAIL_DELAY)   # slow down guessing
                await ws.send_text(json.dumps({"type": "error", "code": "bad_auth"}))
                return
            if len(room["members"]) >= MAX_MEMBERS:
                await ws.send_text(json.dumps({"type": "error", "code": "full"}))
                return
            mid = room["next_id"]
            room["next_id"] += 1
            name = clean_name(hello.get("name"))
            if any(m["name"].lower() == name.lower() for m in room["members"].values()):
                name = f"{name[:20]} ({mid})"
            member = {"id": mid, "ws": ws, "name": name, "status": "pending", "host": False, "stamps": []}
            room["members"][mid] = member
            await send(member, {"type": "waiting", "timeout": PENDING_TIMEOUT})
            h = host_of(room)
            if h:
                await send(h, {"type": "join_request", "id": mid, "name": name})

            async def expire_pending(rid=room_id, m=member):
                await asyncio.sleep(PENDING_TIMEOUT)
                r = rooms.get(rid)
                if r and m["status"] == "pending" and r["members"].get(m["id"]) is m:
                    await send(m, {"type": "denied", "reason": "timeout"})
                    try:
                        await m["ws"].close()
                    except Exception:
                        pass

            asyncio.create_task(expire_pending())

        # ---------- main loop
        while True:
            raw = await ws.receive_text()
            if len(raw) > MAX_FRAME:
                await ws.close(code=1009)
                return
            try:
                msg = json.loads(raw)
            except ValueError:
                continue
            if not isinstance(msg, dict) or member["status"] != "admitted":
                continue            # pending guests may not speak
            kind = msg.get("type")

            if kind == "msg":
                data = msg.get("data")
                if not isinstance(data, str) or not data or len(data) > MAX_CIPHERTEXT:
                    continue
                if not rate_ok(member):
                    await send(member, {"type": "rate_limited"})
                    continue
                # sender id and name come from the server's own records, never from the client
                await broadcast(room, {"type": "msg", "from": member["id"],
                                       "name": member["name"], "data": data})

            elif kind == "burn":
                await broadcast(room, {"type": "burned", "from": member["id"], "name": member["name"]})

            elif member["host"]:
                target = room["members"].get(msg.get("id")) if isinstance(msg.get("id"), int) else None
                if kind == "admit" and target and target["status"] == "pending":
                    target["status"] = "admitted"
                    await send(target, {"type": "admitted", "id": target["id"],
                                        "expires_in": int(room["expires"] - time.time())})
                    await broadcast(room, roster(room))
                    await broadcast(room, {"type": "joined", "name": target["name"]})
                elif kind == "deny" and target and target["status"] == "pending":
                    await send(target, {"type": "denied", "reason": "host"})
                    await target["ws"].close()
                elif kind == "kick" and target and not target["host"]:
                    await send(target, {"type": "kicked"})
                    await target["ws"].close()
                elif kind == "lock":
                    room["locked"] = bool(msg.get("value"))
                    if not room["locked"]:
                        room["fails"] = 0
                    await send(member, {"type": "lock_state", "locked": room["locked"]})
                elif kind == "close":
                    await close_room(room_id, "host_closed")
                    return

    except (WebSocketDisconnect, asyncio.TimeoutError, json.JSONDecodeError):
        pass
    except Exception:
        pass
    finally:
        if room and member and room["members"].get(member["id"]) is member:
            was_admitted = member["status"] == "admitted"
            room["members"].pop(member["id"], None)
            if member["host"]:
                async def host_gone(rid=room_id):
                    await asyncio.sleep(HOST_GRACE)
                    r = rooms.get(rid)
                    if r and not host_of(r):
                        await close_room(rid, "host_left")

                room["host_timer"] = asyncio.create_task(host_gone())
                await broadcast(room, {"type": "host_away", "grace": HOST_GRACE})
            elif was_admitted:
                await broadcast(room, {"type": "left", "name": member["name"]})
            await broadcast(room, roster(room))
            h = host_of(room)
            if h and not was_admitted:
                await send(h, {"type": "request_gone", "id": member["id"]})


if __name__ == "__main__":
    import uvicorn

    port = int(os.environ.get("SHEAFR_PORT", "8000"))
    print(f"\n  Dev mode. Host page:  http://127.0.0.1:{port}/#admin={ADMIN_TOKEN}\n")
    uvicorn.run(app, host="127.0.0.1", port=port, ws_max_size=65536, log_level="warning")
