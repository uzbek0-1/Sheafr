"use strict";
/*
 * Sheafr client.
 *
 * Two secrets protect a room:
 *   1. the LINK KEY   – 256 random bits in the URL #fragment (browsers never send it to a server)
 *   2. the PASSPHRASE – chosen by the host, shared face to face
 * Both are stretched with PBKDF2 into one master secret; HKDF then splits it into
 *   - an auth token   (sent to the server, which stores only its hash)
 *   - an AES-256 key  (never leaves this browser)
 *   - a fingerprint   (shown so members can compare it out loud)
 * The server cannot derive the AES key from the auth token, and cannot guess the
 * passphrase because it never sees the link key.
 */

const $ = (id) => document.getElementById(id);
const te = new TextEncoder();
const td = new TextDecoder();
const PBKDF2_ITERATIONS = 600000;
const MAX_TEXT = 2000;

// ------------------------------------------------------------------ utils
const b64u = {
    enc(bytes) {
        let s = "";
        bytes.forEach((b) => (s += String.fromCharCode(b)));
        return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
    },
    dec(str) {
        const b = str.replace(/-/g, "+").replace(/_/g, "/");
        return Uint8Array.from(atob(b + "=".repeat((4 - (b.length % 4)) % 4)), (c) => c.charCodeAt(0));
    },
};

function toast(msg, ms = 3500) {
    const t = $("toast");
    t.textContent = msg;
    t.classList.add("show");
    clearTimeout(toast._t);
    toast._t = setTimeout(() => t.classList.remove("show"), ms);
}

const VIEWS = ["viewLanding", "viewHost", "viewJoin", "viewWaiting", "viewChat"];
function show(view) {
    VIEWS.forEach((v) => $(v).classList.toggle("hidden", v !== view));
}

// ------------------------------------------------------------------ state
const S = {
    ws: null, roomId: null, linkKey: null, encKey: null, fp: "",
    isHost: false, myId: null, admin: null, publicUrl: null,
    hostSecret: null, myName: "", hello: null, expiresAt: 0,
    timer: null, leaving: false, retries: 0, locked: false, inviteLink: "",
};

// ------------------------------------------------------------------ crypto
function normalizePass(p) {
    return p.normalize("NFKC").trim().replace(/\s+/g, " ");
}

async function deriveMaster(passphrase, linkKey) {
    const base = await crypto.subtle.importKey("raw", te.encode(normalizePass(passphrase)), "PBKDF2", false, ["deriveBits"]);
    const master = await crypto.subtle.deriveBits(
        { name: "PBKDF2", hash: "SHA-256", iterations: PBKDF2_ITERATIONS, salt: te.encode("sheafr-v2|" + linkKey) },
        base, 256);
    return crypto.subtle.importKey("raw", master, "HKDF", false, ["deriveBits"]);
}

async function hkdf(hk, label, bits) {
    return new Uint8Array(await crypto.subtle.deriveBits(
        { name: "HKDF", hash: "SHA-256", salt: new Uint8Array(0), info: te.encode("sheafr-v2/" + label) }, hk, bits));
}

async function authToken(hk) {
    return b64u.enc(await hkdf(hk, "auth", 256));
}

async function roomKeys(hk, roomId) {
    const raw = await hkdf(hk, "enc|" + roomId, 256);
    const fp = await hkdf(hk, "fp|" + roomId, 32);
    const hex = [...fp].map((b) => b.toString(16).padStart(2, "0")).join("").toUpperCase();
    return {
        encKey: await crypto.subtle.importKey("raw", raw, "AES-GCM", false, ["encrypt", "decrypt"]),
        fp: hex.slice(0, 4) + "-" + hex.slice(4),
    };
}

async function seal(text) {
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const ct = new Uint8Array(await crypto.subtle.encrypt(
        { name: "AES-GCM", iv, additionalData: te.encode(S.roomId) },
        S.encKey, te.encode(JSON.stringify({ t: text }))));
    const out = new Uint8Array(12 + ct.length);
    out.set(iv);
    out.set(ct, 12);
    return b64u.enc(out);
}

async function unseal(data) {
    const raw = b64u.dec(data);
    const pt = await crypto.subtle.decrypt(
        { name: "AES-GCM", iv: raw.slice(0, 12), additionalData: te.encode(S.roomId) },
        S.encKey, raw.slice(12));
    return String(JSON.parse(td.decode(pt)).t);
}

// ------------------------------------------------------------------ passphrase hint (never blocks)
function rateStrength(p) {
    const s = p.trim();
    if (!s) return { pct: 0, color: "var(--border)", text: "Choose something only you and your guests know. Say it in person or by voice — never send it with the link." };
    let pool = 0;
    if (/[a-z]/.test(s)) pool += 26;
    if (/[A-Z]/.test(s)) pool += 26;
    if (/[0-9]/.test(s)) pool += 10;
    if (/[^a-zA-Z0-9]/.test(s)) pool += 20;
    const bits = s.length * Math.log2(pool || 1);
    if (bits < 30) return { pct: 20, color: "var(--danger)", text: "Very easy to guess. Allowed — but the link plus this word is all a leaker would need." };
    if (bits < 45) return { pct: 45, color: "#ff9944", text: "Guessable. Longer or less obvious helps." };
    if (bits < 65) return { pct: 75, color: "#d4f84a", text: "Decent." };
    return { pct: 100, color: "var(--accent)", text: "Strong." };
}

// ------------------------------------------------------------------ websocket
function wsUrl() {
    return (location.protocol === "https:" ? "wss://" : "ws://") + location.host + "/ws/" + S.roomId;
}

const ERRORS = {
    no_room: "This room doesn't exist or has ended.",
    locked: "This room is locked.",
    bad_auth: "Wrong secret word (or the link is incomplete).",
    full: "This room is full.",
    forbidden: "Not allowed.",
};

function connect(hello) {
    S.hello = hello;
    S.leaving = false;
    const ws = new WebSocket(wsUrl());
    S.ws = ws;
    ws.onopen = () => ws.send(JSON.stringify(hello));
    ws.onmessage = (ev) => handle(JSON.parse(ev.data)).catch(() => addSystem("Could not process a message"));
    ws.onclose = () => {
        if (S.ws !== ws || S.leaving) return;
        if (S.isHost && S.encKey && S.retries < 10) {   // transient drop: host may come back within the grace period
            S.retries++;
            addSystem("Connection lost — reconnecting…");
            setTimeout(() => connect(S.hello), 3000);
        } else if (S.encKey) {
            endSession("Disconnected. Open the invite link again to rejoin.");
        }
    };
}

function send(obj) {
    if (S.ws && S.ws.readyState === WebSocket.OPEN) S.ws.send(JSON.stringify(obj));
}

async function handle(m) {
    switch (m.type) {
        case "error":
            if (m.code === "bad_auth") {
                resetJoinForm();
                $("joinStatus").textContent = ERRORS.bad_auth;
                $("joinStatus").classList.add("warn");
            } else {
                endSession(ERRORS[m.code] || "Connection refused.");
            }
            break;
        case "welcome":      // host connected
            S.myId = m.id;
            S.retries = 0;
            startTimer(m.expires_in);
            S.locked = m.locked;
            enterChat();
            break;
        case "waiting":
            show("viewWaiting");
            break;
        case "admitted":
            S.myId = m.id;
            startTimer(m.expires_in);
            enterChat();
            addSystem("The host let you in");
            break;
        case "denied":
            endSession(m.reason === "timeout" ? "The host didn't respond in time." : "The host declined your request.");
            break;
        case "kicked":
            endSession("You were removed from the room.");
            break;
        case "closed":
            endSession(m.reason === "expired" ? "Room expired and was destroyed."
                : m.reason === "host_reconnected" ? "Host reconnected elsewhere."
                : "Room closed. Nothing was kept.");
            break;
        case "roster":
            renderRoster(m.members);
            break;
        case "join_request":
            addRequest(m.id, m.name);
            break;
        case "request_gone":
            removeRequest(m.id);
            break;
        case "auth_failed":
            addSystem(`Failed join attempt ${m.count}/${m.max}` + (m.locked ? " — room locked" : ""));
            toast(m.locked ? "Too many wrong tries — room locked" : "Someone entered a wrong secret word");
            if (m.locked) setLockUi(true);
            break;
        case "lock_state":
            setLockUi(m.locked);
            break;
        case "joined":
            addSystem(`${m.name} joined`);
            break;
        case "left":
            addSystem(`${m.name} left`);
            break;
        case "host_away":
            addSystem(`Host disconnected — room closes in ${m.grace}s unless they return`);
            break;
        case "rate_limited":
            toast("Slow down");
            break;
        case "burned":
            document.querySelectorAll(`.message[data-sender="${Number(m.from)}"]`).forEach((el) => el.remove());
            addSystem(`${m.name} burned their messages`);
            break;
        case "msg": {
            let text;
            try {
                text = await unseal(m.data);
            } catch {
                addSystem("Could not decrypt a message (wrong key?)");
                return;
            }
            addMessage(m.from, m.name, text, m.from === S.myId);
            break;
        }
    }
}

// ------------------------------------------------------------------ UI: chat
function enterChat() {
    $("chatFp").textContent = S.fp;
    $("closeBtn").classList.toggle("hidden", !S.isHost);
    $("lockBtn").classList.toggle("hidden", !S.isHost);
    $("leaveBtn").classList.toggle("hidden", S.isHost);
    setLockUi(S.locked);
    show("viewChat");
    if (!$("messages").children.length) addSystem("Connected · Encrypted in your browser · The server cannot read this");
    $("messageInput").focus();
}

function addMessage(senderId, sender, text, own) {
    const box = $("messages");
    const div = document.createElement("div");
    div.className = "message" + (own ? " own" : "");
    div.dataset.sender = String(senderId);
    const a = document.createElement("div");
    a.className = "message-sender";
    a.textContent = sender;
    const b = document.createElement("div");
    b.className = "message-text";
    b.textContent = text;
    div.append(a, b);
    box.appendChild(div);
    box.scrollTop = box.scrollHeight;
}

function addSystem(text) {
    const box = $("messages");
    const div = document.createElement("div");
    div.className = "system-message";
    div.textContent = `— ${text} —`;
    box.appendChild(div);
    box.scrollTop = box.scrollHeight;
}

function renderRoster(members) {
    const el = $("roster");
    el.replaceChildren();
    members.forEach((m) => {
        const chip = document.createElement("span");
        const name = document.createElement("b");
        name.textContent = m.name + (m.host ? " ★" : "");
        chip.appendChild(name);
        if (S.isHost && !m.host) {
            const x = document.createElement("button");
            x.className = "btn-action leave";
            x.textContent = "×";
            x.title = "Remove " + m.name;
            x.addEventListener("click", () => send({ type: "kick", id: m.id }));
            chip.appendChild(x);
        }
        el.appendChild(chip);
        el.appendChild(document.createTextNode(" "));
    });
}

function addRequest(id, name) {
    if (!S.isHost || document.querySelector(`[data-req="${id}"]`)) return;
    const row = document.createElement("div");
    row.className = "request";
    row.dataset.req = String(id);
    const who = document.createElement("span");
    who.className = "who";
    who.textContent = `${name} wants to join`;
    const btns = document.createElement("span");
    const ok = document.createElement("button");
    ok.className = "btn-action ok";
    ok.textContent = "Admit";
    ok.addEventListener("click", () => { send({ type: "admit", id }); removeRequest(id); });
    const no = document.createElement("button");
    no.className = "btn-action burn";
    no.textContent = "Deny";
    no.addEventListener("click", () => { send({ type: "deny", id }); removeRequest(id); });
    btns.append(ok, no);
    row.append(who, btns);
    $("requests").appendChild(row);
    $("requests").classList.remove("hidden");
    toast(`${name} is asking to join`);
}

function removeRequest(id) {
    const row = document.querySelector(`[data-req="${id}"]`);
    if (row) row.remove();
    if (!$("requests").children.length) $("requests").classList.add("hidden");
}

function setLockUi(locked) {
    S.locked = locked;
    $("lockBtn").textContent = locked ? "Unlock" : "Lock";
}

function startTimer(seconds) {
    S.expiresAt = Date.now() + seconds * 1000;
    clearInterval(S.timer);
    const tick = () => {
        const r = Math.max(0, S.expiresAt - Date.now());
        const p = (n) => String(n).padStart(2, "0");
        $("burnTimer").textContent = `${p(Math.floor(r / 3600000))}:${p(Math.floor((r % 3600000) / 60000))}:${p(Math.floor((r % 60000) / 1000))}`;
    };
    tick();
    S.timer = setInterval(tick, 1000);
}

function endSession(message) {
    S.leaving = true;
    clearInterval(S.timer);
    if (S.ws) { try { S.ws.close(); } catch { /* already closed */ } }
    // wipe everything sensitive from memory and screen
    S.encKey = null; S.hostSecret = null; S.hello = null; S.linkKey = null;
    S.inviteLink = ""; S.ws = null; S.roomId = null; S.isHost = false;
    $("messages").replaceChildren();
    $("roster").replaceChildren();
    $("requests").replaceChildren();
    $("requests").classList.add("hidden");
    $("inviteLink").textContent = "";
    $("inviteBox").classList.add("hidden");
    ["hostPass", "joinPass", "messageInput"].forEach((i) => ($(i).value = ""));
    show("viewLanding");
    $("landingNote").textContent = message || "";
}

function resetJoinForm() {
    $("joinBtn").disabled = false;
    $("joinBtn").textContent = "Join Room →";
    $("joinPass").value = "";
    show("viewJoin");
    if (S.ws) { S.leaving = true; try { S.ws.close(); } catch { /* ignore */ } }
}

// ------------------------------------------------------------------ actions
async function createRoom() {
    const pass = $("hostPass").value;
    if (!normalizePass(pass)) { toast("Enter a secret word first"); return; }
    const name = $("hostName").value.trim() || "Host";
    const btn = $("createBtn");
    btn.disabled = true;
    $("createStatus").textContent = "Deriving keys… (this is deliberately slow)";
    try {
        const linkKey = b64u.enc(crypto.getRandomValues(new Uint8Array(32)));
        const hk = await deriveMaster(pass, linkKey);
        const res = await fetch("/api/rooms", {
            method: "POST",
            headers: { "Content-Type": "application/json", "X-Sheafr-Admin": S.admin },
            body: JSON.stringify({ auth: await authToken(hk), ttl_hours: Number($("hostTtl").value) }),
        });
        if (!res.ok) throw new Error(res.status === 429 ? "Too many rooms open" : "Server refused");
        const data = await res.json();
        const keys = await roomKeys(hk, data.room_id);
        Object.assign(S, { roomId: data.room_id, linkKey, encKey: keys.encKey, fp: keys.fp,
                           isHost: true, hostSecret: data.host_secret, myName: name });
        S.inviteLink = `${S.publicUrl || location.origin}/#r=${data.room_id}&k=${linkKey}`;
        $("inviteLink").textContent = S.inviteLink;
        $("inviteBox").classList.remove("hidden");
        $("hostPass").value = "";
        connect({ type: "hello", role: "host", host_secret: data.host_secret, name });
    } catch (e) {
        $("createStatus").textContent = e.message || "Could not create room";
    } finally {
        btn.disabled = false;
    }
}

async function joinRoom() {
    const pass = $("joinPass").value;
    if (!normalizePass(pass)) { toast("Enter the secret word"); return; }
    const name = $("joinName").value.trim() || "Guest";
    $("joinBtn").disabled = true;
    $("joinBtn").textContent = "Deriving keys…";
    $("joinStatus").classList.remove("warn");
    $("joinStatus").textContent = "";
    try {
        const hk = await deriveMaster(pass, S.linkKey);
        const keys = await roomKeys(hk, S.roomId);
        S.encKey = keys.encKey;
        S.fp = keys.fp;
        $("waitFp").textContent = keys.fp;
        $("joinPass").value = "";
        connect({ type: "hello", role: "guest", token: await authToken(hk), name });
    } catch {
        $("joinBtn").disabled = false;
        $("joinBtn").textContent = "Join Room →";
        toast("Could not derive keys in this browser");
    }
}

async function sendMessage() {
    const input = $("messageInput");
    const text = input.value.trim().slice(0, MAX_TEXT);
    if (!text || !S.ws || S.ws.readyState !== WebSocket.OPEN) return;
    input.value = "";
    send({ type: "msg", data: await seal(text) });
}

async function copyInvite() {
    try {
        await navigator.clipboard.writeText(S.inviteLink);
        toast("Link copied — send the secret word separately!");
    } catch {
        const range = document.createRange();
        range.selectNodeContents($("inviteLink"));
        const sel = getSelection();
        sel.removeAllRanges();
        sel.addRange(range);
        toast("Press Ctrl+C to copy");
    }
}

// ------------------------------------------------------------------ boot
async function boot() {
    if (!window.crypto || !crypto.subtle) {
        show("viewLanding");
        $("landingNote").textContent = "This page needs a secure context (HTTPS, localhost, or Tor Browser) for encryption.";
        return;
    }
    const p = new URLSearchParams(location.hash.slice(1));
    const admin = p.get("admin"), roomId = p.get("r"), linkKey = p.get("k");
    history.replaceState(null, "", location.pathname);   // keep secrets out of history / screenshots

    if (admin) {
        try {
            const res = await fetch("/api/info", { headers: { "X-Sheafr-Admin": admin } });
            if (res.ok) {
                S.admin = admin;
                S.publicUrl = (await res.json()).public_url;
                show("viewHost");
                return;
            }
        } catch { /* fall through */ }
    }
    if (roomId && linkKey && /^[A-Za-z0-9_-]+$/.test(roomId) && /^[A-Za-z0-9_-]{43}$/.test(linkKey)) {
        S.roomId = roomId;
        S.linkKey = linkKey;
        show("viewJoin");
        return;
    }
    show("viewLanding");
    if (roomId || admin) $("landingNote").textContent = "That link looks incomplete or invalid.";
}

$("createBtn").addEventListener("click", createRoom);
$("joinBtn").addEventListener("click", joinRoom);
$("joinPass").addEventListener("keydown", (e) => { if (e.key === "Enter") joinRoom(); });
$("hostPass").addEventListener("keydown", (e) => { if (e.key === "Enter") createRoom(); });
$("hostPass").addEventListener("input", (e) => {
    const r = rateStrength(e.target.value);
    $("strengthBar").style.width = r.pct + "%";
    $("strengthBar").style.background = r.color;
    $("strengthText").textContent = r.text;
});
$("sendBtn").addEventListener("click", sendMessage);
$("messageInput").addEventListener("keydown", (e) => { if (e.key === "Enter") sendMessage(); });
$("copyBtn").addEventListener("click", copyInvite);
$("hideInviteBtn").addEventListener("click", () => $("inviteBox").classList.add("hidden"));
$("burnBtn").addEventListener("click", () => { send({ type: "burn" }); });
$("leaveBtn").addEventListener("click", () => endSession("You left the room."));
$("cancelWaitBtn").addEventListener("click", () => endSession("Cancelled."));
$("lockBtn").addEventListener("click", () => send({ type: "lock", value: !S.locked }));
$("closeBtn").addEventListener("click", () => {
    if (confirm("Close the room for everyone? This cannot be undone.")) send({ type: "close" });
});

boot();
