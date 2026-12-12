# Sheafr

Private, temporary chat rooms that run on **your own computer**. No accounts, no servers
that keep anything, no third-party requests.

## Pillars
1. **Hide user data from third parties** – the server and tunnel only ever see ciphertext.
2. **Separate from commercial chats** – no accounts, analytics, fonts or scripts from anyone else.
3. **Control over your chats** – host approves every guest, can lock, kick and close; anyone can burn what they sent; rooms expire.
4. **Secure channels** – two secrets per room, rate limits, attempt lockout, server-stamped sender identity.

## How a room works
1. The host runs `Sheafr` (Cloudflare or Tor mode) and opens the host page it prints.
2. The host types a **secret word/phrase** and creates the room. The browser makes a random 256-bit **link key**.
3. The invite link looks like `…/#r=<room>&k=<link key>`. The `#` part never reaches any server.
4. The host tells guests the secret word **in person or by voice** — never alongside the link.
5. A guest opens the link, types the word, and waits. The host sees "Ann wants to join" → **Admit / Deny**.

Cryptography: PBKDF2-SHA256 (600k iterations, link key as salt) → HKDF → { auth token, AES-256-GCM key, fingerprint }.
The server stores only a hash of the auth token. It cannot derive the AES key, and it cannot brute-force the
passphrase because it never sees the link key. Messages are AES-GCM with a per-message IV, bound to the room id.

## Protections
- 5 wrong secret words → room locks (host is notified live); each failure is delayed longer.
- Server stores **no messages**. Sender id/name are stamped by the server; clients cannot spoof them.
- Room creation requires a host token that exists only on the host's machine.
- Strict CSP, no CORS, `no-store`, no referrer, no access logs, message size + rate limits.
- Host leaves for >30 s → room closes. Room lifetime 1 / 6 / 24 h, chosen by the host.

## What Sheafr does NOT protect against
- **A malicious host.** The host serves the page's JavaScript. Join only rooms run by people you trust.
- **Leaked link *and* a guessable secret word.** Host approval is the last line of defence; pick a good word.
- **Metadata.** Tunnel provider (Cloudflare) sees guest IPs, timing, sizes. Tor hides IPs but not that a room exists.
- **Guests who keep copies.** "Burn" removes messages from honest clients' screens; it can't force a modified client to forget.
- **A compromised computer** (host's or guest's), screenshots, shoulder-surfing.
- PBKDF2 is used because browsers don't ship Argon2; it slows but doesn't stop offline guessing of a weak word.

## Run from source
    pip install -r requirements.txt
    python launcher.py cloudflare      # needs cloudflared in ./bin or PATH
    python launcher.py tor             # needs tor (Tor Expert Bundle) in ./bin or PATH
    python main.py                     # local-only dev mode, prints a host URL

## Build the executable
Put `cloudflared(.exe)` and/or the Tor Expert Bundle contents in `./bin`, then `build.bat` (Windows) or `./build.sh`.
Unsigned PyInstaller binaries trigger SmartScreen/antivirus warnings — publish the source and release hashes.

## Notes
- Tor guests must use **Tor Browser**. Onion links are plain `http://`; the browser must treat them as a secure
  context for WebCrypto (Tor Browser does — verify on your build).
- Passphrase matching ignores extra spaces and Unicode form, but is case-sensitive.
- Refreshing the page loses the link key (it is stripped from the address bar on purpose); reopen the invite link.
