"""
Sheafr launcher — run a room on your own computer.

    python launcher.py cloudflare     # public https://*.trycloudflare.com address
    python launcher.py tor            # hidden service  http://xxxx.onion  (guests use Tor Browser)

No argument: asks you to choose. The address exists only while this window is open.
Binaries are looked up next to this file / inside the PyInstaller bundle (bin/), then on PATH.
"""
import atexit
import os
import re
import secrets
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import webbrowser
from pathlib import Path

BASE = Path(getattr(sys, "_MEIPASS", Path(__file__).resolve().parent))
EXE = ".exe" if os.name == "nt" else ""

# Must be set before main.py is imported: it reads the admin token at import time.
ADMIN = secrets.token_urlsafe(24)
os.environ["SHEAFR_ADMIN_TOKEN"] = ADMIN

import uvicorn  # noqa: E402

import main  # noqa: E402

_cleanup = []


@atexit.register
def _shutdown():
    for fn in reversed(_cleanup):
        try:
            fn()
        except Exception:
            pass


def find_binary(name: str, extra_dirs=()) -> str | None:
    for d in (BASE / "bin", BASE, *extra_dirs):
        p = Path(d) / (name + EXE)
        if p.exists():
            return str(p)
    return shutil.which(name)


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def start_server(port: int):
    config = uvicorn.Config(main.app, host="127.0.0.1", port=port, log_level="warning",
                            ws_max_size=65536, access_log=False)   # never log who connects
    server = uvicorn.Server(config)
    threading.Thread(target=server.run, daemon=True).start()
    for _ in range(100):
        if server.started:
            return server
        time.sleep(0.1)
    sys.exit("Server failed to start.")


# ------------------------------------------------------------------ cloudflare
def tunnel_cloudflare(port: int) -> str:
    binary = find_binary("cloudflared")
    if not binary:
        sys.exit("cloudflared not found. Put cloudflared" + EXE + " in ./bin or on PATH "
                 "(https://github.com/cloudflare/cloudflared/releases).")
    proc = subprocess.Popen(
        [binary, "tunnel", "--url", f"http://127.0.0.1:{port}", "--no-autoupdate"],
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    _cleanup.append(proc.terminate)
    found: list[str] = []

    def reader():
        for line in proc.stdout:           # keep draining so the pipe never blocks
            for m in re.finditer(r"https://([a-z0-9-]+)\.trycloudflare\.com", line):
                if m.group(1) != "api" and not found:      # api.trycloudflare.com is Cloudflare's own endpoint
                    found.append(m.group(0))

    threading.Thread(target=reader, daemon=True).start()
    for _ in range(300):
        if found:
            return found[0]
        if proc.poll() is not None:
            sys.exit("cloudflared exited early.")
        time.sleep(0.1)
    sys.exit("Timed out waiting for the Cloudflare tunnel.")


# ------------------------------------------------------------------ tor
def tunnel_tor(port: int) -> str:
    try:
        from stem.control import Controller
        from stem.process import launch_tor_config
    except ImportError:
        sys.exit("Tor mode needs the 'stem' package:  pip install stem")
    tor = find_binary("tor", extra_dirs=[BASE / "bin" / "tor"])
    if not tor:
        sys.exit("tor not found. Put tor" + EXE + " in ./bin (Tor Expert Bundle) or on PATH.")

    data_dir = tempfile.mkdtemp(prefix="sheafr-tor-")
    _cleanup.append(lambda: shutil.rmtree(data_dir, ignore_errors=True))
    control_port = free_port()
    print("Starting Tor (first start can take a minute)…")
    proc = launch_tor_config(
        tor_cmd=tor, take_ownership=True, timeout=120,
        config={"ControlPort": str(control_port), "SocksPort": "0",
                "DataDirectory": data_dir, "CookieAuthentication": "1", "AvoidDiskWrites": "1"})
    _cleanup.append(proc.terminate)
    controller = Controller.from_port(port=control_port)
    controller.authenticate()
    _cleanup.append(controller.close)
    # Ephemeral service: the key lives only in memory and dies with this process.
    service = controller.create_ephemeral_hidden_service({80: port}, key_type="NEW",
                                                         key_content="ED25519-V3", await_publication=True)
    return f"http://{service.service_id}.onion"


# ------------------------------------------------------------------ main
def main_cli():
    mode = (sys.argv[1].lower() if len(sys.argv) > 1 else "").strip()
    if not mode and not find_binary("tor"):     # installed build without Tor: no question to ask
        mode = "cloudflare"
    while mode not in ("cloudflare", "tor"):
        mode = input("Host via [c]loudflare or [t]or? ").strip().lower()
        mode = {"c": "cloudflare", "t": "tor"}.get(mode, mode)

    port = free_port()
    start_server(port)
    public = tunnel_cloudflare(port) if mode == "cloudflare" else tunnel_tor(port)
    main.app.state.public_url = public

    host_url = f"http://127.0.0.1:{port}/#admin={ADMIN}"
    print("\n" + "=" * 64)
    print(f"  Sheafr is up ({mode}).")
    print(f"  Public address (exists only while this window is open):\n    {public}")
    if mode == "tor":
        print("  Guests must open invite links in Tor Browser.")
    print("\n  Your host page (keep private — it can create rooms):")
    print(f"    {host_url}")
    print("=" * 64 + "\n  Close this window or press Ctrl+C to destroy everything.\n")
    webbrowser.open(host_url)
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        print("\nShutting down — rooms and address destroyed.")


if __name__ == "__main__":
    main_cli()
