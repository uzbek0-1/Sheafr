#!/usr/bin/env bash
# Build a single-file executable. Run on the OS you want to target (use build.bat on Windows).
# Put binaries in ./bin first:  cloudflared(.exe)   and/or   tor(.exe) + its data files (Tor Expert Bundle).
set -e
python3 -m pip install -r requirements.txt pyinstaller
python3 -m PyInstaller --noconfirm --onefile --name Sheafr --icon sheafr.ico --icon sheafr.ico \
  --add-data "index.html:." --add-data "app.js:." --add-data "style.css:." \
  $( [ -d bin ] && echo --add-data "bin:bin" ) \
  --hidden-import uvicorn.logging --hidden-import uvicorn.loops.auto --hidden-import uvicorn.protocols.http.auto \
  --hidden-import uvicorn.protocols.websockets.auto --hidden-import uvicorn.lifespan.on --hidden-import websockets --collect-submodules websockets \
  launcher.py
echo "Done: dist/Sheafr"
