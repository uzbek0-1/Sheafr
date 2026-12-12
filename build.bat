@echo off
REM Run from the Sheafr folder. Put cloudflared.exe (and/or Tor files) in .\bin first.
cd /d "%~dp0"
py -m pip install -r requirements.txt pyinstaller
if errorlevel 1 goto fail
set BINARG=
if exist bin set BINARG=--add-data "bin;bin"
py -m PyInstaller --noconfirm --onefile --name Sheafr --icon sheafr.ico --icon sheafr.ico --add-data "index.html;." --add-data "app.js;." --add-data "style.css;." %BINARG% ^
  --hidden-import uvicorn.logging --hidden-import uvicorn.loops.auto --hidden-import uvicorn.protocols.http.auto ^
  --hidden-import uvicorn.protocols.websockets.auto --hidden-import uvicorn.lifespan.on ^
  --hidden-import websockets --collect-submodules websockets launcher.py
if errorlevel 1 goto fail
echo.
echo Done: dist\Sheafr.exe
pause
exit /b 0
:fail
echo.
echo BUILD FAILED - copy the messages above and send them to Claude.
pause
exit /b 1
