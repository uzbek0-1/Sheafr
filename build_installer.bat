@echo off
REM Step 1 of 2: build the app as a folder (faster start, fewer antivirus false alarms than one-file).
REM Step 2: open sheafr.iss in Inno Setup and press Compile (F9) -> installer\Sheafr-Setup.exe
cd /d "%~dp0"
py -m pip install -r requirements.txt pyinstaller
if errorlevel 1 goto fail
set BINARG=
if exist bin set BINARG=--add-data "bin;bin"
set ICONARG=
if exist sheafr.ico set ICONARG=--icon sheafr.ico
py -m PyInstaller --noconfirm --onedir --name Sheafr %ICONARG% --add-data "index.html;." --add-data "app.js;." --add-data "style.css;." %BINARG% ^
  --hidden-import uvicorn.logging --hidden-import uvicorn.loops.auto --hidden-import uvicorn.protocols.http.auto ^
  --hidden-import uvicorn.protocols.websockets.auto --hidden-import uvicorn.lifespan.on ^
  --hidden-import websockets --collect-submodules websockets launcher.py
if errorlevel 1 goto fail
echo.
echo Built dist\Sheafr\  -  now open sheafr.iss in Inno Setup and press Compile.
pause
exit /b 0
:fail
echo.
echo BUILD FAILED - copy the messages above and send them to Claude.
pause
exit /b 1
