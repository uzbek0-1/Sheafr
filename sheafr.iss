; Inno Setup script for Sheafr  (https://jrsoftware.org/isinfo.php)
; 1) run build_installer.bat   2) open this file in Inno Setup   3) press Compile (F9)
[Setup]
AppName=Sheafr
AppVersion=2.0
AppPublisher=Sheafr
DefaultDirName={autopf}\Sheafr
DefaultGroupName=Sheafr
PrivilegesRequired=lowest
OutputDir=installer
OutputBaseFilename=Sheafr-Setup
Compression=lzma2
SolidCompression=yes
SetupIconFile=sheafr.ico
UninstallDisplayIcon={app}\Sheafr.exe
ArchitecturesInstallIn64BitMode=x64compatible
DisableProgramGroupPage=yes

[Tasks]
Name: "desktopicon"; Description: "Create a desktop shortcut"; Flags: unchecked

[Files]
Source: "dist\Sheafr\*"; DestDir: "{app}"; Flags: recursesubdirs ignoreversion

[Icons]
Name: "{group}\Sheafr"; Filename: "{app}\Sheafr.exe"
Name: "{autodesktop}\Sheafr"; Filename: "{app}\Sheafr.exe"; Tasks: desktopicon

[Run]
Filename: "{app}\Sheafr.exe"; Description: "Start Sheafr now"; Flags: nowait postinstall skipifsilent
