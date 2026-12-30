; Inno Setup user-level installer for vkey (%LOCALAPPDATA%, no UAC required)
#ifndef MyAppVersion
  #define MyAppVersion "0.2.0"
#endif
#ifndef SourceExe
  #define SourceExe "..\dist\vkey.exe"
#endif
#ifndef OutputDir
  #define OutputDir "..\dist"
#endif
#define MyAppName "vkey"
#define MyAppExeName "vkey.exe"

[Setup]
AppId={{8D7E6BFC-373C-9055-F249-40F921454DCC}
AppName={#MyAppName}
AppVersion={#MyAppVersion}
DefaultDirName={localappdata}\{#MyAppName}
DefaultGroupName={#MyAppName}
PrivilegesRequired=lowest
OutputDir={#OutputDir}
OutputBaseFilename=vkey-{#MyAppVersion}-windows-x86_64-setup
Compression=lzma2/ultra64
SolidCompression=yes
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
SetupIconFile=..\assets\vkey.ico
UninstallDisplayIcon={app}\vkey.ico

[Files]
Source: "{#SourceExe}"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\assets\vkey.ico"; DestDir: "{app}"; Flags: ignoreversion

[Icons]
Name: "{group}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"; IconFilename: "{app}\vkey.ico"
Name: "{autodesktop}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"; IconFilename: "{app}\vkey.ico"; Tasks: desktopicon

[Tasks]
Name: "desktopicon"; Description: "创建桌面快捷方式"; Flags: unchecked
Name: "autostart"; Description: "开机自动启动（静默驻留托盘）"; Flags: unchecked

[Registry]
Root: HKCU; Subkey: "Software\Microsoft\Windows\CurrentVersion\Run"; ValueType: string; ValueName: "vkey"; ValueData: """{app}\{#MyAppExeName}"" --background --minimized"; Tasks: autostart; Flags: uninsdeletevalue

[Run]
Filename: "{app}\{#MyAppExeName}"; Parameters: "--background --minimized"; Description: "启动 vkey"; Flags: nowait postinstall skipifsilent
