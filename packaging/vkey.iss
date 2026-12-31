; Inno Setup user-level installer for vkey (%LOCALAPPDATA%, no UAC required)
#ifndef MyAppVersion
  #define MyAppVersion "0.2.4"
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
CloseApplications=yes
CloseApplicationsFilter=*.exe
RestartApplications=no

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
Filename: "{app}\{#MyAppExeName}"; Parameters: "{code:GetRunParams}"; Description: "启动 vkey"; Flags: nowait postinstall skipifsilent
Filename: "{app}\{#MyAppExeName}"; Parameters: "{code:GetRunParams}"; Flags: nowait; Check: IsSilentUpgradeRelaunch

[Code]
const
  WM_CLOSE = $0010;
  PROCESS_TERMINATE = $0001;
  PROCESS_QUERY_LIMITED_INFORMATION = $1000;
  ERROR_INSUFFICIENT_BUFFER = 122;
  MAX_PID_COUNT = 16384;
  MAX_IMAGE_PATH_LEN = 32768;

type
  TPidArray = array [0..16383] of DWORD;

function FindWindowExByTitle(hwndParent, hwndChildAfter: HWND; lpszClass: LongWord; lpszWindow: String): HWND;
  external 'FindWindowExW@user32.dll stdcall';
function GetWindowThreadProcessId(hWnd: HWND; var lpdwProcessId: DWORD): DWORD;
  external 'GetWindowThreadProcessId@user32.dll stdcall';
function OpenProcess(dwDesiredAccess: DWORD; bInheritHandle: BOOL; dwProcessId: DWORD): THandle;
  external 'OpenProcess@kernel32.dll stdcall';
function CloseHandle(hObject: THandle): BOOL;
  external 'CloseHandle@kernel32.dll stdcall';
function TerminateProcess(hProcess: THandle; uExitCode: UINT): BOOL;
  external 'TerminateProcess@kernel32.dll stdcall';
function QueryFullProcessImageNameW(hProcess: THandle; dwFlags: DWORD; lpExeName: String; var lpdwSize: DWORD): BOOL;
  external 'QueryFullProcessImageNameW@kernel32.dll stdcall';
function K32EnumProcesses(var Pids: TPidArray; cb: DWORD; var cbNeeded: DWORD): BOOL;
  external 'K32EnumProcesses@kernel32.dll stdcall';

var
  CapturedTargetExe: String;
  WasUiOpen: Boolean;
  WasDaemonRunning: Boolean;
  StoppedTargetExe: String;
  StoppedWasUiOpen: Boolean;
  StoppedWasDaemonRunning: Boolean;
  SucceededTargetExe: String;
  InstallSucceeded: Boolean;

function VkeyUiWindowTitle: String;
begin
  // Explicit Unicode escape for U+2014 EM DASH so title matching is immune to codepage issues.
  Result := 'VKey ' + #$2014 + ' Bitwarden & SSH Agent';
end;

function NormalizeWinPath(const RawPath: String): String;
begin
  Result := Trim(RawPath);
  if (Length(Result) > 4) and (Copy(Result, 1, 4) = '\\?\') then
    Delete(Result, 1, 4);
  StringChangeEx(Result, '/', '\', True);
end;

function GetProcessImagePathFromHandle(ProcHandle: THandle): String;
var
  Buf: String;
  Cap: Integer;
  BufLen: DWORD;
begin
  Result := '';
  if ProcHandle = 0 then
    Exit;
  Cap := 1024;
  while Cap <= MAX_IMAGE_PATH_LEN do
  begin
    SetLength(Buf, Cap);
    BufLen := DWORD(Cap);
    if QueryFullProcessImageNameW(ProcHandle, 0, Buf, BufLen) then
    begin
      if BufLen > 0 then
        Result := NormalizeWinPath(Copy(Buf, 1, Integer(BufLen)));
      Exit;
    end;
    if (DLLGetLastError <> ERROR_INSUFFICIENT_BUFFER) or (Cap >= MAX_IMAGE_PATH_LEN) then
      Exit;
    Cap := Cap * 2;
    if Cap > MAX_IMAGE_PATH_LEN then
      Cap := MAX_IMAGE_PATH_LEN;
  end;
end;

function GetProcessImagePath(Pid: DWORD): String;
var
  ProcHandle: THandle;
begin
  Result := '';
  if Pid = 0 then
    Exit;
  ProcHandle := OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, Pid);
  if ProcHandle = 0 then
    Exit;
  try
    Result := GetProcessImagePathFromHandle(ProcHandle);
  finally
    CloseHandle(ProcHandle);
  end;
end;

function IsTargetInstallExe(const ImagePath, TargetExe: String): Boolean;
begin
  Result := (ImagePath <> '') and (
    (CompareText(ImagePath, TargetExe) = 0) or
    (CompareText(ImagePath, TargetExe + '.old') = 0)
  );
end;

function HasTargetUiWindows(const TargetExe: String): Boolean;
var
  Hwnd: HWND;
  Pid: DWORD;
  Title: String;
begin
  Result := False;
  Title := VkeyUiWindowTitle;
  Hwnd := FindWindowExByTitle(0, 0, 0, Title);
  while Hwnd <> 0 do
  begin
    Pid := 0;
    GetWindowThreadProcessId(Hwnd, Pid);
    if IsTargetInstallExe(GetProcessImagePath(Pid), TargetExe) then
    begin
      Result := True;
      Exit;
    end;
    Hwnd := FindWindowExByTitle(0, Hwnd, 0, Title);
  end;
end;

function CloseTargetUiWindows(const TargetExe: String): Integer;
var
  Hwnd: HWND;
  Pid: DWORD;
  Title: String;
begin
  Result := 0;
  Title := VkeyUiWindowTitle;
  Hwnd := FindWindowExByTitle(0, 0, 0, Title);
  while Hwnd <> 0 do
  begin
    Pid := 0;
    GetWindowThreadProcessId(Hwnd, Pid);
    if IsTargetInstallExe(GetProcessImagePath(Pid), TargetExe) then
    begin
      if PostMessage(Hwnd, WM_CLOSE, 0, 0) then
        Result := Result + 1;
    end;
    Hwnd := FindWindowExByTitle(0, Hwnd, 0, Title);
  end;
end;

// Returns:
//   0  -> verified no processes matching TargetExe are running
//   1  -> at least one process matching TargetExe is running
//  -1  -> process enumeration failed or PID buffer was truncated
function QueryTargetProcessesState(const TargetExe: String): Integer;
var
  Pids: TPidArray;
  CbNeeded: DWORD;
  BufBytes: DWORD;
  Count: Integer;
  I: Integer;
begin
  CbNeeded := 0;
  BufBytes := DWORD(SizeOf(Pids));
  if not K32EnumProcesses(Pids, BufBytes, CbNeeded) then
  begin
    Result := -1;
    Exit;
  end;
  if CbNeeded >= BufBytes then
  begin
    Result := -1;
    Exit;
  end;
  Count := Integer(CbNeeded div 4);
  if Count > MAX_PID_COUNT then
    Count := MAX_PID_COUNT;
  for I := 0 to Count - 1 do
  begin
    if IsTargetInstallExe(GetProcessImagePath(Pids[I]), TargetExe) then
    begin
      Result := 1;
      Exit;
    end;
  end;
  Result := 0;
end;

// Terminates ONLY verified processes matching TargetExe using a single handle opened with both
// query and terminate rights so a PID cannot be reused between verification and termination.
function TerminateTargetProcesses(const TargetExe: String): Boolean;
var
  Pids: TPidArray;
  CbNeeded: DWORD;
  BufBytes: DWORD;
  Count: Integer;
  I: Integer;
  ProcHandle: THandle;
  ImgPath: String;
begin
  Result := True;
  CbNeeded := 0;
  BufBytes := DWORD(SizeOf(Pids));
  if not K32EnumProcesses(Pids, BufBytes, CbNeeded) then
  begin
    Result := False;
    Exit;
  end;
  if CbNeeded >= BufBytes then
  begin
    Result := False;
    Exit;
  end;
  Count := Integer(CbNeeded div 4);
  if Count > MAX_PID_COUNT then
    Count := MAX_PID_COUNT;
  for I := 0 to Count - 1 do
  begin
    if Pids[I] = 0 then
      Continue;
    // Fast read-only pre-filter avoids requesting PROCESS_TERMINATE on unrelated system processes.
    if not IsTargetInstallExe(GetProcessImagePath(Pids[I]), TargetExe) then
      Continue;
    ProcHandle := OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION or PROCESS_TERMINATE, False, Pids[I]);
    if ProcHandle <> 0 then
    begin
      try
        ImgPath := GetProcessImagePathFromHandle(ProcHandle);
        if IsTargetInstallExe(ImgPath, TargetExe) then
        begin
          if not TerminateProcess(ProcHandle, 1) then
            Result := False;
        end;
      finally
        CloseHandle(ProcHandle);
      end;
    end
    else
      Result := False;
  end;
end;

function GetRunParamsForUiState(UiWasOpen: Boolean): String;
begin
  if UiWasOpen then
    Result := '--background --minimized --reopen-ui'
  else
    Result := '--background --minimized';
end;

function GetRunParams(Param: String): String;
begin
  Result := GetRunParamsForUiState(WasUiOpen);
end;

function IsSilentUpgradeRelaunch: Boolean;
begin
  Result := WizardSilent and (WasUiOpen or WasDaemonRunning);
end;

function RestoreStoppedInstanceIfNeeded: Boolean;
var
  ResultCode: Integer;
begin
  if (StoppedTargetExe = '') or ((not StoppedWasUiOpen) and (not StoppedWasDaemonRunning)) then
  begin
    StoppedTargetExe := '';
    StoppedWasUiOpen := False;
    StoppedWasDaemonRunning := False;
    Result := True;
    Exit;
  end;

  if FileExists(StoppedTargetExe) and
     Exec(StoppedTargetExe, GetRunParamsForUiState(StoppedWasUiOpen), '', SW_SHOWNORMAL, ewNoWait, ResultCode) then
  begin
    StoppedTargetExe := '';
    StoppedWasUiOpen := False;
    StoppedWasDaemonRunning := False;
    Result := True;
  end
  else
    Result := False;
end;

function PrepareToInstall(var NeedsRestart: Boolean): String;
var
  TargetExe: String;
  HelperExe: String;
  ProcState: Integer;
  ResultCode: Integer;
  WaitCount: Integer;
begin
  Result := '';
  TargetExe := NormalizeWinPath(ExpandConstant('{app}\{#MyAppExeName}'));

  // Capture initial running state bound to TargetExe. If the user retries with a different target
  // directory after stopping a previous directory's instance, restore that earlier instance first
  // so switching install paths never strands the previous installation stopped.
  if (CapturedTargetExe = '') or (CompareText(CapturedTargetExe, TargetExe) <> 0) then
  begin
    if (StoppedTargetExe <> '') and (CompareText(StoppedTargetExe, TargetExe) <> 0) then
    begin
      if not RestoreStoppedInstanceIfNeeded then
      begin
        Result := '无法恢复先前已关闭的 VKey 实例，请手动重新启动原位置的 VKey 后重试安装。';
        Exit;
      end;
    end;

    ProcState := QueryTargetProcessesState(TargetExe);
    if ProcState < 0 then
    begin
      Result := '无法确认正在运行的 VKey 进程状态，请先从系统托盘完全退出 VKey 后重试安装。';
      Exit;
    end;
    CapturedTargetExe := TargetExe;
    WasUiOpen := HasTargetUiWindows(TargetExe);
    WasDaemonRunning := (ProcState > 0);
  end;

  // 1. Close verified GUI windows belonging to {app} BEFORE stopping vkey-daemon so the old GUI
  //    never displays a transient daemon-disconnect error during an installer upgrade.
  if HasTargetUiWindows(TargetExe) then
  begin
    StoppedTargetExe := TargetExe;
    StoppedWasUiOpen := WasUiOpen;
    StoppedWasDaemonRunning := WasDaemonRunning;
    CloseTargetUiWindows(TargetExe);
    WaitCount := 0;
    while HasTargetUiWindows(TargetExe) and (WaitCount < 30) do
    begin
      Sleep(100);
      WaitCount := WaitCount + 1;
    end;
  end;

  // 2. Ask the running vkey-daemon in {app} to shut down gracefully via the NEW bundled binary
  //    extracted to {tmp} (never invoking `--shutdown` on an older on-disk binary), using
  //    `--shutdown-target` so the helper verifies the control pipe server belongs to {app} and
  //    launches with `ewNoWait` + bounded polling so the installer can never hang.
  ProcState := QueryTargetProcessesState(TargetExe);
  if ProcState < 0 then
  begin
    Result := '无法确认正在运行的 VKey 进程状态，请先从系统托盘完全退出 VKey 后重试安装。';
    Exit;
  end;
  if ProcState > 0 then
  begin
    StoppedTargetExe := TargetExe;
    StoppedWasUiOpen := WasUiOpen;
    StoppedWasDaemonRunning := WasDaemonRunning;
    try
      ExtractTemporaryFile('{#MyAppExeName}');
      HelperExe := ExpandConstant('{tmp}\{#MyAppExeName}');
      if FileExists(HelperExe) then
      begin
        Exec(HelperExe, '--shutdown-target="' + TargetExe + '"', '', SW_HIDE, ewNoWait, ResultCode);
        WaitCount := 0;
        while (QueryTargetProcessesState(TargetExe) > 0) and (WaitCount < 30) do
        begin
          Sleep(100);
          WaitCount := WaitCount + 1;
        end;
      end;
    except
      // Fall through to verified-handle termination if temporary extraction fails.
    end;
  end;

  // 3. Fallback: terminate ONLY verified handles belonging to {app}\vkey.exe (e.g. older versions
  //    or hung processes), never touching other installation directories.
  ProcState := QueryTargetProcessesState(TargetExe);
  if ProcState > 0 then
  begin
    TerminateTargetProcesses(TargetExe);
    WaitCount := 0;
    while (QueryTargetProcessesState(TargetExe) > 0) and (WaitCount < 20) do
    begin
      Sleep(100);
      WaitCount := WaitCount + 1;
    end;
  end;

  // 4. Fail explicitly if target processes are still running or enumeration failed.
  ProcState := QueryTargetProcessesState(TargetExe);
  if ProcState <> 0 then
    Result := '无法关闭正在运行的 VKey 进程，请先从系统托盘完全退出 VKey 后重试安装。';
end;

procedure CurStepChanged(CurStep: TSetupStep);
begin
  if CurStep = ssPostInstall then
  begin
    InstallSucceeded := True;
    SucceededTargetExe := NormalizeWinPath(ExpandConstant('{app}\{#MyAppExeName}'));
  end;
end;

procedure DeinitializeSetup();
begin
  // If installation was cancelled, failed, or ultimately succeeded on a different target path
  // than the instance we stopped, restore the stopped instance with its original UI state.
  if (StoppedTargetExe <> '') and (
    (not InstallSucceeded) or (CompareText(StoppedTargetExe, SucceededTargetExe) <> 0)
  ) then
    RestoreStoppedInstanceIfNeeded;
end;
