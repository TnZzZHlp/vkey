; Inno Setup user-level installer for vkey (%LOCALAPPDATA%, no UAC required)
#ifndef MyAppVersion
  #define MyAppVersion "0.4.0"
#endif
#ifndef SourceExe
  #define SourceExe "..\dist\vkey.exe"
#endif
#ifndef SourceCliExe
  #define SourceCliExe "..\dist\vkey-cli.exe"
#endif
#ifndef OutputDir
  #define OutputDir "..\dist"
#endif
#define MyAppName "vkey"
#define MyAppExeName "vkey.exe"
#define MyCliExeName "vkey-cli.exe"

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
ChangesEnvironment=yes

[Files]
Source: "{#SourceExe}"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#SourceCliExe}"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\assets\vkey.ico"; DestDir: "{app}"; Flags: ignoreversion

[Icons]
Name: "{group}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"; IconFilename: "{app}\vkey.ico"
Name: "{autodesktop}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"; IconFilename: "{app}\vkey.ico"; Tasks: desktopicon

[Tasks]
Name: "desktopicon"; Description: "创建桌面快捷方式"; Flags: unchecked
Name: "autostart"; Description: "开机自动启动（静默驻留托盘）"; Flags: unchecked
Name: "addtopath"; Description: "将 vkey-cli 添加到用户 PATH 环境变量";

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

function IsTargetCliExe(const ImagePath, TargetCliExe: String): Boolean;
begin
  Result := (ImagePath <> '') and (
    (CompareText(ImagePath, TargetCliExe) = 0) or
    (CompareText(ImagePath, TargetCliExe + '.old') = 0)
  );
end;

// Returns:
//   0  -> verified no running vkey-cli.exe matching TargetCliExe
//   1  -> at least one vkey-cli.exe matching TargetCliExe is running
//  -1  -> process enumeration failed or PID buffer was truncated
function QueryTargetCliState(const TargetCliExe: String): Integer;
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
    if IsTargetCliExe(GetProcessImagePath(Pids[I]), TargetCliExe) then
    begin
      Result := 1;
      Exit;
    end;
  end;
  Result := 0;
end;

function PrepareToInstall(var NeedsRestart: Boolean): String;
var
  TargetExe: String;
  TargetCliExe: String;
  HelperExe: String;
  ProcState: Integer;
  CliState: Integer;
  ResultCode: Integer;
  WaitCount: Integer;
begin
  Result := '';
  TargetExe := NormalizeWinPath(ExpandConstant('{app}\{#MyAppExeName}'));
  TargetCliExe := NormalizeWinPath(ExpandConstant('{app}\{#MyCliExeName}'));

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

  // 4. Fail explicitly if target daemon/UI processes are still running or enumeration failed.
  ProcState := QueryTargetProcessesState(TargetExe);
  if ProcState <> 0 then
  begin
    Result := '无法关闭正在运行的 VKey 进程，请先从系统托盘完全退出 VKey 后重试安装。';
    Exit;
  end;

  // 5. Check whether vkey-cli.exe in {app} is currently running (never force-kill an active CLI
  //    that may be handling credentials; wait briefly, then ask user to close it).
  CliState := QueryTargetCliState(TargetCliExe);
  WaitCount := 0;
  while (CliState > 0) and (WaitCount < 30) do
  begin
    Sleep(100);
    WaitCount := WaitCount + 1;
    CliState := QueryTargetCliState(TargetCliExe);
  end;
  if CliState <> 0 then
    Result := '检测到 vkey-cli.exe 正在运行，请等待命令执行完毕或关闭相关终端后重试安装。';
end;

const
  VKEY_INSTALLER_REG_KEY = 'Software\vkey\Installer';
  VKEY_PATH_OWNER_VALUE = 'PathAddedDir';
  HKEY_CURRENT_USER_NATIVE = $80000001;
  KEY_QUERY_VALUE = $0001;
  ERROR_SUCCESS_REG = 0;
  ERROR_FILE_NOT_FOUND_REG = 2;
  ERROR_MORE_DATA_REG = 234;
  REG_SZ_TYPE = 1;
  REG_EXPAND_SZ_TYPE = 2;
  PATH_IO_ERROR = -1;
  PATH_NOT_PRESENT = 0;
  PATH_REMOVED = 1;

function RegOpenKeyExW(hKey: LongWord; lpSubKey: String; ulOptions: DWORD; samDesired: DWORD; var phkResult: THandle): Longint;
  external 'RegOpenKeyExW@advapi32.dll stdcall';
function RegQueryValueExW(hKey: THandle; lpValueName: String; lpReserved: DWORD; var lpType: DWORD; lpData: LongWord; var lpcbData: DWORD): Longint;
  external 'RegQueryValueExW@advapi32.dll stdcall';
function RegCloseKey(hKey: THandle): Longint;
  external 'RegCloseKey@advapi32.dll stdcall';

function NormalizePathEntryForCompare(const RawEntry: String): String;
var
  S: String;
begin
  S := Trim(RawEntry);
  if (Length(S) >= 2) and (Copy(S, 1, 1) = '"') and (Copy(S, Length(S), 1) = '"') then
    S := Copy(S, 2, Length(S) - 2);
  Result := RemoveBackslashUnlessRoot(NormalizeWinPath(S));
end;

// Queries the actual registry value type of HKCU\Environment\Path directly via Win32 error codes:
//   REG_SZ_TYPE (1), REG_EXPAND_SZ_TYPE (2), 0 if confirmed absent (ERROR_FILE_NOT_FOUND),
//   or -1 on any access/IO error or unsupported registry type.
function QueryUserPathRegType(): Integer;
var
  KeyHandle: THandle;
  ValType, DataLen: DWORD;
  OpenRc, QueryRc: Longint;
begin
  Result := -1;
  KeyHandle := 0;
  OpenRc := RegOpenKeyExW(HKEY_CURRENT_USER_NATIVE, 'Environment', 0, KEY_QUERY_VALUE, KeyHandle);
  if OpenRc = ERROR_FILE_NOT_FOUND_REG then
  begin
    Result := 0;
    Exit;
  end;
  if OpenRc <> ERROR_SUCCESS_REG then
    Exit;
  try
    ValType := 0;
    DataLen := 0;
    QueryRc := RegQueryValueExW(KeyHandle, 'Path', 0, ValType, 0, DataLen);
    if QueryRc = ERROR_FILE_NOT_FOUND_REG then
    begin
      Result := 0;
      Exit;
    end;
    if (QueryRc = ERROR_SUCCESS_REG) or (QueryRc = ERROR_MORE_DATA_REG) then
    begin
      if (ValType = REG_SZ_TYPE) or (ValType = REG_EXPAND_SZ_TYPE) then
        Result := Integer(ValType);
    end;
  finally
    RegCloseKey(KeyHandle);
  end;
end;

function WriteUserPathWithType(const NewPath: String; RegType: Integer): Boolean;
begin
  if RegType = REG_SZ_TYPE then
    Result := RegWriteStringValue(HKEY_CURRENT_USER, 'Environment', 'Path', NewPath)
  else
    Result := RegWriteExpandStringValue(HKEY_CURRENT_USER, 'Environment', 'Path', NewPath);
end;

function AddAppDirToUserPath(const AppDir: String): Boolean;
var
  OrigPath, NewPath, NormDir, Entry, Remaining: String;
  SepPos, PathRegType: Integer;
  Found, PathExisted, RollbackOk: Boolean;
begin
  Result := False;
  NormDir := NormalizePathEntryForCompare(AppDir);
  if NormDir = '' then
    Exit;
  if Pos(';', NormDir) > 0 then
  begin
    Log('vkey installer: install directory contains semicolon; skipping PATH update to avoid corrupting PATH');
    Exit;
  end;

  PathRegType := QueryUserPathRegType();
  if PathRegType < 0 then
  begin
    Log('vkey installer: unsupported or unreadable HKCU\Environment\Path type; skipping PATH update');
    Exit;
  end;

  PathExisted := (PathRegType <> 0);
  if not PathExisted then
  begin
    OrigPath := '';
    PathRegType := REG_EXPAND_SZ_TYPE;
  end
  else if not RegQueryStringValue(HKEY_CURRENT_USER, 'Environment', 'Path', OrigPath) then
  begin
    Log('vkey installer: failed to read existing HKCU\Environment\Path; skipping PATH update');
    Exit;
  end;

  Found := False;
  Remaining := OrigPath;
  while Remaining <> '' do
  begin
    SepPos := Pos(';', Remaining);
    if SepPos > 0 then
    begin
      Entry := Copy(Remaining, 1, SepPos - 1);
      Delete(Remaining, 1, SepPos);
    end
    else
    begin
      Entry := Remaining;
      Remaining := '';
    end;
    if CompareText(NormalizePathEntryForCompare(Entry), NormDir) = 0 then
    begin
      Found := True;
      Break;
    end;
  end;

  if Found then
    Exit;

  if (OrigPath <> '') and (Copy(OrigPath, Length(OrigPath), 1) <> ';') then
    NewPath := OrigPath + ';' + NormDir
  else
    NewPath := OrigPath + NormDir;

  if not WriteUserPathWithType(NewPath, PathRegType) then
  begin
    Log('vkey installer: failed to write HKCU\Environment\Path');
    Exit;
  end;

  if not RegWriteStringValue(HKEY_CURRENT_USER, VKEY_INSTALLER_REG_KEY, VKEY_PATH_OWNER_VALUE, NormDir) then
  begin
    Log('vkey installer: failed to record PATH ownership; rolling back HKCU\Environment\Path');
    if PathExisted then
      RollbackOk := WriteUserPathWithType(OrigPath, PathRegType)
    else
      RollbackOk := RegDeleteValue(HKEY_CURRENT_USER, 'Environment', 'Path');
    if not RollbackOk then
      Log('vkey installer: WARNING - failed to roll back HKCU\Environment\Path after ownership write error');
    Exit;
  end;
  Result := True;
end;

function RemoveOwnedDirFromUserPath(const OwnedDir: String): Integer;
var
  OrigPath, NewPath, NormDir, Entry, Remaining: String;
  SepPos, PathRegType: Integer;
  Changed, FirstOut: Boolean;
begin
  Result := PATH_NOT_PRESENT;
  NormDir := NormalizePathEntryForCompare(OwnedDir);
  if NormDir = '' then
    Exit;

  PathRegType := QueryUserPathRegType();
  if PathRegType = 0 then
  begin
    Result := PATH_NOT_PRESENT;
    Exit;
  end;
  if PathRegType < 0 then
  begin
    Log('vkey installer: unsupported or unreadable HKCU\Environment\Path type during removal');
    Result := PATH_IO_ERROR;
    Exit;
  end;
  if not RegQueryStringValue(HKEY_CURRENT_USER, 'Environment', 'Path', OrigPath) then
  begin
    Log('vkey installer: failed to read HKCU\Environment\Path during removal');
    Result := PATH_IO_ERROR;
    Exit;
  end;

  NewPath := '';
  Changed := False;
  FirstOut := True;
  Remaining := OrigPath;
  while True do
  begin
    SepPos := Pos(';', Remaining);
    if SepPos > 0 then
    begin
      Entry := Copy(Remaining, 1, SepPos - 1);
      Delete(Remaining, 1, SepPos);
    end
    else
    begin
      Entry := Remaining;
      Remaining := '';
    end;

    if (not Changed) and (CompareText(NormalizePathEntryForCompare(Entry), NormDir) = 0) then
    begin
      Changed := True;
    end
    else
    begin
      if not FirstOut then
        NewPath := NewPath + ';';
      NewPath := NewPath + Entry;
      FirstOut := False;
    end;

    if SepPos = 0 then
      Break;
  end;

  if not Changed then
  begin
    Result := PATH_NOT_PRESENT;
    Exit;
  end;

  if WriteUserPathWithType(NewPath, PathRegType) then
    Result := PATH_REMOVED
  else
  begin
    Log('vkey installer: failed to update HKCU\Environment\Path during removal');
    Result := PATH_IO_ERROR;
  end;
end;

procedure ClearOwnedPathMarker();
begin
  RegDeleteValue(HKEY_CURRENT_USER, VKEY_INSTALLER_REG_KEY, VKEY_PATH_OWNER_VALUE);
  RegDeleteKeyIfEmpty(HKEY_CURRENT_USER, VKEY_INSTALLER_REG_KEY);
end;

procedure CurStepChanged(CurStep: TSetupStep);
var
  AppDir, PrevOwnedDir: String;
  RemoveRc: Integer;
begin
  if CurStep = ssPostInstall then
  begin
    InstallSucceeded := True;
    SucceededTargetExe := NormalizeWinPath(ExpandConstant('{app}\{#MyAppExeName}'));
    AppDir := ExpandConstant('{app}');
    if not RegQueryStringValue(HKEY_CURRENT_USER, VKEY_INSTALLER_REG_KEY, VKEY_PATH_OWNER_VALUE, PrevOwnedDir) then
      PrevOwnedDir := '';

    if WizardIsTaskSelected('addtopath') then
    begin
      if (PrevOwnedDir <> '') and
         (CompareText(NormalizePathEntryForCompare(PrevOwnedDir), NormalizePathEntryForCompare(AppDir)) <> 0) then
      begin
        RemoveRc := RemoveOwnedDirFromUserPath(PrevOwnedDir);
        if RemoveRc = PATH_IO_ERROR then
        begin
          Log('vkey installer: aborting PATH migration because previous owned entry could not be removed');
          Exit;
        end;
        ClearOwnedPathMarker();
      end;
      AddAppDirToUserPath(AppDir);
    end
    else if PrevOwnedDir <> '' then
    begin
      RemoveRc := RemoveOwnedDirFromUserPath(PrevOwnedDir);
      if (RemoveRc = PATH_REMOVED) or (RemoveRc = PATH_NOT_PRESENT) then
        ClearOwnedPathMarker();
    end;
  end;
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
var
  OwnedDir: String;
  RemoveRc: Integer;
begin
  if CurUninstallStep = usPostUninstall then
  begin
    if RegQueryStringValue(HKEY_CURRENT_USER, VKEY_INSTALLER_REG_KEY, VKEY_PATH_OWNER_VALUE, OwnedDir) and
       (OwnedDir <> '') then
    begin
      RemoveRc := RemoveOwnedDirFromUserPath(OwnedDir);
      if (RemoveRc = PATH_REMOVED) or (RemoveRc = PATH_NOT_PRESENT) then
        ClearOwnedPathMarker();
    end
    else
      RegDeleteKeyIfEmpty(HKEY_CURRENT_USER, VKEY_INSTALLER_REG_KEY);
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
