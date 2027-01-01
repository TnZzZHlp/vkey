use crate::WinError;
use std::path::Path;
use std::time::Duration;
use tracing::{debug, warn};

/// Registry value name under `HKCU\Software\Microsoft\Windows\CurrentVersion\Run`.
pub const RUN_VALUE_NAME: &str = "vkey";

/// Main UI window title shared across `vkey-ui`, `vkey-daemon`, and `vkey` entrypoint
/// so single-instance activation can locate and focus an existing window.
pub const UI_WINDOW_TITLE: &str = "VKey — Bitwarden & SSH Agent";

/// Guard holding a per-user single-instance named mutex.
pub struct SingleInstanceGuard {
    #[cfg(windows)]
    handle: windows::Win32::Foundation::HANDLE,
}

#[cfg(windows)]
impl Drop for SingleInstanceGuard {
    fn drop(&mut self) {
        unsafe {
            let _ = windows::Win32::Foundation::CloseHandle(self.handle);
        }
    }
}

/// Attempts to acquire the per-user daemon single-instance mutex (`Local\vkey-daemon-mutex`).
/// When `retry_for_handoff` is true (used during `--after-update` restart), retries for up to
/// 10 seconds while the previous daemon finishes flushing its IPC reply, releases its mutex, and exits.
pub fn try_acquire_single_instance(
    retry_for_handoff: bool,
) -> Result<Option<SingleInstanceGuard>, WinError> {
    let attempts = if retry_for_handoff { 50 } else { 1 };
    for attempt in 0..attempts {
        if let Some(guard) = try_acquire_named_mutex("Local\\vkey-daemon-mutex")? {
            return Ok(Some(guard));
        }
        if attempt + 1 < attempts {
            std::thread::sleep(Duration::from_millis(200));
        }
    }
    Ok(None)
}

/// Attempts to acquire the per-user UI single-instance mutex scoped to the current
/// normalized executable path (`Local\vkey-ui-mutex-<hash>`), matching the executable-path
/// identity scope used by [`focus_existing_ui_window`].
pub fn try_acquire_ui_single_instance() -> Result<Option<SingleInstanceGuard>, WinError> {
    let mutex_name = current_ui_mutex_name();
    try_acquire_named_mutex(&mutex_name)
}

fn current_ui_mutex_name() -> String {
    match std::env::current_exe() {
        Ok(exe) => ui_mutex_name_for_path(&exe),
        Err(_) => "Local\\vkey-ui-mutex".to_string(),
    }
}

fn ui_mutex_name_for_path(exe_path: &Path) -> String {
    let key = canonical_win_path_key(exe_path);
    // 128-bit FNV-1a (deterministic across processes, zero external deps).
    let mut hash: u128 = 0x6c62_272e_07bb_0142_62b8_2175_6295_c58d;
    for byte in key.as_bytes() {
        hash ^= u128::from(*byte);
        hash = hash.wrapping_mul(0x0000_0000_0100_0000_0000_0000_0000_013b);
    }
    format!("Local\\vkey-ui-mutex-{hash:032x}")
}

fn canonical_win_path_key(p: &Path) -> String {
    let resolved = std::fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf());
    normalize_win_path_str(&resolved.to_string_lossy())
}

fn try_acquire_named_mutex(mutex_name: &str) -> Result<Option<SingleInstanceGuard>, WinError> {
    #[cfg(windows)]
    {
        use windows::Win32::Foundation::{ERROR_ALREADY_EXISTS, GetLastError};
        use windows::Win32::System::Threading::CreateMutexW;
        use windows::core::HSTRING;

        let wide_name = HSTRING::from(mutex_name);
        unsafe {
            let handle = CreateMutexW(None, false, &wide_name)
                .map_err(|e| WinError::Api(format!("CreateMutexW({mutex_name}): {e}")))?;
            if GetLastError() == ERROR_ALREADY_EXISTS {
                let _ = windows::Win32::Foundation::CloseHandle(handle);
                return Ok(None);
            }
            Ok(Some(SingleInstanceGuard { handle }))
        }
    }
    #[cfg(not(windows))]
    {
        let _ = mutex_name;
        Ok(Some(SingleInstanceGuard {}))
    }
}

/// Outcome of attempting to focus an existing verified `vkey-ui` window.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FocusOutcome {
    /// No verified top-level `vkey-ui` window was found.
    NotFound,
    /// A verified `vkey-ui` window was found and brought to the foreground.
    Focused,
    /// A verified `vkey-ui` window was found and restored/flashed, but Windows foreground
    /// restrictions prevented immediate foreground activation.
    FoundButNotForeground,
}

/// Normalizes a Windows path string for case-insensitive identity comparison:
/// - converts `\\?\UNC\server\share\...` to `\\server\share\...`
/// - strips `\\?\` extended-length prefix
/// - folds Unicode case via `to_lowercase()`
fn normalize_win_path_str(raw: &str) -> String {
    let stripped = if let Some(unc) = raw
        .strip_prefix(r"\\?\UNC\")
        .or_else(|| raw.strip_prefix(r"\\?\unc\"))
    {
        format!(r"\\{unc}")
    } else if let Some(rest) = raw.strip_prefix(r"\\?\") {
        rest.to_string()
    } else {
        raw.to_string()
    };
    stripped.to_lowercase()
}

/// Outcome of attempting to post `WM_CLOSE` to pre-existing UI windows during update handoff.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct CloseWindowsReport {
    /// Number of verified pre-existing UI windows to which `WM_CLOSE` was successfully posted.
    pub signaled: usize,
    /// Number of verified pre-existing UI windows for which `PostMessageW` failed.
    pub failed: usize,
}

/// Returns `true` if the per-user UI single-instance mutex for the current executable path is
/// currently held by another process (without keeping the mutex locked).
pub fn is_ui_single_instance_held() -> bool {
    match try_acquire_ui_single_instance() {
        Ok(Some(_guard)) => false,
        Ok(None) => true,
        Err(err) => {
            warn!(%err, "failed to probe UI single-instance mutex");
            false
        }
    }
}

/// Returns the current process creation timestamp in Windows FILETIME 100ns ticks (or `0` on
/// non-Windows platforms). Used as a strict upper bound so update handoff never targets UI
/// processes spawned after the replacement daemon started.
pub fn current_process_creation_time() -> u64 {
    #[cfg(windows)]
    {
        use windows::Win32::Foundation::FILETIME;
        use windows::Win32::System::Threading::{GetCurrentProcess, GetProcessTimes};

        let mut creation = FILETIME::default();
        let mut exit = FILETIME::default();
        let mut kernel = FILETIME::default();
        let mut user = FILETIME::default();
        let ok = unsafe {
            GetProcessTimes(
                GetCurrentProcess(),
                &mut creation,
                &mut exit,
                &mut kernel,
                &mut user,
            )
            .is_ok()
        };
        if ok {
            ((creation.dwHighDateTime as u64) << 32) | (creation.dwLowDateTime as u64)
        } else {
            warn!("GetProcessTimes(GetCurrentProcess) failed during update handoff");
            0
        }
    }
    #[cfg(not(windows))]
    {
        0
    }
}

/// Returns `true` if a candidate process executable belongs to a pre-existing UI instance from
/// before an in-place update:
/// - Always matches `<current_exe>.old` (renamed backup of the previous binary).
/// - Also matches `<current_exe>` if and only if the process was created at or before
///   `cutoff_100ns` (handling Windows cases where `QueryFullProcessImageNameW` still reports
///   the original path after rename, while strictly excluding any new UI spawned after handoff).
#[cfg_attr(not(windows), allow(dead_code))]
pub(crate) fn exe_matches_handoff_target(
    candidate_exe: &Path,
    current_exe: &Path,
    candidate_created_100ns: u64,
    cutoff_100ns: u64,
) -> bool {
    let cand = canonical_win_path_key(candidate_exe);
    let old_exe = old_executable_path(current_exe);
    if cand == canonical_win_path_key(&old_exe) {
        return true;
    }
    if cand == canonical_win_path_key(current_exe) {
        return candidate_created_100ns > 0
            && cutoff_100ns > 0
            && candidate_created_100ns <= cutoff_100ns;
    }
    false
}

#[cfg(windows)]
mod win_ui_window {
    use super::{canonical_win_path_key, exe_matches_handoff_target};
    use std::ffi::OsString;
    use std::os::windows::ffi::OsStringExt;
    use std::path::{Path, PathBuf};
    use tracing::{debug, warn};
    use windows::Win32::Foundation::{
        BOOL, CloseHandle, ERROR_INSUFFICIENT_BUFFER, FILETIME, GetLastError, HWND, LPARAM,
    };
    use windows::Win32::System::Threading::{
        GetProcessTimes, OpenProcess, PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION,
        QueryFullProcessImageNameW,
    };
    use windows::Win32::UI::WindowsAndMessaging::{
        EnumWindows, GetWindowTextLengthW, GetWindowTextW, GetWindowThreadProcessId, IsWindow,
    };
    use windows::core::PWSTR;

    pub(super) enum TargetMatcher<'a> {
        ExactNorm(&'a str),
        HandoffPreexisting {
            current_exe: &'a Path,
            cutoff_100ns: u64,
            self_pid: u32,
        },
    }

    fn query_process_image_path(
        proc_handle: windows::Win32::Foundation::HANDLE,
    ) -> Option<OsString> {
        const MAX_UTF16_LEN: usize = 32_768;
        let mut cap: usize = 1024;
        loop {
            let mut buf = vec![0u16; cap];
            let mut len = buf.len() as u32;
            let res = unsafe {
                QueryFullProcessImageNameW(
                    proc_handle,
                    PROCESS_NAME_WIN32,
                    PWSTR(buf.as_mut_ptr()),
                    &mut len,
                )
            };
            if res.is_ok() {
                if len == 0 {
                    return None;
                }
                return Some(OsString::from_wide(&buf[..len as usize]));
            }
            let err = unsafe { GetLastError() };
            if err == ERROR_INSUFFICIENT_BUFFER && cap < MAX_UTF16_LEN {
                cap = (cap * 2).min(MAX_UTF16_LEN);
                continue;
            }
            debug!(?err, "QueryFullProcessImageNameW failed");
            return None;
        }
    }

    fn query_process_creation_time(proc_handle: windows::Win32::Foundation::HANDLE) -> u64 {
        let mut creation = FILETIME::default();
        let mut exit = FILETIME::default();
        let mut kernel = FILETIME::default();
        let mut user = FILETIME::default();
        let ok = unsafe {
            GetProcessTimes(
                proc_handle,
                &mut creation,
                &mut exit,
                &mut kernel,
                &mut user,
            )
            .is_ok()
        };
        if ok {
            ((creation.dwHighDateTime as u64) << 32) | (creation.dwLowDateTime as u64)
        } else {
            0
        }
    }

    pub(super) fn process_matches(pid: u32, matcher: &TargetMatcher<'_>) -> bool {
        if pid == 0 {
            return false;
        }
        if let TargetMatcher::HandoffPreexisting { self_pid, .. } = matcher
            && pid == *self_pid
        {
            return false;
        }
        unsafe {
            let proc_handle = match OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) {
                Ok(h) => h,
                Err(err) => {
                    debug!(pid, %err, "OpenProcess failed while inspecting candidate UI window");
                    return false;
                }
            };
            let image = query_process_image_path(proc_handle);
            let created_100ns = match matcher {
                TargetMatcher::HandoffPreexisting { .. } => query_process_creation_time(proc_handle),
                TargetMatcher::ExactNorm(_) => 0,
            };
            let _ = CloseHandle(proc_handle);
            let Some(path) = image else {
                return false;
            };
            match matcher {
                TargetMatcher::ExactNorm(expected_norm) => {
                    canonical_win_path_key(Path::new(&path)) == *expected_norm
                }
                TargetMatcher::HandoffPreexisting {
                    current_exe,
                    cutoff_100ns,
                    ..
                } => exe_matches_handoff_target(
                    &PathBuf::from(&path),
                    current_exe,
                    created_100ns,
                    *cutoff_100ns,
                ),
            }
        }
    }

    pub(super) fn window_matches(hwnd: HWND, matcher: &TargetMatcher<'_>) -> bool {
        unsafe {
            if !IsWindow(hwnd).as_bool() {
                return false;
            }
            let mut pid: u32 = 0;
            let _ = GetWindowThreadProcessId(hwnd, Some(&mut pid));
            process_matches(pid, matcher)
        }
    }

    pub(super) fn find_windows(
        window_title: &str,
        matcher: &TargetMatcher<'_>,
        first_only: bool,
    ) -> Vec<HWND> {
        struct SearchCtx<'a> {
            expected_title: &'a str,
            matcher: &'a TargetMatcher<'a>,
            first_only: bool,
            stopped_early: bool,
            found: Vec<HWND>,
        }

        unsafe extern "system" fn enum_cb(hwnd: HWND, lparam: LPARAM) -> BOOL {
            let ctx = unsafe { &mut *(lparam.0 as *mut SearchCtx<'_>) };
            unsafe {
                let title_len = GetWindowTextLengthW(hwnd);
                if title_len <= 0 {
                    return BOOL(1);
                }
                let mut buf = vec![0u16; (title_len as usize) + 1];
                let copied = GetWindowTextW(hwnd, &mut buf);
                if copied <= 0 {
                    return BOOL(1);
                }
                let title = String::from_utf16_lossy(&buf[..copied as usize]);
                if title != ctx.expected_title {
                    return BOOL(1);
                }

                if window_matches(hwnd, ctx.matcher) {
                    ctx.found.push(hwnd);
                    if ctx.first_only {
                        ctx.stopped_early = true;
                        return BOOL(0); // intentional stop
                    }
                }
                BOOL(1)
            }
        }

        let mut ctx = SearchCtx {
            expected_title: window_title,
            matcher,
            first_only,
            stopped_early: false,
            found: Vec::new(),
        };
        let enum_res = unsafe {
            EnumWindows(
                Some(enum_cb),
                LPARAM((&mut ctx as *mut SearchCtx<'_>) as isize),
            )
        };
        if let Err(err) = enum_res
            && !ctx.stopped_early
        {
            warn!(%err, "EnumWindows failed while searching for vkey-ui window");
        }
        ctx.found
    }
}

/// Returns `true` if `pid` resolves to `expected_exe` or `<expected_exe>.old`.
#[cfg(windows)]
pub(crate) fn process_pid_matches_install_exe(pid: u32, expected_exe: &Path) -> bool {
    if pid == 0 {
        return false;
    }
    let old_exe = old_executable_path(expected_exe);
    let expected_norm = canonical_win_path_key(expected_exe);
    let old_norm = canonical_win_path_key(&old_exe);
    let matcher_cur = win_ui_window::TargetMatcher::ExactNorm(&expected_norm);
    let matcher_old = win_ui_window::TargetMatcher::ExactNorm(&old_norm);
    win_ui_window::process_matches(pid, &matcher_cur)
        || win_ui_window::process_matches(pid, &matcher_old)
}

/// Returns `true` if any top-level UI window matching `window_title` is still owned by a
/// pre-existing `vkey-ui` process (either `vkey.exe.old` or a `vkey.exe` created at or before
/// `cutoff_100ns`).
pub fn has_old_ui_window(window_title: &str, cutoff_100ns: u64) -> bool {
    #[cfg(windows)]
    {
        let Ok(current_exe) = std::env::current_exe() else {
            return false;
        };
        let matcher = win_ui_window::TargetMatcher::HandoffPreexisting {
            current_exe: &current_exe,
            cutoff_100ns,
            self_pid: std::process::id(),
        };
        !win_ui_window::find_windows(window_title, &matcher, true).is_empty()
    }
    #[cfg(not(windows))]
    {
        let _ = (window_title, cutoff_100ns);
        false
    }
}

/// Posts `WM_CLOSE` to any lingering top-level UI windows whose title matches `window_title`
/// AND whose owning process is a verified pre-existing `vkey-ui` instance (`vkey.exe.old`, or
/// `vkey.exe` created at or before `cutoff_100ns`, never targeting newly spawned UI windows).
pub fn close_old_ui_windows(window_title: &str, cutoff_100ns: u64) -> CloseWindowsReport {
    #[cfg(windows)]
    {
        use windows::Win32::Foundation::{LPARAM, WPARAM};
        use windows::Win32::UI::WindowsAndMessaging::{PostMessageW, WM_CLOSE};

        let Ok(current_exe) = std::env::current_exe() else {
            return CloseWindowsReport::default();
        };
        let matcher = win_ui_window::TargetMatcher::HandoffPreexisting {
            current_exe: &current_exe,
            cutoff_100ns,
            self_pid: std::process::id(),
        };
        let windows = win_ui_window::find_windows(window_title, &matcher, false);
        let mut report = CloseWindowsReport::default();
        for hwnd in windows {
            if !win_ui_window::window_matches(hwnd, &matcher) {
                continue;
            }
            match unsafe { PostMessageW(hwnd, WM_CLOSE, WPARAM(0), LPARAM(0)) } {
                Ok(()) => report.signaled += 1,
                Err(err) => {
                    warn!(%err, "PostMessageW(WM_CLOSE) failed for previous-version vkey-ui window");
                    report.failed += 1;
                }
            }
        }
        report
    }
    #[cfg(not(windows))]
    {
        let _ = (window_title, cutoff_100ns);
        CloseWindowsReport::default()
    }
}

/// Locates an existing top-level UI window whose title matches `window_title` AND whose owning
/// process matches the current executable path, restores it asynchronously if minimized, and
/// brings it to the foreground (falling back to taskbar flashing if foreground lock applies).
pub fn focus_existing_ui_window(window_title: &str) -> FocusOutcome {
    #[cfg(windows)]
    {
        use windows::Win32::UI::WindowsAndMessaging::{
            FLASHW_ALL, FLASHW_TIMERNOFG, FLASHWINFO, FlashWindowEx, GetForegroundWindow, IsIconic,
            SW_RESTORE, SW_SHOW, SetForegroundWindow, ShowWindowAsync,
        };

        let Ok(current_exe) = std::env::current_exe() else {
            return FocusOutcome::NotFound;
        };
        let expected_exe_norm = canonical_win_path_key(&current_exe);
        let matcher = win_ui_window::TargetMatcher::ExactNorm(&expected_exe_norm);
        let Some(hwnd) = win_ui_window::find_windows(window_title, &matcher, true)
            .into_iter()
            .next()
        else {
            return FocusOutcome::NotFound;
        };

        unsafe {
            if !win_ui_window::window_matches(hwnd, &matcher) {
                return FocusOutcome::NotFound;
            }
            let cmd = if IsIconic(hwnd).as_bool() {
                SW_RESTORE
            } else {
                SW_SHOW
            };
            let _ = ShowWindowAsync(hwnd, cmd);
            let fg_ok = SetForegroundWindow(hwnd).as_bool();
            if fg_ok || GetForegroundWindow() == hwnd {
                return FocusOutcome::Focused;
            }
            // Re-verify the window is still alive and owned by vkey before reporting
            // FoundButNotForeground so a mid-teardown HWND returns NotFound instead.
            if !win_ui_window::window_matches(hwnd, &matcher) {
                return FocusOutcome::NotFound;
            }
            let info = FLASHWINFO {
                cbSize: std::mem::size_of::<FLASHWINFO>() as u32,
                hwnd,
                dwFlags: FLASHW_ALL | FLASHW_TIMERNOFG,
                uCount: 3,
                dwTimeout: 0,
            };
            let _ = FlashWindowEx(&info);
            FocusOutcome::FoundButNotForeground
        }
    }
    #[cfg(not(windows))]
    {
        let _ = window_title;
        FocusOutcome::NotFound
    }
}

/// Outcome of attempting to acquire the UI single-instance mutex or activate an existing UI window.
#[derive(Debug, PartialEq, Eq)]
pub enum UiInstanceOutcome<G = SingleInstanceGuard> {
    /// Acquired the UI single-instance mutex; caller owns the guard and should run the UI.
    Acquired(G),
    /// Another UI instance is already running and its verified window was brought to the foreground.
    FocusedExisting,
    /// Another UI instance is already running and its verified window was restored/flashed,
    /// but Windows foreground restrictions prevented immediate focus.
    SignaledExisting,
    /// Another UI instance held the mutex across all retries and no verified window was found.
    TimedOutWithoutWindow,
}

/// Acquires the UI single-instance mutex after an in-app self-update handoff.
///
/// Unlike [`acquire_or_focus_ui_instance`], this NEVER focuses an existing window because the
/// existing UI process is the previous binary version that is currently shutting down. Instead,
/// it waits up to 5 seconds for the previous UI to release its mutex and then takes ownership.
pub fn acquire_ui_instance_after_update()
-> Result<UiInstanceOutcome<SingleInstanceGuard>, WinError> {
    acquire_ui_instance_after_update_with(
        try_acquire_ui_single_instance,
        || std::thread::sleep(Duration::from_millis(100)),
        50,
    )
}

fn acquire_ui_instance_after_update_with<G, FAcq, FSleep>(
    mut try_acquire: FAcq,
    mut sleep: FSleep,
    max_attempts: usize,
) -> Result<UiInstanceOutcome<G>, WinError>
where
    FAcq: FnMut() -> Result<Option<G>, WinError>,
    FSleep: FnMut(),
{
    let attempts = max_attempts.max(1);
    for attempt in 0..attempts {
        if let Some(guard) = try_acquire()? {
            return Ok(UiInstanceOutcome::Acquired(guard));
        }
        if attempt + 1 < attempts {
            sleep();
        }
    }
    Ok(UiInstanceOutcome::TimedOutWithoutWindow)
}

/// Acquires the UI single-instance mutex, or focuses the already-running UI window.
///
/// Handles both startup races (existing UI holds the mutex but has not created its window yet)
/// and shutdown races (existing UI destroyed its window and is about to release the mutex):
/// during retries, both mutex acquisition and window activation are re-attempted so user clicks
/// during UI teardown are not dropped.
pub fn acquire_or_focus_ui_instance(
    window_title: &str,
) -> Result<UiInstanceOutcome<SingleInstanceGuard>, WinError> {
    acquire_or_focus_with(
        try_acquire_ui_single_instance,
        || focus_existing_ui_window(window_title),
        || std::thread::sleep(Duration::from_millis(100)),
        15,
    )
}

fn acquire_or_focus_with<G, FAcq, FFocus, FSleep>(
    mut try_acquire: FAcq,
    mut try_focus: FFocus,
    mut sleep: FSleep,
    max_attempts: usize,
) -> Result<UiInstanceOutcome<G>, WinError>
where
    FAcq: FnMut() -> Result<Option<G>, WinError>,
    FFocus: FnMut() -> FocusOutcome,
    FSleep: FnMut(),
{
    let attempts = max_attempts.max(1);
    let mut last_focus = FocusOutcome::NotFound;
    for attempt in 0..attempts {
        if let Some(guard) = try_acquire()? {
            return Ok(UiInstanceOutcome::Acquired(guard));
        }
        match try_focus() {
            FocusOutcome::Focused => return Ok(UiInstanceOutcome::FocusedExisting),
            other @ (FocusOutcome::FoundButNotForeground | FocusOutcome::NotFound) => {
                last_focus = other;
                if attempt + 1 < attempts {
                    sleep();
                }
            }
        }
    }
    match last_focus {
        FocusOutcome::Focused => Ok(UiInstanceOutcome::FocusedExisting),
        FocusOutcome::FoundButNotForeground => Ok(UiInstanceOutcome::SignaledExisting),
        FocusOutcome::NotFound => Ok(UiInstanceOutcome::TimedOutWithoutWindow),
    }
}

/// Enables or disables launch-at-login via `HKCU\Software\Microsoft\Windows\CurrentVersion\Run`.
/// Value name: `vkey`, data: `"<exe_path>" --background --minimized`.
pub fn set_launch_at_login(enabled: bool, exe_path: &Path) -> Result<(), WinError> {
    #[cfg(windows)]
    {
        use windows::Win32::System::Registry::{
            HKEY, HKEY_CURRENT_USER, KEY_SET_VALUE, REG_OPTION_NON_VOLATILE, REG_SZ, RegCloseKey,
            RegCreateKeyExW, RegDeleteValueW, RegSetValueExW,
        };
        use windows::core::{HSTRING, w};

        unsafe {
            let mut hkey = HKEY::default();
            let status = RegCreateKeyExW(
                HKEY_CURRENT_USER,
                w!("Software\\Microsoft\\Windows\\CurrentVersion\\Run"),
                0,
                None,
                REG_OPTION_NON_VOLATILE,
                KEY_SET_VALUE,
                None,
                &mut hkey,
                None,
            );
            if status.is_err() {
                return Err(WinError::Api(format!("RegCreateKeyExW: {status:?}")));
            }

            let value_name = w!("vkey");
            let result = if enabled {
                let canonical = exe_path
                    .canonicalize()
                    .unwrap_or_else(|_| exe_path.to_path_buf());
                // Strip extended-length prefix `\\?\` if present for cleaner Run command line.
                let path_str = canonical.to_string_lossy();
                let clean_path = path_str.strip_prefix(r"\\?\").unwrap_or(&path_str);
                let cmd = format!("\"{clean_path}\" --background --minimized");
                let wide = HSTRING::from(cmd);
                let mut bytes: Vec<u8> = wide
                    .as_wide()
                    .iter()
                    .flat_map(|u| u.to_le_bytes())
                    .collect();
                bytes.extend_from_slice(&[0, 0]); // NUL terminator
                RegSetValueExW(hkey, value_name, 0, REG_SZ, Some(&bytes))
            } else {
                let del = RegDeleteValueW(hkey, value_name);
                // Ignore ERROR_FILE_NOT_FOUND when already absent.
                if del.0 == 2 {
                    windows::Win32::Foundation::ERROR_SUCCESS
                } else {
                    del
                }
            };

            let _ = RegCloseKey(hkey);
            if result.is_err() {
                return Err(WinError::Api(format!("Registry update failed: {result:?}")));
            }
            Ok(())
        }
    }
    #[cfg(not(windows))]
    {
        let _ = (enabled, exe_path);
        Ok(())
    }
}

/// Persisted dual-binary update transaction journal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UpdateTxnJournal {
    pub phase: UpdateTxnPhase,
    pub cli_mode: UpdateCliMode,
    pub prev_seq: u64,
    pub new_seq: u64,
    pub channel: UpdateTxnChannel,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum UpdateTxnChannel {
    #[default]
    Stable,
    Snapshot,
}

impl UpdateTxnChannel {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Stable => "stable",
            Self::Snapshot => "snapshot",
        }
    }

    fn parse(s: &str) -> Option<Self> {
        match s {
            "stable" => Some(Self::Stable),
            "snapshot" => Some(Self::Snapshot),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UpdateTxnPhase {
    Preparing,
    MainCommitted,
    RollingBack,
    Committed,
}

impl UpdateTxnPhase {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Preparing => "preparing",
            Self::MainCommitted => "main_committed",
            Self::RollingBack => "rolling_back",
            Self::Committed => "committed",
        }
    }

    fn parse(s: &str) -> Option<Self> {
        match s {
            "preparing" => Some(Self::Preparing),
            "main_committed" => Some(Self::MainCommitted),
            "rolling_back" => Some(Self::RollingBack),
            "committed" => Some(Self::Committed),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UpdateCliMode {
    Unchanged,
    NewlyInstalled,
    Replaced,
}

impl UpdateCliMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Unchanged => "unchanged",
            Self::NewlyInstalled => "newly_installed",
            Self::Replaced => "replaced",
        }
    }

    fn parse(s: &str) -> Option<Self> {
        match s {
            "unchanged" => Some(Self::Unchanged),
            "newly_installed" => Some(Self::NewlyInstalled),
            "replaced" => Some(Self::Replaced),
            _ => None,
        }
    }
}

/// Returns the persisted update transaction journal path next to `current_exe`.
pub fn update_txn_journal_path(current_exe: &Path) -> std::path::PathBuf {
    current_exe.with_file_name("vkey.update-txn")
}

/// Companion snapshot file holding the serialized previous and target `UpdateSequenceState` JSON
/// so crash recovery preserves full artifact bindings (`version` + `sha256`) without changing the
/// legacy 4-line `vkey.update-txn` journal format.
pub fn update_txn_state_snapshot_path(current_exe: &Path) -> std::path::PathBuf {
    current_exe.with_file_name("vkey.update-txn-state")
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpdateTxnStateSnapshot {
    pub prev_state_json: Option<String>,
    pub new_state_json: String,
}

/// Atomically writes and syncs the companion update transaction state snapshot using an exact
/// byte-length-prefixed format (lossless for arbitrary JSON whitespace/newlines).
pub fn write_update_txn_state_snapshot(
    current_exe: &Path,
    snapshot: &UpdateTxnStateSnapshot,
) -> std::io::Result<()> {
    use std::io::Write as _;
    let snap_path = update_txn_state_snapshot_path(current_exe);
    let tmp_path = append_suffix(&snap_path, ".tmp");
    let mut body = Vec::new();
    match &snapshot.prev_state_json {
        Some(prev) => {
            writeln!(&mut body, "prev={}", prev.len())?;
            body.extend_from_slice(prev.as_bytes());
            body.push(b'\n');
        }
        None => {
            body.extend_from_slice(b"prev=none\n");
        }
    }
    writeln!(&mut body, "new={}", snapshot.new_state_json.len())?;
    body.extend_from_slice(snapshot.new_state_json.as_bytes());
    body.push(b'\n');

    let mut f = std::fs::File::create(&tmp_path)?;
    f.write_all(&body)?;
    f.sync_all()?;
    drop(f);
    if let Err(err) = std::fs::rename(&tmp_path, &snap_path) {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(err);
    }
    Ok(())
}

fn parse_update_txn_state_snapshot(bytes: &[u8]) -> Option<UpdateTxnStateSnapshot> {
    fn take_line(buf: &[u8]) -> Option<(&str, &[u8])> {
        let pos = buf.iter().position(|&b| b == b'\n')?;
        let line = std::str::from_utf8(&buf[..pos]).ok()?;
        Some((line, &buf[pos + 1..]))
    }

    let (prev_hdr, rest) = take_line(bytes)?;
    let (prev_state_json, rest) = if prev_hdr == "prev=none" {
        (None, rest)
    } else {
        let len: usize = prev_hdr.strip_prefix("prev=")?.parse().ok()?;
        let next_idx = len.checked_add(1)?;
        if rest.get(len) != Some(&b'\n') {
            return None;
        }
        let s = std::str::from_utf8(rest.get(..len)?).ok()?.to_string();
        (Some(s), rest.get(next_idx..)?)
    };

    let (new_hdr, rest) = take_line(rest)?;
    let new_len: usize = new_hdr.strip_prefix("new=")?.parse().ok()?;
    let expected_len = new_len.checked_add(1)?;
    if rest.len() != expected_len || rest.get(new_len) != Some(&b'\n') {
        return None;
    }
    let new_state_json = std::str::from_utf8(rest.get(..new_len)?).ok()?.to_string();
    Some(UpdateTxnStateSnapshot {
        prev_state_json,
        new_state_json,
    })
}

enum SnapshotReadOutcome {
    Absent,
    Valid(UpdateTxnStateSnapshot),
    InvalidOrError,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct PersistedSequenceStateCheck {
    last_accepted_sequence: u64,
    #[serde(default)]
    #[allow(dead_code)]
    last_accepted_version: Option<String>,
    #[serde(default)]
    #[allow(dead_code)]
    last_accepted_sha256: Option<String>,
}

fn parse_strict_sequence_state_json(json: &str) -> Option<u64> {
    let parsed: PersistedSequenceStateCheck = serde_json::from_str(json).ok()?;
    Some(parsed.last_accepted_sequence)
}

fn read_update_txn_state_snapshot_strict(
    current_exe: &Path,
    journal: UpdateTxnJournal,
) -> SnapshotReadOutcome {
    let path = update_txn_state_snapshot_path(current_exe);
    let raw = match std::fs::read(&path) {
        Ok(bytes) => bytes,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            return SnapshotReadOutcome::Absent;
        }
        Err(err) => {
            warn!(path = %path.display(), %err, "failed to read update transaction state snapshot");
            return SnapshotReadOutcome::InvalidOrError;
        }
    };
    let Some(snap) = parse_update_txn_state_snapshot(&raw) else {
        warn!(path = %path.display(), "malformed update transaction state snapshot");
        return SnapshotReadOutcome::InvalidOrError;
    };
    if parse_strict_sequence_state_json(&snap.new_state_json) != Some(journal.new_seq) {
        warn!(path = %path.display(), "update transaction state snapshot new_seq mismatch or invalid JSON");
        return SnapshotReadOutcome::InvalidOrError;
    }
    match &snap.prev_state_json {
        Some(prev_json) => {
            if parse_strict_sequence_state_json(prev_json) != Some(journal.prev_seq) {
                warn!(path = %path.display(), "update transaction state snapshot prev_seq mismatch or invalid JSON");
                return SnapshotReadOutcome::InvalidOrError;
            }
        }
        None if journal.prev_seq != 0 => {
            warn!(path = %path.display(), "update transaction state snapshot missing prev_state_json for non-zero prev_seq");
            return SnapshotReadOutcome::InvalidOrError;
        }
        None => {}
    }
    SnapshotReadOutcome::Valid(snap)
}

fn write_raw_state_json(state_path: &Path, body: &str) -> std::io::Result<()> {
    use std::io::Write as _;
    if let Some(parent) = state_path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let tmp = state_path.with_extension("json.tmp");
    let mut f = std::fs::File::create(&tmp)?;
    f.write_all(body.as_bytes())?;
    f.sync_all()?;
    drop(f);
    if let Err(err) = std::fs::rename(&tmp, state_path) {
        let _ = std::fs::remove_file(&tmp);
        return Err(err);
    }
    Ok(())
}

/// Atomically writes and syncs the update transaction journal so abrupt crashes never leave
/// a half-written journal file.
pub fn write_update_txn_journal(
    current_exe: &Path,
    journal: UpdateTxnJournal,
) -> std::io::Result<()> {
    use std::io::Write as _;
    let journal_path = update_txn_journal_path(current_exe);
    let tmp_path = append_suffix(&journal_path, ".tmp");
    // Emit the legacy 4-line format for `Stable` so switching back to an older stable release
    // remains forward-compatible with older parsers that reject unknown keys.
    let content = match journal.channel {
        UpdateTxnChannel::Stable => format!(
            "phase={}\ncli_mode={}\nprev_seq={}\nnew_seq={}\n",
            journal.phase.as_str(),
            journal.cli_mode.as_str(),
            journal.prev_seq,
            journal.new_seq,
        ),
        UpdateTxnChannel::Snapshot => format!(
            "phase={}\ncli_mode={}\nprev_seq={}\nnew_seq={}\nchannel=snapshot\n",
            journal.phase.as_str(),
            journal.cli_mode.as_str(),
            journal.prev_seq,
            journal.new_seq,
        ),
    };
    let mut f = std::fs::File::create(&tmp_path)?;
    f.write_all(content.as_bytes())?;
    f.sync_all()?;
    drop(f);
    if let Err(err) = std::fs::rename(&tmp_path, &journal_path) {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(err);
    }
    Ok(())
}

/// Strictly parses an update transaction journal, rejecting missing fields, duplicate keys,
/// unknown keys, and invalid enum/integer values.
pub fn parse_update_txn_journal(content: &str) -> Option<UpdateTxnJournal> {
    let mut phase = None;
    let mut cli_mode = None;
    let mut prev_seq = None;
    let mut new_seq = None;
    let mut channel = None;

    for raw_line in content.lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        let (k, v) = line.split_once('=')?;
        match k {
            "phase" => {
                if phase.is_some() {
                    return None;
                }
                phase = Some(UpdateTxnPhase::parse(v)?);
            }
            "cli_mode" => {
                if cli_mode.is_some() {
                    return None;
                }
                cli_mode = Some(UpdateCliMode::parse(v)?);
            }
            "prev_seq" => {
                if prev_seq.is_some() {
                    return None;
                }
                prev_seq = Some(v.parse::<u64>().ok()?);
            }
            "new_seq" => {
                if new_seq.is_some() {
                    return None;
                }
                new_seq = Some(v.parse::<u64>().ok()?);
            }
            "channel" => {
                if channel.is_some() {
                    return None;
                }
                channel = Some(UpdateTxnChannel::parse(v)?);
            }
            _ => return None,
        }
    }

    Some(UpdateTxnJournal {
        phase: phase?,
        cli_mode: cli_mode?,
        prev_seq: prev_seq?,
        new_seq: new_seq?,
        // Legacy 4-line journals without `channel=` belong to the stable channel.
        channel: channel.unwrap_or(UpdateTxnChannel::Stable),
    })
}

fn resolve_state_path_for_channel(state_path: &Path, channel: UpdateTxnChannel) -> std::path::PathBuf {
    match channel {
        UpdateTxnChannel::Stable => state_path.to_path_buf(),
        UpdateTxnChannel::Snapshot => state_path.with_file_name("update_state_snapshot.json"),
    }
}

fn write_update_sequence_json(state_path: &Path, seq: u64) -> std::io::Result<()> {
    use std::io::Write as _;
    if let Some(parent) = state_path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let tmp = state_path.with_extension("json.tmp");
    let body = format!("{{\n  \"last_accepted_sequence\": {seq}\n}}\n");
    let mut f = std::fs::File::create(&tmp)?;
    f.write_all(body.as_bytes())?;
    f.sync_all()?;
    drop(f);
    if let Err(err) = std::fs::rename(&tmp, state_path) {
        let _ = std::fs::remove_file(&tmp);
        return Err(err);
    }
    Ok(())
}

fn restore_binary_from_backup(live_path: &Path, old_path: &Path) -> bool {
    match old_path.try_exists() {
        Ok(false) => return live_path.is_file(),
        Err(_) => return false,
        Ok(true) => {}
    }
    if live_path.exists() {
        let failed = append_suffix(live_path, ".failed");
        let _ = std::fs::remove_file(&failed);
        if std::fs::rename(live_path, &failed).is_err() {
            return false;
        }
        if std::fs::rename(old_path, live_path).is_err() {
            let _ = std::fs::rename(&failed, live_path);
            return false;
        }
        let _ = std::fs::remove_file(&failed);
        true
    } else {
        std::fs::rename(old_path, live_path).is_ok()
    }
}

fn complete_forward_cli_and_sequence(
    current_exe: &Path,
    cli_exe: &Path,
    cli_old: &Path,
    cli_new: &Path,
    journal: UpdateTxnJournal,
    update_state_path: Option<&Path>,
) -> bool {
    if journal.cli_mode != UpdateCliMode::Unchanged {
        if cli_new.is_file() {
            if cli_exe.is_file()
                && !cli_old.exists()
                && let Err(err) = std::fs::rename(cli_exe, cli_old)
            {
                warn!(%err, "failed to move old vkey-cli aside during crash recovery");
                return false;
            }
            if let Err(err) = std::fs::rename(cli_new, cli_exe) {
                warn!(%err, "failed to commit pending vkey-cli during crash recovery");
                return false;
            }
        } else if !cli_exe.is_file() {
            warn!("missing both vkey-cli and vkey-cli.new during forward recovery; preserving recovery files");
            return false;
        }
    }
    if let Some(state_path) = update_state_path {
        let channel_state_path = resolve_state_path_for_channel(state_path, journal.channel);
        let write_res = match read_update_txn_state_snapshot_strict(current_exe, journal) {
            SnapshotReadOutcome::Valid(snap) => {
                write_raw_state_json(&channel_state_path, &snap.new_state_json)
            }
            SnapshotReadOutcome::Absent if journal.channel == UpdateTxnChannel::Stable => {
                // Legacy 4-line stable journals never wrote a companion state snapshot.
                write_update_sequence_json(&channel_state_path, journal.new_seq)
            }
            SnapshotReadOutcome::Absent | SnapshotReadOutcome::InvalidOrError => {
                warn!("missing or invalid update transaction state snapshot during forward recovery; preserving recovery files");
                return false;
            }
        };
        if let Err(err) = write_res {
            warn!(%err, "failed to persist new sequence during crash recovery");
            return false;
        }
    }
    let committed = UpdateTxnJournal {
        phase: UpdateTxnPhase::Committed,
        ..journal
    };
    if let Err(err) = write_update_txn_journal(current_exe, committed) {
        warn!(%err, "failed to advance update journal to committed during crash recovery");
        return false;
    }
    true
}

/// Recovers any interrupted dual-binary update transaction unconditionally at daemon startup
/// (before accepting IPC or update requests), WITHOUT deleting `vkey.exe.old` so `--after-update`
/// UI handoff detection remains intact until `cleanup_old_executable` runs.
///
/// Returns `true` if the installation is in a consistent state safe for backup cleanup and future
/// updates; returns `false` if recovery failed or the journal is unreadable/malformed (callers
/// MUST preserve recovery artifacts and block new updates).
pub fn recover_interrupted_update(current_exe: &Path, update_state_path: Option<&Path>) -> bool {
    let is_exe = current_exe
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("exe"));
    let cli_exe = current_exe.with_file_name(if is_exe { "vkey-cli.exe" } else { "vkey-cli" });
    let cli_old = old_executable_path(&cli_exe);
    let cli_new = append_suffix(&cli_exe, ".new");
    let main_old = old_executable_path(current_exe);
    let main_new = append_suffix(current_exe, ".new");
    let journal_path = update_txn_journal_path(current_exe);

    let raw = match std::fs::read_to_string(&journal_path) {
        Ok(content) => content,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            if !cli_exe.is_file()
                && cli_old.is_file()
                && let Err(e) = std::fs::rename(&cli_old, &cli_exe)
            {
                warn!(
                    old = %cli_old.display(),
                    target = %cli_exe.display(),
                    %e,
                    "failed to recover missing vkey-cli from backup"
                );
                return false;
            }
            return true;
        }
        Err(err) => {
            warn!(
                path = %journal_path.display(),
                %err,
                "failed to read update transaction journal; preserving recovery files"
            );
            return false;
        }
    };

    let Some(journal) = parse_update_txn_journal(&raw) else {
        warn!(
            path = %journal_path.display(),
            "malformed update transaction journal; preserving recovery files"
        );
        return false;
    };

    match journal.phase {
        UpdateTxnPhase::Preparing => {
            // Distinguish pre-main-swap (`main_old` absent, `main_new` present) from crash right
            // after `main_new -> current_exe` before `main_committed` was written (`main_old`
            // present, `main_new` absent, `current_exe` present).
            let main_old_present = main_old.is_file();
            let main_new_present = main_new.is_file();
            if !main_old_present {
                // Main binary was never moved: discard `.new` staging files, remove journal FIRST,
                // then remove companion state snapshot so a crash never leaves a journal without snapshot.
                remove_old_backup_with_retry(&main_new);
                remove_old_backup_with_retry(&cli_new);
                let removed = std::fs::remove_file(&journal_path).is_ok();
                if removed {
                    remove_old_backup_with_retry(&update_txn_state_snapshot_path(current_exe));
                }
                removed
            } else if !main_new_present && current_exe.is_file() {
                // Main binary already committed before crash: complete forward CLI + sequence.
                complete_forward_cli_and_sequence(
                    current_exe,
                    &cli_exe,
                    &cli_old,
                    &cli_new,
                    journal,
                    update_state_path,
                )
            } else {
                // Ambiguous partial state: preserve all artifacts and block new updates.
                warn!("ambiguous preparing update state; preserving recovery files");
                false
            }
        }
        UpdateTxnPhase::MainCommitted => complete_forward_cli_and_sequence(
            current_exe,
            &cli_exe,
            &cli_old,
            &cli_new,
            journal,
            update_state_path,
        ),
        UpdateTxnPhase::RollingBack => {
            // Idempotently restore BOTH main binary AND companion CLI AND previous sequence.
            if !restore_binary_from_backup(current_exe, &main_old) {
                warn!("failed to restore main binary during rollback recovery");
                return false;
            }
            match journal.cli_mode {
                UpdateCliMode::Unchanged => {}
                UpdateCliMode::NewlyInstalled => {
                    if cli_exe.exists() && std::fs::remove_file(&cli_exe).is_err() {
                        warn!("failed to remove newly installed vkey-cli during rollback recovery");
                        return false;
                    }
                }
                UpdateCliMode::Replaced => {
                    if !restore_binary_from_backup(&cli_exe, &cli_old) {
                        warn!("failed to restore vkey-cli during rollback recovery");
                        return false;
                    }
                }
            }
            if let Some(state_path) = update_state_path {
                let channel_state_path = resolve_state_path_for_channel(state_path, journal.channel);
                let restore_res = match read_update_txn_state_snapshot_strict(current_exe, journal) {
                    SnapshotReadOutcome::Valid(snap) => match snap.prev_state_json {
                        Some(prev_json) => write_raw_state_json(&channel_state_path, &prev_json),
                        None => write_update_sequence_json(&channel_state_path, journal.prev_seq),
                    },
                    SnapshotReadOutcome::Absent if journal.channel == UpdateTxnChannel::Stable => {
                        write_update_sequence_json(&channel_state_path, journal.prev_seq)
                    }
                    SnapshotReadOutcome::Absent | SnapshotReadOutcome::InvalidOrError => {
                        warn!("missing or invalid update transaction state snapshot during rollback recovery; preserving recovery files");
                        return false;
                    }
                };
                if let Err(err) = restore_res {
                    warn!(%err, "failed to restore previous sequence during rollback recovery");
                    return false;
                }
            }
            remove_old_backup_with_retry(&main_new);
            remove_old_backup_with_retry(&cli_new);
            // Delete journal BEFORE companion state snapshot so a crash between deletions never
            // leaves a journal without its artifact-binding snapshot.
            let removed = std::fs::remove_file(&journal_path).is_ok();
            if removed {
                remove_old_backup_with_retry(&update_txn_state_snapshot_path(current_exe));
            }
            removed
        }
        UpdateTxnPhase::Committed => true,
    }
}

/// Removes lingering `vkey.exe.old` (and companion `vkey-cli.exe.old`) and stale `.new` staging
/// files left behind after an in-place Windows self-update.
/// Always runs `recover_interrupted_update` first and refuses to delete backups if recovery did
/// not reach a consistent state.
pub fn cleanup_old_executable(current_exe: &Path) {
    cleanup_old_executable_with_state_path(current_exe, None);
}

pub fn cleanup_old_executable_with_state_path(
    current_exe: &Path,
    update_state_path: Option<&Path>,
) {
    if !recover_interrupted_update(current_exe, update_state_path) {
        return;
    }

    let is_exe = current_exe
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("exe"));
    let cli_exe = current_exe.with_file_name(if is_exe { "vkey-cli.exe" } else { "vkey-cli" });
    let cli_old = old_executable_path(&cli_exe);
    let cli_new = append_suffix(&cli_exe, ".new");
    let main_old = old_executable_path(current_exe);
    let main_new = append_suffix(current_exe, ".new");
    let journal_path = update_txn_journal_path(current_exe);

    if current_exe.is_file() {
        remove_old_backup_with_retry(&main_old);
        remove_old_backup_with_retry(&main_new);
    }

    if cli_exe.is_file() {
        remove_old_backup_with_retry(&cli_old);
        remove_old_backup_with_retry(&cli_new);
    }

    // Remove journal FIRST; only remove companion state snapshot if journal is confirmed gone.
    let journal_gone = match std::fs::remove_file(&journal_path) {
        Ok(()) => true,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => true,
        Err(err) => {
            warn!(path = %journal_path.display(), %err, "failed to remove committed update journal; preserving state snapshot");
            false
        }
    };
    if journal_gone {
        let _ = std::fs::remove_file(update_txn_state_snapshot_path(current_exe));
    }
}

fn append_suffix(path: &Path, suffix: &str) -> std::path::PathBuf {
    let mut os = path.as_os_str().to_os_string();
    os.push(suffix);
    std::path::PathBuf::from(os)
}

fn remove_old_backup_with_retry(old_path: &Path) {
    if !old_path.exists() {
        return;
    }

    for attempt in 1..=10 {
        match std::fs::remove_file(old_path) {
            Ok(()) => {
                debug!(path = %old_path.display(), attempt, "removed previous update backup");
                return;
            }
            Err(err) if attempt < 10 => {
                debug!(path = %old_path.display(), attempt, %err, "retrying cleanup of old executable");
                std::thread::sleep(Duration::from_millis(200));
            }
            Err(err) => {
                warn!(path = %old_path.display(), %err, "could not remove old executable after retries");
            }
        }
    }
}

pub fn old_executable_path(current_exe: &Path) -> std::path::PathBuf {
    let mut os = current_exe.as_os_str().to_os_string();
    os.push(".old");
    std::path::PathBuf::from(os)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn old_executable_cleanup_removes_backups_and_recovers_interrupted_update() {
        let unique = format!(
            "vkey-cleanup-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        let dir = std::env::temp_dir().join(unique);
        std::fs::create_dir_all(&dir).unwrap();
        let exe = dir.join("vkey.exe");
        let old = old_executable_path(&exe);
        let cli = dir.join("vkey-cli.exe");
        let cli_old = old_executable_path(&cli);
        let cli_new = append_suffix(&cli, ".new");
        let journal = update_txn_journal_path(&exe);
        assert_eq!(old.file_name().unwrap(), "vkey.exe.old");
        assert_eq!(cli_old.file_name().unwrap(), "vkey-cli.exe.old");

        let state_path = dir.join("update_state.json");

        // 0. Strict journal parser rejects missing/duplicate/invalid fields and defaults legacy 4-line journals to stable
        assert!(parse_update_txn_journal("phase=main_committed\n").is_none());
        assert!(parse_update_txn_journal("phase=rolling_back\ncli_mode=invalid\nprev_seq=1\nnew_seq=2\n").is_none());
        assert!(parse_update_txn_journal("phase=rolling_back\nphase=committed\ncli_mode=replaced\nprev_seq=1\nnew_seq=2\n").is_none());
        assert!(parse_update_txn_journal("phase=rolling_back\ncli_mode=replaced\nprev_seq=1\nnew_seq=2\nchannel=beta\n").is_none());
        let legacy_parsed = parse_update_txn_journal("phase=committed\ncli_mode=replaced\nprev_seq=1\nnew_seq=2\n").unwrap();
        assert_eq!(legacy_parsed.channel, UpdateTxnChannel::Stable);

        // 1. Crash during `preparing` BEFORE main moved (`main_old` absent): discard `.new`, keep old CLI
        std::fs::write(&exe, b"old-binary").unwrap();
        std::fs::write(&cli, b"old-cli").unwrap();
        std::fs::write(&cli_new, b"new-cli").unwrap();
        write_update_txn_journal(
            &exe,
            UpdateTxnJournal {
                phase: UpdateTxnPhase::Preparing,
                cli_mode: UpdateCliMode::Replaced,
                prev_seq: 1,
                new_seq: 2,
                channel: UpdateTxnChannel::Stable,
            },
        )
        .unwrap();
        cleanup_old_executable_with_state_path(&exe, Some(&state_path));
        assert_eq!(std::fs::read(&cli).unwrap(), b"old-cli");
        assert!(!cli_new.exists());
        assert!(!journal.exists());

        // 2. Crash during `preparing` RIGHT AFTER main moved (`main_old` present, `main_new` absent):
        //    must finish committing vkey-cli.exe.new AND new_seq!
        std::fs::write(&exe, b"new-binary").unwrap();
        std::fs::write(&old, b"old-binary").unwrap();
        std::fs::write(&cli, b"old-cli").unwrap();
        std::fs::write(&cli_new, b"new-cli").unwrap();
        write_update_txn_journal(
            &exe,
            UpdateTxnJournal {
                phase: UpdateTxnPhase::Preparing,
                cli_mode: UpdateCliMode::Replaced,
                prev_seq: 1,
                new_seq: 2,
                channel: UpdateTxnChannel::Stable,
            },
        )
        .unwrap();
        cleanup_old_executable_with_state_path(&exe, Some(&state_path));
        assert_eq!(std::fs::read(&cli).unwrap(), b"new-cli");
        assert!(std::fs::read_to_string(&state_path).unwrap().contains("2"));
        assert!(!old.exists());
        assert!(!cli_old.exists());
        assert!(!cli_new.exists());
        assert!(!journal.exists());

        // 3. Crash during `rolling_back` BEFORE main restored: must restore BOTH main AND CLI AND prev_seq!
        std::fs::write(&exe, b"new-binary").unwrap();
        std::fs::write(&old, b"old-binary").unwrap();
        std::fs::write(&cli, b"new-cli").unwrap();
        std::fs::write(&cli_old, b"old-cli").unwrap();
        write_update_txn_journal(
            &exe,
            UpdateTxnJournal {
                phase: UpdateTxnPhase::RollingBack,
                cli_mode: UpdateCliMode::Replaced,
                prev_seq: 1,
                new_seq: 2,
                channel: UpdateTxnChannel::Stable,
            },
        )
        .unwrap();
        cleanup_old_executable_with_state_path(&exe, Some(&state_path));
        assert_eq!(std::fs::read(&exe).unwrap(), b"old-binary");
        assert_eq!(std::fs::read(&cli).unwrap(), b"old-cli");
        assert!(std::fs::read_to_string(&state_path).unwrap().contains("1"));
        assert!(!journal.exists());

        // 3b. Stable journal writes exact legacy 4-line format (forward-compatible with older stable binaries)
        write_update_txn_journal(
            &exe,
            UpdateTxnJournal {
                phase: UpdateTxnPhase::Committed,
                cli_mode: UpdateCliMode::Replaced,
                prev_seq: 1,
                new_seq: 2,
                channel: UpdateTxnChannel::Stable,
            },
        )
        .unwrap();
        let stable_raw = std::fs::read_to_string(&journal).unwrap();
        assert!(!stable_raw.contains("channel="));
        assert_eq!(stable_raw.lines().count(), 4);
        assert_eq!(
            parse_update_txn_journal(&stable_raw).unwrap().channel,
            UpdateTxnChannel::Stable
        );
        let _ = std::fs::remove_file(&journal);

        // 3c. Snapshot channel forward recovery writes full artifact binding to update_state_snapshot.json without touching stable state
        let snap_state_path = dir.join("update_state_snapshot.json");
        std::fs::write(&exe, b"snap-binary").unwrap();
        std::fs::write(&old, b"old-binary").unwrap();
        std::fs::write(&cli, b"old-cli").unwrap();
        std::fs::write(&cli_new, b"snap-cli").unwrap();
        write_update_txn_state_snapshot(
            &exe,
            &UpdateTxnStateSnapshot {
                prev_state_json: Some(
                    r#"{"last_accepted_sequence":10,"last_accepted_version":"1111111","last_accepted_sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}"#.into(),
                ),
                new_state_json: r#"{"last_accepted_sequence":25,"last_accepted_version":"abcdef1","last_accepted_sha256":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"}"#.into(),
            },
        )
        .unwrap();
        write_update_txn_journal(
            &exe,
            UpdateTxnJournal {
                phase: UpdateTxnPhase::MainCommitted,
                cli_mode: UpdateCliMode::Replaced,
                prev_seq: 10,
                new_seq: 25,
                channel: UpdateTxnChannel::Snapshot,
            },
        )
        .unwrap();
        cleanup_old_executable_with_state_path(&exe, Some(&state_path));
        assert_eq!(std::fs::read(&cli).unwrap(), b"snap-cli");
        let recovered_snap = std::fs::read_to_string(&snap_state_path).unwrap();
        assert!(recovered_snap.contains("25"));
        assert!(recovered_snap.contains("abcdef1"));
        assert!(recovered_snap.contains("bbbbbbbb"));
        assert!(std::fs::read_to_string(&state_path).unwrap().contains("1"));
        assert!(!update_txn_state_snapshot_path(&exe).exists());

        // 3d. Snapshot channel rollback recovery restores full previous artifact binding without touching stable state
        std::fs::write(&exe, b"snap-v2").unwrap();
        std::fs::write(&old, b"snap-v1").unwrap();
        std::fs::write(&cli, b"snap-cli-v2").unwrap();
        std::fs::write(&cli_old, b"snap-cli-v1").unwrap();
        write_update_txn_state_snapshot(
            &exe,
            &UpdateTxnStateSnapshot {
                prev_state_json: Some(recovered_snap),
                new_state_json: r#"{"last_accepted_sequence":30,"last_accepted_version":"2222222","last_accepted_sha256":"cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"}"#.into(),
            },
        )
        .unwrap();
        write_update_txn_journal(
            &exe,
            UpdateTxnJournal {
                phase: UpdateTxnPhase::RollingBack,
                cli_mode: UpdateCliMode::Replaced,
                prev_seq: 25,
                new_seq: 30,
                channel: UpdateTxnChannel::Snapshot,
            },
        )
        .unwrap();
        cleanup_old_executable_with_state_path(&exe, Some(&state_path));
        assert_eq!(std::fs::read(&exe).unwrap(), b"snap-v1");
        assert_eq!(std::fs::read(&cli).unwrap(), b"snap-cli-v1");
        let rolled_back_snap = std::fs::read_to_string(&snap_state_path).unwrap();
        assert!(rolled_back_snap.contains("25"));
        assert!(rolled_back_snap.contains("abcdef1"));
        assert!(rolled_back_snap.contains("bbbbbbbb"));
        assert!(std::fs::read_to_string(&state_path).unwrap().contains("1"));
        assert!(!update_txn_state_snapshot_path(&exe).exists());

        // 3e. Corrupt, malformed-JSON, mismatched-seq, overflow-length, or missing state snapshot
        //     for snapshot-channel journal MUST fail closed and preserve recovery files!
        assert!(parse_update_txn_state_snapshot(b"prev=18446744073709551615\nnew=0\n\n").is_none());
        assert!(parse_update_txn_state_snapshot(b"prev=none\nnew=18446744073709551615\n").is_none());

        std::fs::write(&exe, b"snap-v3").unwrap();
        std::fs::write(&old, b"snap-v2").unwrap();
        write_update_txn_journal(
            &exe,
            UpdateTxnJournal {
                phase: UpdateTxnPhase::MainCommitted,
                cli_mode: UpdateCliMode::Unchanged,
                prev_seq: 25,
                new_seq: 35,
                channel: UpdateTxnChannel::Snapshot,
            },
        )
        .unwrap();
        for bad_new_json in [
            r#"{"last_accepted_sequence":35.5}"#,
            r#"{"last_accepted_sequence":35"#,
            r#"{"nested":{"last_accepted_sequence":35},"last_accepted_sequence":10}"#,
            r#"{"last_accepted_sequence":99}"#,
        ] {
            write_update_txn_state_snapshot(
                &exe,
                &UpdateTxnStateSnapshot {
                    prev_state_json: Some(r#"{"last_accepted_sequence":25}"#.into()),
                    new_state_json: bad_new_json.into(),
                },
            )
            .unwrap();
            assert!(!recover_interrupted_update(&exe, Some(&state_path)));
            assert!(old.exists());
            assert!(journal.exists());
        }
        // `prev=none` when `prev_seq != 0` must also fail closed!
        write_update_txn_state_snapshot(
            &exe,
            &UpdateTxnStateSnapshot {
                prev_state_json: None,
                new_state_json: r#"{"last_accepted_sequence":35}"#.into(),
            },
        )
        .unwrap();
        assert!(!recover_interrupted_update(&exe, Some(&state_path)));
        // Missing snapshot for snapshot-channel journal also fails closed
        let _ = std::fs::remove_file(update_txn_state_snapshot_path(&exe));
        assert!(!recover_interrupted_update(&exe, Some(&state_path)));
        assert!(old.exists());
        let _ = std::fs::remove_file(&journal);
        let _ = std::fs::remove_file(&old);

        // 4. Malformed journal -> returns false and preserves backups!
        std::fs::write(&old, b"keep-me").unwrap();
        std::fs::write(&journal, "phase=corrupt\n").unwrap();
        assert!(!recover_interrupted_update(&exe, Some(&state_path)));
        assert!(old.exists());
        let _ = std::fs::remove_file(&journal);
        let _ = std::fs::remove_file(&old);

        // 5. Missing vkey-cli.exe with only vkey-cli.exe.old present (no journal) -> recovers backup!
        std::fs::remove_file(&cli).unwrap();
        std::fs::write(&cli_old, b"recovered-cli").unwrap();
        cleanup_old_executable_with_state_path(&exe, Some(&state_path));
        assert_eq!(std::fs::read(&cli).unwrap(), b"recovered-cli");
        assert!(!cli_old.exists());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn acquire_or_focus_returns_guard_immediately_when_unlocked() {
        let mut focus_calls = 0;
        let res = acquire_or_focus_with(
            || Ok(Some(42u32)),
            || {
                focus_calls += 1;
                FocusOutcome::NotFound
            },
            || {},
            5,
        )
        .unwrap();
        assert_eq!(res, UiInstanceOutcome::Acquired(42));
        assert_eq!(focus_calls, 0);
    }

    #[test]
    fn acquire_or_focus_handles_startup_race_until_window_appears() {
        let mut attempts = 0;
        let mut sleeps = 0;
        let res = acquire_or_focus_with::<u32, _, _, _>(
            || Ok(None),
            || {
                attempts += 1;
                if attempts < 3 {
                    FocusOutcome::NotFound
                } else {
                    FocusOutcome::Focused
                }
            },
            || sleeps += 1,
            5,
        )
        .unwrap();
        assert_eq!(res, UiInstanceOutcome::FocusedExisting);
        assert_eq!(attempts, 3);
        assert_eq!(sleeps, 2);
    }

    #[test]
    fn acquire_or_focus_retries_activation_failure_before_succeeding() {
        let mut attempts = 0;
        let res = acquire_or_focus_with::<u32, _, _, _>(
            || Ok(None),
            || {
                attempts += 1;
                if attempts == 1 {
                    FocusOutcome::FoundButNotForeground
                } else {
                    FocusOutcome::Focused
                }
            },
            || {},
            5,
        )
        .unwrap();
        assert_eq!(res, UiInstanceOutcome::FocusedExisting);
        assert_eq!(attempts, 2);
    }

    #[test]
    fn acquire_or_focus_recovers_during_ui_shutdown_race() {
        let mut acq_attempts = 0;
        let res = acquire_or_focus_with(
            || {
                acq_attempts += 1;
                if acq_attempts < 3 {
                    Ok(None)
                } else {
                    Ok(Some(7u32))
                }
            },
            || FocusOutcome::NotFound,
            || {},
            5,
        )
        .unwrap();
        assert_eq!(res, UiInstanceOutcome::Acquired(7));
        assert_eq!(acq_attempts, 3);
    }

    #[test]
    fn acquire_or_focus_does_not_spawn_duplicate_when_foreground_blocked() {
        let mut attempts = 0;
        let res = acquire_or_focus_with::<u32, _, _, _>(
            || Ok(None),
            || {
                attempts += 1;
                FocusOutcome::FoundButNotForeground
            },
            || {},
            4,
        )
        .unwrap();
        assert_eq!(res, UiInstanceOutcome::SignaledExisting);
        assert_eq!(attempts, 4);
    }

    #[test]
    fn acquire_or_focus_reports_timeout_when_mutex_held_and_no_window_found() {
        let mut attempts = 0;
        let res = acquire_or_focus_with::<u32, _, _, _>(
            || Ok(None),
            || {
                attempts += 1;
                FocusOutcome::NotFound
            },
            || {},
            3,
        )
        .unwrap();
        assert_eq!(res, UiInstanceOutcome::TimedOutWithoutWindow);
        assert_eq!(attempts, 3);
    }

    #[test]
    fn normalize_win_path_handles_extended_unc_and_unicode_case() {
        assert_eq!(
            normalize_win_path_str(r"\\?\C:\Users\Alice\vkey.exe"),
            normalize_win_path_str(r"c:\users\alice\VKEY.EXE")
        );
        assert_eq!(
            normalize_win_path_str(r"\\?\UNC\FileServer\Share\VKey.exe"),
            normalize_win_path_str(r"\\fileserver\share\vkey.exe")
        );
        assert_eq!(
            normalize_win_path_str(r"C:\Users\Üser\vkey.exe"),
            normalize_win_path_str(r"c:\users\üser\vkey.exe")
        );
    }

    #[test]
    fn acquire_ui_after_update_waits_for_mutex_without_focusing_old_window() {
        let mut attempts = 0;
        let mut sleeps = 0;
        let res = acquire_ui_instance_after_update_with(
            || {
                attempts += 1;
                if attempts < 4 {
                    Ok(None)
                } else {
                    Ok(Some(99u32))
                }
            },
            || sleeps += 1,
            10,
        )
        .unwrap();
        assert_eq!(res, UiInstanceOutcome::Acquired(99));
        assert_eq!(attempts, 4);
        assert_eq!(sleeps, 3);
    }

    #[test]
    fn acquire_ui_after_update_times_out_when_old_ui_never_exits() {
        let mut attempts = 0;
        let res = acquire_ui_instance_after_update_with::<u32, _, _>(
            || {
                attempts += 1;
                Ok(None)
            },
            || {},
            3,
        )
        .unwrap();
        assert_eq!(res, UiInstanceOutcome::TimedOutWithoutWindow);
        assert_eq!(attempts, 3);
    }

    #[test]
    fn ui_mutex_name_matches_normalized_path_scope() {
        let a = ui_mutex_name_for_path(Path::new(r"\\?\C:\Users\Alice\vkey.exe"));
        let b = ui_mutex_name_for_path(Path::new(r"c:\users\alice\VKEY.EXE"));
        let c = ui_mutex_name_for_path(Path::new(r"C:\Portable\vkey.exe"));
        assert!(a.starts_with("Local\\vkey-ui-mutex-"));
        assert_eq!(a, b);
        assert_ne!(a, c);
    }

    #[test]
    fn exe_matches_handoff_target_handles_old_and_preexisting_current_exe() {
        let cur = Path::new(r"C:\Users\Alice\AppData\Local\vkey\vkey.exe");
        let old = Path::new(r"c:\users\alice\appdata\local\vkey\VKEY.EXE.OLD");
        let old_ext = Path::new(r"\\?\C:\Users\Alice\AppData\Local\vkey\vkey.exe.old");
        let other = Path::new(r"C:\Portable\vkey.exe");
        let other_old = Path::new(r"C:\Portable\vkey.exe.old");
        let cutoff = 1_000_000u64;

        // Always matches `.old` backup regardless of timestamp.
        assert!(exe_matches_handoff_target(old, cur, 0, cutoff));
        assert!(exe_matches_handoff_target(old_ext, cur, cutoff + 50, cutoff));

        // Matches `current_exe` ONLY when created at or before the replacement daemon cutoff.
        assert!(exe_matches_handoff_target(cur, cur, cutoff - 1, cutoff));
        assert!(exe_matches_handoff_target(cur, cur, cutoff, cutoff));
        assert!(!exe_matches_handoff_target(cur, cur, cutoff + 1, cutoff));
        assert!(!exe_matches_handoff_target(cur, cur, 0, cutoff));
        assert!(!exe_matches_handoff_target(cur, cur, cutoff - 1, 0));

        // Never matches another installation directory.
        assert!(!exe_matches_handoff_target(other, cur, cutoff - 1, cutoff));
        assert!(!exe_matches_handoff_target(other_old, cur, cutoff - 1, cutoff));
    }
}
