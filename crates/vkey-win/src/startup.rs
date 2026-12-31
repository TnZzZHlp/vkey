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

/// Removes lingering `vkey.exe.old` left behind after an in-place Windows self-update.
/// Retries briefly to tolerate handle-release lag from the exiting previous daemon process.
pub fn cleanup_old_executable(current_exe: &Path) {
    let old_path = old_executable_path(current_exe);
    if !old_path.exists() {
        return;
    }

    for attempt in 1..=10 {
        match std::fs::remove_file(&old_path) {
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
    fn old_executable_cleanup_removes_file() {
        let dir = std::env::temp_dir().join("vkey-cleanup-test");
        let _ = std::fs::create_dir_all(&dir);
        let exe = dir.join("vkey.exe");
        let old = old_executable_path(&exe);
        assert_eq!(old.file_name().unwrap(), "vkey.exe.old");

        std::fs::write(&old, b"old-binary").unwrap();
        assert!(old.exists());
        cleanup_old_executable(&exe);
        assert!(!old.exists());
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
