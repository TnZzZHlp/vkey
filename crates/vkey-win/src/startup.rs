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

/// Locates an existing top-level UI window whose title matches `window_title` AND whose owning
/// process matches the current executable path, restores it asynchronously if minimized, and
/// brings it to the foreground (falling back to taskbar flashing if foreground lock applies).
pub fn focus_existing_ui_window(window_title: &str) -> FocusOutcome {
    #[cfg(windows)]
    {
        use std::ffi::OsString;
        use std::os::windows::ffi::OsStringExt;
        use windows::Win32::Foundation::{
            BOOL, CloseHandle, ERROR_INSUFFICIENT_BUFFER, GetLastError, HWND, LPARAM,
        };
        use windows::Win32::System::Threading::{
            OpenProcess, PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION,
            QueryFullProcessImageNameW,
        };
        use windows::Win32::UI::WindowsAndMessaging::{
            EnumWindows, FLASHW_ALL, FLASHW_TIMERNOFG, FLASHWINFO, FlashWindowEx,
            GetForegroundWindow, GetWindowTextLengthW, GetWindowTextW, GetWindowThreadProcessId,
            IsIconic, IsWindow, SW_RESTORE, SW_SHOW, SetForegroundWindow, ShowWindowAsync,
        };
        use windows::core::PWSTR;

        fn query_process_image_path(proc_handle: windows::Win32::Foundation::HANDLE) -> Option<OsString> {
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
                return None;
            }
        }

        fn process_exe_matches(pid: u32, expected_norm: &str) -> bool {
            if pid == 0 {
                return false;
            }
            unsafe {
                let Ok(proc_handle) = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
                else {
                    return false;
                };
                let image = query_process_image_path(proc_handle);
                let _ = CloseHandle(proc_handle);
                let Some(path) = image else {
                    return false;
                };
                canonical_win_path_key(Path::new(&path)) == expected_norm
            }
        }

        fn window_belongs_to_expected_exe(hwnd: HWND, expected_norm: &str) -> bool {
            unsafe {
                if !IsWindow(hwnd).as_bool() {
                    return false;
                }
                let mut pid: u32 = 0;
                let _ = GetWindowThreadProcessId(hwnd, Some(&mut pid));
                process_exe_matches(pid, expected_norm)
            }
        }

        struct SearchCtx<'a> {
            expected_title: &'a str,
            expected_exe_norm: &'a str,
            found: Option<HWND>,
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

                if window_belongs_to_expected_exe(hwnd, ctx.expected_exe_norm) {
                    ctx.found = Some(hwnd);
                    return BOOL(0); // stop enumeration
                }
                BOOL(1)
            }
        }

        let Ok(current_exe) = std::env::current_exe() else {
            return FocusOutcome::NotFound;
        };
        let expected_exe_norm = canonical_win_path_key(&current_exe);
        let mut ctx = SearchCtx {
            expected_title: window_title,
            expected_exe_norm: &expected_exe_norm,
            found: None,
        };

        unsafe {
            let _ = EnumWindows(
                Some(enum_cb),
                LPARAM((&mut ctx as *mut SearchCtx<'_>) as isize),
            );
            let Some(hwnd) = ctx.found else {
                return FocusOutcome::NotFound;
            };
            if !window_belongs_to_expected_exe(hwnd, &expected_exe_norm) {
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
            if !window_belongs_to_expected_exe(hwnd, &expected_exe_norm) {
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
}
