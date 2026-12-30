use crate::WinError;
use std::path::Path;
use std::time::Duration;
use tracing::{debug, warn};

/// Registry value name under `HKCU\Software\Microsoft\Windows\CurrentVersion\Run`.
pub const RUN_VALUE_NAME: &str = "vkey";

/// Guard holding the per-user single-instance named mutex (`Local\vkey-daemon-mutex`).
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

/// Attempts to acquire the per-user daemon single-instance mutex.
/// When `retry_for_handoff` is true (used during `--after-update` restart), retries briefly
/// while the previous daemon releases its mutex and exits.
pub fn try_acquire_single_instance(
    retry_for_handoff: bool,
) -> Result<Option<SingleInstanceGuard>, WinError> {
    let attempts = if retry_for_handoff { 25 } else { 1 };
    for attempt in 0..attempts {
        if let Some(guard) = try_acquire_once()? {
            return Ok(Some(guard));
        }
        if attempt + 1 < attempts {
            std::thread::sleep(Duration::from_millis(200));
        }
    }
    Ok(None)
}

fn try_acquire_once() -> Result<Option<SingleInstanceGuard>, WinError> {
    #[cfg(windows)]
    {
        use windows::Win32::Foundation::{ERROR_ALREADY_EXISTS, GetLastError};
        use windows::Win32::System::Threading::CreateMutexW;
        use windows::core::w;

        unsafe {
            let handle = CreateMutexW(None, false, w!("Local\\vkey-daemon-mutex"))
                .map_err(|e| WinError::Api(format!("CreateMutexW: {e}")))?;
            if GetLastError() == ERROR_ALREADY_EXISTS {
                let _ = windows::Win32::Foundation::CloseHandle(handle);
                return Ok(None);
            }
            Ok(Some(SingleInstanceGuard { handle }))
        }
    }
    #[cfg(not(windows))]
    {
        Ok(Some(SingleInstanceGuard {}))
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
}
