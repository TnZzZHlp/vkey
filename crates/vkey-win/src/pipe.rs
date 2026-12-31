use crate::WinError;

/// Returns the current user's SID string on Windows (e.g. `S-1-5-21-...`),
/// or a stable user identifier on non-Windows hosts for testing.
pub fn current_user_sid() -> Result<String, WinError> {
    #[cfg(windows)]
    {
        win_impl::current_user_sid_win()
    }
    #[cfg(not(windows))]
    {
        let user = std::env::var("USER").unwrap_or_else(|_| "local".to_string());
        Ok(user)
    }
}

/// Checks whether the built-in Windows `ssh-agent` service is currently running.
pub fn is_openssh_agent_service_running() -> bool {
    #[cfg(windows)]
    {
        win_impl::is_openssh_agent_service_running_win()
    }
    #[cfg(not(windows))]
    {
        false
    }
}

/// Verifies that the server process hosting an already-connected Windows Named Pipe handle
/// matches `expected_exe` (or `<expected_exe>.old`). Prevents cross-directory IPC shutdowns.
#[cfg(windows)]
pub fn pipe_server_matches_executable(
    pipe_file: &std::fs::File,
    expected_exe: &std::path::Path,
) -> Result<bool, WinError> {
    win_impl::pipe_server_matches_executable_win(pipe_file, expected_exe)
}

#[cfg(not(windows))]
pub fn pipe_server_matches_executable(
    _pipe_file: &std::fs::File,
    _expected_exe: &std::path::Path,
) -> Result<bool, WinError> {
    Ok(true)
}

#[cfg(windows)]
pub use win_impl::create_user_only_pipe_server;

#[cfg(windows)]
mod win_impl {
    use super::*;
    use std::ffi::c_void;
    use tokio::net::windows::named_pipe::{NamedPipeServer, ServerOptions};
    use windows::Win32::Foundation::{CloseHandle, ERROR_PIPE_BUSY, HANDLE, HLOCAL, LocalFree};
    use windows::Win32::Security::Authorization::{
        ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW,
        SDDL_REVISION_1,
    };
    use windows::Win32::Security::{
        GetTokenInformation, PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES, TOKEN_QUERY, TOKEN_USER,
        TokenUser,
    };
    use windows::Win32::System::Services::{
        CloseServiceHandle, OpenSCManagerW, OpenServiceW, QueryServiceStatus, SC_MANAGER_CONNECT,
        SERVICE_QUERY_STATUS, SERVICE_RUNNING, SERVICE_STATUS,
    };
    use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
    use windows::core::{HSTRING, PWSTR, w};

    pub fn current_user_sid_win() -> Result<String, WinError> {
        unsafe {
            let mut token = HANDLE::default();
            OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token)
                .map_err(|e| WinError::Api(format!("OpenProcessToken: {e}")))?;

            let mut needed = 0u32;
            let _ = GetTokenInformation(token, TokenUser, None, 0, &mut needed);
            if needed == 0 {
                let _ = CloseHandle(token);
                return Err(WinError::Api("GetTokenInformation returned 0 size".into()));
            }

            let mut buf = vec![0u8; needed as usize];
            let res = GetTokenInformation(
                token,
                TokenUser,
                Some(buf.as_mut_ptr() as *mut c_void),
                needed,
                &mut needed,
            );
            let _ = CloseHandle(token);
            res.map_err(|e| WinError::Api(format!("GetTokenInformation: {e}")))?;

            let token_user = &*(buf.as_ptr() as *const TOKEN_USER);
            let mut sid_pwstr = PWSTR::null();
            ConvertSidToStringSidW(token_user.User.Sid, &mut sid_pwstr)
                .map_err(|e| WinError::Api(format!("ConvertSidToStringSidW: {e}")))?;

            let sid_str = sid_pwstr
                .to_string()
                .map_err(|e| WinError::Api(format!("SID UTF-16 decode: {e}")))?;
            let _ = LocalFree(HLOCAL(sid_pwstr.0 as *mut c_void));
            Ok(sid_str)
        }
    }

    /// Creates a Windows Named Pipe server instance restricted via DACL to the current user's SID only.
    pub fn create_user_only_pipe_server(
        pipe_name: &str,
        first_instance: bool,
    ) -> Result<NamedPipeServer, WinError> {
        let sid = current_user_sid_win()?;
        // Grant Generic All exclusively to the current user SID; reject cross-session / low-IL callers.
        let sddl = HSTRING::from(format!("D:(A;;GA;;;{sid})"));

        unsafe {
            let mut sd = PSECURITY_DESCRIPTOR::default();
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                &sddl,
                SDDL_REVISION_1,
                &mut sd,
                None,
            )
            .map_err(|e| WinError::Api(format!("ConvertStringSecurityDescriptorW: {e}")))?;

            let mut sa = SECURITY_ATTRIBUTES {
                nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
                lpSecurityDescriptor: sd.0,
                bInheritHandle: false.into(),
            };

            let mut opts = ServerOptions::new();
            opts.first_pipe_instance(first_instance)
                .reject_remote_clients(true);

            let result = opts.create_with_security_attributes_raw(
                pipe_name,
                &mut sa as *mut SECURITY_ATTRIBUTES as *mut c_void,
            );

            let _ = LocalFree(HLOCAL(sd.0));

            match result {
                Ok(server) => Ok(server),
                Err(io_err) => {
                    let is_busy = io_err.raw_os_error() == Some(ERROR_PIPE_BUSY.0 as i32);
                    let is_first_denied =
                        first_instance && io_err.kind() == std::io::ErrorKind::PermissionDenied;
                    if is_busy || is_first_denied {
                        let openssh_running = is_openssh_agent_service_running_win();
                        if is_busy || openssh_running {
                            return Err(WinError::PipeBusy {
                                openssh_service_running: openssh_running,
                            });
                        }
                    }
                    Err(WinError::Io(io_err))
                }
            }
        }
    }

    pub fn is_openssh_agent_service_running_win() -> bool {
        unsafe {
            let Ok(scm) = OpenSCManagerW(None, None, SC_MANAGER_CONNECT) else {
                return false;
            };
            let Ok(svc) = OpenServiceW(scm, w!("ssh-agent"), SERVICE_QUERY_STATUS) else {
                let _ = CloseServiceHandle(scm);
                return false;
            };
            let mut status = SERVICE_STATUS::default();
            let running = QueryServiceStatus(svc, &mut status).is_ok()
                && status.dwCurrentState == SERVICE_RUNNING;
            let _ = CloseServiceHandle(svc);
            let _ = CloseServiceHandle(scm);
            running
        }
    }

    pub fn pipe_server_matches_executable_win(
        pipe_file: &std::fs::File,
        expected_exe: &std::path::Path,
    ) -> Result<bool, WinError> {
        use std::os::windows::io::AsRawHandle;
        use windows::Win32::System::Pipes::GetNamedPipeServerProcessId;

        let mut server_pid: u32 = 0;
        let handle = HANDLE(pipe_file.as_raw_handle());
        unsafe {
            GetNamedPipeServerProcessId(handle, &mut server_pid)
                .map_err(|e| WinError::Api(format!("GetNamedPipeServerProcessId: {e}")))?;
        }
        Ok(crate::startup::process_pid_matches_install_exe(
            server_pid,
            expected_exe,
        ))
    }
}
