#![allow(unsafe_code)]

pub mod hello;
pub mod pipe;
pub mod session;
pub mod startup;

use thiserror::Error;

#[derive(Debug, Error)]
pub enum WinError {
    #[error("Windows API error: {0}")]
    Api(String),
    #[error("named pipe is busy (Windows ssh-agent running: {openssh_service_running})")]
    PipeBusy { openssh_service_running: bool },
    #[error("Windows Hello is unavailable on this system")]
    HelloUnavailable,
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

fn validate_port(port_str: &str) -> Result<(), WinError> {
    if port_str.is_empty() || !port_str.bytes().all(|b| b.is_ascii_digit()) {
        return Err(WinError::Api("无效的网址端口号".into()));
    }
    let port: u16 = port_str
        .parse()
        .map_err(|_| WinError::Api("无效的网址端口号".into()))?;
    if port == 0 {
        return Err(WinError::Api("无效的网址端口号".into()));
    }
    Ok(())
}

/// Validates an `http://` or `https://` URL strictly (case-insensitive scheme, valid host &
/// optional numeric port, rejects control/whitespace chars and embedded userinfo `@`).
pub fn validate_external_url(raw_url: &str) -> Result<String, WinError> {
    let trimmed = raw_url.trim();
    if trimmed.is_empty() || trimmed.len() > 2048 {
        return Err(WinError::Api("网址长度无效".into()));
    }
    if trimmed.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err(WinError::Api("网址包含非法空白或控制字符".into()));
    }
    let Some((scheme_raw, rest)) = trimmed.split_once("://") else {
        return Err(WinError::Api("仅支持打开 http:// 或 https:// 网址".into()));
    };
    let scheme = scheme_raw.to_ascii_lowercase();
    if scheme != "https" && scheme != "http" {
        return Err(WinError::Api("仅支持打开 http:// 或 https:// 网址".into()));
    }
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty() || authority.contains('@') {
        return Err(WinError::Api("网址主机名格式无效".into()));
    }
    if let Some(after_open) = authority.strip_prefix('[') {
        let Some((ipv6_str, tail)) = after_open.split_once(']') else {
            return Err(WinError::Api("无效的 IPv6 主机地址".into()));
        };
        if ipv6_str.parse::<std::net::Ipv6Addr>().is_err() {
            return Err(WinError::Api("无效的 IPv6 主机地址".into()));
        }
        if !tail.is_empty() {
            let port_str = tail
                .strip_prefix(':')
                .ok_or_else(|| WinError::Api("无效的网址端口格式".into()))?;
            validate_port(port_str)?;
        }
    } else {
        let (host, port_opt) = match authority.split_once(':') {
            Some((h, p)) => (h, Some(p)),
            None => (authority, None),
        };
        let host_valid = !host.is_empty()
            && host.len() <= 253
            && host.split('.').all(|label| {
                !label.is_empty()
                    && label.len() <= 63
                    && !label.starts_with('-')
                    && !label.ends_with('-')
                    && label
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'-')
            });
        if !host_valid {
            return Err(WinError::Api("无效的网址主机名".into()));
        }
        // Reject malformed all-numeric dotted hosts (e.g. `999.999.999.999` or `1.2.3`).
        let all_numeric_labels = host
            .split('.')
            .all(|label| label.bytes().all(|b| b.is_ascii_digit()));
        if all_numeric_labels && host.parse::<std::net::Ipv4Addr>().is_err() {
            return Err(WinError::Api("无效的 IPv4 主机地址".into()));
        }
        if let Some(port_str) = port_opt {
            validate_port(port_str)?;
        }
    }
    Ok(format!("{scheme}://{rest}"))
}

/// Validates and opens an `http://` or `https://` URL using the OS native handler
/// (`ShellExecuteW` on Windows, avoiding `cmd.exe` command injection).
pub fn open_external_url(raw_url: &str) -> Result<(), WinError> {
    let normalized = validate_external_url(raw_url)?;
    let trimmed = normalized.as_str();

    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt;
        use windows::Win32::UI::Shell::ShellExecuteW;
        use windows::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;
        use windows::core::{PCWSTR, w};

        let wide: Vec<u16> = std::ffi::OsStr::new(trimmed)
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        // SAFETY: `wide` is null-terminated UTF-16 and lives for the duration of the call.
        let hinst = unsafe {
            ShellExecuteW(
                None,
                w!("open"),
                PCWSTR(wide.as_ptr()),
                PCWSTR::null(),
                PCWSTR::null(),
                SW_SHOWNORMAL,
            )
        };
        if (hinst.0 as isize) <= 32 {
            return Err(WinError::Api(format!(
                "ShellExecuteW 打开网址失败 (code={})",
                hinst.0 as isize
            )));
        }
        Ok(())
    }
    #[cfg(target_os = "macos")]
    {
        std::process::Command::new("open").arg(trimmed).spawn()?;
        Ok(())
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        std::process::Command::new("xdg-open").arg(trimmed).spawn()?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validate_external_url_handles_mixed_case_and_rejects_malformed_hosts() {
        assert_eq!(
            validate_external_url("Https://Example.com/login?a=1&b=2").unwrap(),
            "https://Example.com/login?a=1&b=2"
        );
        assert_eq!(
            validate_external_url("http://[::1]:8080/path").unwrap(),
            "http://[::1]:8080/path"
        );
        assert!(validate_external_url("https://:443").is_err());
        assert!(validate_external_url("https://@").is_err());
        assert!(validate_external_url("https://example.com:invalid").is_err());
        assert!(validate_external_url("https://user@example.com").is_err());
        assert!(validate_external_url("https://[::1]:+443").is_err());
        assert!(validate_external_url("https://999.999.999.999").is_err());
        assert_eq!(
            validate_external_url("https://127.0.0.1:8443/ok").unwrap(),
            "https://127.0.0.1:8443/ok"
        );
        assert!(validate_external_url("javascript:alert(1)").is_err());
    }
}
