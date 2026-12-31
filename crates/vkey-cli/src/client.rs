use std::path::{Path, PathBuf};
use std::process::{Command as ProcessCommand, Stdio};
use std::time::{Duration, Instant};
use thiserror::Error;
use vkey_core::{VaultItemSummary, VkeyConfig};
use vkey_ipc::{IpcError, RpcRequest, RpcResponse, control_pipe_name, send_ctl_request};
use vkey_win::pipe::current_user_sid;
use zeroize::Zeroizing;

use crate::output::sanitize_terminal_text;

#[derive(Debug, Error)]
pub enum CliError {
    #[error("vkey-daemon 未运行（可运行 `vkey-cli start` 启动）")]
    DaemonNotRunning,

    #[error("保险库已锁定（请先运行 `vkey-cli unlock` 解锁）")]
    VaultLocked,

    #[error("未找到匹配的条目: {0}")]
    NotFound(String),

    #[error("存在多个同名条目，请改用条目 ID 指定:\n{0}")]
    AmbiguousItem(String),

    #[error("不支持的字段 `{field}`（可用字段: {supported}）")]
    InvalidField {
        field: String,
        supported: &'static str,
    },

    #[error("条目 `{item}` 不包含字段 `{field}`")]
    MissingField { item: String, field: String },

    #[error("IPC 认证失败（令牌无效或管道服务端不匹配）")]
    AuthFailed,

    #[error("操作已取消: {0}")]
    Cancelled(String),

    #[error("请求超时: {0}")]
    Timeout(String),

    #[error("{0}")]
    RpcError(String),

    #[error("{0}")]
    Message(String),
}

impl CliError {
    /// Maps errors to predictable, script-friendly process exit codes:
    /// - 1: general/RPC/auth/network error
    /// - 2: ambiguous item / invalid field usage
    /// - 3: daemon not running
    /// - 4: vault locked
    /// - 5: item or field not found
    /// - 6: user cancelled interactive confirmation
    pub fn exit_code(&self) -> i32 {
        match self {
            Self::AmbiguousItem(_) | Self::InvalidField { .. } => 2,
            Self::DaemonNotRunning => 3,
            Self::VaultLocked => 4,
            Self::NotFound(_) | Self::MissingField { .. } => 5,
            Self::Cancelled(_) => 6,
            Self::AuthFailed | Self::Timeout(_) | Self::RpcError(_) | Self::Message(_) => 1,
        }
    }
}

pub trait DaemonClient: Send + Sync {
    fn call(&self, req: RpcRequest) -> Result<RpcResponse, CliError>;

    /// Executes an RPC with a bounded timeout. Default implementation delegates to `call`.
    fn call_with_timeout(
        &self,
        req: RpcRequest,
        _timeout: Duration,
    ) -> Result<RpcResponse, CliError> {
        self.call(req)
    }
}

/// Default IPC client connecting to the per-user `vkey-daemon` control pipe.
#[derive(Debug, Clone)]
pub struct IpcDaemonClient {
    pipe_path: Option<String>,
    token_path: Option<PathBuf>,
}

impl Default for IpcDaemonClient {
    fn default() -> Self {
        Self::new()
    }
}

impl IpcDaemonClient {
    pub fn new() -> Self {
        Self {
            pipe_path: None,
            token_path: None,
        }
    }

    /// Creates a client pointing at an explicit pipe/socket path and token file (used in tests).
    pub fn with_endpoint(pipe_path: String, token_path: PathBuf) -> Self {
        Self {
            pipe_path: Some(pipe_path),
            token_path: Some(token_path),
        }
    }

    fn resolve_pipe_path(&self) -> Result<String, CliError> {
        if let Some(path) = &self.pipe_path {
            return Ok(path.clone());
        }
        let sid = current_user_sid()
            .map_err(|e| CliError::Message(format!("无法解析当前用户 SID: {e}")))?;
        Ok(control_pipe_name(&sid))
    }

    fn read_auth_token(&self) -> Result<Zeroizing<String>, CliError> {
        let token_path = self
            .token_path
            .clone()
            .unwrap_or_else(VkeyConfig::ipc_token_path);
        match std::fs::read_to_string(&token_path) {
            Ok(raw) => {
                // Wrap immediately so raw token bytes are zeroized on drop.
                let raw = Zeroizing::new(raw);
                let trimmed = Zeroizing::new(raw.trim().to_string());
                if trimmed.is_empty() {
                    Err(CliError::DaemonNotRunning)
                } else {
                    Ok(trimmed)
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Err(CliError::DaemonNotRunning),
            Err(e) => Err(CliError::Message(format!(
                "读取 IPC 认证令牌失败 ({}): {e}",
                token_path.display()
            ))),
        }
    }
}

impl IpcDaemonClient {
    fn call_blocking(&self, req: RpcRequest) -> Result<RpcResponse, CliError> {
        let pipe_path = self.resolve_pipe_path()?;
        let token = self.read_auth_token()?;
        match send_ctl_request(&pipe_path, &token, req) {
            Ok(resp) => Ok(resp),
            Err(IpcError::AuthenticationFailed) => Err(CliError::AuthFailed),
            Err(IpcError::Io(err)) if is_daemon_unreachable(&err) => {
                Err(CliError::DaemonNotRunning)
            }
            Err(err) => Err(CliError::Message(format!("IPC 通信失败: {err}"))),
        }
    }
}

fn default_timeout_for_request(req: &RpcRequest) -> Duration {
    match req {
        RpcRequest::Login { .. }
        | RpcRequest::UnlockWithPassword { .. }
        | RpcRequest::UnlockWithHello { .. }
        | RpcRequest::Sync
        | RpcRequest::CheckUpdate
        | RpcRequest::ApplyUpdate => Duration::from_secs(60),
        _ => Duration::from_secs(10),
    }
}

impl DaemonClient for IpcDaemonClient {
    fn call(&self, req: RpcRequest) -> Result<RpcResponse, CliError> {
        let timeout = default_timeout_for_request(&req);
        self.call_with_timeout(req, timeout)
    }

    fn call_with_timeout(
        &self,
        req: RpcRequest,
        timeout: Duration,
    ) -> Result<RpcResponse, CliError> {
        let client = self.clone();
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let res = client.call_blocking(req);
            let _ = tx.send(res);
        });
        match rx.recv_timeout(timeout) {
            Ok(res) => res,
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => Err(CliError::Timeout(format!(
                "IPC 请求在 {}ms 内未响应",
                timeout.as_millis()
            ))),
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                Err(CliError::Message("IPC 工作线程异常退出".into()))
            }
        }
    }
}

fn is_daemon_unreachable(err: &std::io::Error) -> bool {
    matches!(
        err.kind(),
        std::io::ErrorKind::NotFound
            | std::io::ErrorKind::ConnectionRefused
            | std::io::ErrorKind::ConnectionReset
            | std::io::ErrorKind::BrokenPipe
    )
}

/// Resolves the `vkey` main executable path securely to a canonical absolute path:
/// 1. Explicit `--vkey-bin` / `VKEY_BIN` override (must include a directory path, exist as a file,
///    and never be a bare filename that could trigger `PATH` lookup);
/// 2. Sibling `vkey.exe` (Windows) or `vkey` (Unix) next to the current `vkey-cli` executable.
///
/// Never falls back to untrusted `PATH` lookup.
pub fn resolve_vkey_bin(override_path: Option<&Path>) -> Result<PathBuf, CliError> {
    if let Some(path) = override_path {
        let has_dir = path.is_absolute()
            || path
                .parent()
                .is_some_and(|p| !p.as_os_str().is_empty());
        if !has_dir {
            return Err(CliError::Message(format!(
                "出于安全考虑，--vkey-bin / VKEY_BIN 不允许使用裸文件名 `{}`（可能触发 PATH 搜索），请提供显式路径（如 ./vkey.exe 或绝对路径）",
                path.display()
            )));
        }
        if !path.is_file() {
            return Err(CliError::Message(format!(
                "指定的 vkey 主程序不存在或不是文件: {}",
                path.display()
            )));
        }
        return std::fs::canonicalize(path).map_err(|e| {
            CliError::Message(format!(
                "无法解析指定的 vkey 主程序绝对路径 ({}): {e}",
                path.display()
            ))
        });
    }
    let bin_name = if cfg!(windows) { "vkey.exe" } else { "vkey" };
    let curr = std::env::current_exe()
        .map_err(|e| CliError::Message(format!("无法确定当前 vkey-cli 路径: {e}")))?;
    let sibling = curr
        .parent()
        .map(|dir| dir.join(bin_name))
        .ok_or_else(|| CliError::Message("无法解析 vkey-cli 所在目录".into()))?;
    if sibling.is_file() {
        return std::fs::canonicalize(&sibling).map_err(|e| {
            CliError::Message(format!(
                "无法解析同目录 vkey 主程序绝对路径 ({}): {e}",
                sibling.display()
            ))
        });
    }
    Err(CliError::Message(format!(
        "未在 vkey-cli 同目录找到主程序 `{}`（请将 vkey 与 vkey-cli 放在同一目录，或通过 --vkey-bin / VKEY_BIN 显式指定路径）",
        sibling.display()
    )))
}

/// Starts `vkey-daemon` in background mode (`--background --minimized`) and waits up to `timeout`
/// for the control pipe to answer `RpcRequest::Status`.
/// Only spawns the daemon when the initial probe reports `DaemonNotRunning`; auth/protocol errors
/// are surfaced immediately.
pub fn start_daemon_and_wait<C: DaemonClient>(
    client: &C,
    vkey_bin_override: Option<&Path>,
    timeout: Duration,
) -> Result<bool, CliError> {
    let deadline = Instant::now()
        .checked_add(timeout)
        .ok_or_else(|| CliError::Message("超时时间超出允许范围".into()))?;

    let initial_budget = deadline
        .saturating_duration_since(Instant::now())
        .min(Duration::from_secs(2));
    match client.call_with_timeout(RpcRequest::Status, initial_budget) {
        Ok(RpcResponse::Status(_)) => return Ok(false),
        Ok(RpcResponse::Error { message }) => return Err(map_rpc_error(message)),
        Ok(_) => return Err(CliError::Message("Daemon 返回了非预期的状态响应".into())),
        Err(CliError::DaemonNotRunning) => {}
        Err(err) => return Err(err),
    }

    let bin = resolve_vkey_bin(vkey_bin_override)?;
    ProcessCommand::new(&bin)
        .args(["--background", "--minimized"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| {
            CliError::Message(format!(
                "无法启动 vkey-daemon（{}）: {e}",
                bin.display()
            ))
        })?;

    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            break;
        }
        let probe_budget = remaining.min(Duration::from_secs(2));
        match client.call_with_timeout(RpcRequest::Status, probe_budget) {
            Ok(RpcResponse::Status(_)) => return Ok(true),
            Ok(RpcResponse::Error { message }) => return Err(map_rpc_error(message)),
            Ok(_) => return Err(CliError::Message("Daemon 返回了非预期的状态响应".into())),
            Err(CliError::DaemonNotRunning | CliError::Timeout(_)) => {
                let sleep_for = deadline
                    .saturating_duration_since(Instant::now())
                    .min(Duration::from_millis(120));
                if sleep_for.is_zero() {
                    break;
                }
                std::thread::sleep(sleep_for);
            }
            Err(err) => return Err(err),
        }
    }

    Err(CliError::Timeout(format!(
        "已拉起 vkey-daemon，但在 {} 秒内未检测到控制管道就绪",
        timeout.as_secs()
    )))
}

/// Launches or focuses the VKey GUI window (`vkey --ui`) with isolated stdio.
pub fn launch_ui(vkey_bin_override: Option<&Path>) -> Result<(), CliError> {
    let bin = resolve_vkey_bin(vkey_bin_override)?;
    ProcessCommand::new(&bin)
        .arg("--ui")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| CliError::Message(format!("无法启动 VKey 界面（{}）: {e}", bin.display())))?;
    Ok(())
}

/// Converts a daemon `RpcResponse::Error` message into `CliError::VaultLocked` when it matches
/// known daemon lock/session-expired error messages (avoiding false positives on "unlocked"/"blocked").
pub fn map_rpc_error(message: String) -> CliError {
    let lower = message.to_ascii_lowercase();
    let is_locked = message.contains("已锁定")
        || message.contains("未解锁")
        || message.contains("会话已变更")
        || lower.contains("vault is locked")
        || lower.contains("vault locked");
    if is_locked {
        CliError::VaultLocked
    } else {
        CliError::RpcError(message)
    }
}

pub fn format_ambiguous_candidates(matches: &[&VaultItemSummary]) -> String {
    matches
        .iter()
        .map(|item| {
            format!(
                "  - {}  [{}]  {}  ({})",
                sanitize_terminal_text(&item.id),
                item.kind.label(),
                sanitize_terminal_text(&item.name),
                sanitize_terminal_text(&item.subtitle)
            )
        })
        .collect::<Vec<_>>()
        .join("\n")
}
