pub mod tray;
pub mod updater;

use base64::{Engine as _, engine::general_purpose::STANDARD as B64};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::{Notify, mpsc};
use tracing::{error, info, warn};
use vkey_bw::{BitwardenClient, BitwardenError, SyncResponse, extract_vault_data};
use vkey_core::{LockPolicy, UserSymmetricKey, VaultItem, VaultState, VkeyConfig};
use vkey_ipc::{
    AgentPipeStatus, DaemonStatus, IpcRequestEnvelope, IpcResponseEnvelope, RpcRequest,
    RpcResponse, UpdateInfo, compute_server_proof, control_pipe_name, read_ipc_async,
    verify_client_proof, write_ipc_async,
};
use vkey_win::hello::{
    dpapi_protect, dpapi_unprotect, is_windows_hello_available, request_windows_hello,
};
#[cfg(not(windows))]
use vkey_win::pipe::is_openssh_agent_service_running;
use vkey_win::pipe::current_user_sid;
use vkey_win::session::{
    SystemEvent, daemon_hwnd, is_session_monitor_active, spawn_session_monitor,
};
use vkey_win::startup::set_launch_at_login;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::tray::{TrayCommand, spawn_tray};
use crate::updater::{
    CURRENT_VERSION, Schema1Manifest, StagedUpdate, check_for_update, download_and_stage_update,
    replace_current_executable,
};

/// DPAPI-protected recovery bundle stored in `%LOCALAPPDATA%\vkey\wrapped_key.dpapi`.
/// Never stores plaintext master passwords; restores both `UserSymmetricKey` and session token
/// bound to the owning `(server_url, email)` account so unlocking once via Windows Hello
/// enables both SSH signing and Vault Sync until next lock.
#[derive(Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
struct DpapiSessionBundle {
    user_key_b64: String,
    access_token: String,
    server_url: String,
    #[serde(default)]
    email: String,
}

fn protect_session_bundle(
    user_key: &UserSymmetricKey,
    access_token: &str,
    server_url: &str,
    email: &str,
) -> Result<Vec<u8>, vkey_win::WinError> {
    let raw_key = user_key.to_bytes();
    let bundle = DpapiSessionBundle {
        user_key_b64: B64.encode(&*raw_key),
        access_token: access_token.to_string(),
        server_url: server_url.to_string(),
        email: email.to_string(),
    };
    let json = Zeroizing::new(
        serde_json::to_vec(&bundle).map_err(|e| vkey_win::WinError::Api(e.to_string()))?,
    );
    dpapi_protect(&json)
}

fn unprotect_session_bundle(
    blob: &[u8],
) -> Result<(UserSymmetricKey, Zeroizing<String>, String, String), String> {
    let plain = dpapi_unprotect(blob).map_err(|e| {
        format!("DPAPI 解密失败（若重置过账户密码请使用主密码重新登录）: {e}")
    })?;
    let bundle: DpapiSessionBundle = serde_json::from_slice(&plain).map_err(|_| {
        "检测到旧版或无效的 DPAPI 恢复数据，请使用主密码重新登录以迁移".to_string()
    })?;
    if bundle.email.trim().is_empty() || bundle.server_url.trim().is_empty() {
        return Err(
            "DPAPI 恢复数据缺少账号/服务器绑定，请使用主密码重新登录以迁移".to_string(),
        );
    }
    let raw_key = Zeroizing::new(
        B64.decode(bundle.user_key_b64.trim())
            .map_err(|_| "DPAPI 密钥解码失败，请使用主密码重新登录".to_string())?,
    );
    let user_key = UserSymmetricKey::from_bytes(&raw_key)
        .ok_or_else(|| "DPAPI 密钥长度无效，请使用主密码重新登录".to_string())?;
    Ok((
        user_key,
        Zeroizing::new(bundle.access_token.clone()),
        bundle.server_url.clone(),
        bundle.email.clone(),
    ))
}

fn dpapi_bundle_matches_account(
    bundle_email: &str,
    bundle_server: &str,
    cfg: &VkeyConfig,
) -> bool {
    let cfg_email = cfg.email.trim();
    let cfg_server = cfg.server_url.trim().trim_end_matches('/');
    if cfg_email.is_empty() || cfg_server.is_empty() {
        return false;
    }
    let server_ok = bundle_server.trim().trim_end_matches('/') == cfg_server;
    let email_ok = bundle_email.trim().eq_ignore_ascii_case(cfg_email);
    server_ok && email_ok
}

fn write_file_atomic(path: &std::path::Path, bytes: &[u8]) -> std::io::Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let mut nonce = [0u8; 8];
    rand::rngs::OsRng.fill_bytes(&mut nonce);
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("vkey");
    let tmp = path.with_file_name(format!("{file_name}.{}.tmp", hex::encode(nonce)));
    if let Err(err) = std::fs::write(&tmp, bytes) {
        let _ = std::fs::remove_file(&tmp);
        return Err(err);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600));
    }
    if let Err(err) = std::fs::rename(&tmp, path) {
        let _ = std::fs::remove_file(&tmp);
        return Err(err);
    }
    Ok(())
}

fn generate_session_id() -> u64 {
    let mut bytes = [0u8; 8];
    rand::rngs::OsRng.fill_bytes(&mut bytes);
    u64::from_ne_bytes(bytes) | 1
}

struct DaemonShared {
    config: Mutex<VkeyConfig>,
    config_path: PathBuf,
    wrapped_key_path: PathBuf,
    vault_cache_path: PathBuf,
    ipc_token: Zeroizing<String>,
    vault: Arc<Mutex<VaultState>>,
    /// Monotonically incremented on every lock event so in-flight logins/unlocks/syncs
    /// started prior to a lock can never commit after the lock occurs.
    lock_generation: AtomicU64,
    lock_policy: Mutex<LockPolicy>,
    agent_pipe_status: Mutex<AgentPipeStatus>,
    update_info: Mutex<UpdateInfo>,
    pending_manifest: Mutex<Option<Schema1Manifest>>,
    staged_update: Mutex<Option<StagedUpdate>>,
    shutdown: Notify,
}

impl DaemonShared {
    fn config_snapshot(&self) -> VkeyConfig {
        self.config.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }

    fn lock_vault(&self, reason: &str) {
        self.lock_generation.fetch_add(1, Ordering::SeqCst);
        let mut vault = self.vault.lock().unwrap_or_else(|e| e.into_inner());
        if vault.is_unlocked() {
            vault.lock();
            info!(reason, "vault locked and sensitive memory zeroized");
        }
    }

    fn lock_vault_manual(&self, reason: &str) -> Result<(), String> {
        let mut vault = self.vault.lock().unwrap_or_else(|e| e.into_inner());
        let mut cfg = self.config.lock().unwrap_or_else(|e| e.into_inner());
        self.lock_generation.fetch_add(1, Ordering::SeqCst);
        if vault.is_unlocked() {
            vault.lock();
            info!(reason, "vault manually locked and sensitive memory zeroized");
        }
        cfg.manually_locked = true;
        cfg.save(&self.config_path)
            .map_err(|e| format!("保存锁定状态失败: {e}"))
    }

    fn touch_activity(&self) {
        let mut policy = self.lock_policy.lock().unwrap_or_else(|e| e.into_inner());
        policy.touch(Instant::now());
    }

    fn status(&self) -> DaemonStatus {
        let cfg = self.config_snapshot();
        let vault = self.vault.lock().unwrap_or_else(|e| e.into_inner());
        let pipe = self
            .agent_pipe_status
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        let update = self
            .update_info
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        let cache_bytes = std::fs::metadata(&self.vault_cache_path)
            .map(|m| m.len())
            .unwrap_or(0);
        DaemonStatus {
            unlocked: vault.is_unlocked(),
            session_id: vault.session_id(),
            email: cfg.email,
            server_url: cfg.server_url,
            key_count: vault.keys().len(),
            item_count: vault.items().len(),
            cache_bytes,
            agent_pipe: pipe,
            windows_hello_available: is_windows_hello_available(),
            windows_hello_enabled: cfg.windows_hello_enabled,
            has_dpapi_wrapped_key: self.wrapped_key_path.exists(),
            session_monitor_active: is_session_monitor_active(),
            update,
        }
    }
}

fn generate_and_write_ipc_token(path: &PathBuf) -> Result<Zeroizing<String>, std::io::Error> {
    let mut raw = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut raw);
    let token = Zeroizing::new(hex::encode(raw));
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let tmp = path.with_extension("token.tmp");
    std::fs::write(&tmp, token.as_bytes())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600));
    }
    std::fs::rename(&tmp, path)?;
    Ok(token)
}

/// Spawns `vkey.exe --ui` as a separate on-demand GPU process.
pub fn spawn_ui_process() {
    match std::env::current_exe() {
        Ok(exe) => {
            if let Err(err) = Command::new(exe).arg("--ui").spawn() {
                error!(%err, "failed to launch vkey-ui subprocess");
            }
        }
        Err(err) => error!(%err, "failed to resolve current executable path"),
    }
}

/// Entrypoint for `vkey-daemon` (single-threaded Tokio runtime, zero GPU initialization).
pub fn run(minimized: bool) -> Result<(), Box<dyn std::error::Error>> {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    rt.block_on(run_async(minimized))
}

async fn run_async(minimized: bool) -> Result<(), Box<dyn std::error::Error>> {
    let config_path = VkeyConfig::config_path();
    let wrapped_key_path = VkeyConfig::wrapped_key_path();
    let vault_cache_path = VkeyConfig::vault_cache_path();
    let ipc_token_path = VkeyConfig::ipc_token_path();

    // Fail closed if we cannot resolve current user SID or generate per-session IPC auth token.
    let user_sid = current_user_sid()?;
    let ctl_pipe = control_pipe_name(&user_sid);
    let ipc_token = generate_and_write_ipc_token(&ipc_token_path)?;

    let config = VkeyConfig::load_or_default(&config_path)?;
    let pipe_name = config.effective_ssh_pipe_name().to_string();
    let auto_check_updates = config.auto_check_updates;
    let needs_onboarding = config.email.trim().is_empty();
    let dpapi_auto_recover = config.dpapi_auto_recover;
    let manually_locked = config.manually_locked;

    let shared = Arc::new(DaemonShared {
        lock_policy: Mutex::new(LockPolicy::new(config.lock_timeout, Instant::now())),
        agent_pipe_status: Mutex::new(AgentPipeStatus::Listening {
            pipe_name: pipe_name.clone(),
        }),
        update_info: Mutex::new(UpdateInfo {
            current_version: CURRENT_VERSION.to_string(),
            available_version: None,
            release_notes: None,
            ready_to_apply: false,
        }),
        pending_manifest: Mutex::new(None),
        staged_update: Mutex::new(None),
        config: Mutex::new(config),
        config_path,
        wrapped_key_path,
        vault_cache_path,
        ipc_token,
        vault: Arc::new(Mutex::new(VaultState::Locked)),
        lock_generation: AtomicU64::new(0),
        shutdown: Notify::new(),
    });

    // Explicit opt-in DPAPI auto-recovery on daemon startup (for "Never Lock across reboot").
    // Skipped if user explicitly manually locked the vault or has no configured account.
    if dpapi_auto_recover && !manually_locked && !needs_onboarding && shared.wrapped_key_path.exists() {
        let cfg_snap = shared.config_snapshot();
        if let Ok(blob) = std::fs::read(&shared.wrapped_key_path) {
            match unprotect_session_bundle(&blob) {
                Ok((user_key, access_token, server_url, bundle_email)) => {
                    if !dpapi_bundle_matches_account(&bundle_email, &server_url, &cfg_snap) {
                        warn!("startup DPAPI bundle account/server mismatch; skipping auto-recovery");
                    } else {
                        let (folders, items, cached_keys) =
                            std::fs::read_to_string(&shared.vault_cache_path)
                                .ok()
                                .and_then(|raw| serde_json::from_str::<SyncResponse>(&raw).ok())
                                .map(|sync_data| extract_vault_data(sync_data, &user_key))
                                .unwrap_or_default();
                        let count = items.len();
                        let key_count = cached_keys.len();
                        let session_id = generate_session_id();
                        shared
                            .vault
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .unlock(
                                session_id,
                                server_url,
                                user_key,
                                access_token,
                                folders,
                                items,
                                cached_keys,
                            );
                        shared.touch_activity();
                        info!(count, key_count, "auto-recovered unlocked vault on startup via DPAPI");
                    }
                }
                Err(err) => warn!(%err, "startup DPAPI auto-recovery failed"),
            }
        }
    }

    // Bind control IPC endpoint BEFORE entering main loop; fail closed if binding fails.
    let ctl_listener = bind_control_listener(&ctl_pipe)?;
    {
        let s = shared.clone();
        let ctl = ctl_pipe.clone();
        tokio::spawn(async move {
            serve_control_pipe(s, ctl, ctl_listener).await;
        });
    }

    // 1. Register Win32 WTS_SESSION_LOCK and PBT_APMSUSPEND listener.
    {
        let s = shared.clone();
        spawn_session_monitor(move |ev| {
            let cfg = s.config_snapshot();
            match ev {
                SystemEvent::SessionLock if cfg.lock_on_session_lock => {
                    s.lock_vault("WTS_SESSION_LOCK");
                }
                SystemEvent::Suspend if cfg.lock_on_suspend => {
                    s.lock_vault("PBT_APMSUSPEND");
                }
                _ => {}
            }
        });
    }

    // 2. Spawn lightweight system tray (no GPU).
    let (tray_tx, mut tray_rx) = mpsc::unbounded_channel();
    spawn_tray(tray_tx);

    // 3. Auto-lock timer task (checks every 5 seconds; only fires while unlocked so idle ticks
    // never bump `lock_generation` or abort in-flight logins/unlocks).
    {
        let s = shared.clone();
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(Duration::from_secs(5));
            loop {
                interval.tick().await;
                let should_lock = {
                    let is_unlocked = s
                        .vault
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .is_unlocked();
                    if !is_unlocked {
                        false
                    } else {
                        let policy = s.lock_policy.lock().unwrap_or_else(|e| e.into_inner());
                        policy.should_lock(Instant::now())
                    }
                };
                if should_lock {
                    s.lock_vault("inactivity_timeout");
                }
            }
        });
    }

    // 4. Low-frequency background update check inside daemon (never launches UI).
    if auto_check_updates {
        let s = shared.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_secs(30)).await;
            let mut interval = tokio::time::interval(Duration::from_secs(6 * 3600));
            loop {
                interval.tick().await;
                if let Ok((info, manifest)) = check_for_update().await {
                    *s.update_info.lock().unwrap_or_else(|e| e.into_inner()) = info;
                    *s.pending_manifest.lock().unwrap_or_else(|e| e.into_inner()) = manifest;
                }
            }
        });
    }

    // 5. Start SSH Agent Named Pipe server.
    {
        let s = shared.clone();
        let ssh_pipe = pipe_name.clone();
        tokio::spawn(async move {
            serve_ssh_agent_pipe(s, ssh_pipe).await;
        });
    }

    // First-run onboarding: if not minimized and no email configured yet, open UI once.
    if !minimized && needs_onboarding {
        spawn_ui_process();
    }

    info!(%ctl_pipe, ssh_pipe = %pipe_name, "vkey-daemon started (no GPU)");

    // 6. Main event loop: handle tray commands & graceful shutdown.
    loop {
        tokio::select! {
            _ = shared.shutdown.notified() => {
                info!("vkey-daemon shutting down");
                break;
            }
            Some(cmd) = tray_rx.recv() => {
                match cmd {
                    TrayCommand::OpenUi => spawn_ui_process(),
                    TrayCommand::LockNow => {
                        if let Err(err) = shared.lock_vault_manual("tray_lock") {
                            warn!(%err, "failed to persist manual lock state from tray");
                        }
                    }
                    TrayCommand::SyncVault => {
                        let s = shared.clone();
                        tokio::spawn(async move {
                            let _ = handle_rpc(s, RpcRequest::Sync).await;
                        });
                    }
                    TrayCommand::CheckUpdate => {
                        let s = shared.clone();
                        tokio::spawn(async move {
                            let _ = handle_rpc(s, RpcRequest::CheckUpdate).await;
                        });
                    }
                    TrayCommand::Quit => {
                        shared.lock_vault("tray_quit");
                        break;
                    }
                }
            }
        }
    }

    shared.lock_vault("daemon_exit");
    let _ = std::fs::remove_file(&ipc_token_path);
    Ok(())
}

async fn handle_rpc(shared: Arc<DaemonShared>, req: RpcRequest) -> RpcResponse {
    match req {
        RpcRequest::Status => RpcResponse::Status(shared.status()),

        RpcRequest::Login {
            server_url,
            email,
            master_password,
            totp_code,
        } => {
            let gen_before = shared.lock_generation.load(Ordering::SeqCst);
            let cfg_snap = shared.config_snapshot();
            let client = match BitwardenClient::new(&server_url) {
                Ok(c) => c,
                Err(e) => return RpcResponse::Error { message: e.to_string() },
            };
            let totp_ref = totp_code.as_ref().map(|s| s.0.as_str());
            let outcome = match client
                .login(&email, &master_password.0, &cfg_snap.device_id, totp_ref)
                .await
            {
                Ok(o) => o,
                Err(BitwardenError::TwoFactorRequired { providers }) => {
                    return RpcResponse::TwoFactorRequired { providers };
                }
                Err(e) => return RpcResponse::Error { message: e.to_string() },
            };

            let encrypted_vault = match client
                .fetch_encrypted_vault(&outcome.access_token)
                .await
            {
                Ok(c) => c,
                Err(e) => return RpcResponse::Error { message: e.to_string() },
            };

            let (folders, items, keys) =
                extract_vault_data(encrypted_vault.clone(), &outcome.user_key);
            let item_count = items.len();
            let key_count = keys.len();
            let session_id = generate_session_id();

            // Commit atomically under vault & config locks, re-checking lock_generation & CURRENT recovery policy.
            {
                let mut vault = shared.vault.lock().unwrap_or_else(|e| e.into_inner());
                let mut cfg = shared.config.lock().unwrap_or_else(|e| e.into_inner());
                if shared.lock_generation.load(Ordering::SeqCst) != gen_before {
                    return RpcResponse::Error {
                        message: "登录过程中发生锁定或策略变更事件，已中止解锁并清零凭证".into(),
                    };
                }

                let cache_json = match serde_json::to_vec(&encrypted_vault) {
                    Ok(j) => j,
                    Err(e) => {
                        return RpcResponse::Error {
                            message: format!("序列化本地加密缓存失败: {e}"),
                        };
                    }
                };
                if let Err(e) = write_file_atomic(&shared.vault_cache_path, &cache_json) {
                    return RpcResponse::Error {
                        message: format!("写入本地加密缓存失败: {e}"),
                    };
                }

                if cfg.windows_hello_enabled || cfg.dpapi_auto_recover {
                    match protect_session_bundle(
                        &outcome.user_key,
                        &outcome.access_token,
                        &server_url,
                        &email,
                    ) {
                        Ok(blob) => {
                            if let Err(e) = write_file_atomic(&shared.wrapped_key_path, &blob) {
                                return RpcResponse::Error {
                                    message: format!("保存 DPAPI 封装密钥失败: {e}"),
                                };
                            }
                        }
                        Err(e) => {
                            return RpcResponse::Error {
                                message: format!("DPAPI 封装会话密钥失败: {e}"),
                            };
                        }
                    }
                }

                let mut next_cfg = cfg.clone();
                next_cfg.server_url = server_url.clone();
                next_cfg.email = email;
                next_cfg.manually_locked = false;
                if let Err(e) = next_cfg.save(&shared.config_path) {
                    return RpcResponse::Error {
                        message: format!("保存配置文件失败: {e}"),
                    };
                }
                *cfg = next_cfg;
                vault.unlock(
                    session_id,
                    server_url,
                    outcome.user_key,
                    outcome.access_token,
                    folders,
                    items,
                    keys,
                );
            }
            shared.touch_activity();

            RpcResponse::Ok {
                message: format!("登录成功，已同步 {item_count} 条凭据（含 {key_count} 个 SSH 密钥）"),
            }
        }

        RpcRequest::UnlockWithPassword {
            master_password,
            totp_code,
        } => {
            let cfg = shared.config_snapshot();
            Box::pin(handle_rpc(
                shared,
                RpcRequest::Login {
                    server_url: cfg.server_url,
                    email: cfg.email,
                    master_password,
                    totp_code,
                },
            ))
            .await
        }

        RpcRequest::UnlockWithHello { hwnd } => {
            let cfg = shared.config_snapshot();
            if !cfg.windows_hello_enabled {
                return RpcResponse::Error {
                    message: "Windows Hello 快速解锁已禁用，请使用主密码解锁".into(),
                };
            }
            if !shared.wrapped_key_path.exists() {
                return RpcResponse::Error {
                    message: "尚未保存 DPAPI 封装密钥，请先使用主密码登录".into(),
                };
            }

            let gen_before = shared.lock_generation.load(Ordering::SeqCst);
            let target_hwnd = hwnd.unwrap_or_else(daemon_hwnd);

            // Offload blocking WinRT UserConsentVerifier call off the single-threaded Tokio runtime.
            let hello_result = tokio::task::spawn_blocking(move || {
                request_windows_hello(target_hwnd, "解锁 vkey SSH 密钥库")
            })
            .await;

            match hello_result {
                Ok(Ok(true)) => {}
                Ok(Ok(false)) => {
                    return RpcResponse::Error {
                        message: "Windows Hello 验证已取消，请使用主密码解锁".into(),
                    };
                }
                Ok(Err(e)) => {
                    return RpcResponse::Error {
                        message: format!("Windows Hello 不可用 ({e})，请使用主密码解锁"),
                    };
                }
                Err(e) => {
                    return RpcResponse::Error {
                        message: format!("Windows Hello 调度失败: {e}"),
                    };
                }
            }

            if shared.lock_generation.load(Ordering::SeqCst) != gen_before {
                return RpcResponse::Error {
                    message: "验证期间发生锁定事件，已中止解锁".into(),
                };
            }

            let blob = match std::fs::read(&shared.wrapped_key_path) {
                Ok(b) => b,
                Err(e) => return RpcResponse::Error { message: e.to_string() },
            };
            let (user_key, access_token, bound_server_url, bundle_email) =
                match unprotect_session_bundle(&blob) {
                    Ok(v) => v,
                    Err(message) => return RpcResponse::Error { message },
                };

            let (folders, items, cached_keys) = std::fs::read_to_string(&shared.vault_cache_path)
                .ok()
                .and_then(|raw| serde_json::from_str::<SyncResponse>(&raw).ok())
                .map(|sync_data| extract_vault_data(sync_data, &user_key))
                .unwrap_or_default();
            let item_count = items.len();
            let key_count = cached_keys.len();

            let session_id = generate_session_id();
            {
                let mut vault = shared.vault.lock().unwrap_or_else(|e| e.into_inner());
                let mut cur_cfg = shared.config.lock().unwrap_or_else(|e| e.into_inner());
                if shared.lock_generation.load(Ordering::SeqCst) != gen_before
                    || !cur_cfg.windows_hello_enabled
                {
                    return RpcResponse::Error {
                        message: "验证期间发生锁定或 Windows Hello 已被禁用，已中止解锁".into(),
                    };
                }
                if !dpapi_bundle_matches_account(&bundle_email, &bound_server_url, &cur_cfg) {
                    return RpcResponse::Error {
                        message: "DPAPI 封装密钥与当前配置的账号或服务器不匹配，请使用主密码重新登录".into(),
                    };
                }
                cur_cfg.manually_locked = false;
                if let Err(e) = cur_cfg.save(&shared.config_path) {
                    return RpcResponse::Error {
                        message: format!("保存解锁状态失败: {e}"),
                    };
                }
                vault.unlock(
                    session_id,
                    bound_server_url,
                    user_key,
                    access_token,
                    folders,
                    items,
                    cached_keys,
                );
            }
            shared.touch_activity();

            RpcResponse::Ok {
                message: format!("Windows Hello 解锁成功，已加载 {item_count} 条凭据（含 {key_count} 个 SSH 密钥）"),
            }
        }

        RpcRequest::Lock => match shared.lock_vault_manual("ipc_lock") {
            Ok(()) => RpcResponse::Ok {
                message: "已锁定并清零内存密钥".into(),
            },
            Err(message) => RpcResponse::Error { message },
        },

        RpcRequest::Sync => {
            let gen_before = shared.lock_generation.load(Ordering::SeqCst);
            let (session_id, bound_server_url, token, user_key) = {
                let vault = shared.vault.lock().unwrap_or_else(|e| e.into_inner());
                match (
                    vault.session_id(),
                    vault.session_server_url(),
                    vault.access_token(),
                    vault.user_key(),
                ) {
                    (Some(sid), Some(srv), Some(t), Some(k)) if !t.is_empty() => (
                        sid,
                        srv.to_string(),
                        Zeroizing::new(t.to_string()),
                        k.clone(),
                    ),
                    _ => {
                        return RpcResponse::Error {
                            message: "Vault 未解锁或缺少有效会话令牌，请重新登录".into(),
                        };
                    }
                }
            };
            // Always send bearer token strictly to the server URL that issued this session.
            let client = match BitwardenClient::new(&bound_server_url) {
                Ok(c) => c,
                Err(e) => return RpcResponse::Error { message: e.to_string() },
            };
            match client.fetch_encrypted_vault(&token).await {
                Ok(encrypted_vault) => {
                    if shared.lock_generation.load(Ordering::SeqCst) != gen_before {
                        return RpcResponse::Error {
                            message: "同步期间发生锁定事件，已丢弃结果".into(),
                        };
                    }
                    let cache_json = match serde_json::to_vec(&encrypted_vault) {
                        Ok(j) => j,
                        Err(e) => {
                            return RpcResponse::Error {
                                message: format!("序列化同步缓存失败: {e}"),
                            };
                        }
                    };
                    let (folders, items, keys) =
                        extract_vault_data(encrypted_vault, &user_key);
                    let item_count = items.len();
                    let key_count = keys.len();
                    {
                        let mut vault = shared.vault.lock().unwrap_or_else(|e| e.into_inner());
                        if shared.lock_generation.load(Ordering::SeqCst) != gen_before
                            || vault.session_id() != Some(session_id)
                        {
                            return RpcResponse::Error {
                                message: "同步期间会话已变更或锁定，已丢弃结果".into(),
                            };
                        }
                        if let Err(e) = write_file_atomic(&shared.vault_cache_path, &cache_json) {
                            return RpcResponse::Error {
                                message: format!("写入本地加密缓存失败，已中止同步提交: {e}"),
                            };
                        }
                        if !vault.replace_vault_for_session(session_id, folders, items, keys) {
                            return RpcResponse::Error {
                                message: "同步期间会话已变更或锁定，已丢弃结果".into(),
                            };
                        }
                    }
                    shared.touch_activity();
                    RpcResponse::Ok {
                        message: format!("同步完成，共 {item_count} 条凭据（含 {key_count} 个 SSH 密钥）"),
                    }
                }
                Err(e) => RpcResponse::Error { message: e.to_string() },
            }
        }

        RpcRequest::ListKeys => {
            let vault = shared.vault.lock().unwrap_or_else(|e| e.into_inner());
            RpcResponse::Keys(vault.key_summaries())
        }

        RpcRequest::ListVault => {
            let vault = shared.vault.lock().unwrap_or_else(|e| e.into_inner());
            if !vault.is_unlocked() {
                return RpcResponse::Error {
                    message: "Vault 已锁定，请先解锁".into(),
                };
            }
            RpcResponse::Vault {
                folders: vault.folders().to_vec(),
                items: vault.items().iter().map(VaultItem::summary).collect(),
            }
        }

        RpcRequest::GetVaultItem { id } => {
            let found = {
                let vault = shared.vault.lock().unwrap_or_else(|e| e.into_inner());
                if !vault.is_unlocked() {
                    return RpcResponse::Error {
                        message: "Vault 已锁定，请先解锁".into(),
                    };
                }
                vault.items().iter().find(|i| i.id == id).cloned()
            };
            match found {
                Some(item) => {
                    shared.touch_activity();
                    RpcResponse::VaultItem(item)
                }
                None => RpcResponse::Error {
                    message: "未找到指定的凭据条目".into(),
                },
            }
        }

        RpcRequest::ClearCache => {
            if shared.vault_cache_path.exists() {
                if let Err(e) = std::fs::remove_file(&shared.vault_cache_path) {
                    return RpcResponse::Error { message: e.to_string() };
                }
            }
            RpcResponse::Ok {
                message: "本地加密缓存已清除".into(),
            }
        }

        RpcRequest::Logout => {
            let mut errors: Vec<String> = Vec::new();
            {
                let mut vault = shared.vault.lock().unwrap_or_else(|e| e.into_inner());
                let mut cfg = shared.config.lock().unwrap_or_else(|e| e.into_inner());
                shared.lock_generation.fetch_add(1, Ordering::SeqCst);
                vault.lock();
                if shared.wrapped_key_path.exists() {
                    if let Err(e) = std::fs::remove_file(&shared.wrapped_key_path) {
                        errors.push(format!("删除 DPAPI 密钥失败: {e}"));
                    }
                }
                if shared.vault_cache_path.exists() {
                    if let Err(e) = std::fs::remove_file(&shared.vault_cache_path) {
                        errors.push(format!("删除本地缓存失败: {e}"));
                    }
                }
                cfg.email.clear();
                cfg.manually_locked = true;
                if let Err(e) = cfg.save(&shared.config_path) {
                    errors.push(format!("保存配置失败: {e}"));
                }
            }
            if errors.is_empty() {
                RpcResponse::Ok {
                    message: "已退出登录并清除本地凭证".into(),
                }
            } else {
                RpcResponse::Error {
                    message: format!("退出登录清理未完全成功: {}", errors.join("；")),
                }
            }
        }

        RpcRequest::GetSettings => RpcResponse::Settings(shared.config_snapshot()),

        RpcRequest::UpdateSettings { mut config } => {
            if let Ok(exe) = std::env::current_exe() {
                if let Err(err) = set_launch_at_login(config.launch_at_login, &exe) {
                    return RpcResponse::Error {
                        message: format!("更新开机自启注册表失败: {err}"),
                    };
                }
            }

            // Hold `(vault, config)` in the exact same lock order as `Login` and `UnlockWithHello`
            // so locking, generation invalidation, DPAPI key lifecycle, and config commit are atomic.
            {
                let mut vault = shared.vault.lock().unwrap_or_else(|e| e.into_inner());
                let mut cur_cfg = shared.config.lock().unwrap_or_else(|e| e.into_inner());

                let account_or_server_changed =
                    cur_cfg.server_url != config.server_url || cur_cfg.email != config.email;
                let recovery_policy_changed = cur_cfg.windows_hello_enabled
                    != config.windows_hello_enabled
                    || cur_cfg.dpapi_auto_recover != config.dpapi_auto_recover;

                if account_or_server_changed {
                    shared.lock_generation.fetch_add(1, Ordering::SeqCst);
                    if vault.is_unlocked() {
                        vault.lock();
                        info!(reason = "account_or_server_changed", "vault locked and sensitive memory zeroized");
                    }
                    // Persist fail-closed recovery barrier BEFORE destructive cleanup so even if
                    // file deletion fails, a restart cannot auto-recover the previous account.
                    cur_cfg.manually_locked = true;
                    if let Err(err) = cur_cfg.save(&shared.config_path) {
                        return RpcResponse::Error {
                            message: format!("切换账号前保存安全锁定标记失败: {err}"),
                        };
                    }
                    if shared.wrapped_key_path.exists() {
                        if let Err(err) = std::fs::remove_file(&shared.wrapped_key_path) {
                            return RpcResponse::Error {
                                message: format!("切换账号时清除旧 DPAPI 密钥失败: {err}"),
                            };
                        }
                    }
                    if shared.vault_cache_path.exists() {
                        if let Err(err) = std::fs::remove_file(&shared.vault_cache_path) {
                            return RpcResponse::Error {
                                message: format!("切换账号时清除旧本地缓存失败: {err}"),
                            };
                        }
                    }
                    config.manually_locked = true;
                } else {
                    config.manually_locked = cur_cfg.manually_locked;
                    if recovery_policy_changed {
                        shared.lock_generation.fetch_add(1, Ordering::SeqCst);
                    }
                }

                {
                    let mut policy = shared.lock_policy.lock().unwrap_or_else(|e| e.into_inner());
                    policy.set_timeout(config.lock_timeout);
                }

                // Enforce Windows Hello / DPAPI recovery lifecycle atomically with config commit.
                if config.windows_hello_enabled || config.dpapi_auto_recover {
                    if let (Some(uk), Some(tok), Some(srv)) = (
                        vault.user_key(),
                        vault.access_token(),
                        vault.session_server_url(),
                    ) {
                        match protect_session_bundle(uk, tok, srv, &config.email) {
                            Ok(blob) => {
                                if let Err(err) = write_file_atomic(&shared.wrapped_key_path, &blob) {
                                    return RpcResponse::Error {
                                        message: format!("保存 DPAPI 封装密钥失败: {err}"),
                                    };
                                }
                            }
                            Err(err) => {
                                return RpcResponse::Error {
                                    message: format!("DPAPI 封装会话密钥失败: {err}"),
                                };
                            }
                        }
                    }
                } else if shared.wrapped_key_path.exists() {
                    if let Err(err) = std::fs::remove_file(&shared.wrapped_key_path) {
                        return RpcResponse::Error {
                            message: format!("删除已禁用的 DPAPI 封装密钥失败: {err}"),
                        };
                    }
                }

                if let Err(e) = config.save(&shared.config_path) {
                    return RpcResponse::Error { message: e.to_string() };
                }
                *cur_cfg = config;
            }

            RpcResponse::Ok {
                message: "设置已保存".into(),
            }
        }

        RpcRequest::CheckUpdate => match check_for_update().await {
            Ok((info, manifest)) => {
                *shared.update_info.lock().unwrap_or_else(|e| e.into_inner()) = info.clone();
                *shared
                    .pending_manifest
                    .lock()
                    .unwrap_or_else(|e| e.into_inner()) = manifest;
                RpcResponse::Update(info)
            }
            Err(e) => RpcResponse::Error { message: e.to_string() },
        },

        RpcRequest::ApplyUpdate => {
            let cfg = shared.config_snapshot();
            let manifest = shared
                .pending_manifest
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .clone();
            let Some(manifest) = manifest else {
                return RpcResponse::Error {
                    message: "当前没有可应用的已验签更新，请先检查更新".into(),
                };
            };
            let staged = match download_and_stage_update(&manifest).await {
                Ok(s) => s,
                Err(e) => return RpcResponse::Error { message: e.to_string() },
            };
            let current_exe = match std::env::current_exe() {
                Ok(p) => p,
                Err(e) => return RpcResponse::Error { message: e.to_string() },
            };
            if let Err(e) = replace_current_executable(
                &current_exe,
                &staged.staged_binary,
                staged.sequence,
                cfg.launch_at_login,
            ) {
                let _ = std::fs::remove_dir_all(&staged.staging_dir);
                return RpcResponse::Error { message: e.to_string() };
            }
            let _ = std::fs::remove_dir_all(&staged.staging_dir);
            *shared.staged_update.lock().unwrap_or_else(|e| e.into_inner()) = Some(staged);

            // Safe handoff: zeroize secrets, spawn replacement with `--after-update` (waits for mutex),
            // and trigger immediate shutdown of current daemon.
            shared.lock_vault("update_handoff");
            if let Err(e) = Command::new(&current_exe)
                .args(["--background", "--minimized", "--after-update"])
                .spawn()
            {
                return RpcResponse::Error {
                    message: format!("替换成功但拉起新进程失败，请手动重启 vkey: {e}"),
                };
            }
            let s_exit = shared.clone();
            tokio::spawn(async move {
                tokio::time::sleep(Duration::from_millis(50)).await;
                s_exit.shutdown.notify_waiters();
            });

            RpcResponse::Ok {
                message: "更新已验证并替换，正在重启 vkey-daemon".into(),
            }
        }

        RpcRequest::Shutdown => {
            shared.lock_vault("ipc_shutdown");
            let s_exit = shared.clone();
            tokio::spawn(async move {
                tokio::time::sleep(Duration::from_millis(50)).await;
                s_exit.shutdown.notify_waiters();
            });
            RpcResponse::Ok {
                message: "vkey-daemon 正在退出".into(),
            }
        }
    }
}

#[cfg(windows)]
fn bind_control_listener(
    pipe_name: &str,
) -> Result<tokio::net::windows::named_pipe::NamedPipeServer, Box<dyn std::error::Error>> {
    Ok(vkey_win::pipe::create_user_only_pipe_server(pipe_name, true)?)
}

#[cfg(not(windows))]
fn bind_control_listener(
    pipe_name: &str,
) -> Result<tokio::net::UnixListener, Box<dyn std::error::Error>> {
    let _ = std::fs::remove_file(pipe_name);
    let listener = tokio::net::UnixListener::bind(pipe_name)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(pipe_name, std::fs::Permissions::from_mode(0o600));
    }
    Ok(listener)
}

#[cfg(windows)]
async fn serve_ssh_agent_pipe(shared: Arc<DaemonShared>, pipe_name: String) {
    use vkey_win::pipe::create_user_only_pipe_server;

    let mut server = match create_user_only_pipe_server(&pipe_name, true) {
        Ok(s) => s,
        Err(vkey_win::WinError::PipeBusy {
            openssh_service_running,
        }) => {
            let msg = if openssh_service_running {
                "检测到 Windows 内置 ssh-agent 服务正在运行导致管道冲突。请停用 ssh-agent 服务或在设置中切换自定义管道名。"
            } else {
                "SSH Agent 命名管道被其他进程占用（ERROR_PIPE_BUSY），请关闭冲突进程或切换自定义管道名。"
            };
            warn!(%pipe_name, openssh_service_running, "{msg}");
            *shared
                .agent_pipe_status
                .lock()
                .unwrap_or_else(|e| e.into_inner()) = AgentPipeStatus::Conflict {
                pipe_name,
                openssh_service_running,
                message: msg.to_string(),
            };
            return;
        }
        Err(err) => {
            let msg = format!("创建 SSH Agent 管道失败: {err}");
            error!(%pipe_name, "{msg}");
            *shared
                .agent_pipe_status
                .lock()
                .unwrap_or_else(|e| e.into_inner()) = AgentPipeStatus::Error { message: msg };
            return;
        }
    };

    loop {
        if let Err(err) = server.connect().await {
            warn!(%err, "SSH agent pipe connect error");
            tokio::time::sleep(Duration::from_millis(100)).await;
            continue;
        }
        let connected = server;
        // Retry with bounded backoff so transient errors never permanently kill the listener.
        let mut next_server = None;
        for attempt in 0..5u32 {
            match create_user_only_pipe_server(&pipe_name, false) {
                Ok(next) => {
                    next_server = Some(next);
                    break;
                }
                Err(err) => {
                    warn!(%err, attempt, "retrying next SSH agent pipe instance");
                    tokio::time::sleep(Duration::from_millis(100 * u64::from(attempt + 1))).await;
                }
            }
        }
        let Some(next) = next_server else {
            let msg = "无法继续创建 SSH Agent 命名管道实例，监听已停止".to_string();
            error!("{msg}");
            *shared
                .agent_pipe_status
                .lock()
                .unwrap_or_else(|e| e.into_inner()) = AgentPipeStatus::Error { message: msg };
            break;
        };
        server = next;

        let vault = shared.vault.clone();
        let s = shared.clone();
        tokio::spawn(async move {
            let _ = vkey_agent::serve_connection(connected, vault, move || {
                s.touch_activity();
            })
            .await;
        });
    }
}

#[cfg(not(windows))]
async fn serve_ssh_agent_pipe(shared: Arc<DaemonShared>, pipe_name: String) {
    let _ = is_openssh_agent_service_running();
    let sock_path = format!("/tmp/vkey-ssh-agent-{}.sock", std::process::id());
    let _ = std::fs::remove_file(&sock_path);
    let Ok(listener) = tokio::net::UnixListener::bind(&sock_path) else {
        return;
    };
    *shared
        .agent_pipe_status
        .lock()
        .unwrap_or_else(|e| e.into_inner()) = AgentPipeStatus::Listening {
        pipe_name: format!("{pipe_name} (unix: {sock_path})"),
    };
    while let Ok((stream, _)) = listener.accept().await {
        let vault = shared.vault.clone();
        let s = shared.clone();
        tokio::spawn(async move {
            let _ = vkey_agent::serve_connection(stream, vault, move || {
                s.touch_activity();
            })
            .await;
        });
    }
}

async fn handle_authenticated_stream<S>(mut stream: S, shared: Arc<DaemonShared>)
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let mut active_challenge: Option<(String, String)> = None;
    while let Ok(Some(env)) = read_ipc_async::<_, IpcRequestEnvelope>(&mut stream).await {
        match env {
            IpcRequestEnvelope::Challenge { client_nonce } => {
                if client_nonce.is_empty() || client_nonce.len() > 256 {
                    warn!("rejected invalid IPC challenge nonce");
                    break;
                }
                let mut srv_bytes = [0u8; 32];
                rand::rngs::OsRng.fill_bytes(&mut srv_bytes);
                let server_nonce = hex::encode(srv_bytes);
                let server_proof =
                    compute_server_proof(&shared.ipc_token, &client_nonce, &server_nonce);
                active_challenge = Some((client_nonce, server_nonce.clone()));
                let resp = IpcResponseEnvelope::ChallengeResponse {
                    server_nonce,
                    server_proof,
                };
                if write_ipc_async(&mut stream, &resp).await.is_err() {
                    break;
                }
            }
            IpcRequestEnvelope::Call {
                client_proof,
                request_json,
            } => {
                let valid = active_challenge.take().is_some_and(|(cn, sn)| {
                    verify_client_proof(&shared.ipc_token, &cn, &sn, &request_json.0, &client_proof)
                });
                if !valid {
                    warn!("rejected unauthenticated control IPC request");
                    let resp = IpcResponseEnvelope::Response {
                        response: RpcResponse::Error {
                            message: "IPC 双向认证失败".into(),
                        },
                    };
                    let _ = write_ipc_async(&mut stream, &resp).await;
                    break;
                }
                let request: RpcRequest = match serde_json::from_str(&request_json.0) {
                    Ok(r) => r,
                    Err(e) => {
                        let resp = IpcResponseEnvelope::Response {
                            response: RpcResponse::Error {
                                message: format!("IPC 请求解析失败: {e}"),
                            },
                        };
                        let _ = write_ipc_async(&mut stream, &resp).await;
                        break;
                    }
                };
                let response = handle_rpc(shared.clone(), request).await;
                if write_ipc_async(&mut stream, &IpcResponseEnvelope::Response { response })
                    .await
                    .is_err()
                {
                    break;
                }
            }
        }
    }
}

#[cfg(windows)]
async fn serve_control_pipe(
    shared: Arc<DaemonShared>,
    pipe_name: String,
    mut server: tokio::net::windows::named_pipe::NamedPipeServer,
) {
    use vkey_win::pipe::create_user_only_pipe_server;

    loop {
        if let Err(err) = server.connect().await {
            warn!(%err, "control IPC pipe connect error");
            tokio::time::sleep(Duration::from_millis(100)).await;
            continue;
        }
        let connected = server;
        let mut next_server = None;
        for attempt in 0..5u32 {
            match create_user_only_pipe_server(&pipe_name, false) {
                Ok(next) => {
                    next_server = Some(next);
                    break;
                }
                Err(err) => {
                    warn!(%err, attempt, "retrying next control IPC pipe instance");
                    tokio::time::sleep(Duration::from_millis(100 * u64::from(attempt + 1))).await;
                }
            }
        }
        let Some(next) = next_server else {
            error!("control IPC pipe listener stopped after retries");
            break;
        };
        server = next;

        let s = shared.clone();
        tokio::spawn(async move {
            handle_authenticated_stream(connected, s).await;
        });
    }
}

#[cfg(not(windows))]
async fn serve_control_pipe(
    shared: Arc<DaemonShared>,
    _pipe_name: String,
    listener: tokio::net::UnixListener,
) {
    while let Ok((stream, _)) = listener.accept().await {
        let s = shared.clone();
        tokio::spawn(async move {
            handle_authenticated_stream(stream, s).await;
        });
    }
}
