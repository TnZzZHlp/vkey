pub mod tray;
pub mod updater;

use base64::{Engine as _, engine::general_purpose::STANDARD as B64};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::sync::{Notify, mpsc};
use tracing::{error, info, warn};
use vkey_bw::{BitwardenClient, BitwardenError, SyncResponse, extract_vault_data};
use vkey_core::{
    BUILD_SEQUENCE, LockPolicy, UpdateChannel, UserSymmetricKey, VaultItem, VaultState, VkeyConfig,
    current_build_channel,
};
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
    CURRENT_VERSION, Schema1Manifest, StagedUpdate, TARGET_KEY_WIN_X64, UpdateSequenceState,
    UpdaterError, check_for_update, download_and_stage_update, effective_high_water,
    replace_current_executable, rollback_executable_replacement, sequence_policy_for_update,
};

/// DPAPI-protected recovery bundle stored in `%LOCALAPPDATA%\vkey\wrapped_key.dpapi`.
/// Never stores plaintext master passwords; restores both `UserSymmetricKey` and session token
/// bound to the owning `(server_url, email)` account so unlocking once via Windows Hello
/// enables both SSH signing and Vault Sync until next lock.
#[derive(Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
struct DpapiSessionBundle {
    user_key_b64: String,
    access_token: String,
    #[serde(default)]
    refresh_token: Option<String>,
    server_url: String,
    #[serde(default)]
    email: String,
}

struct UnprotectedSessionBundle {
    user_key: UserSymmetricKey,
    access_token: Zeroizing<String>,
    refresh_token: Option<Zeroizing<String>>,
    server_url: String,
    email: String,
}

fn encode_session_bundle_json(
    user_key: &UserSymmetricKey,
    access_token: &str,
    refresh_token: Option<&str>,
    server_url: &str,
    email: &str,
) -> Result<Zeroizing<Vec<u8>>, vkey_win::WinError> {
    let raw_key = user_key.to_bytes();
    let bundle = DpapiSessionBundle {
        user_key_b64: B64.encode(*raw_key),
        access_token: access_token.to_string(),
        refresh_token: refresh_token
            .filter(|rt| !rt.trim().is_empty())
            .map(str::to_string),
        server_url: server_url.to_string(),
        email: email.to_string(),
    };
    serde_json::to_vec(&bundle)
        .map(Zeroizing::new)
        .map_err(|e| vkey_win::WinError::Api(e.to_string()))
}

fn decode_session_bundle_json(plain: &[u8]) -> Result<UnprotectedSessionBundle, String> {
    let bundle: DpapiSessionBundle = serde_json::from_slice(plain).map_err(|_| {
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
    let refresh_token = bundle
        .refresh_token
        .as_deref()
        .filter(|rt| !rt.trim().is_empty())
        .map(|rt| Zeroizing::new(rt.to_string()));
    Ok(UnprotectedSessionBundle {
        user_key,
        access_token: Zeroizing::new(bundle.access_token.clone()),
        refresh_token,
        server_url: bundle.server_url.clone(),
        email: bundle.email.clone(),
    })
}

fn protect_session_bundle(
    user_key: &UserSymmetricKey,
    access_token: &str,
    refresh_token: Option<&str>,
    server_url: &str,
    email: &str,
) -> Result<Vec<u8>, vkey_win::WinError> {
    let json = encode_session_bundle_json(user_key, access_token, refresh_token, server_url, email)?;
    dpapi_protect(&json)
}

fn unprotect_session_bundle(blob: &[u8]) -> Result<UnprotectedSessionBundle, String> {
    let plain = dpapi_unprotect(blob).map_err(|e| {
        format!("DPAPI 解密失败（若重置过账户密码请使用主密码重新登录）: {e}")
    })?;
    decode_session_bundle_json(&plain)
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

fn current_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

#[derive(Serialize)]
struct CachedVaultEnvelopeRef<'a> {
    synced_at: u64,
    vault: &'a SyncResponse,
}

#[derive(Deserialize)]
struct CachedVaultEnvelope {
    synced_at: u64,
    vault: SyncResponse,
}

fn serialize_cached_vault(vault: &SyncResponse, synced_at: u64) -> Result<Vec<u8>, String> {
    if synced_at == 0 {
        return Err("系统时钟无效（早于 Unix 纪元），已拒绝写入本地缓存".to_string());
    }
    serde_json::to_vec(&CachedVaultEnvelopeRef { synced_at, vault }).map_err(|e| e.to_string())
}

fn read_existing_file_snapshot(path: &std::path::Path) -> std::io::Result<Option<Vec<u8>>> {
    match std::fs::read(path) {
        Ok(bytes) => Ok(Some(bytes)),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(err) => Err(err),
    }
}

fn remove_file_if_exists(path: &std::path::Path) -> std::io::Result<()> {
    match std::fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(err),
    }
}

fn rollback_file(path: &std::path::Path, prev_bytes: Option<&[u8]>) -> std::io::Result<()> {
    match prev_bytes {
        Some(bytes) => write_file_atomic(path, bytes),
        None => remove_file_if_exists(path),
    }
}

fn load_cached_vault(path: &std::path::Path) -> Option<(SyncResponse, Option<u64>)> {
    let raw = std::fs::read_to_string(path).ok()?;
    let value: serde_json::Value = serde_json::from_str(&raw).ok()?;
    let obj = value.as_object()?;
    if obj.contains_key("synced_at") || obj.contains_key("vault") {
        // Strict new envelope format: require explicit `folders` & `ciphers` arrays inside `vault`
        // and never fall back to legacy if the envelope or its inner vault is malformed.
        let inner = obj.get("vault")?.as_object()?;
        if !inner.get("folders").is_some_and(serde_json::Value::is_array)
            || !inner.get("ciphers").is_some_and(serde_json::Value::is_array)
        {
            return None;
        }
        let env: CachedVaultEnvelope = serde_json::from_value(value).ok()?;
        let ts = (env.synced_at != 0).then_some(env.synced_at)?;
        return Some((env.vault, Some(ts)));
    }
    // Legacy SyncResponse format must explicitly contain at least one known vault key
    // so empty `{}` or unrelated JSON objects are rejected as corrupted cache.
    if !obj.contains_key("ciphers") && !obj.contains_key("folders") {
        return None;
    }
    let legacy: SyncResponse = serde_json::from_value(value).ok()?;
    let mtime = std::fs::metadata(path)
        .ok()
        .and_then(|m| m.modified().ok())
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_secs())
        .filter(|&ts| ts != 0);
    Some((legacy, mtime))
}

#[cfg(test)]
fn read_cached_sync_timestamp(path: &std::path::Path) -> Option<u64> {
    load_cached_vault(path).and_then(|(_, ts)| ts)
}

#[derive(Debug, Default, Clone, Copy)]
struct SyncStatusState {
    last_sync_at: Option<u64>,
    last_sync_instant: Option<Instant>,
    last_sync_failed: bool,
    sync_revision: u64,
    vault_revision: u64,
}

impl SyncStatusState {
    fn record_success(&mut self, synced_at: u64) {
        self.last_sync_at = (synced_at != 0).then_some(synced_at);
        self.last_sync_instant = Some(Instant::now());
        self.last_sync_failed = false;
        self.sync_revision = self.sync_revision.wrapping_add(1);
        self.vault_revision = self.vault_revision.wrapping_add(1);
    }

    fn record_vault_content_updated(&mut self) {
        self.vault_revision = self.vault_revision.wrapping_add(1);
    }

    fn record_failure(&mut self) {
        self.last_sync_failed = true;
        self.sync_revision = self.sync_revision.wrapping_add(1);
    }

    fn clear(&mut self) {
        self.last_sync_at = None;
        self.last_sync_instant = None;
        self.last_sync_failed = false;
        self.sync_revision = self.sync_revision.wrapping_add(1);
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AutoSyncSignal {
    /// Only `sync_interval` configuration changed; recomputes schedule without clearing 401 halt.
    ConfigChanged,
    /// Explicit sync succeeded (Login, manual Sync, post-mutation sync); clears pending retries and 401 halt.
    SyncSucceeded,
    /// New session unlocked via DPAPI auto-recovery or Windows Hello; schedules a short delayed sync.
    Unlocked,
    /// OS resumed from sleep/hibernation or screen unlocked; debounced by cooldown and backoff.
    SystemResumed,
    /// Cache cleared or vault locked/logged out; cancels pending events/retries without clearing same-session 401 halt.
    CacheOrSessionReset,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PendingEventKind {
    Unlock,
    Resume,
    Retry,
}

#[derive(Debug, Clone, Copy)]
struct AutoSyncTiming {
    unlock_delay: Duration,
    resume_delay: Duration,
    event_cooldown: Duration,
    retry_backoffs: [Duration; 2],
    #[cfg(test)]
    periodic_interval_override: Option<Duration>,
}

impl Default for AutoSyncTiming {
    fn default() -> Self {
        Self {
            unlock_delay: Duration::from_secs(2),
            resume_delay: Duration::from_secs(3),
            event_cooldown: Duration::from_secs(60),
            retry_backoffs: [Duration::from_secs(30), Duration::from_secs(120)],
            #[cfg(test)]
            periodic_interval_override: None,
        }
    }
}

impl AutoSyncTiming {
    fn effective_periodic_interval(&self, configured: Option<Duration>) -> Option<Duration> {
        let dur = configured?;
        #[cfg(test)]
        if let Some(override_dur) = self.periodic_interval_override {
            return Some(override_dur);
        }
        Some(dur)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SyncTriggerMode {
    Manual,
    Auto,
}

enum SyncOutcome {
    Manual(Box<RpcResponse>),
    AutoSuccess,
    AutoSkippedLocked,
    AutoSkippedBusy,
    AutoTransientError,
    AutoAuthRequired { session_id: u64 },
}

impl SyncOutcome {
    fn manual(resp: RpcResponse) -> Self {
        Self::Manual(Box::new(resp))
    }
}

fn generate_session_id() -> u64 {
    let mut bytes = [0u8; 8];
    rand::rngs::OsRng.fill_bytes(&mut bytes);
    u64::from_ne_bytes(bytes) | 1
}

struct UpdateCheckState {
    info: UpdateInfo,
    pending_manifest: Option<Schema1Manifest>,
    channel_generation: u64,
    next_check_generation: u64,
    last_committed_check_generation: u64,
}

impl UpdateCheckState {
    fn initial() -> Self {
        Self {
            info: UpdateInfo {
                current_version: CURRENT_VERSION.to_string(),
                current_channel: current_build_channel(),
                checked_channel: None,
                available_version: None,
                available_channel: None,
                release_notes: None,
                ready_to_apply: false,
            },
            pending_manifest: None,
            channel_generation: 0,
            next_check_generation: 0,
            last_committed_check_generation: 0,
        }
    }

    fn clear_available(&mut self, bump_generation: bool) {
        self.pending_manifest = None;
        self.info.checked_channel = None;
        self.info.available_version = None;
        self.info.available_channel = None;
        self.info.release_notes = None;
        self.info.ready_to_apply = false;
        if bump_generation {
            self.channel_generation = self.channel_generation.wrapping_add(1);
        }
    }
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
    /// Monotonically incremented on cache clear / logout / account switch so in-flight syncs
    /// cannot recreate a deleted cache file or overwrite cleared sync metadata.
    cache_generation: AtomicU64,
    /// Set when persisting a rotated token to DPAPI fails so subsequent syncs or settings saves
    /// automatically retry persisting the in-memory session bundle.
    dpapi_persist_dirty: AtomicBool,
    /// Serializes concurrent `RpcRequest::Sync` operations (UI + tray) so older responses
    /// can never overwrite newer ones out of order.
    sync_op_lock: tokio::sync::Mutex<()>,
    /// Serializes concurrent `RpcRequest::UpdateSettings` operations so registry side effects
    /// and channel-switch checks can never interleave out of order.
    settings_op_lock: tokio::sync::Mutex<()>,
    /// Serializes concurrent `RpcRequest::ApplyUpdate` and update-channel switches so two clients
    /// cannot race on channel change, staging, replacing `vkey.exe`, or spawning replacement daemons.
    update_op_lock: tokio::sync::Mutex<()>,
    /// Set once an in-place update has been committed (or hit an unrecoverable rollback failure)
    /// so further replacement attempts are blocked until restart.
    update_committed: AtomicBool,
    /// Persistent shutdown flag paired with `shutdown: Notify` so a concurrent tray event can
    /// never cause a `notify_waiters()` wakeup to be lost.
    shutdown_signaled: AtomicBool,
    sync_status: Mutex<SyncStatusState>,
    lock_policy: Mutex<LockPolicy>,
    agent_pipe_status: Mutex<AgentPipeStatus>,
    /// Single mutex protecting `UpdateInfo`, `pending_manifest`, and `channel_generation` atomically.
    update_state: Mutex<UpdateCheckState>,
    staged_update: Mutex<Option<StagedUpdate>>,
    auto_sync_tx: mpsc::UnboundedSender<AutoSyncSignal>,
    shutdown: Notify,
}

impl DaemonShared {
    fn snapshot_update_channel_and_gen(&self) -> (UpdateChannel, u64) {
        let cfg = self.config.lock().unwrap_or_else(|e| e.into_inner());
        let st = self.update_state.lock().unwrap_or_else(|e| e.into_inner());
        (cfg.update_channel, st.channel_generation)
    }

    fn begin_update_check(&self) -> (UpdateChannel, u64, u64) {
        let cfg = self.config.lock().unwrap_or_else(|e| e.into_inner());
        let mut st = self.update_state.lock().unwrap_or_else(|e| e.into_inner());
        st.next_check_generation = st.next_check_generation.wrapping_add(1);
        (
            cfg.update_channel,
            st.channel_generation,
            st.next_check_generation,
        )
    }

    fn commit_update_check_result(
        &self,
        expected_channel: UpdateChannel,
        expected_channel_gen: u64,
        check_gen: u64,
        info: UpdateInfo,
        manifest: Option<Schema1Manifest>,
    ) -> bool {
        let cfg = self.config.lock().unwrap_or_else(|e| e.into_inner());
        let mut st = self.update_state.lock().unwrap_or_else(|e| e.into_inner());
        if cfg.update_channel != expected_channel
            || st.channel_generation != expected_channel_gen
            || check_gen <= st.last_committed_check_generation
        {
            return false;
        }
        st.last_committed_check_generation = check_gen;
        st.info = info;
        st.pending_manifest = manifest;
        true
    }

    fn clear_superseded_pending_manifest(
        &self,
        expected_channel_gen: u64,
        expected_check_gen: u64,
        manifest: &Schema1Manifest,
    ) -> bool {
        let mut st = self.update_state.lock().unwrap_or_else(|e| e.into_inner());
        if st.channel_generation != expected_channel_gen
            || st.last_committed_check_generation != expected_check_gen
        {
            return false;
        }
        let target_matches = st.pending_manifest.as_ref().is_some_and(|m| {
            m.channel == manifest.channel
                && m.sequence == manifest.sequence
                && m.version == manifest.version
                && matches!(
                    (
                        m.targets.get(TARGET_KEY_WIN_X64),
                        manifest.targets.get(TARGET_KEY_WIN_X64)
                    ),
                    (Some(cur_t), Some(exp_t)) if cur_t == exp_t
                )
        });
        if target_matches {
            st.clear_available(false);
            true
        } else {
            false
        }
    }
    fn request_shutdown(&self) {
        self.shutdown_signaled.store(true, Ordering::SeqCst);
        self.shutdown.notify_waiters();
    }

    fn notify_auto_sync(&self, signal: AutoSyncSignal) {
        let _ = self.auto_sync_tx.send(signal);
    }

    fn config_snapshot(&self) -> VkeyConfig {
        self.config.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }

    fn lock_vault(&self, reason: &str) {
        self.lock_generation.fetch_add(1, Ordering::SeqCst);
        self.dpapi_persist_dirty.store(false, Ordering::SeqCst);
        let mut vault = self.vault.lock().unwrap_or_else(|e| e.into_inner());
        if vault.is_unlocked() {
            vault.lock();
            info!(reason, "vault locked and sensitive memory zeroized");
        }
        self.notify_auto_sync(AutoSyncSignal::CacheOrSessionReset);
    }

    fn try_persist_session_bundle_locked(&self, vault: &VaultState, cfg: &VkeyConfig) -> bool {
        if !(cfg.windows_hello_enabled || cfg.dpapi_auto_recover) {
            self.dpapi_persist_dirty.store(false, Ordering::SeqCst);
            return true;
        }
        let (Some(uk), Some(tok), Some(srv), Some(email)) = (
            vault.user_key(),
            vault.access_token(),
            vault.session_server_url(),
            vault.session_email(),
        ) else {
            return true;
        };
        if !dpapi_bundle_matches_account(email, srv, cfg) {
            warn!("skipping DPAPI session bundle persistence due to account/server mismatch");
            return false;
        }
        match protect_session_bundle(uk, tok, vault.refresh_token(), srv, email) {
            Ok(blob) => match write_file_atomic(&self.wrapped_key_path, &blob) {
                Ok(()) => {
                    self.dpapi_persist_dirty.store(false, Ordering::SeqCst);
                    true
                }
                Err(err) => {
                    self.dpapi_persist_dirty.store(true, Ordering::SeqCst);
                    error!(%err, "failed to persist refreshed session token to DPAPI bundle; will retry on next sync");
                    false
                }
            },
            Err(err) => {
                self.dpapi_persist_dirty.store(true, Ordering::SeqCst);
                warn!(%err, "failed to wrap refreshed session token into DPAPI bundle; will retry on next sync");
                false
            }
        }
    }

    fn lock_vault_manual(&self, reason: &str) -> Result<(), String> {
        let mut vault = self.vault.lock().unwrap_or_else(|e| e.into_inner());
        let mut cfg = self.config.lock().unwrap_or_else(|e| e.into_inner());
        self.lock_generation.fetch_add(1, Ordering::SeqCst);
        self.dpapi_persist_dirty.store(false, Ordering::SeqCst);
        if vault.is_unlocked() {
            vault.lock();
            info!(reason, "vault manually locked and sensitive memory zeroized");
        }
        cfg.manually_locked = true;
        self.notify_auto_sync(AutoSyncSignal::CacheOrSessionReset);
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
            .update_state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .info
            .clone();
        let cache_bytes = std::fs::metadata(&self.vault_cache_path).map_or(0, |m| m.len());
        let sync_state = *self
            .sync_status
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        DaemonStatus {
            unlocked: vault.is_unlocked(),
            session_id: vault.session_id(),
            email: cfg.email,
            server_url: cfg.server_url,
            key_count: vault.keys().len(),
            item_count: vault.items().len(),
            cache_bytes,
            last_sync_at: sync_state.last_sync_at,
            last_sync_failed: sync_state.last_sync_failed,
            sync_revision: sync_state.sync_revision,
            vault_revision: sync_state.vault_revision,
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

/// Focuses an existing verified `vkey-ui` window if open; otherwise spawns `vkey.exe --ui`
/// as a separate on-demand GPU process.
pub fn spawn_ui_process() {
    match vkey_win::startup::focus_existing_ui_window(vkey_win::startup::UI_WINDOW_TITLE) {
        vkey_win::startup::FocusOutcome::Focused
        | vkey_win::startup::FocusOutcome::FoundButNotForeground => return,
        vkey_win::startup::FocusOutcome::NotFound => {}
    }
    if let Err(err) = spawn_ui_process_with_args(&["--ui"]) {
        error!(%err, "failed to launch vkey-ui subprocess");
    }
}

/// Spawns the replacement `vkey-ui` after an in-app self-update without focusing any dying
/// old-version window (`--ui --after-update` waits for the previous UI mutex to be released).
pub fn spawn_ui_process_after_update() -> Result<std::process::Child, std::io::Error> {
    spawn_ui_process_with_args(&["--ui", "--after-update"])
}

fn spawn_ui_process_with_args(args: &[&str]) -> Result<std::process::Child, std::io::Error> {
    let exe = std::env::current_exe()?;
    Command::new(exe).args(args).spawn()
}

fn send_graceful_shutdown_sync(
    ctl_pipe: &str,
    token: &str,
    expected_exe: Option<&std::path::Path>,
) -> Result<(), String> {
    #[cfg(windows)]
    {
        let mut stream = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(ctl_pipe)
            .map_err(|e| format!("failed to connect control pipe: {e}"))?;
        if let Some(target) = expected_exe {
            let matches = vkey_win::pipe::pipe_server_matches_executable(&stream, target)
                .map_err(|e| format!("failed to verify control pipe server exe: {e}"))?;
            if !matches {
                return Err(
                    "control pipe server belongs to a different installation; refusing shutdown"
                        .into(),
                );
            }
        }
        match vkey_ipc::authenticated_call_sync(&mut stream, token, RpcRequest::Shutdown) {
            Ok(RpcResponse::Ok { .. }) => Ok(()),
            Ok(RpcResponse::Error { message }) => Err(message),
            Ok(_) => Err("unexpected IPC response to Shutdown".into()),
            Err(e) => Err(format!("IPC Shutdown failed: {e}")),
        }
    }
    #[cfg(not(windows))]
    {
        let _ = expected_exe;
        match vkey_ipc::send_ctl_request(ctl_pipe, token, RpcRequest::Shutdown) {
            Ok(RpcResponse::Ok { .. }) => Ok(()),
            Ok(RpcResponse::Error { message }) => Err(message),
            Ok(_) => Err("unexpected IPC response to Shutdown".into()),
            Err(e) => Err(format!("IPC Shutdown failed: {e}")),
        }
    }
}

/// Sends an authenticated `RpcRequest::Shutdown` to the running `vkey-daemon` over the per-user
/// control pipe with a strict 3-second end-to-end timeout so installers or scripts can stop the
/// daemon gracefully without risking an indefinite hang.
///
/// When `expected_exe` is `Some(path)`, verifies on Windows via `GetNamedPipeServerProcessId`
/// that the control pipe server belongs to `path` (or `<path>.old`) before sending `Shutdown`,
/// preventing cross-directory shutdowns.
pub fn request_graceful_shutdown(expected_exe: Option<&std::path::Path>) -> Result<(), String> {
    let user_sid = current_user_sid().map_err(|e| format!("failed to resolve user SID: {e}"))?;
    let ctl_pipe = control_pipe_name(&user_sid);
    let token_path = VkeyConfig::ipc_token_path();
    let token = zeroize::Zeroizing::new(
        std::fs::read_to_string(&token_path)
            .map_err(|e| format!("failed to read IPC auth token: {e}"))?,
    );
    let expected_owned = expected_exe.map(std::path::Path::to_path_buf);

    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let res = send_graceful_shutdown_sync(&ctl_pipe, token.trim(), expected_owned.as_deref());
        let _ = tx.send(res);
    });

    match rx.recv_timeout(Duration::from_secs(3)) {
        Ok(res) => res,
        Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
            Err("graceful IPC Shutdown timed out after 3s".into())
        }
        Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
            Err("graceful IPC Shutdown worker terminated unexpectedly".into())
        }
    }
}

/// Entrypoint for `vkey-daemon` (single-threaded Tokio runtime, zero GPU initialization).
pub fn run(
    minimized: bool,
    after_update: bool,
    reopen_ui: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    rt.block_on(run_async(minimized, after_update, reopen_ui))
}

async fn run_async(
    minimized: bool,
    after_update: bool,
    reopen_ui: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    // Unconditionally recover any interrupted dual-binary update transaction on every startup
    // BEFORE accepting IPC/update requests (without removing `vkey.exe.old`, which `--after-update`
    // defers until after UI handoff). If recovery fails or `current_exe()` cannot be resolved,
    // block further update replacements to protect recovery artifacts.
    let update_state_path = VkeyConfig::update_state_path();
    let update_recovery_ok = match std::env::current_exe() {
        Ok(exe) => vkey_win::startup::recover_interrupted_update(&exe, Some(&update_state_path)),
        Err(err) => {
            warn!(%err, "failed to resolve current_exe at startup; blocking updates");
            false
        }
    };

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

    let mut initial_cache = load_cached_vault(&vault_cache_path);
    let initial_sync_at = initial_cache.as_ref().and_then(|(_, ts)| *ts);
    let (auto_sync_tx, auto_sync_rx) = mpsc::unbounded_channel();
    let shared = Arc::new(DaemonShared {
        lock_policy: Mutex::new(LockPolicy::new(config.lock_timeout, Instant::now())),
        agent_pipe_status: Mutex::new(AgentPipeStatus::Listening {
            pipe_name: pipe_name.clone(),
        }),
        update_state: Mutex::new(UpdateCheckState::initial()),
        staged_update: Mutex::new(None),
        config: Mutex::new(config),
        config_path,
        wrapped_key_path,
        vault_cache_path,
        ipc_token,
        vault: Arc::new(Mutex::new(VaultState::Locked)),
        lock_generation: AtomicU64::new(0),
        cache_generation: AtomicU64::new(0),
        dpapi_persist_dirty: AtomicBool::new(false),
        sync_op_lock: tokio::sync::Mutex::new(()),
        settings_op_lock: tokio::sync::Mutex::new(()),
        update_op_lock: tokio::sync::Mutex::new(()),
        update_committed: AtomicBool::new(!update_recovery_ok),
        shutdown_signaled: AtomicBool::new(false),
        sync_status: Mutex::new(SyncStatusState {
            last_sync_at: initial_sync_at,
            last_sync_instant: None,
            last_sync_failed: false,
            sync_revision: 0,
            vault_revision: 0,
        }),
        auto_sync_tx,
        shutdown: Notify::new(),
    });

    // Explicit opt-in DPAPI auto-recovery on daemon startup (for "Never Lock across reboot").
    // Skipped if user explicitly manually locked the vault or has no configured account.
    if dpapi_auto_recover && !manually_locked && !needs_onboarding && shared.wrapped_key_path.exists() {
        let cfg_snap = shared.config_snapshot();
        if let Ok(blob) = std::fs::read(&shared.wrapped_key_path) {
            match unprotect_session_bundle(&blob) {
                Ok(bundle) => {
                    if !dpapi_bundle_matches_account(&bundle.email, &bundle.server_url, &cfg_snap) {
                        warn!("startup DPAPI bundle account/server mismatch; skipping auto-recovery");
                    } else {
                        let (folders, items, cached_keys) = initial_cache
                            .take()
                            .map(|(sync_data, _)| extract_vault_data(sync_data, &bundle.user_key))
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
                                bundle.server_url,
                                bundle.email,
                                bundle.user_key,
                                bundle.access_token,
                                bundle.refresh_token,
                                folders,
                                items,
                                cached_keys,
                            );
                        shared.touch_activity();
                        shared.notify_auto_sync(AutoSyncSignal::Unlocked);
                        info!(count, key_count, "auto-recovered unlocked vault on startup via DPAPI");
                    }
                }
                Err(err) => warn!(%err, "startup DPAPI auto-recovery failed"),
            }
        }
    }
    // Release any unused startup cache immediately so daemon memory stays minimal.
    drop(initial_cache);

    // Bind control IPC endpoint BEFORE entering main loop; fail closed if binding fails.
    let ctl_listener = bind_control_listener(&ctl_pipe)?;
    {
        let s = shared.clone();
        let ctl = ctl_pipe.clone();
        tokio::spawn(async move {
            serve_control_pipe(s, ctl, ctl_listener).await;
        });
    }

    // 1. Register Win32 WTS_SESSION_LOCK/UNLOCK and PBT_APMSUSPEND/RESUME listener.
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
                SystemEvent::SessionUnlock | SystemEvent::Resume => {
                    let is_unlocked = s
                        .vault
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .is_unlocked();
                    if is_unlocked && cfg.sync_interval.as_duration().is_some() {
                        s.notify_auto_sync(AutoSyncSignal::SystemResumed);
                    }
                }
                _ => {}
            }
        });
    }

    // 1b. Event-driven & periodic background vault auto-sync scheduler.
    {
        let s = shared.clone();
        tokio::spawn(async move {
            run_auto_sync_scheduler(s, auto_sync_rx, AutoSyncTiming::default()).await;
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
                let (channel, expected_channel_gen, check_gen) = s.begin_update_check();
                if let Ok((info, manifest)) = check_for_update(channel).await {
                    let _ = s.commit_update_check_result(
                        channel,
                        expected_channel_gen,
                        check_gen,
                        info,
                        manifest,
                    );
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

    // Reopen UI automatically after an in-app self-update or installer upgrade handoff (with
    // bounded retry and `--after-update` so any dying old UI is never focused), or open once on
    // first-run onboarding. When upgrading from older versions (e.g. v0.2.1) that did not pass
    // `--reopen-ui` or quit automatically, gracefully close any lingering pre-existing UI window
    // and reopen the replacement UI.
    if reopen_ui || after_update {
        let s = shared.clone();
        let cutoff_100ns = vkey_win::startup::current_process_creation_time();
        tokio::spawn(async move {
            let mut should_reopen = reopen_ui;
            if after_update {
                // If the previous version supports `--reopen-ui`, give it a short grace window
                // to exit cleanly on its own before posting `WM_CLOSE`.
                if reopen_ui {
                    for _ in 0..10 {
                        let still_open = tokio::task::spawn_blocking(move || {
                            vkey_win::startup::has_old_ui_window(
                                vkey_win::startup::UI_WINDOW_TITLE,
                                cutoff_100ns,
                            )
                        })
                        .await
                        .unwrap_or(false);
                        if !still_open {
                            break;
                        }
                        tokio::time::sleep(Duration::from_millis(100)).await;
                    }
                } else {
                    // Upgrading from an older version without `--reopen-ui`: if the UI mutex is
                    // already held (even if the window is still starting up), do bounded discovery
                    // retries before deciding whether an old UI was open.
                    let mutex_held = tokio::task::spawn_blocking(
                        vkey_win::startup::is_ui_single_instance_held,
                    )
                    .await
                    .unwrap_or(false);
                    if mutex_held {
                        should_reopen = true;
                        for _ in 0..10 {
                            let found = tokio::task::spawn_blocking(move || {
                                vkey_win::startup::has_old_ui_window(
                                    vkey_win::startup::UI_WINDOW_TITLE,
                                    cutoff_100ns,
                                )
                            })
                            .await
                            .unwrap_or(false);
                            if found {
                                break;
                            }
                            tokio::time::sleep(Duration::from_millis(100)).await;
                        }
                    }
                }

                let report = tokio::task::spawn_blocking(move || {
                    vkey_win::startup::close_old_ui_windows(
                        vkey_win::startup::UI_WINDOW_TITLE,
                        cutoff_100ns,
                    )
                })
                .await
                .unwrap_or_default();
                if report.signaled > 0 || report.failed > 0 {
                    info!(
                        signaled = report.signaled,
                        failed = report.failed,
                        "attempted WM_CLOSE on lingering previous-version vkey-ui window(s)"
                    );
                    should_reopen = true;
                    for _ in 0..20 {
                        let still_present = tokio::task::spawn_blocking(move || {
                            vkey_win::startup::has_old_ui_window(
                                vkey_win::startup::UI_WINDOW_TITLE,
                                cutoff_100ns,
                            ) || vkey_win::startup::is_ui_single_instance_held()
                        })
                        .await
                        .unwrap_or(false);
                        if !still_present {
                            break;
                        }
                        tokio::time::sleep(Duration::from_millis(100)).await;
                    }
                }
            }

            if should_reopen {
                let mut launched = false;
                for attempt in 1..=3u32 {
                    let res = tokio::task::spawn_blocking(spawn_ui_process_after_update).await;
                    match res {
                        Ok(Ok(mut child)) => {
                            // Monitor for up to 12s (> 2x the child's 5s mutex retry window) using
                            // async sleeps so daemon shutdown can cancel monitoring immediately.
                            let mut retry_needed = false;
                            let mut exited_error: Option<Option<i32>> = None;
                            for _ in 0..120 {
                                match child.try_wait() {
                                    Ok(Some(status)) => {
                                        if status.success() {
                                            launched = true;
                                        } else if matches!(status.code(), Some(2) | Some(3)) {
                                            retry_needed = true;
                                        } else {
                                            exited_error = Some(status.code());
                                        }
                                        break;
                                    }
                                    Ok(None) => tokio::time::sleep(Duration::from_millis(100)).await,
                                    Err(err) => {
                                        warn!(%err, attempt, "failed to poll replacement vkey-ui child status");
                                        launched = true;
                                        break;
                                    }
                                }
                            }
                            if !retry_needed {
                                if let Some(code) = exited_error {
                                    error!(?code, attempt, "replacement vkey-ui exited with unexpected status");
                                } else {
                                    launched = true;
                                }
                                break;
                            }
                            warn!(
                                attempt,
                                "replacement vkey-ui timed out waiting for old UI mutex; retrying"
                            );
                            if after_update {
                                let _ = tokio::task::spawn_blocking(move || {
                                    vkey_win::startup::close_old_ui_windows(
                                        vkey_win::startup::UI_WINDOW_TITLE,
                                        cutoff_100ns,
                                    )
                                })
                                .await;
                            }
                        }
                        Ok(Err(err)) => {
                            error!(%err, attempt, "failed to relaunch vkey-ui after update");
                        }
                        Err(err) => {
                            error!(%err, attempt, "relaunch vkey-ui task panicked");
                        }
                    }
                    if attempt < 3 {
                        tokio::time::sleep(Duration::from_millis(500 * u64::from(attempt))).await;
                    }
                }
                if !launched {
                    error!("exhausted retries relaunching replacement vkey-ui after update");
                }
            }

            // Retry cleaning up `vkey.exe.old` in the background once the old UI process has
            // finished exiting, serialized with `update_op_lock` so it can never delete a
            // subsequent update's rollback backup.
            if after_update && let Ok(exe) = std::env::current_exe() {
                tokio::time::sleep(Duration::from_secs(2)).await;
                let Ok(_update_guard) = s.update_op_lock.try_lock() else {
                    return;
                };
                if s.update_committed.load(Ordering::SeqCst) {
                    return;
                }
                let state_path = VkeyConfig::update_state_path();
                let _ = tokio::task::spawn_blocking(move || {
                    vkey_win::startup::cleanup_old_executable_with_state_path(
                        &exe,
                        Some(&state_path),
                    );
                })
                .await;
            }
        });
    } else if !minimized && needs_onboarding {
        drop(tokio::task::spawn_blocking(spawn_ui_process));
    }

    info!(%ctl_pipe, ssh_pipe = %pipe_name, "vkey-daemon started (no GPU)");

    // 6. Main event loop: handle tray commands & graceful shutdown.
    loop {
        let shutdown_fut = shared.shutdown.notified();
        tokio::pin!(shutdown_fut);
        // Check persistent flag AFTER registering `notified()` so no wakeup can ever be lost
        // even if a concurrent tray command was selected on the previous iteration.
        if shared.shutdown_signaled.load(Ordering::SeqCst) {
            info!("vkey-daemon shutting down");
            break;
        }
        tokio::select! {
            biased;
            _ = &mut shutdown_fut => {
                info!("vkey-daemon shutting down");
                break;
            }
            Some(cmd) = tray_rx.recv() => {
                match cmd {
                    TrayCommand::OpenUi => {
                        drop(tokio::task::spawn_blocking(spawn_ui_process));
                    }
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

/// Result of handling a single authenticated IPC RPC, pairing the response payload with a
/// request-local shutdown disposition so unrelated concurrent connections can never terminate
/// the daemon before the initiating connection finishes flushing its reply.
struct RpcOutcome {
    response: RpcResponse,
    trigger_shutdown: bool,
}

impl RpcOutcome {
    fn reply(response: RpcResponse) -> Self {
        Self {
            response,
            trigger_shutdown: false,
        }
    }

    fn reply_and_shutdown(response: RpcResponse) -> Self {
        Self {
            response,
            trigger_shutdown: true,
        }
    }
}

async fn handle_rpc(shared: Arc<DaemonShared>, req: RpcRequest) -> RpcResponse {
    handle_rpc_with_outcome(shared, req).await.response
}

async fn handle_rpc_with_outcome(shared: Arc<DaemonShared>, req: RpcRequest) -> RpcOutcome {
    match req {
        RpcRequest::ApplyUpdate => handle_apply_update(shared).await,
        RpcRequest::Shutdown => {
            shared.lock_vault("ipc_shutdown");
            RpcOutcome::reply_and_shutdown(RpcResponse::Ok {
                message: "vkey-daemon 正在退出".into(),
            })
        }
        other => RpcOutcome::reply(handle_rpc_regular(shared, other).await),
    }
}

async fn handle_apply_update(shared: Arc<DaemonShared>) -> RpcOutcome {
    let Ok(_update_guard) = shared.update_op_lock.try_lock() else {
        return RpcOutcome::reply(RpcResponse::Error {
            message: "更新正在进行中，请勿重复操作".into(),
        });
    };
    if shared.update_committed.load(Ordering::SeqCst) {
        return RpcOutcome::reply(RpcResponse::Error {
            message: "更新已完成替换，请从系统托盘完全退出 VKey 后重新启动".into(),
        });
    }
    let (manifest, expected_gen, expected_check_gen) = {
        let st = shared.update_state.lock().unwrap_or_else(|e| e.into_inner());
        (
            st.pending_manifest.clone(),
            st.channel_generation,
            st.last_committed_check_generation,
        )
    };
    let Some(manifest) = manifest else {
        return RpcOutcome::reply(RpcResponse::Error {
            message: "当前没有可应用的已验签更新，请先检查更新".into(),
        });
    };
    let Some(manifest_channel) = UpdateChannel::parse(&manifest.channel) else {
        return RpcOutcome::reply(RpcResponse::Error {
            message: format!("未知的更新通道 `{}`，请重新检查更新", manifest.channel),
        });
    };
    let (cur_channel, cur_gen) = shared.snapshot_update_channel_and_gen();
    if cur_channel != manifest_channel || cur_gen != expected_gen {
        return RpcOutcome::reply(RpcResponse::Error {
            message: "更新通道已变更，请重新检查更新".into(),
        });
    }
    // Revalidate monotonic sequence strictly before staging/committing under lock.
    let seq_path = VkeyConfig::update_state_path_for_channel(manifest_channel);
    let seq_state = match UpdateSequenceState::load_strict(&seq_path) {
        Ok(state) => state,
        Err(e) => {
            return RpcOutcome::reply(RpcResponse::Error {
                message: format!("读取更新序列状态失败: {e}"),
            });
        }
    };
    let high_water = effective_high_water(
        manifest_channel,
        current_build_channel(),
        &seq_state,
        BUILD_SEQUENCE,
    );
    if let Err(e) =
        sequence_policy_for_update(manifest_channel, current_build_channel(), high_water)
            .check(manifest.sequence)
    {
        return RpcOutcome::reply(RpcResponse::Error {
            message: e.to_string(),
        });
    }
    if let Some(target) = manifest.targets.get(TARGET_KEY_WIN_X64)
        && let Err(e) = seq_state.verify_equal_sequence_artifact(
            manifest.sequence,
            &manifest.version,
            &target.sha256,
        )
    {
        return RpcOutcome::reply(RpcResponse::Error {
            message: e.to_string(),
        });
    }
    let staged = match download_and_stage_update(&manifest, manifest_channel).await {
        Ok(s) => s,
        Err(e) => {
            if matches!(e, UpdaterError::SnapshotSuperseded) {
                shared.clear_superseded_pending_manifest(
                    expected_gen,
                    expected_check_gen,
                    &manifest,
                );
            }
            return RpcOutcome::reply(RpcResponse::Error {
                message: e.to_string(),
            });
        }
    };
    let (post_dl_channel, post_dl_gen) = shared.snapshot_update_channel_and_gen();
    if post_dl_channel != manifest_channel || post_dl_gen != expected_gen {
        let _ = std::fs::remove_dir_all(&staged.staging_dir);
        return RpcOutcome::reply(RpcResponse::Error {
            message: "下载期间更新通道已变更，已取消应用更新，请重新检查".into(),
        });
    }
    let current_exe = match std::env::current_exe() {
        Ok(p) => p,
        Err(e) => {
            let _ = std::fs::remove_dir_all(&staged.staging_dir);
            return RpcOutcome::reply(RpcResponse::Error {
                message: e.to_string(),
            });
        }
    };
    // Re-read `launch_at_login` immediately before replacement so settings changes made
    // while downloading are not overwritten by a stale snapshot.
    let launch_at_login = shared.config_snapshot().launch_at_login;
    let replacement_txn = match replace_current_executable(
        &current_exe,
        &staged.staged_binary,
        staged.staged_cli_binary.as_deref(),
        staged.channel,
        staged.sequence,
        &staged.version,
        &staged.sha256,
        launch_at_login,
    ) {
        Ok(txn) => txn,
        Err(e) => {
            let _ = std::fs::remove_dir_all(&staged.staging_dir);
            if matches!(e, UpdaterError::RollbackFailed(_)) {
                shared.update_committed.store(true, Ordering::SeqCst);
                return RpcOutcome::reply(RpcResponse::Error {
                    message: format!(
                        "更新替换及自动回滚均失败（{e}），请从系统托盘完全退出 VKey 后重新启动或重新安装"
                    ),
                });
            }
            return RpcOutcome::reply(RpcResponse::Error {
                message: e.to_string(),
            });
        }
    };
    let _ = std::fs::remove_dir_all(&staged.staging_dir);
    *shared.staged_update.lock().unwrap_or_else(|e| e.into_inner()) = Some(staged);

    // Safe handoff: zeroize secrets, spawn replacement with `--after-update --reopen-ui`
    // (waits for daemon mutex, cleans up `vkey.exe.old`, and reopens the new UI binary).
    // Shutdown is signaled by THIS connection only AFTER this IPC response is flushed.
    shared.lock_vault("update_handoff");
    if let Err(e) = Command::new(&current_exe)
        .args([
            "--background",
            "--minimized",
            "--after-update",
            "--reopen-ui",
        ])
        .spawn()
    {
        if let Err(rb_err) = rollback_executable_replacement(&current_exe, &replacement_txn) {
            shared.update_committed.store(true, Ordering::SeqCst);
            return RpcOutcome::reply(RpcResponse::Error {
                message: format!(
                    "替换成功但拉起新进程失败（{e}），且自动回滚失败（{rb_err}）；请从系统托盘完全退出 VKey 后重新启动"
                ),
            });
        }
        if let Err(seq_err) = seq_state.save(&seq_path) {
            shared.update_committed.store(true, Ordering::SeqCst);
            return RpcOutcome::reply(RpcResponse::Error {
                message: format!(
                    "拉起新版本进程失败（{e}），程序已回滚但恢复更新序列状态失败（{seq_err}）；请从系统托盘完全退出 VKey 后重新启动"
                ),
            });
        }
        return RpcOutcome::reply(RpcResponse::Error {
            message: format!("拉起新版本进程失败，已自动回滚到当前版本: {e}"),
        });
    }
    shared.update_committed.store(true, Ordering::SeqCst);

    RpcOutcome::reply_and_shutdown(RpcResponse::Ok {
        message: "更新已验证并替换，正在重启 vkey-daemon".into(),
    })
}

async fn refresh_token_for_mutation(
    shared: &DaemonShared,
    client: &BitwardenClient,
    expected_session_id: u64,
) -> Result<Zeroizing<String>, String> {
    let refresh_token = {
        let vault = shared.vault.lock().unwrap_or_else(|e| e.into_inner());
        if vault.session_id() != Some(expected_session_id) {
            return Err("操作期间保险库会话已锁定或变更，已取消刷新令牌".into());
        }
        vault
            .refresh_token()
            .filter(|s| !s.trim().is_empty())
            .map(|rt| Zeroizing::new(rt.to_string()))
    };
    let Some(rt) = refresh_token else {
        return Err(
            "登录会话已过期（401），当前本地会话缺少刷新令牌，请锁定后使用主密码重新登录".into(),
        );
    };
    let refreshed = match client.refresh_access_token(&rt).await {
        Ok(r) => r,
        Err(BitwardenError::RefreshTokenRejected { message, .. }) => {
            return Err(format!(
                "登录会话已过期且刷新令牌已失效，请锁定后使用主密码重新登录（{message}）"
            ));
        }
        Err(BitwardenError::Server { status, message }) => {
            return Err(format!("刷新访问令牌失败（HTTP {status}）：{message}"));
        }
        Err(BitwardenError::Http(http_err)) => {
            return Err(format!("刷新访问令牌时遇到临时网络错误，请稍后重试（{http_err}）"));
        }
        Err(other_err) => {
            return Err(format!("刷新访问令牌失败：{other_err}"));
        }
    };
    let updated_ok = {
        let mut vault = shared.vault.lock().unwrap_or_else(|e| e.into_inner());
        let cur_cfg = shared.config.lock().unwrap_or_else(|e| e.into_inner());
        if !vault.update_tokens_for_session(
            expected_session_id,
            refreshed.access_token.clone(),
            refreshed.refresh_token.clone(),
        ) {
            false
        } else {
            let _ = shared.try_persist_session_bundle_locked(&vault, &cur_cfg);
            true
        }
    };
    if !updated_ok {
        return Err("刷新令牌期间保险库会话已锁定或变更，已丢弃结果".into());
    }
    Ok(refreshed.access_token)
}

#[allow(clippy::too_many_arguments)]
async fn commit_post_mutation_sync(
    shared: &DaemonShared,
    client: &BitwardenClient,
    active_token: &str,
    user_key: &UserSymmetricKey,
    expected_session_id: u64,
    gen_before: u64,
    cache_gen_before: u64,
    deleted_item_id: Option<&str>,
) -> Result<(), String> {
    let apply_sync_failure = |err: String| -> Result<(), String> {
        // Hold `vault` lock and verify lock_generation + session_id + cache_generation
        // BEFORE touching disk cache or sync_status so another session's cache is never deleted.
        let mut vault = shared.vault.lock().unwrap_or_else(|e| e.into_inner());
        if shared.lock_generation.load(Ordering::SeqCst) == gen_before
            && vault.session_id() == Some(expected_session_id)
        {
            if let Some(del_id) = deleted_item_id
                && vault.remove_item_for_session(expected_session_id, del_id)
            {
                shared
                    .sync_status
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .record_vault_content_updated();
            }
            if shared.cache_generation.load(Ordering::SeqCst) == cache_gen_before {
                let _ = remove_file_if_exists(&shared.vault_cache_path);
                shared
                    .sync_status
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .record_failure();
            }
        }
        Err(err)
    };

    let fetch_res = match client.fetch_encrypted_vault(active_token).await {
        Ok(v) => Ok(v),
        Err(BitwardenError::Server { status: 401, .. }) => {
            match refresh_token_for_mutation(shared, client, expected_session_id).await {
                Ok(refreshed_tok) => client
                    .fetch_encrypted_vault(&refreshed_tok)
                    .await
                    .map_err(|e| e.to_string()),
                Err(msg) => Err(msg),
            }
        }
        Err(e) => Err(e.to_string()),
    };

    let encrypted_vault = match fetch_res {
        Ok(v) => v,
        Err(e) => return apply_sync_failure(e),
    };
    let synced_at = current_unix_secs();
    let cache_json = match serialize_cached_vault(&encrypted_vault, synced_at) {
        Ok(j) => j,
        Err(e) => return apply_sync_failure(e),
    };
    let (folders, items, keys) = extract_vault_data(encrypted_vault, user_key);

    // Check lock_generation, session_id, and cache_generation ATOMICALLY while holding `vault` lock
    // so a concurrent ClearCache can never be overwritten by a stale cache write.
    let mut vault = shared.vault.lock().unwrap_or_else(|e| e.into_inner());
    if shared.lock_generation.load(Ordering::SeqCst) != gen_before
        || vault.session_id() != Some(expected_session_id)
    {
        return Ok(());
    }
    let cache_still_valid = shared.cache_generation.load(Ordering::SeqCst) == cache_gen_before;
    if cache_still_valid {
        if let Err(e) = write_file_atomic(&shared.vault_cache_path, &cache_json) {
            if let Some(del_id) = deleted_item_id {
                if vault.remove_item_for_session(expected_session_id, del_id) {
                    shared
                        .sync_status
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .record_vault_content_updated();
                }
                let _ = remove_file_if_exists(&shared.vault_cache_path);
            }
            shared
                .sync_status
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .record_failure();
            return Err(format!("写入本地加密缓存失败: {e}"));
        }
        if !vault.replace_vault_for_session(expected_session_id, folders, items, keys) {
            return Err("会话状态已变更".into());
        }
        shared
            .sync_status
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .record_success(synced_at);
        shared.notify_auto_sync(AutoSyncSignal::SyncSucceeded);
    } else {
        // User cleared disk cache concurrently: still refresh in-memory vault without recreating cache file.
        if vault.replace_vault_for_session(expected_session_id, folders, items, keys) {
            shared
                .sync_status
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .record_vault_content_updated();
        }
    }
    Ok(())
}

async fn perform_sync(shared: &Arc<DaemonShared>, mode: SyncTriggerMode) -> SyncOutcome {
    // Capture generations and session BEFORE acquiring the serialization lock so a
    // queued sync cannot survive a lock, logout, account switch, or cache clear.
    let gen_before = shared.lock_generation.load(Ordering::SeqCst);
    let cache_gen_before = shared.cache_generation.load(Ordering::SeqCst);
    let queued_session_id = {
        let vault = shared.vault.lock().unwrap_or_else(|e| e.into_inner());
        vault.session_id()
    };

    if mode == SyncTriggerMode::Auto && queued_session_id.is_none() {
        return SyncOutcome::AutoSkippedLocked;
    }

    let _sync_guard = match mode {
        SyncTriggerMode::Manual => shared.sync_op_lock.lock().await,
        SyncTriggerMode::Auto => match shared.sync_op_lock.try_lock() {
            Ok(guard) => guard,
            Err(_) => return SyncOutcome::AutoSkippedBusy,
        },
    };

    if shared.lock_generation.load(Ordering::SeqCst) != gen_before
        || shared.cache_generation.load(Ordering::SeqCst) != cache_gen_before
    {
        return match mode {
            SyncTriggerMode::Manual => SyncOutcome::manual(RpcResponse::Error {
                message: "同步排队期间会话或缓存状态已变更，已取消".into(),
            }),
            SyncTriggerMode::Auto => SyncOutcome::AutoSkippedLocked,
        };
    }

    let (session_id, bound_server_url, token, user_key) = {
        let vault = shared.vault.lock().unwrap_or_else(|e| e.into_inner());
        if queued_session_id.is_none() || vault.session_id() != queued_session_id {
            return match mode {
                SyncTriggerMode::Manual => SyncOutcome::manual(RpcResponse::Error {
                    message: "Vault 未解锁或会话已变更，请重新登录".into(),
                }),
                SyncTriggerMode::Auto => SyncOutcome::AutoSkippedLocked,
            };
        }
        if shared.dpapi_persist_dirty.load(Ordering::SeqCst) {
            let cur_cfg = shared.config.lock().unwrap_or_else(|e| e.into_inner());
            let _ = shared.try_persist_session_bundle_locked(&vault, &cur_cfg);
        }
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
                return match mode {
                    SyncTriggerMode::Manual => SyncOutcome::manual(RpcResponse::Error {
                        message: "Vault 未解锁或缺少有效会话令牌，请重新登录".into(),
                    }),
                    SyncTriggerMode::Auto => SyncOutcome::AutoSkippedLocked,
                };
            }
        }
    };

    let record_sync_failure_if_current =
        |message: String, relogin_required: bool| -> SyncOutcome {
            let vault = shared.vault.lock().unwrap_or_else(|e| e.into_inner());
            let session_current = vault.session_id() == Some(session_id);
            let cache_current = shared.cache_generation.load(Ordering::SeqCst) == cache_gen_before;
            let sync_revision = if session_current && cache_current {
                let mut st = shared
                    .sync_status
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                st.record_failure();
                Some(st.sync_revision)
            } else {
                None
            };
            match mode {
                SyncTriggerMode::Manual => match sync_revision {
                    Some(rev) => SyncOutcome::manual(RpcResponse::SyncError {
                        message,
                        sync_revision: rev,
                        relogin_required,
                    }),
                    None => SyncOutcome::manual(RpcResponse::Error { message }),
                },
                SyncTriggerMode::Auto => {
                    if !session_current {
                        SyncOutcome::AutoSkippedLocked
                    } else if relogin_required {
                        // Deterministic auth rejection MUST halt the session even if ClearCache
                        // bumped `cache_generation` while the sync request was in flight.
                        warn!(%message, "background auto-sync paused until re-login");
                        SyncOutcome::AutoAuthRequired { session_id }
                    } else if !cache_current {
                        SyncOutcome::AutoSkippedLocked
                    } else {
                        warn!(%message, "background auto-sync failed");
                        SyncOutcome::AutoTransientError
                    }
                }
            }
        };

    // Always send bearer token strictly to the server URL that issued this session.
    let client = match BitwardenClient::new(&bound_server_url) {
        Ok(c) => c,
        Err(e) => {
            return record_sync_failure_if_current(e.to_string(), false);
        }
    };
    let sync_result = match client.fetch_encrypted_vault(&token).await {
        Ok(v) => Ok(v),
        Err(BitwardenError::Server { status: 401, .. }) => {
            // Re-verify session is still live BEFORE copying refresh_token or hitting
            // `/identity/connect/token`, so a Lock/Logout during the first request never
            // triggers an orphaned token rotation.
            let refresh_token = {
                let vault = shared.vault.lock().unwrap_or_else(|e| e.into_inner());
                if vault.session_id() != Some(session_id) {
                    return match mode {
                        SyncTriggerMode::Manual => SyncOutcome::manual(RpcResponse::Error {
                            message: "同步期间会话已锁定或变更，已取消刷新令牌".into(),
                        }),
                        SyncTriggerMode::Auto => SyncOutcome::AutoSkippedLocked,
                    };
                }
                vault
                    .refresh_token()
                    .filter(|s| !s.trim().is_empty())
                    .map(|rt| Zeroizing::new(rt.to_string()))
            };
            let Some(rt) = refresh_token else {
                return record_sync_failure_if_current(
                    "登录会话已过期（401），当前本地会话缺少刷新令牌，请锁定后使用主密码重新登录以启用自动续期".into(),
                    true,
                );
            };
            info!("vault sync returned 401; attempting OAuth2 refresh_token exchange");
            let refreshed = match client.refresh_access_token(&rt).await {
                Ok(r) => r,
                Err(BitwardenError::RefreshTokenRejected { message, .. }) => {
                    return record_sync_failure_if_current(
                        format!(
                            "登录会话已过期且刷新令牌已失效，请锁定后使用主密码重新登录（{message}）"
                        ),
                        true,
                    );
                }
                Err(BitwardenError::Server { status, message }) => {
                    return record_sync_failure_if_current(
                        format!("刷新访问令牌失败（HTTP {status}）：{message}"),
                        false,
                    );
                }
                Err(BitwardenError::Http(http_err)) => {
                    return record_sync_failure_if_current(
                        format!("刷新访问令牌时遇到临时网络错误，请稍后重试（{http_err}）"),
                        false,
                    );
                }
                Err(other_err) => {
                    return record_sync_failure_if_current(
                        format!("刷新访问令牌失败：{other_err}"),
                        false,
                    );
                }
            };
            drop(rt);
            // Commit rotated tokens strictly based on active `session_id` (NOT
            // `cache_generation` or recovery-policy toggles) so a concurrent `ClearCache`
            // or settings toggle can never discard a server-rotated refresh token.
            {
                let mut vault = shared.vault.lock().unwrap_or_else(|e| e.into_inner());
                let cur_cfg = shared.config.lock().unwrap_or_else(|e| e.into_inner());
                if !vault.update_tokens_for_session(
                    session_id,
                    refreshed.access_token.clone(),
                    refreshed.refresh_token.clone(),
                ) {
                    return match mode {
                        SyncTriggerMode::Manual => SyncOutcome::manual(RpcResponse::Error {
                            message: "刷新令牌期间发生锁定或会话变更事件，已丢弃结果".into(),
                        }),
                        SyncTriggerMode::Auto => SyncOutcome::AutoSkippedLocked,
                    };
                }
                let _ = shared.try_persist_session_bundle_locked(&vault, &cur_cfg);
            }
            if shared.cache_generation.load(Ordering::SeqCst) != cache_gen_before {
                return match mode {
                    SyncTriggerMode::Manual => SyncOutcome::manual(RpcResponse::Error {
                        message: "同步期间缓存状态已变更，已保留新令牌并取消缓存写入".into(),
                    }),
                    SyncTriggerMode::Auto => SyncOutcome::AutoSkippedLocked,
                };
            }
            match client.fetch_encrypted_vault(&refreshed.access_token).await {
                Ok(v) => Ok(v),
                Err(BitwardenError::Server { status: 401, .. }) => {
                    return record_sync_failure_if_current(
                        "登录会话已过期（401），刷新令牌后同步仍被拒绝，请锁定后使用主密码重新登录".into(),
                        true,
                    );
                }
                Err(e) => Err(e),
            }
        }
        Err(e) => Err(e),
    };
    match sync_result {
        Ok(encrypted_vault) => {
            if shared.lock_generation.load(Ordering::SeqCst) != gen_before
                || shared.cache_generation.load(Ordering::SeqCst) != cache_gen_before
            {
                return match mode {
                    SyncTriggerMode::Manual => SyncOutcome::manual(RpcResponse::Error {
                        message: "同步期间发生锁定或缓存变更事件，已丢弃结果".into(),
                    }),
                    SyncTriggerMode::Auto => SyncOutcome::AutoSkippedLocked,
                };
            }
            let synced_at = current_unix_secs();
            let cache_json = match serialize_cached_vault(&encrypted_vault, synced_at) {
                Ok(j) => j,
                Err(e) => {
                    let vault = shared.vault.lock().unwrap_or_else(|e| e.into_inner());
                    if shared.lock_generation.load(Ordering::SeqCst) == gen_before
                        && shared.cache_generation.load(Ordering::SeqCst) == cache_gen_before
                        && vault.session_id() == Some(session_id)
                    {
                        shared
                            .sync_status
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .record_failure();
                    }
                    return match mode {
                        SyncTriggerMode::Manual => SyncOutcome::manual(RpcResponse::Error {
                            message: format!("序列化同步缓存失败: {e}"),
                        }),
                        SyncTriggerMode::Auto => {
                            warn!(%e, "background auto-sync cache serialization failed");
                            SyncOutcome::AutoTransientError
                        }
                    };
                }
            };
            let (folders, items, keys) = extract_vault_data(encrypted_vault, &user_key);
            let item_count = items.len();
            let key_count = keys.len();
            {
                let mut vault = shared.vault.lock().unwrap_or_else(|e| e.into_inner());
                if shared.lock_generation.load(Ordering::SeqCst) != gen_before
                    || shared.cache_generation.load(Ordering::SeqCst) != cache_gen_before
                    || vault.session_id() != Some(session_id)
                {
                    return match mode {
                        SyncTriggerMode::Manual => SyncOutcome::manual(RpcResponse::Error {
                            message: "同步期间会话或缓存状态已变更，已丢弃结果".into(),
                        }),
                        SyncTriggerMode::Auto => SyncOutcome::AutoSkippedLocked,
                    };
                }
                if let Err(e) = write_file_atomic(&shared.vault_cache_path, &cache_json) {
                    shared
                        .sync_status
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .record_failure();
                    return match mode {
                        SyncTriggerMode::Manual => SyncOutcome::manual(RpcResponse::Error {
                            message: format!("写入本地加密缓存失败，已中止同步提交: {e}"),
                        }),
                        SyncTriggerMode::Auto => {
                            warn!(%e, "background auto-sync cache write failed");
                            SyncOutcome::AutoTransientError
                        }
                    };
                }
                if !vault.replace_vault_for_session(session_id, folders, items, keys) {
                    return match mode {
                        SyncTriggerMode::Manual => SyncOutcome::manual(RpcResponse::Error {
                            message: "同步期间会话已变更或锁定，已丢弃结果".into(),
                        }),
                        SyncTriggerMode::Auto => SyncOutcome::AutoSkippedLocked,
                    };
                }
                shared
                    .sync_status
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .record_success(synced_at);
            }
            match mode {
                SyncTriggerMode::Manual => {
                    shared.touch_activity();
                    shared.notify_auto_sync(AutoSyncSignal::SyncSucceeded);
                    SyncOutcome::manual(RpcResponse::Ok {
                        message: format!(
                            "同步完成，共 {item_count} 条凭据（含 {key_count} 个 SSH 密钥）"
                        ),
                    })
                }
                SyncTriggerMode::Auto => {
                    info!(item_count, key_count, "background vault auto-sync completed");
                    SyncOutcome::AutoSuccess
                }
            }
        }
        Err(e) => record_sync_failure_if_current(e.to_string(), false),
    }
}

#[derive(Debug, Clone, Copy)]
struct SchedulerSnapshot {
    interval: Option<Duration>,
    session_id: Option<u64>,
    last_sync_elapsed: Option<Duration>,
    last_sync_at: Option<u64>,
}

impl SchedulerSnapshot {
    fn from_shared(shared: &DaemonShared, timing: &AutoSyncTiming) -> Self {
        let interval =
            timing.effective_periodic_interval(shared.config_snapshot().sync_interval.as_duration());
        let session_id = shared
            .vault
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .session_id();
        let sync_state = *shared
            .sync_status
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        Self {
            interval,
            session_id,
            last_sync_elapsed: sync_state.last_sync_instant.map(|i| i.elapsed()),
            last_sync_at: sync_state.last_sync_at,
        }
    }
}

/// Pure, clock-injected state machine for background auto-sync scheduling so every transition
/// (deduplication, unified backoff, config changes, cache clears, and 401 halt) can be verified
/// deterministically without real wall-clock sleeps.
struct AutoSyncSchedulerState {
    timing: AutoSyncTiming,
    tracked_session_id: Option<u64>,
    auth_halted_session_id: Option<u64>,
    pending_event: Option<(tokio::time::Instant, PendingEventKind)>,
    retry_attempt: usize,
    retry_not_before: Option<tokio::time::Instant>,
    last_periodic_attempt: Option<tokio::time::Instant>,
}

impl AutoSyncSchedulerState {
    fn new(timing: AutoSyncTiming) -> Self {
        Self {
            timing,
            tracked_session_id: None,
            auth_halted_session_id: None,
            pending_event: None,
            retry_attempt: 0,
            retry_not_before: None,
            last_periodic_attempt: None,
        }
    }

    fn sync_session_tracking(&mut self, current_session_id: Option<u64>) {
        if current_session_id != self.tracked_session_id {
            self.tracked_session_id = current_session_id;
            self.last_periodic_attempt = None;
            self.pending_event = None;
            self.retry_attempt = 0;
            self.retry_not_before = None;
            if current_session_id != self.auth_halted_session_id {
                self.auth_halted_session_id = None;
            }
        }
    }

    fn next_deadline(
        &mut self,
        snap: SchedulerSnapshot,
        now: tokio::time::Instant,
        wall_now_secs: u64,
    ) -> Option<tokio::time::Instant> {
        self.sync_session_tracking(snap.session_id);
        let Some(interval) = snap.interval else {
            // Cancel queued events while disabled, but preserve `retry_not_before` for the
            // active session so toggling Disabled -> Enabled cannot bypass backoff.
            self.pending_event = None;
            self.retry_attempt = 0;
            return None;
        };
        if snap.session_id.is_none() || snap.session_id == self.auth_halted_session_id {
            return None;
        }

        let attempt_elapsed = self
            .last_periodic_attempt
            .map(|inst| now.saturating_duration_since(inst));
        let elapsed = match (snap.last_sync_elapsed, attempt_elapsed) {
            (Some(a), Some(b)) => a.min(b),
            (Some(a), None) => a,
            (None, Some(b)) => b,
            (None, None) => snap
                .last_sync_at
                .map_or(Duration::ZERO, |ts| Duration::from_secs(wall_now_secs.saturating_sub(ts))),
        };
        let remaining = interval.saturating_sub(elapsed);
        let mut periodic_deadline = now + remaining;
        if let Some(not_before) = self.retry_not_before {
            periodic_deadline = periodic_deadline.max(not_before);
        }

        match self.pending_event.map(|(d, _)| d) {
            Some(ev_deadline) => Some(ev_deadline.min(periodic_deadline)),
            None => Some(periodic_deadline),
        }
    }

    fn on_signal(
        &mut self,
        sig: AutoSyncSignal,
        snap: SchedulerSnapshot,
        now: tokio::time::Instant,
    ) {
        self.sync_session_tracking(snap.session_id);
        match sig {
            AutoSyncSignal::ConfigChanged => {
                // Only clear session state when session actually changed (handled by sync_session_tracking);
                // changing sync_interval (including Disabled -> Enabled) must NOT clear
                // `last_periodic_attempt`, `retry_not_before`, or 401 halt.
                if snap.interval.is_none() {
                    self.pending_event = None;
                    self.retry_attempt = 0;
                }
            }
            AutoSyncSignal::SyncSucceeded => {
                self.auth_halted_session_id = None;
                self.pending_event = None;
                self.retry_attempt = 0;
                self.retry_not_before = None;
                self.last_periodic_attempt = None;
            }
            AutoSyncSignal::CacheOrSessionReset => {
                if snap.session_id != self.auth_halted_session_id {
                    self.auth_halted_session_id = None;
                }
                self.pending_event = None;
                self.retry_attempt = 0;
                self.retry_not_before = None;
                // Anchor next periodic check from now so clearing disk cache does not
                // immediately recreate the cache file before the next interval elapses.
                self.last_periodic_attempt = Some(now);
            }
            AutoSyncSignal::Unlocked => {
                self.auth_halted_session_id = None;
                self.retry_attempt = 0;
                self.retry_not_before = None;
                // Anchor periodic deadline from now so an expired disk cache timestamp
                // never fires a duplicate periodic sync ahead of the unlock_delay sync.
                self.last_periodic_attempt = Some(now);
                if snap.interval.is_some() {
                    let target = now + self.timing.unlock_delay;
                    self.pending_event = Some(match self.pending_event {
                        Some((existing, kind)) if existing <= target => (existing, kind),
                        _ => (target, PendingEventKind::Unlock),
                    });
                }
            }
            AutoSyncSignal::SystemResumed => {
                if snap.interval.is_some() {
                    let recently_synced = snap
                        .last_sync_elapsed
                        .is_some_and(|e| e < self.timing.event_cooldown);
                    if snap.session_id.is_some()
                        && snap.session_id != self.auth_halted_session_id
                        && !recently_synced
                    {
                        let mut target = now + self.timing.resume_delay;
                        if let Some(not_before) = self.retry_not_before {
                            target = target.max(not_before);
                        }
                        self.pending_event = Some(match self.pending_event {
                            Some((existing, kind)) if existing <= target => (existing, kind),
                            _ => (target, PendingEventKind::Resume),
                        });
                    }
                }
            }
        }
    }

    /// Evaluates a fired deadline. Returns `Some(fired_event_kind)` when a sync should execute now.
    fn on_deadline_fired(
        &mut self,
        snap: SchedulerSnapshot,
        now: tokio::time::Instant,
    ) -> Option<Option<PendingEventKind>> {
        self.sync_session_tracking(snap.session_id);
        let fired_event = self
            .pending_event
            .and_then(|(d, kind)| (d <= now).then_some(kind));
        if fired_event.is_some() {
            self.pending_event = None;
        }
        if snap.interval.is_none() {
            self.retry_attempt = 0;
            self.retry_not_before = None;
            return None;
        }
        if snap.session_id.is_none() || snap.session_id == self.auth_halted_session_id {
            self.retry_attempt = 0;
            self.retry_not_before = None;
            return None;
        }
        if fired_event == Some(PendingEventKind::Resume)
            && snap
                .last_sync_elapsed
                .is_some_and(|e| e < self.timing.event_cooldown)
        {
            return None;
        }
        if fired_event.is_none() {
            self.last_periodic_attempt = Some(now);
        }
        Some(fired_event)
    }

    fn on_sync_outcome(
        &mut self,
        fired_event: Option<PendingEventKind>,
        outcome: &SyncOutcome,
        now: tokio::time::Instant,
    ) {
        match outcome {
            SyncOutcome::AutoSuccess => {
                self.pending_event = None;
                self.retry_attempt = 0;
                self.retry_not_before = None;
                self.auth_halted_session_id = None;
                self.last_periodic_attempt = None;
            }
            SyncOutcome::AutoSkippedLocked => {
                self.pending_event = None;
                self.retry_attempt = 0;
                self.retry_not_before = None;
            }
            SyncOutcome::AutoSkippedBusy => {
                self.retry_attempt = 0;
                self.retry_not_before = None;
                if fired_event.is_none() {
                    self.last_periodic_attempt = Some(now);
                }
            }
            SyncOutcome::AutoAuthRequired { session_id } => {
                self.auth_halted_session_id = Some(*session_id);
                self.pending_event = None;
                self.retry_attempt = 0;
                self.retry_not_before = None;
            }
            SyncOutcome::AutoTransientError => {
                if fired_event.is_some() && self.retry_attempt < self.timing.retry_backoffs.len() {
                    let delay = self.timing.retry_backoffs[self.retry_attempt];
                    self.retry_attempt += 1;
                    let next_try = now + delay;
                    self.pending_event = Some((next_try, PendingEventKind::Retry));
                    self.retry_not_before = Some(next_try);
                } else {
                    // Periodic failure or exhausted short retries: enforce unified backoff floor
                    // so any queued pending event cannot fire immediately ahead of backoff.
                    self.retry_attempt = 0;
                    self.last_periodic_attempt = Some(now);
                    let cooldown_until = now + self.timing.retry_backoffs[0];
                    self.retry_not_before = Some(cooldown_until);
                    if let Some((ev_at, kind)) = self.pending_event {
                        self.pending_event = Some((ev_at.max(cooldown_until), kind));
                    }
                }
            }
            SyncOutcome::Manual(_) => {
                unreachable!("auto sync never returns SyncOutcome::Manual")
            }
        }
    }
}

async fn sleep_until_opt(deadline: Option<tokio::time::Instant>) {
    match deadline {
        Some(d) => tokio::time::sleep_until(d).await,
        None => std::future::pending::<()>().await,
    }
}

async fn run_auto_sync_scheduler(
    shared: Arc<DaemonShared>,
    mut signal_rx: mpsc::UnboundedReceiver<AutoSyncSignal>,
    timing: AutoSyncTiming,
) {
    let mut state = AutoSyncSchedulerState::new(timing);

    loop {
        let shutdown_fut = shared.shutdown.notified();
        tokio::pin!(shutdown_fut);
        if shared.shutdown_signaled.load(Ordering::SeqCst) {
            break;
        }

        let snap = SchedulerSnapshot::from_shared(&shared, &timing);
        let next_deadline =
            state.next_deadline(snap, tokio::time::Instant::now(), current_unix_secs());

        tokio::select! {
            biased;
            _ = &mut shutdown_fut => {
                break;
            }
            maybe_sig = signal_rx.recv() => {
                let Some(sig) = maybe_sig else {
                    break;
                };
                let snap = SchedulerSnapshot::from_shared(&shared, &timing);
                state.on_signal(sig, snap, tokio::time::Instant::now());
            }
            _ = sleep_until_opt(next_deadline) => {
                let now = tokio::time::Instant::now();
                let snap = SchedulerSnapshot::from_shared(&shared, &timing);
                let Some(fired_event) = state.on_deadline_fired(snap, now) else {
                    continue;
                };
                let outcome = perform_sync(&shared, SyncTriggerMode::Auto).await;
                state.on_sync_outcome(fired_event, &outcome, tokio::time::Instant::now());
            }
        }
    }
}

async fn handle_rpc_regular(shared: Arc<DaemonShared>, req: RpcRequest) -> RpcResponse {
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

            // Serialize remote vault fetch & local commit with `sync_op_lock` so a concurrent
            // delete/sync can never be overwritten by a pre-delete snapshot.
            let _sync_guard = shared.sync_op_lock.lock().await;
            if shared.lock_generation.load(Ordering::SeqCst) != gen_before {
                return RpcResponse::Error {
                    message: "登录过程中发生锁定或策略变更事件，已中止解锁并清零凭证".into(),
                };
            }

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

                let synced_at = current_unix_secs();
                let cache_json = match serialize_cached_vault(&encrypted_vault, synced_at) {
                    Ok(j) => j,
                    Err(e) => {
                        return RpcResponse::Error {
                            message: format!("序列化本地加密缓存失败: {e}"),
                        };
                    }
                };
                let prev_cache = match read_existing_file_snapshot(&shared.vault_cache_path) {
                    Ok(snap) => snap,
                    Err(e) => {
                        return RpcResponse::Error {
                            message: format!("读取现有本地加密缓存失败，已中止登录持久化: {e}"),
                        };
                    }
                };
                let prev_wrapped = match read_existing_file_snapshot(&shared.wrapped_key_path) {
                    Ok(snap) => snap,
                    Err(e) => {
                        return RpcResponse::Error {
                            message: format!("读取现有 DPAPI 封装密钥失败，已中止登录持久化: {e}"),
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
                        outcome.refresh_token.as_deref().map(String::as_str),
                        &server_url,
                        &email,
                    ) {
                        Ok(blob) => {
                            if let Err(e) = write_file_atomic(&shared.wrapped_key_path, &blob) {
                                let mut msg = format!("保存 DPAPI 封装密钥失败: {e}");
                                if let Err(rb) =
                                    rollback_file(&shared.vault_cache_path, prev_cache.as_deref())
                                {
                                    error!(%rb, "failed to roll back vault cache after DPAPI write error");
                                    msg.push_str(&format!("（回滚本地缓存失败: {rb}）"));
                                }
                                return RpcResponse::Error { message: msg };
                            }
                        }
                        Err(e) => {
                            let mut msg = format!("DPAPI 封装会话密钥失败: {e}");
                            if let Err(rb) =
                                rollback_file(&shared.vault_cache_path, prev_cache.as_deref())
                            {
                                error!(%rb, "failed to roll back vault cache after DPAPI protect error");
                                msg.push_str(&format!("（回滚本地缓存失败: {rb}）"));
                            }
                            return RpcResponse::Error { message: msg };
                        }
                    }
                }

                let mut next_cfg = cfg.clone();
                next_cfg.server_url = server_url.clone();
                next_cfg.email = email.clone();
                next_cfg.manually_locked = false;
                if let Err(e) = next_cfg.save(&shared.config_path) {
                    let mut msg = format!("保存配置文件失败: {e}");
                    if let Err(rb) =
                        rollback_file(&shared.wrapped_key_path, prev_wrapped.as_deref())
                    {
                        error!(%rb, "failed to roll back DPAPI key after config save error");
                        msg.push_str(&format!("（回滚 DPAPI 密钥失败: {rb}）"));
                    }
                    if let Err(rb) = rollback_file(&shared.vault_cache_path, prev_cache.as_deref())
                    {
                        error!(%rb, "failed to roll back vault cache after config save error");
                        msg.push_str(&format!("（回滚本地缓存失败: {rb}）"));
                    }
                    return RpcResponse::Error { message: msg };
                }
                *cfg = next_cfg;
                shared.dpapi_persist_dirty.store(false, Ordering::SeqCst);
                vault.unlock(
                    session_id,
                    server_url,
                    email,
                    outcome.user_key,
                    outcome.access_token,
                    outcome.refresh_token,
                    folders,
                    items,
                    keys,
                );
                shared
                    .sync_status
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .record_success(synced_at);
            }
            shared.touch_activity();
            shared.notify_auto_sync(AutoSyncSignal::SyncSucceeded);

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
            let bundle = match unprotect_session_bundle(&blob) {
                Ok(v) => v,
                Err(message) => return RpcResponse::Error { message },
            };

            let cache_gen_before_read = shared.cache_generation.load(Ordering::SeqCst);
            let (mut folders, mut items, mut cached_keys) =
                load_cached_vault(&shared.vault_cache_path)
                    .map(|(sync_data, _)| extract_vault_data(sync_data, &bundle.user_key))
                    .unwrap_or_default();

            let session_id = generate_session_id();
            let (item_count, key_count) = {
                let mut vault = shared.vault.lock().unwrap_or_else(|e| e.into_inner());
                let mut cur_cfg = shared.config.lock().unwrap_or_else(|e| e.into_inner());
                if shared.lock_generation.load(Ordering::SeqCst) != gen_before
                    || !cur_cfg.windows_hello_enabled
                {
                    return RpcResponse::Error {
                        message: "验证期间发生锁定或 Windows Hello 已被禁用，已中止解锁".into(),
                    };
                }
                if !dpapi_bundle_matches_account(&bundle.email, &bundle.server_url, &cur_cfg) {
                    return RpcResponse::Error {
                        message: "DPAPI 封装密钥与当前配置的账号或服务器不匹配，请使用主密码重新登录".into(),
                    };
                }
                // If cache was invalidated/rotated while we were reading it (e.g. concurrent delete
                // or ClearCache), discard the stale pre-invalidation snapshot so deleted SSH keys
                // can never be resurrected into the new session.
                if shared.cache_generation.load(Ordering::SeqCst) != cache_gen_before_read {
                    folders.clear();
                    items.clear();
                    cached_keys.clear();
                }
                cur_cfg.manually_locked = false;
                if let Err(e) = cur_cfg.save(&shared.config_path) {
                    return RpcResponse::Error {
                        message: format!("保存解锁状态失败: {e}"),
                    };
                }
                let ic = items.len();
                let kc = cached_keys.len();
                vault.unlock(
                    session_id,
                    bundle.server_url,
                    bundle.email,
                    bundle.user_key,
                    bundle.access_token,
                    bundle.refresh_token,
                    folders,
                    items,
                    cached_keys,
                );
                (ic, kc)
            };
            shared.touch_activity();
            shared.notify_auto_sync(AutoSyncSignal::Unlocked);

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

        RpcRequest::Sync => match perform_sync(&shared, SyncTriggerMode::Manual).await {
            SyncOutcome::Manual(resp) => *resp,
            _ => unreachable!("manual sync always returns SyncOutcome::Manual"),
        },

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

        RpcRequest::ListVaultForSession {
            expected_session_id,
        } => {
            let vault = shared.vault.lock().unwrap_or_else(|e| e.into_inner());
            if !vault.is_unlocked() {
                return RpcResponse::Error {
                    message: "Vault 已锁定，请先解锁".into(),
                };
            }
            if vault.session_id() != Some(expected_session_id) {
                return RpcResponse::Error {
                    message: "后台保险库会话已变更，请重新解锁".into(),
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

        RpcRequest::GetVaultItemForSession {
            id,
            expected_session_id,
            touch_activity,
        } => {
            let found = {
                let vault = shared.vault.lock().unwrap_or_else(|e| e.into_inner());
                if !vault.is_unlocked() {
                    return RpcResponse::Error {
                        message: "Vault 已锁定，请先解锁".into(),
                    };
                }
                if vault.session_id() != Some(expected_session_id) {
                    return RpcResponse::Error {
                        message: "后台保险库会话已变更，请重新解锁".into(),
                    };
                }
                vault.items().iter().find(|i| i.id == id).cloned()
            };
            match found {
                Some(item) => {
                    if touch_activity {
                        shared.touch_activity();
                    }
                    RpcResponse::VaultItem(item)
                }
                None => RpcResponse::Error {
                    message: "未找到指定的凭据条目".into(),
                },
            }
        }

        RpcRequest::UpdateVaultItem {
            expected_session_id,
            expected_revision_date,
            item,
        } => {
            if item.kind == vkey_core::VaultItemKind::SshKey {
                return RpcResponse::Error {
                    message: "暂不支持在此处编辑 SSH 密钥条目，请使用 Bitwarden 官方客户端修改"
                        .into(),
                };
            }
            if item.name.trim().is_empty() {
                return RpcResponse::Error {
                    message: "凭据名称不能为空".into(),
                };
            }
            let gen_before = shared.lock_generation.load(Ordering::SeqCst);
            let cache_gen_before = shared.cache_generation.load(Ordering::SeqCst);
            let _sync_guard = shared.sync_op_lock.lock().await;
            if shared.lock_generation.load(Ordering::SeqCst) != gen_before {
                return RpcResponse::Error {
                    message: "操作期间保险库已锁定，已取消保存".into(),
                };
            }
            let (bound_server_url, mut active_token, user_key, original_item) = {
                let vault = shared.vault.lock().unwrap_or_else(|e| e.into_inner());
                if vault.session_id() != Some(expected_session_id) {
                    return RpcResponse::Error {
                        message: "后台保险库会话已变更，请重新解锁".into(),
                    };
                }
                let Some(orig) = vault.items().iter().find(|i| i.id == item.id).cloned() else {
                    return RpcResponse::Error {
                        message: "未找到要编辑的凭据条目（可能已被删除），请重新同步".into(),
                    };
                };
                if orig.kind != item.kind {
                    return RpcResponse::Error {
                        message: "凭据类型不匹配，已拒绝保存".into(),
                    };
                }
                if orig.revision_date != expected_revision_date {
                    return RpcResponse::Error {
                        message: "凭据在编辑期间已被更新（版本冲突），请重新加载后再编辑".into(),
                    };
                }
                match (
                    vault.session_server_url(),
                    vault.access_token(),
                    vault.user_key(),
                ) {
                    (Some(srv), Some(t), Some(k)) if !t.is_empty() => (
                        srv.to_string(),
                        Zeroizing::new(t.to_string()),
                        k.clone(),
                        orig,
                    ),
                    _ => {
                        return RpcResponse::Error {
                            message: "Vault 未解锁或缺少有效会话令牌，请重新登录".into(),
                        };
                    }
                }
            };
            let client = match BitwardenClient::new(&bound_server_url) {
                Ok(c) => c,
                Err(e) => return RpcResponse::Error { message: e.to_string() },
            };
            let mut update_res = client
                .update_cipher(&active_token, &original_item, &item, &user_key)
                .await;
            if matches!(update_res, Err(BitwardenError::Server { status: 401, .. })) {
                match refresh_token_for_mutation(&shared, &client, expected_session_id).await {
                    Ok(new_tok) => {
                        active_token = new_tok;
                        update_res = client
                            .update_cipher(&active_token, &original_item, &item, &user_key)
                            .await;
                    }
                    Err(msg) => return RpcResponse::Error { message: msg },
                }
            }
            if let Err(e) = update_res {
                return RpcResponse::Error {
                    message: format!("保存凭据失败：{e}"),
                };
            }
            match commit_post_mutation_sync(
                &shared,
                &client,
                &active_token,
                &user_key,
                expected_session_id,
                gen_before,
                cache_gen_before,
                None,
            )
            .await
            {
                Ok(()) => {
                    shared.touch_activity();
                    RpcResponse::Ok {
                        message: format!("已保存「{}」的修改", item.name.trim()),
                    }
                }
                Err(sync_err) => RpcResponse::Ok {
                    message: format!(
                        "服务端已保存「{}」，但本地同步刷新失败（{sync_err}），请点击「立即同步」更新本地视图",
                        item.name.trim()
                    ),
                },
            }
        }

        RpcRequest::DeleteVaultItem {
            expected_session_id,
            id,
        } => {
            let gen_before = shared.lock_generation.load(Ordering::SeqCst);
            let cache_gen_before = shared.cache_generation.load(Ordering::SeqCst);
            let _sync_guard = shared.sync_op_lock.lock().await;
            if shared.lock_generation.load(Ordering::SeqCst) != gen_before {
                return RpcResponse::Error {
                    message: "操作期间保险库已锁定，已取消删除".into(),
                };
            }
            let (bound_server_url, bound_email, mut active_token, user_key) = {
                let vault = shared.vault.lock().unwrap_or_else(|e| e.into_inner());
                if vault.session_id() != Some(expected_session_id) {
                    return RpcResponse::Error {
                        message: "后台保险库会话已变更，请重新解锁".into(),
                    };
                }
                match (
                    vault.session_server_url(),
                    vault.session_email(),
                    vault.access_token(),
                    vault.user_key(),
                ) {
                    (Some(srv), Some(email), Some(t), Some(k)) if !t.is_empty() => (
                        srv.to_string(),
                        email.to_string(),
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
            let client = match BitwardenClient::new(&bound_server_url) {
                Ok(c) => c,
                Err(e) => return RpcResponse::Error { message: e.to_string() },
            };
            let mut del_res = client.soft_delete_cipher(&active_token, &id).await;
            if matches!(del_res, Err(BitwardenError::Server { status: 401, .. })) {
                match refresh_token_for_mutation(&shared, &client, expected_session_id).await {
                    Ok(new_tok) => {
                        active_token = new_tok;
                        del_res = client.soft_delete_cipher(&active_token, &id).await;
                    }
                    Err(msg) => return RpcResponse::Error { message: msg },
                }
            }
            if let Err(e) = del_res {
                return RpcResponse::Error {
                    message: format!("移至回收站失败：{e}"),
                };
            }
            // Immediately revoke deleted item & any matching SSH key from memory for ANY unlocked
            // session belonging to the same `(server_url, email)` account (closing lock+Hello
            // re-unlock races) AND invalidate stale disk cache if `cache_generation` + account match.
            let cache_invalidation_err: Option<String> = {
                let mut vault = shared.vault.lock().unwrap_or_else(|e| e.into_inner());
                if vault.remove_item_for_account(&bound_server_url, &bound_email, &id) {
                    shared
                        .sync_status
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .record_vault_content_updated();
                }
                let cfg_snap = shared.config.lock().unwrap_or_else(|e| e.into_inner());
                if shared.cache_generation.load(Ordering::SeqCst) == cache_gen_before
                    && dpapi_bundle_matches_account(&bound_email, &bound_server_url, &cfg_snap)
                {
                    match remove_file_if_exists(&shared.vault_cache_path) {
                        Ok(()) => {
                            // Bump cache_generation so any concurrent UnlockWithHello that read
                            // the pre-delete cache file discards its stale snapshot.
                            shared.cache_generation.fetch_add(1, Ordering::SeqCst);
                            None
                        }
                        Err(e) => {
                            shared
                                .sync_status
                                .lock()
                                .unwrap_or_else(|e| e.into_inner())
                                .record_failure();
                            Some(format!("清理旧缓存文件失败: {e}"))
                        }
                    }
                } else {
                    None
                }
            };
            if let Some(cache_err) = cache_invalidation_err {
                return RpcResponse::Error {
                    message: format!(
                        "服务端已移至回收站，但清理旧本地缓存失败（{cache_err}），请手动清理缓存并重新同步"
                    ),
                };
            }
            let post_delete_cache_gen = shared.cache_generation.load(Ordering::SeqCst);
            match commit_post_mutation_sync(
                &shared,
                &client,
                &active_token,
                &user_key,
                expected_session_id,
                gen_before,
                post_delete_cache_gen,
                Some(&id),
            )
            .await
            {
                Ok(()) => {
                    shared.touch_activity();
                    RpcResponse::Ok {
                        message: "已移至回收站".into(),
                    }
                }
                Err(sync_err) => RpcResponse::Ok {
                    message: format!(
                        "服务端已移至回收站，但本地同步刷新失败（{sync_err}），请点击「立即同步」"
                    ),
                },
            }
        }

        RpcRequest::ClearCache => {
            let _vault = shared.vault.lock().unwrap_or_else(|e| e.into_inner());
            if let Err(e) = remove_file_if_exists(&shared.vault_cache_path) {
                return RpcResponse::Error { message: e.to_string() };
            }
            shared.cache_generation.fetch_add(1, Ordering::SeqCst);
            shared
                .sync_status
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .clear();
            shared.notify_auto_sync(AutoSyncSignal::CacheOrSessionReset);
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
                shared.notify_auto_sync(AutoSyncSignal::CacheOrSessionReset);
                if shared.wrapped_key_path.exists()
                    && let Err(e) = std::fs::remove_file(&shared.wrapped_key_path)
                {
                    errors.push(format!("删除 DPAPI 密钥失败: {e}"));
                }
                if let Err(e) = remove_file_if_exists(&shared.vault_cache_path) {
                    errors.push(format!("删除本地缓存失败: {e}"));
                } else {
                    shared.cache_generation.fetch_add(1, Ordering::SeqCst);
                    shared
                        .sync_status
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .clear();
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
            // Serialize all UpdateSettings requests so two concurrent settings updates can never
            // interleave registry side effects with channel-switch checks.
            let _settings_guard = shared.settings_op_lock.lock().await;
            // Try-lock `update_op_lock` and pre-check channel switches BEFORE any external side
            // effects (such as modifying the HKCU Run registry key) so rejected requests leave
            // zero side effects.
            let _update_guard = shared.update_op_lock.try_lock().ok();
            if _update_guard.is_none()
                && shared.config_snapshot().update_channel != config.update_channel
            {
                return RpcResponse::Error {
                    message: "更新正在进行中，无法切换更新通道".into(),
                };
            }

            if let Ok(exe) = std::env::current_exe()
                && let Err(err) = set_launch_at_login(config.launch_at_login, &exe)
            {
                return RpcResponse::Error {
                    message: format!("更新开机自启注册表失败: {err}"),
                };
            }

            // Hold `(vault, config)` in the exact same lock order as `Login` and `UnlockWithHello`
            // so locking, generation invalidation, DPAPI key lifecycle, and config commit are atomic.
            {
                let mut vault = shared.vault.lock().unwrap_or_else(|e| e.into_inner());
                let mut cur_cfg = shared.config.lock().unwrap_or_else(|e| e.into_inner());

                if cur_cfg.update_channel != config.update_channel && _update_guard.is_none() {
                    return RpcResponse::Error {
                        message: "更新正在进行中，无法切换更新通道".into(),
                    };
                }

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
                    if shared.wrapped_key_path.exists()
                        && let Err(err) = std::fs::remove_file(&shared.wrapped_key_path)
                    {
                        return RpcResponse::Error {
                            message: format!("切换账号时清除旧 DPAPI 密钥失败: {err}"),
                        };
                    }
                    if let Err(err) = remove_file_if_exists(&shared.vault_cache_path) {
                        return RpcResponse::Error {
                            message: format!("切换账号时清除旧本地缓存失败: {err}"),
                        };
                    }
                    shared.cache_generation.fetch_add(1, Ordering::SeqCst);
                    shared
                        .sync_status
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .clear();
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
                let prev_wrapped = match read_existing_file_snapshot(&shared.wrapped_key_path) {
                    Ok(snap) => snap,
                    Err(err) => {
                        return RpcResponse::Error {
                            message: format!("读取现有 DPAPI 封装密钥失败: {err}"),
                        };
                    }
                };
                let mut wrapped_changed = false;
                let mut clear_dirty_on_commit = false;
                if config.windows_hello_enabled || config.dpapi_auto_recover {
                    if let (Some(uk), Some(tok), Some(srv)) = (
                        vault.user_key(),
                        vault.access_token(),
                        vault.session_server_url(),
                    ) {
                        let email = vault.session_email().unwrap_or(&config.email);
                        match protect_session_bundle(uk, tok, vault.refresh_token(), srv, email) {
                            Ok(blob) => {
                                if let Err(err) = write_file_atomic(&shared.wrapped_key_path, &blob) {
                                    return RpcResponse::Error {
                                        message: format!("保存 DPAPI 封装密钥失败: {err}"),
                                    };
                                }
                                wrapped_changed = true;
                                clear_dirty_on_commit = true;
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
                    wrapped_changed = true;
                    clear_dirty_on_commit = true;
                }

                if let Err(e) = config.save(&shared.config_path) {
                    let mut msg = format!("保存配置文件失败: {e}");
                    if wrapped_changed
                        && let Err(rb) =
                            rollback_file(&shared.wrapped_key_path, prev_wrapped.as_deref())
                    {
                        error!(%rb, "failed to roll back DPAPI key after settings config save error");
                        msg.push_str(&format!("（回滚 DPAPI 密钥失败: {rb}）"));
                    }
                    return RpcResponse::Error { message: msg };
                }
                if clear_dirty_on_commit {
                    shared.dpapi_persist_dirty.store(false, Ordering::SeqCst);
                }
                let channel_changed = cur_cfg.update_channel != config.update_channel;
                let sync_interval_changed = cur_cfg.sync_interval != config.sync_interval;
                *cur_cfg = config;
                if channel_changed {
                    shared
                        .update_state
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .clear_available(true);
                }
                if sync_interval_changed {
                    shared.notify_auto_sync(AutoSyncSignal::ConfigChanged);
                }
            }

            RpcResponse::Ok {
                message: "设置已保存".into(),
            }
        }

        RpcRequest::CheckUpdate => {
            let (channel, expected_channel_gen, check_gen) = shared.begin_update_check();
            match check_for_update(channel).await {
                Ok((info, manifest)) => {
                    if shared.commit_update_check_result(
                        channel,
                        expected_channel_gen,
                        check_gen,
                        info.clone(),
                        manifest,
                    ) {
                        RpcResponse::Update(info)
                    } else {
                        RpcResponse::Error {
                            message: "检查更新期间更新通道已变更或已被更新结果替代，请重新检查".into(),
                        }
                    }
                }
                Err(e) => RpcResponse::Error {
                    message: e.to_string(),
                },
            }
        }

        RpcRequest::ApplyUpdate | RpcRequest::Shutdown => {
            unreachable!("handled directly by handle_rpc_with_outcome")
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
                let outcome = handle_rpc_with_outcome(shared.clone(), request).await;
                let write_res = write_ipc_async(
                    &mut stream,
                    &IpcResponseEnvelope::Response {
                        response: outcome.response,
                    },
                )
                .await;
                if outcome.trigger_shutdown {
                    // Wait until the client drains the IPC reply and closes its end of the pipe
                    // (EOF) before terminating the daemon; on Windows named pipes, closing the
                    // server handle immediately after `write_all` can cause `ERROR_BROKEN_PIPE`
                    // on the client before it finishes reading `RpcResponse::Ok`.
                    if write_res.is_ok() {
                        let deadline = tokio::time::Instant::now() + Duration::from_millis(1500);
                        let mut eof_buf = [0u8; 64];
                        loop {
                            match tokio::time::timeout_at(
                                deadline,
                                tokio::io::AsyncReadExt::read(&mut stream, &mut eof_buf),
                            )
                            .await
                            {
                                Ok(Ok(0)) => {
                                    tracing::debug!("IPC client closed stream after shutdown reply");
                                    break;
                                }
                                Ok(Ok(_)) => continue,
                                Ok(Err(err)) => {
                                    warn!(%err, "IPC stream error while awaiting client EOF before shutdown");
                                    break;
                                }
                                Err(_) => {
                                    warn!("timed out waiting for IPC client EOF before daemon shutdown");
                                    break;
                                }
                            }
                        }
                    }
                    shared.request_shutdown();
                    break;
                }
                if write_res.is_err() {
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

#[cfg(test)]
mod tests {
    use super::*;

    fn test_temp_dir(tag: &str) -> PathBuf {
        let mut nonce = [0u8; 8];
        rand::rngs::OsRng.fill_bytes(&mut nonce);
        let dir = std::env::temp_dir().join(format!("vkey-daemon-test-{tag}-{}", hex::encode(nonce)));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn make_test_shared(dir: &std::path::Path) -> Arc<DaemonShared> {
        let config_path = dir.join("config.json");
        let wrapped_key_path = dir.join("wrapped.dpapi");
        let vault_cache_path = dir.join("vault.cache");
        let initial_sync_at = read_cached_sync_timestamp(&vault_cache_path);
        let config = VkeyConfig::default();
        let (auto_sync_tx, _auto_sync_rx) = mpsc::unbounded_channel();
        Arc::new(DaemonShared {
            lock_policy: Mutex::new(LockPolicy::new(config.lock_timeout, Instant::now())),
            agent_pipe_status: Mutex::new(AgentPipeStatus::Listening {
                pipe_name: r"\\.\pipe\openssh-ssh-agent".into(),
            }),
            update_state: Mutex::new(UpdateCheckState::initial()),
            staged_update: Mutex::new(None),
            config: Mutex::new(config),
            config_path,
            wrapped_key_path,
            vault_cache_path,
            ipc_token: Zeroizing::new("test-token".into()),
            vault: Arc::new(Mutex::new(VaultState::Locked)),
            lock_generation: AtomicU64::new(0),
            cache_generation: AtomicU64::new(0),
            dpapi_persist_dirty: AtomicBool::new(false),
            sync_op_lock: tokio::sync::Mutex::new(()),
            settings_op_lock: tokio::sync::Mutex::new(()),
            update_op_lock: tokio::sync::Mutex::new(()),
            update_committed: AtomicBool::new(false),
            shutdown_signaled: AtomicBool::new(false),
            sync_status: Mutex::new(SyncStatusState {
                last_sync_at: initial_sync_at,
                last_sync_instant: None,
                last_sync_failed: false,
                sync_revision: 0,
                vault_revision: 0,
            }),
            auto_sync_tx,
            shutdown: Notify::new(),
        })
    }

    #[test]
    fn cached_vault_envelope_roundtrip_legacy_fallback_and_corrupt_handling() {
        let dir = test_temp_dir("cache-meta");
        let path = dir.join("vault.cache");

        // Missing file -> None
        assert_eq!(read_cached_sync_timestamp(&path), None);

        // Corrupt JSON -> None (never trusts mtime of corrupted file)
        std::fs::write(&path, b"{not-valid-json").unwrap();
        assert_eq!(read_cached_sync_timestamp(&path), None);

        // Structurally valid JSON without vault fields or malformed envelope -> None
        for bad in [
            b"{}".as_slice(),
            br#"{"unexpected":true}"#.as_slice(),
            br#"{"synced_at":"invalid","vault":{"ciphers":[],"folders":[]}}"#.as_slice(),
            br#"{"synced_at":0,"vault":{"ciphers":[],"folders":[]}}"#.as_slice(),
            br#"{"vault":{"ciphers":[],"folders":[]}}"#.as_slice(),
            br#"{"synced_at":1750000000,"vault":{}}"#.as_slice(),
            br#"{"synced_at":1750000000,"vault":{"invalid":true}}"#.as_slice(),
            br#"{"synced_at":1750000000,"vault":{"ciphers":[]}}"#.as_slice(),
        ] {
            std::fs::write(&path, bad).unwrap();
            assert_eq!(
                read_cached_sync_timestamp(&path),
                None,
                "malformed cache must be rejected: {}",
                String::from_utf8_lossy(bad)
            );
        }

        // Envelope with persisted synced_at -> exact timestamp; synced_at == 0 rejected on write
        let empty_sync: SyncResponse = serde_json::from_str(r#"{"ciphers":[],"folders":[]}"#).unwrap();
        assert!(serialize_cached_vault(&empty_sync, 0).is_err());
        let bytes = serialize_cached_vault(&empty_sync, 1_750_000_123).unwrap();
        write_file_atomic(&path, &bytes).unwrap();
        assert_eq!(read_cached_sync_timestamp(&path), Some(1_750_000_123));

        // Legacy SyncResponse without envelope -> falls back to file mtime
        std::fs::write(&path, br#"{"ciphers":[],"folders":[]}"#).unwrap();
        assert!(read_cached_sync_timestamp(&path).is_some());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn sync_status_state_transitions_preserve_timestamp_on_failure_and_clear_on_reset() {
        let mut s = SyncStatusState::default();
        assert_eq!(s.last_sync_at, None);
        assert!(!s.last_sync_failed);
        assert_eq!(s.sync_revision, 0);

        s.record_success(1_750_000_100);
        assert_eq!(s.last_sync_at, Some(1_750_000_100));
        assert!(!s.last_sync_failed);
        assert_eq!(s.sync_revision, 1);

        // Failure marks failed and bumps revision while preserving previous last_sync_at
        s.record_failure();
        assert_eq!(s.last_sync_at, Some(1_750_000_100));
        assert!(s.last_sync_failed);
        assert_eq!(s.sync_revision, 2);

        // Subsequent success even within the same second clears failure and bumps revision
        s.record_success(1_750_000_100);
        assert_eq!(s.last_sync_at, Some(1_750_000_100));
        assert!(!s.last_sync_failed);
        assert_eq!(s.sync_revision, 3);

        s.clear();
        assert_eq!(s.last_sync_at, None);
        assert!(!s.last_sync_failed);
        assert_eq!(s.sync_revision, 4);
    }

    #[tokio::test]
    async fn clear_cache_and_logout_reset_sync_status_and_bump_cache_generation() {
        let dir = test_temp_dir("clear-logout");
        let shared = make_test_shared(&dir);
        std::fs::write(&shared.vault_cache_path, br#"{"synced_at":1750000100,"vault":{"ciphers":[],"folders":[]}}"#).unwrap();
        shared
            .sync_status
            .lock()
            .unwrap()
            .record_success(1_750_000_100);
        shared.sync_status.lock().unwrap().record_failure();

        let st_before = shared.status();
        assert_eq!(st_before.last_sync_at, Some(1_750_000_100));
        assert!(st_before.last_sync_failed);
        let cache_gen_before = shared.cache_generation.load(Ordering::SeqCst);

        let resp = handle_rpc(shared.clone(), RpcRequest::ClearCache).await;
        assert!(matches!(resp, RpcResponse::Ok { .. }));
        assert!(!shared.vault_cache_path.exists());
        assert!(shared.cache_generation.load(Ordering::SeqCst) > cache_gen_before);
        let st_after_clear = shared.status();
        assert_eq!(st_after_clear.last_sync_at, None);
        assert!(!st_after_clear.last_sync_failed);
        assert!(st_after_clear.sync_revision > st_before.sync_revision);

        // Logout also resets sync status and bumps cache_generation
        shared
            .sync_status
            .lock()
            .unwrap()
            .record_success(1_750_000_200);
        let cache_gen_before_logout = shared.cache_generation.load(Ordering::SeqCst);
        let resp = handle_rpc(shared.clone(), RpcRequest::Logout).await;
        assert!(matches!(resp, RpcResponse::Ok { .. }));
        assert!(shared.cache_generation.load(Ordering::SeqCst) > cache_gen_before_logout);
        let st_after_logout = shared.status();
        assert_eq!(st_after_logout.last_sync_at, None);
        assert!(!st_after_logout.last_sync_failed);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn queued_sync_is_cancelled_when_cache_cleared_while_waiting_for_sync_lock() {
        let dir = test_temp_dir("queued-sync-cancel");
        let shared = make_test_shared(&dir);
        let dummy_key = UserSymmetricKey::from_bytes(&[7u8; 64]).unwrap();
        {
            let mut vault = shared.vault.lock().unwrap();
            vault.unlock(
                42,
                "https://vault.bitwarden.com".into(),
                "alice@example.com".into(),
                dummy_key,
                Zeroizing::new("tok".into()),
                None,
                vec![],
                vec![],
                vec![],
            );
        }
        // Hold sync_op_lock to simulate an active sync A while sync B queues behind it.
        let active_guard = shared.sync_op_lock.lock().await;
        let mut queued_fut = Box::pin(handle_rpc(shared.clone(), RpcRequest::Sync));

        // Deterministically poll queued_fut once so it captures generations/session and parks
        // on sync_op_lock.lock().await, proving it returns Pending without any fixed sleep.
        tokio::select! {
            biased;
            res = &mut queued_fut => panic!("queued sync unexpectedly completed before lock release: {res:?}"),
            () = std::future::ready(()) => {}
        }

        // ClearCache runs while sync B is deterministically parked on sync_op_lock.
        let clear_resp = handle_rpc(shared.clone(), RpcRequest::ClearCache).await;
        assert!(matches!(clear_resp, RpcResponse::Ok { .. }));

        // Release sync A's lock -> queued sync B must see bumped cache_generation and cancel immediately.
        drop(active_guard);
        let queued_resp = tokio::time::timeout(Duration::from_secs(2), queued_fut)
            .await
            .expect("queued sync timed out after lock release");
        assert!(matches!(queued_resp, RpcResponse::Error { ref message } if message.contains("已取消")));
        assert!(!shared.vault_cache_path.exists());
        let st = shared.status();
        assert_eq!(st.last_sync_at, None);
        assert!(!st.last_sync_failed);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn snapshot_and_rollback_handle_not_found_unreadable_and_restore() {
        let dir = test_temp_dir("rollback");
        let f = dir.join("cache.json");

        // Missing file -> Ok(None)
        assert_eq!(read_existing_file_snapshot(&f).unwrap(), None);

        // Unreadable path (directory) -> Err, never silently mapped to None
        assert!(read_existing_file_snapshot(&dir).is_err());

        std::fs::write(&f, b"new-content").unwrap();
        assert_eq!(
            read_existing_file_snapshot(&f).unwrap().as_deref(),
            Some(b"new-content".as_slice())
        );
        rollback_file(&f, None).unwrap();
        assert!(!f.exists());
        // Rolling back a nonexistent file to None is idempotent
        rollback_file(&f, None).unwrap();

        std::fs::write(&f, b"new-content").unwrap();
        rollback_file(&f, Some(b"old-content")).unwrap();
        assert_eq!(std::fs::read(&f).unwrap(), b"old-content");

        let _ = std::fs::remove_dir_all(&dir);
    }

    async fn read_mock_http_request(stream: &mut tokio::net::TcpStream) -> String {
        use tokio::io::AsyncReadExt;
        tokio::time::timeout(Duration::from_secs(5), async {
            let mut buf = Vec::new();
            let mut tmp = [0u8; 4096];
            let header_end = loop {
                let n = stream.read(&mut tmp).await.unwrap();
                assert!(n > 0, "unexpected EOF reading HTTP headers");
                buf.extend_from_slice(&tmp[..n]);
                if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                    break pos + 4;
                }
            };
            let header_str = String::from_utf8_lossy(&buf[..header_end]).to_string();
            let content_len = header_str
                .lines()
                .find_map(|line| {
                    let (k, v) = line.split_once(':')?;
                    if k.eq_ignore_ascii_case("content-length") {
                        v.trim().parse::<usize>().ok()
                    } else {
                        None
                    }
                })
                .unwrap_or(0);
            while buf.len() < header_end + content_len {
                let n = stream.read(&mut tmp).await.unwrap();
                assert!(n > 0, "unexpected EOF reading HTTP body");
                buf.extend_from_slice(&tmp[..n]);
            }
            String::from_utf8_lossy(&buf).to_string()
        })
        .await
        .expect("timed out reading mock HTTP request")
    }

    async fn accept_with_timeout(
        listener: &tokio::net::TcpListener,
    ) -> tokio::net::TcpStream {
        tokio::time::timeout(Duration::from_secs(5), listener.accept())
            .await
            .expect("timed out accepting mock HTTP connection")
            .unwrap()
            .0
    }

    #[test]
    fn dpapi_session_bundle_backward_compatible_and_roundtrips_refresh_token() {
        let user_key = UserSymmetricKey::from_bytes(&[0x42u8; 64]).unwrap();

        // Legacy v0.2.0 bundle JSON without `refresh_token` field
        let legacy_json = serde_json::json!({
            "user_key_b64": B64.encode(*user_key.to_bytes()),
            "access_token": "old-at",
            "server_url": "https://vault.example.com",
            "email": "alice@example.com"
        });
        let legacy = decode_session_bundle_json(legacy_json.to_string().as_bytes()).unwrap();
        assert_eq!(legacy.access_token.as_str(), "old-at");
        assert!(legacy.refresh_token.is_none());
        assert_eq!(legacy.email, "alice@example.com");

        // New bundle with `refresh_token` round-trips cleanly
        let encoded = encode_session_bundle_json(
            &user_key,
            "at-1",
            Some("rt-1"),
            "https://vault.example.com",
            "alice@example.com",
        )
        .unwrap();
        let restored = decode_session_bundle_json(&encoded).unwrap();
        assert_eq!(restored.access_token.as_str(), "at-1");
        assert_eq!(
            restored.refresh_token.as_deref().map(String::as_str),
            Some("rt-1")
        );

        // Blank refresh_token normalizes to None
        let blank = encode_session_bundle_json(
            &user_key,
            "at-2",
            Some("   "),
            "https://vault.example.com",
            "alice@example.com",
        )
        .unwrap();
        let restored_blank = decode_session_bundle_json(&blank).unwrap();
        assert!(restored_blank.refresh_token.is_none());
    }

    #[tokio::test]
    async fn sync_auto_refreshes_on_401_and_persists_rotated_tokens() {
        use tokio::io::AsyncWriteExt;

        let dir = test_temp_dir("sync-401-refresh");
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server_url = format!("http://{addr}");

        let server = tokio::spawn(async move {
            // 1. Initial GET /api/sync with expired token -> 401
            let mut s1 = accept_with_timeout(&listener).await;
            let req1 = read_mock_http_request(&mut s1).await;
            assert!(req1.starts_with("GET /api/sync HTTP/1.1"));
            assert!(req1.to_lowercase().contains("authorization: bearer expired-tok"));
            s1.write_all(
                b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 12\r\nConnection: close\r\n\r\nUnauthorized",
            )
            .await
            .unwrap();
            let _ = s1.shutdown().await;

            // 2. POST /identity/connect/token with refresh_token -> 200 with rotated tokens
            let mut s2 = accept_with_timeout(&listener).await;
            let req2 = read_mock_http_request(&mut s2).await;
            assert!(req2.starts_with("POST /identity/connect/token HTTP/1.1"));
            assert!(req2.contains("grant_type=refresh_token"));
            assert!(req2.contains("refresh_token=rt-old"));
            let body2 = r#"{"access_token":"fresh-tok","refresh_token":"rt-rotated"}"#;
            let resp2 = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body2}",
                body2.len()
            );
            s2.write_all(resp2.as_bytes()).await.unwrap();
            let _ = s2.shutdown().await;

            // 3. Retried GET /api/sync with fresh token -> 200
            let mut s3 = accept_with_timeout(&listener).await;
            let req3 = read_mock_http_request(&mut s3).await;
            assert!(req3.starts_with("GET /api/sync HTTP/1.1"));
            assert!(req3.to_lowercase().contains("authorization: bearer fresh-tok"));
            let body3 = r#"{"folders":[],"ciphers":[]}"#;
            let resp3 = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body3}",
                body3.len()
            );
            s3.write_all(resp3.as_bytes()).await.unwrap();
            let _ = s3.shutdown().await;
        });

        let shared = make_test_shared(&dir);
        {
            let mut cfg = shared.config.lock().unwrap();
            cfg.server_url = server_url.clone();
            cfg.email = "alice@example.com".into();
            cfg.dpapi_auto_recover = true;
        }
        let dummy_key = UserSymmetricKey::from_bytes(&[7u8; 64]).unwrap();
        {
            let mut vault = shared.vault.lock().unwrap();
            vault.unlock(
                100,
                server_url,
                "alice@example.com".into(),
                dummy_key,
                Zeroizing::new("expired-tok".into()),
                Some(Zeroizing::new("rt-old".into())),
                vec![],
                vec![],
                vec![],
            );
        }

        let resp = tokio::time::timeout(
            Duration::from_secs(5),
            handle_rpc(shared.clone(), RpcRequest::Sync),
        )
        .await
        .expect("sync timed out");
        assert!(matches!(resp, RpcResponse::Ok { .. }), "expected Ok, got {resp:?}");
        tokio::time::timeout(Duration::from_secs(5), server)
            .await
            .expect("mock server timed out")
            .unwrap();

        {
            let vault = shared.vault.lock().unwrap();
            assert_eq!(vault.access_token(), Some("fresh-tok"));
            assert_eq!(vault.refresh_token(), Some("rt-rotated"));
        }

        #[cfg(windows)]
        {
            assert!(!shared.dpapi_persist_dirty.load(Ordering::SeqCst));
            let blob = std::fs::read(&shared.wrapped_key_path).unwrap();
            let persisted = unprotect_session_bundle(&blob).unwrap();
            assert_eq!(persisted.access_token.as_str(), "fresh-tok");
            assert_eq!(
                persisted.refresh_token.as_deref().map(String::as_str),
                Some("rt-rotated")
            );
        }
        #[cfg(not(windows))]
        {
            // On non-Windows DPAPI is unavailable, so dirty flag is set for retry tracking.
            assert!(shared.dpapi_persist_dirty.load(Ordering::SeqCst));
        }
        assert!(!shared.status().last_sync_failed);
        assert!(shared.status().last_sync_at.is_some());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn sync_401_without_refresh_token_or_failed_refresh_returns_actionable_error() {
        use tokio::io::AsyncWriteExt;

        let dir = test_temp_dir("sync-401-errors");
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server_url = format!("http://{addr}");

        let server = tokio::spawn(async move {
            // Case 1: GET /api/sync -> 401 (no refresh_token on client)
            let mut s1 = accept_with_timeout(&listener).await;
            let _ = read_mock_http_request(&mut s1).await;
            s1.write_all(
                b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 12\r\nConnection: close\r\n\r\nUnauthorized",
            )
            .await
            .unwrap();
            let _ = s1.shutdown().await;

            // Case 2: GET /api/sync -> 401, then POST /identity/connect/token -> 400 invalid_grant
            let mut s2 = accept_with_timeout(&listener).await;
            let _ = read_mock_http_request(&mut s2).await;
            s2.write_all(
                b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 12\r\nConnection: close\r\n\r\nUnauthorized",
            )
            .await
            .unwrap();
            let _ = s2.shutdown().await;

            let mut s3 = accept_with_timeout(&listener).await;
            let _ = read_mock_http_request(&mut s3).await;
            let body3 = r#"{"error":"invalid_grant","error_description":"invalid_grant"}"#;
            let resp3 = format!(
                "HTTP/1.1 400 Bad Request\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body3}",
                body3.len()
            );
            s3.write_all(resp3.as_bytes()).await.unwrap();
            let _ = s3.shutdown().await;

            // Case 3: GET /api/sync -> 401, then POST /identity/connect/token -> 503 transient error
            let mut s4 = accept_with_timeout(&listener).await;
            let _ = read_mock_http_request(&mut s4).await;
            s4.write_all(
                b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 12\r\nConnection: close\r\n\r\nUnauthorized",
            )
            .await
            .unwrap();
            let _ = s4.shutdown().await;

            let mut s5 = accept_with_timeout(&listener).await;
            let _ = read_mock_http_request(&mut s5).await;
            s5.write_all(
                b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 11\r\nConnection: close\r\n\r\nUnavailable",
            )
            .await
            .unwrap();
            let _ = s5.shutdown().await;

            // Case 4: GET /api/sync -> 401, refresh succeeds (omitting refresh_token), retry -> 401
            let mut s6 = accept_with_timeout(&listener).await;
            let _ = read_mock_http_request(&mut s6).await;
            s6.write_all(
                b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 12\r\nConnection: close\r\n\r\nUnauthorized",
            )
            .await
            .unwrap();
            let _ = s6.shutdown().await;

            let mut s7 = accept_with_timeout(&listener).await;
            let _ = read_mock_http_request(&mut s7).await;
            let body7 = r#"{"access_token":"still-rejected-tok"}"#;
            let resp7 = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body7}",
                body7.len()
            );
            s7.write_all(resp7.as_bytes()).await.unwrap();
            let _ = s7.shutdown().await;

            let mut s8 = accept_with_timeout(&listener).await;
            let _ = read_mock_http_request(&mut s8).await;
            s8.write_all(
                b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 12\r\nConnection: close\r\n\r\nUnauthorized",
            )
            .await
            .unwrap();
            let _ = s8.shutdown().await;
        });

        let shared = make_test_shared(&dir);
        let dummy_key = UserSymmetricKey::from_bytes(&[9u8; 64]).unwrap();

        // Case 1: missing refresh_token (upgraded from v0.2.0)
        {
            let mut vault = shared.vault.lock().unwrap();
            vault.unlock(
                200,
                server_url.clone(),
                "alice@example.com".into(),
                dummy_key.clone(),
                Zeroizing::new("expired-tok".into()),
                None,
                vec![],
                vec![],
                vec![],
            );
        }
        let resp1 = tokio::time::timeout(
            Duration::from_secs(5),
            handle_rpc(shared.clone(), RpcRequest::Sync),
        )
        .await
        .expect("case 1 sync timed out");
        assert!(
            matches!(resp1, RpcResponse::SyncError { ref message, sync_revision, relogin_required } if sync_revision > 0 && relogin_required && message.contains("缺少刷新令牌")),
            "expected missing refresh_token error, got {resp1:?}"
        );
        assert!(shared.status().last_sync_failed);

        // Case 2: refresh_token permanently rejected by server (invalid_grant)
        {
            let mut vault = shared.vault.lock().unwrap();
            vault.unlock(
                201,
                server_url.clone(),
                "alice@example.com".into(),
                dummy_key.clone(),
                Zeroizing::new("expired-tok".into()),
                Some(Zeroizing::new("rt-bad".into())),
                vec![],
                vec![],
                vec![],
            );
        }
        let resp2 = tokio::time::timeout(
            Duration::from_secs(5),
            handle_rpc(shared.clone(), RpcRequest::Sync),
        )
        .await
        .expect("case 2 sync timed out");
        assert!(
            matches!(resp2, RpcResponse::SyncError { ref message, sync_revision, relogin_required } if sync_revision > 1 && relogin_required && message.contains("刷新令牌已失效") && message.contains("invalid_grant")),
            "expected refresh rejection error, got {resp2:?}"
        );
        assert!(shared.status().last_sync_failed);

        // Case 3: transient 503 during refresh -> relogin_required == false
        {
            let mut vault = shared.vault.lock().unwrap();
            vault.unlock(
                202,
                server_url.clone(),
                "alice@example.com".into(),
                dummy_key.clone(),
                Zeroizing::new("expired-tok".into()),
                Some(Zeroizing::new("rt-keep".into())),
                vec![],
                vec![],
                vec![],
            );
        }
        let resp3 = tokio::time::timeout(
            Duration::from_secs(5),
            handle_rpc(shared.clone(), RpcRequest::Sync),
        )
        .await
        .expect("case 3 sync timed out");
        assert!(
            matches!(resp3, RpcResponse::SyncError { ref message, relogin_required, .. } if !relogin_required && message.contains("HTTP 503")),
            "expected HTTP 503 error without relogin_required, got {resp3:?}"
        );

        // Case 4: refresh omits refresh_token (preserves existing rt) and retry still returns 401
        {
            let mut vault = shared.vault.lock().unwrap();
            vault.unlock(
                203,
                server_url,
                "alice@example.com".into(),
                dummy_key,
                Zeroizing::new("expired-tok".into()),
                Some(Zeroizing::new("rt-preserved".into())),
                vec![],
                vec![],
                vec![],
            );
        }
        let resp4 = tokio::time::timeout(
            Duration::from_secs(5),
            handle_rpc(shared.clone(), RpcRequest::Sync),
        )
        .await
        .expect("case 4 sync timed out");
        assert!(
            matches!(resp4, RpcResponse::SyncError { ref message, relogin_required, .. } if relogin_required && message.contains("刷新令牌后同步仍被拒绝")),
            "expected post-refresh 401 error, got {resp4:?}"
        );
        {
            let vault = shared.vault.lock().unwrap();
            assert_eq!(vault.access_token(), Some("still-rejected-tok"));
            assert_eq!(vault.refresh_token(), Some("rt-preserved"));
        }

        tokio::time::timeout(Duration::from_secs(5), server)
            .await
            .expect("mock server timed out")
            .unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn clear_cache_during_token_refresh_preserves_rotated_token_and_aborts_cache_write() {
        use tokio::io::AsyncWriteExt;

        let dir = test_temp_dir("clear-cache-during-refresh");
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server_url = format!("http://{addr}");

        let (refresh_arrived_tx, refresh_arrived_rx) = tokio::sync::oneshot::channel::<()>();
        let (proceed_refresh_tx, proceed_refresh_rx) = tokio::sync::oneshot::channel::<()>();

        let server = tokio::spawn(async move {
            // 1. GET /api/sync -> 401
            let mut s1 = accept_with_timeout(&listener).await;
            let _ = read_mock_http_request(&mut s1).await;
            s1.write_all(
                b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 12\r\nConnection: close\r\n\r\nUnauthorized",
            )
            .await
            .unwrap();
            let _ = s1.shutdown().await;

            // 2. POST /identity/connect/token -> pause until ClearCache runs, then return RT2
            let mut s2 = accept_with_timeout(&listener).await;
            let _ = read_mock_http_request(&mut s2).await;
            let _ = refresh_arrived_tx.send(());
            let _ = tokio::time::timeout(Duration::from_secs(5), proceed_refresh_rx).await;
            let body2 = r#"{"access_token":"at-2","refresh_token":"rt-2"}"#;
            let resp2 = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body2}",
                body2.len()
            );
            s2.write_all(resp2.as_bytes()).await.unwrap();
            let _ = s2.shutdown().await;
        });

        let shared = make_test_shared(&dir);
        let dummy_key = UserSymmetricKey::from_bytes(&[5u8; 64]).unwrap();
        {
            let mut vault = shared.vault.lock().unwrap();
            vault.unlock(
                300,
                server_url,
                "alice@example.com".into(),
                dummy_key,
                Zeroizing::new("at-1".into()),
                Some(Zeroizing::new("rt-1".into())),
                vec![],
                vec![],
                vec![],
            );
        }

        let sync_task = tokio::spawn(handle_rpc(shared.clone(), RpcRequest::Sync));
        tokio::time::timeout(Duration::from_secs(5), refresh_arrived_rx)
            .await
            .expect("refresh request never arrived")
            .unwrap();

        // User clears cache while refresh is in flight
        let clear_resp = handle_rpc(shared.clone(), RpcRequest::ClearCache).await;
        assert!(matches!(clear_resp, RpcResponse::Ok { .. }));
        let _ = proceed_refresh_tx.send(());

        let sync_resp = tokio::time::timeout(Duration::from_secs(5), sync_task)
            .await
            .expect("sync task timed out")
            .unwrap();
        assert!(
            matches!(sync_resp, RpcResponse::Error { ref message } if message.contains("已保留新令牌")),
            "expected preserved-token cancel response, got {sync_resp:?}"
        );

        // Rotated token RT2 MUST be preserved in memory, and cache file must NOT be written
        {
            let vault = shared.vault.lock().unwrap();
            assert_eq!(vault.access_token(), Some("at-2"));
            assert_eq!(vault.refresh_token(), Some("rt-2"));
        }
        assert!(!shared.vault_cache_path.exists());

        tokio::time::timeout(Duration::from_secs(5), server)
            .await
            .expect("mock server timed out")
            .unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn lock_during_initial_401_prevents_orphaned_refresh_request() {
        use tokio::io::AsyncWriteExt;

        let dir = test_temp_dir("lock-before-refresh");
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server_url = format!("http://{addr}");

        let (sync_arrived_tx, sync_arrived_rx) = tokio::sync::oneshot::channel::<()>();
        let (send_401_tx, send_401_rx) = tokio::sync::oneshot::channel::<()>();

        let server = tokio::spawn(async move {
            let mut s1 = accept_with_timeout(&listener).await;
            let _ = read_mock_http_request(&mut s1).await;
            let _ = sync_arrived_tx.send(());
            let _ = tokio::time::timeout(Duration::from_secs(5), send_401_rx).await;
            s1.write_all(
                b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 12\r\nConnection: close\r\n\r\nUnauthorized",
            )
            .await
            .unwrap();
            let _ = s1.shutdown().await;

            // Verify NO refresh request arrives after lock
            assert!(
                tokio::time::timeout(Duration::from_millis(150), listener.accept())
                    .await
                    .is_err(),
                "refresh endpoint must not be called after vault was locked"
            );
        });

        let shared = make_test_shared(&dir);
        let dummy_key = UserSymmetricKey::from_bytes(&[6u8; 64]).unwrap();
        {
            let mut vault = shared.vault.lock().unwrap();
            vault.unlock(
                400,
                server_url,
                "alice@example.com".into(),
                dummy_key,
                Zeroizing::new("at-1".into()),
                Some(Zeroizing::new("rt-1".into())),
                vec![],
                vec![],
                vec![],
            );
        }

        let sync_task = tokio::spawn(handle_rpc(shared.clone(), RpcRequest::Sync));
        tokio::time::timeout(Duration::from_secs(5), sync_arrived_rx)
            .await
            .expect("sync request never arrived")
            .unwrap();

        // Lock vault while first /api/sync is in flight
        shared.lock_vault("test_lock");
        let _ = send_401_tx.send(());

        let sync_resp = tokio::time::timeout(Duration::from_secs(5), sync_task)
            .await
            .expect("sync task timed out")
            .unwrap();
        assert!(
            matches!(sync_resp, RpcResponse::Error { ref message } if message.contains("已取消刷新令牌")),
            "expected cancelled refresh response, got {sync_resp:?}"
        );

        tokio::time::timeout(Duration::from_secs(5), server)
            .await
            .expect("mock server timed out")
            .unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn update_settings_rolls_back_dpapi_file_and_dirty_flag_when_config_save_fails() {
        let dir = test_temp_dir("settings-rollback");
        let shared = make_test_shared(&dir);
        std::fs::write(&shared.wrapped_key_path, b"existing-dpapi-blob").unwrap();
        shared.dpapi_persist_dirty.store(true, Ordering::SeqCst);

        // Point config_path to an existing directory so config.save() deterministically fails.
        let bad_cfg_dir = dir.join("config-as-dir");
        std::fs::create_dir_all(&bad_cfg_dir).unwrap();
        let shared = Arc::new(DaemonShared {
            config: Mutex::new(VkeyConfig {
                server_url: "https://vault.example.com".into(),
                email: "alice@example.com".into(),
                windows_hello_enabled: true,
                dpapi_auto_recover: true,
                ..VkeyConfig::default()
            }),
            config_path: bad_cfg_dir,
            wrapped_key_path: shared.wrapped_key_path.clone(),
            vault_cache_path: shared.vault_cache_path.clone(),
            ipc_token: Zeroizing::new("test-token".into()),
            vault: shared.vault.clone(),
            lock_generation: AtomicU64::new(0),
            cache_generation: AtomicU64::new(0),
            dpapi_persist_dirty: AtomicBool::new(true),
            sync_op_lock: tokio::sync::Mutex::new(()),
            settings_op_lock: tokio::sync::Mutex::new(()),
            update_op_lock: tokio::sync::Mutex::new(()),
            update_committed: AtomicBool::new(false),
            shutdown_signaled: AtomicBool::new(false),
            sync_status: Mutex::new(SyncStatusState::default()),
            lock_policy: Mutex::new(LockPolicy::new(
                vkey_core::LockTimeout::Never,
                Instant::now(),
            )),
            agent_pipe_status: Mutex::new(AgentPipeStatus::Listening {
                pipe_name: "test".into(),
            }),
            update_state: Mutex::new(UpdateCheckState::initial()),
            staged_update: Mutex::new(None),
            auto_sync_tx: mpsc::unbounded_channel().0,
            shutdown: Notify::new(),
        });

        let mut next_cfg = shared.config_snapshot();
        next_cfg.windows_hello_enabled = false;
        next_cfg.dpapi_auto_recover = false;

        let resp = tokio::time::timeout(
            Duration::from_secs(5),
            handle_rpc(shared.clone(), RpcRequest::UpdateSettings { config: next_cfg }),
        )
        .await
        .expect("update settings timed out");
        assert!(matches!(resp, RpcResponse::Error { .. }));
        // DPAPI file must be restored and dirty flag must NOT be cleared on failed config commit.
        assert_eq!(
            std::fs::read(&shared.wrapped_key_path).unwrap(),
            b"existing-dpapi-blob"
        );
        assert!(shared.dpapi_persist_dirty.load(Ordering::SeqCst));

        // Disabling recovery via helper clears dirty flag when recovery is disabled.
        let mut disabled_cfg = shared.config_snapshot();
        disabled_cfg.windows_hello_enabled = false;
        disabled_cfg.dpapi_auto_recover = false;
        let vault = shared.vault.lock().unwrap();
        assert!(shared.try_persist_session_bundle_locked(&vault, &disabled_cfg));
        assert!(!shared.dpapi_persist_dirty.load(Ordering::SeqCst));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn apply_update_rejects_concurrent_and_committed_requests() {
        let dir = test_temp_dir("apply-update-lock");
        let shared = make_test_shared(&dir);

        // Hold update_op_lock to simulate an in-flight ApplyUpdate.
        let guard = shared.update_op_lock.lock().await;
        let resp = handle_rpc(shared.clone(), RpcRequest::ApplyUpdate).await;
        assert!(matches!(
            resp,
            RpcResponse::Error { ref message } if message.contains("更新正在进行中")
        ));
        drop(guard);

        // Once committed, subsequent ApplyUpdate requests are rejected cleanly.
        shared.update_committed.store(true, Ordering::SeqCst);
        let resp2 = handle_rpc(shared.clone(), RpcRequest::ApplyUpdate).await;
        assert!(matches!(
            resp2,
            RpcResponse::Error { ref message } if message.contains("更新已完成替换")
        ));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn switching_update_channel_clears_pending_manifest_and_blocks_races() {
        let dir = test_temp_dir("channel-switch");
        let shared = make_test_shared(&dir);

        let (initial_channel, initial_gen, check_gen_1) = shared.begin_update_check();
        let (_, _, check_gen_2) = shared.begin_update_check();
        let alt_channel = match initial_channel {
            UpdateChannel::Stable => UpdateChannel::Snapshot,
            UpdateChannel::Snapshot => UpdateChannel::Stable,
        };

        let sample_info = UpdateInfo {
            current_version: CURRENT_VERSION.to_string(),
            current_channel: current_build_channel(),
            checked_channel: Some(initial_channel),
            available_version: Some("0.4.0".into()),
            available_channel: Some(initial_channel),
            release_notes: Some("Stable notes".into()),
            ready_to_apply: true,
        };
        let newer_info = UpdateInfo {
            available_version: Some("0.5.0".into()),
            ..sample_info.clone()
        };
        let mut sample_targets = std::collections::HashMap::new();
        sample_targets.insert(
            TARGET_KEY_WIN_X64.to_string(),
            crate::updater::ManifestTarget {
                url: "https://example.com/vkey-0.4.0.tar.zst".into(),
                size: 1024,
                sha256: "a".repeat(64),
                signature: "sig-a".into(),
            },
        );
        let sample_manifest = Schema1Manifest {
            schema: 1,
            app: "vkey".into(),
            artifact: "vkey".into(),
            channel: initial_channel.as_str().into(),
            sequence: 100,
            version: "0.4.0".into(),
            notes: Some("Stable notes".into()),
            targets: sample_targets,
        };
        // Out-of-order check completions: check 2 commits first, then older check 1 is rejected!
        assert!(shared.commit_update_check_result(
            initial_channel,
            initial_gen,
            check_gen_2,
            newer_info,
            Some(sample_manifest.clone()),
        ));
        assert!(!shared.commit_update_check_result(
            initial_channel,
            initial_gen,
            check_gen_1,
            sample_info.clone(),
            Some(sample_manifest.clone()),
        ));
        assert_eq!(
            shared
                .update_state
                .lock()
                .unwrap()
                .info
                .available_version
                .as_deref(),
            Some("0.5.0")
        );

        // 1. While ApplyUpdate holds update_op_lock, switching update_channel is rejected before side effects!
        let update_guard = shared.update_op_lock.lock().await;
        let mut blocked_cfg = shared.config_snapshot();
        blocked_cfg.update_channel = alt_channel;
        blocked_cfg.launch_at_login = !blocked_cfg.launch_at_login;
        let blocked_resp = handle_rpc(
            shared.clone(),
            RpcRequest::UpdateSettings {
                config: blocked_cfg,
            },
        )
        .await;
        assert!(matches!(
            blocked_resp,
            RpcResponse::Error { ref message } if message.contains("无法切换更新通道")
        ));
        assert_eq!(shared.config_snapshot().update_channel, initial_channel);
        drop(update_guard);

        // 2. Switching channel after lock release succeeds, bumps generation, and clears pending state.
        let mut next_cfg = shared.config_snapshot();
        next_cfg.update_channel = alt_channel;
        let resp = handle_rpc(
            shared.clone(),
            RpcRequest::UpdateSettings { config: next_cfg },
        )
        .await;
        assert!(matches!(resp, RpcResponse::Ok { .. }));
        assert_eq!(shared.config_snapshot().update_channel, alt_channel);
        {
            let st = shared.update_state.lock().unwrap();
            assert!(st.pending_manifest.is_none());
            assert_eq!(st.info.checked_channel, None);
            assert_eq!(st.info.available_version, None);
            assert_eq!(st.info.available_channel, None);
            assert_eq!(st.info.release_notes, None);
            assert!(!st.info.ready_to_apply);
            assert_ne!(st.channel_generation, initial_gen);
        }

        // 3. Stale check result from old generation/channel is atomically rejected and never overwrites.
        let (_, _, newer_check_gen) = shared.begin_update_check();
        assert!(!shared.commit_update_check_result(
            initial_channel,
            initial_gen,
            newer_check_gen,
            sample_info.clone(),
            Some(sample_manifest.clone()),
        ));
        assert!(shared.update_state.lock().unwrap().pending_manifest.is_none());

        // 4. SnapshotSuperseded cleanup must NOT clear a newer check result, missing target, or
        //    mismatched target signature/size/sha256!
        let (cur_ch, cur_ch_gen, cg_old) = shared.begin_update_check();
        let (_, _, cg_new) = shared.begin_update_check();
        assert!(shared.commit_update_check_result(
            cur_ch,
            cur_ch_gen,
            cg_new,
            sample_info,
            Some(sample_manifest.clone()),
        ));
        assert!(!shared.clear_superseded_pending_manifest(cur_ch_gen, cg_old, &sample_manifest));
        assert!(shared.update_state.lock().unwrap().pending_manifest.is_some());

        let mut diff_sig = sample_manifest.clone();
        diff_sig
            .targets
            .get_mut(TARGET_KEY_WIN_X64)
            .unwrap()
            .signature = "sig-other".into();
        assert!(!shared.clear_superseded_pending_manifest(cur_ch_gen, cg_new, &diff_sig));
        assert!(shared.update_state.lock().unwrap().pending_manifest.is_some());

        let mut missing_target = sample_manifest.clone();
        missing_target.targets.clear();
        assert!(!shared.clear_superseded_pending_manifest(cur_ch_gen, cg_new, &missing_target));
        assert!(shared.update_state.lock().unwrap().pending_manifest.is_some());

        assert!(shared.clear_superseded_pending_manifest(cur_ch_gen, cg_new, &sample_manifest));
        assert!(shared.update_state.lock().unwrap().pending_manifest.is_none());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn shutdown_rpc_returns_request_local_shutdown_disposition() {
        let dir = test_temp_dir("shutdown-flag");
        let shared = make_test_shared(&dir);

        let status_outcome = handle_rpc_with_outcome(shared.clone(), RpcRequest::Status).await;
        assert!(!status_outcome.trigger_shutdown);

        let outcome = handle_rpc_with_outcome(shared.clone(), RpcRequest::Shutdown).await;
        assert!(matches!(outcome.response, RpcResponse::Ok { .. }));
        assert!(outcome.trigger_shutdown);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn shutdown_stream_waits_for_client_eof_before_signaling_shutdown() {
        let dir = test_temp_dir("shutdown-eof");
        let shared = make_test_shared(&dir);
        let token = shared.ipc_token.clone();

        let (mut client, server) = tokio::io::duplex(4096);
        let server_task = tokio::spawn(handle_authenticated_stream(server, shared.clone()));

        let client_nonce = "client-nonce-eof-test";
        write_ipc_async(
            &mut client,
            &IpcRequestEnvelope::Challenge {
                client_nonce: client_nonce.into(),
            },
        )
        .await
        .unwrap();
        let Some(IpcResponseEnvelope::ChallengeResponse { server_nonce, .. }) =
            read_ipc_async::<_, IpcResponseEnvelope>(&mut client)
                .await
                .unwrap()
        else {
            panic!("expected challenge response");
        };
        let req_json = serde_json::to_string(&RpcRequest::Shutdown).unwrap();
        let proof = vkey_ipc::compute_client_proof(&token, client_nonce, &server_nonce, &req_json);
        write_ipc_async(
            &mut client,
            &IpcRequestEnvelope::Call {
                client_proof: proof,
                request_json: vkey_ipc::SecretString(req_json),
            },
        )
        .await
        .unwrap();

        let Some(IpcResponseEnvelope::Response {
            response: RpcResponse::Ok { .. },
        }) = read_ipc_async::<_, IpcResponseEnvelope>(&mut client)
            .await
            .unwrap()
        else {
            panic!("expected Ok response");
        };

        // While client keeps the stream open, daemon must hold off signaling shutdown briefly.
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(!shared.shutdown_signaled.load(Ordering::SeqCst));

        // Dropping client sends EOF; server immediately finishes and signals shutdown.
        drop(client);
        tokio::time::timeout(Duration::from_secs(1), server_task)
            .await
            .expect("server task should exit promptly after client EOF")
            .unwrap();
        assert!(shared.shutdown_signaled.load(Ordering::SeqCst));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn shutdown_stream_times_out_if_client_never_closes() {
        let dir = test_temp_dir("shutdown-eof-timeout");
        let shared = make_test_shared(&dir);
        let token = shared.ipc_token.clone();

        let (mut client, server) = tokio::io::duplex(4096);
        let server_task = tokio::spawn(handle_authenticated_stream(server, shared.clone()));

        let client_nonce = "client-nonce-timeout-test";
        write_ipc_async(
            &mut client,
            &IpcRequestEnvelope::Challenge {
                client_nonce: client_nonce.into(),
            },
        )
        .await
        .unwrap();
        let Some(IpcResponseEnvelope::ChallengeResponse { server_nonce, .. }) =
            read_ipc_async::<_, IpcResponseEnvelope>(&mut client)
                .await
                .unwrap()
        else {
            panic!("expected challenge response");
        };
        let req_json = serde_json::to_string(&RpcRequest::Shutdown).unwrap();
        let proof = vkey_ipc::compute_client_proof(&token, client_nonce, &server_nonce, &req_json);
        write_ipc_async(
            &mut client,
            &IpcRequestEnvelope::Call {
                client_proof: proof,
                request_json: vkey_ipc::SecretString(req_json),
            },
        )
        .await
        .unwrap();

        let Some(IpcResponseEnvelope::Response {
            response: RpcResponse::Ok { .. },
        }) = read_ipc_async::<_, IpcResponseEnvelope>(&mut client)
            .await
            .unwrap()
        else {
            panic!("expected Ok response");
        };

        // Keep `client` alive past the 1500ms drain timeout; server must still signal shutdown.
        tokio::time::timeout(Duration::from_secs(3), server_task)
            .await
            .expect("server task should not hang when client never closes")
            .unwrap();
        assert!(shared.shutdown_signaled.load(Ordering::SeqCst));
        drop(client);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn list_vault_and_get_vault_item_enforce_expected_session_id() {
        let dir = test_temp_dir("session-id-enforcement");
        let shared = make_test_shared(&dir);
        let item = VaultItem {
            id: "item-1".into(),
            kind: vkey_core::VaultItemKind::Login,
            name: "Example".into(),
            folder_id: None,
            favorite: false,
            revision_date: None,
            notes: None,
            username: Some("alice".into()),
            password: Some("secret".into()),
            totp_secret: None,
            uris: vec![],
            password_history: vec![],
            cardholder_name: None,
            card_brand: None,
            card_number: None,
            card_exp_month: None,
            card_exp_year: None,
            card_code: None,
            identity_full_name: None,
            identity_email: None,
            identity_phone: None,
            identity_company: None,
            ssh_algorithm: None,
            ssh_fingerprint: None,
            ssh_public_key: None,
        };
        {
            let mut vault = shared.vault.lock().unwrap();
            vault.unlock(
                99,
                "https://vault.bitwarden.com".into(),
                "alice@studio.dev".into(),
                UserSymmetricKey::from_bytes(&[1u8; 64]).unwrap(),
                Zeroizing::new("access".into()),
                None,
                vec![],
                vec![item],
                vec![],
            );
        }

        // Mismatched expected_session_id (42 != 99) must be rejected atomically inside the vault lock.
        let list_err = handle_rpc(
            shared.clone(),
            RpcRequest::ListVaultForSession {
                expected_session_id: 42,
            },
        )
        .await;
        assert!(matches!(
            list_err,
            RpcResponse::Error { ref message } if message.contains("会话已变更")
        ));

        let item_err = handle_rpc(
            shared.clone(),
            RpcRequest::GetVaultItemForSession {
                id: "item-1".into(),
                expected_session_id: 42,
                touch_activity: true,
            },
        )
        .await;
        assert!(matches!(
            item_err,
            RpcResponse::Error { ref message } if message.contains("会话已变更")
        ));

        // Matching expected_session_id (99 == 99) succeeds.
        let list_ok = handle_rpc(
            shared.clone(),
            RpcRequest::ListVaultForSession {
                expected_session_id: 99,
            },
        )
        .await;
        assert!(matches!(list_ok, RpcResponse::Vault { ref items, .. } if items.len() == 1));

        let item_ok = handle_rpc(
            shared.clone(),
            RpcRequest::GetVaultItemForSession {
                id: "item-1".into(),
                expected_session_id: 99,
                touch_activity: true,
            },
        )
        .await;
        assert!(matches!(item_ok, RpcResponse::VaultItem(ref it) if it.id == "item-1"));

        // Legacy ListVault / GetVaultItem remain backward compatible.
        let legacy_list = handle_rpc(shared.clone(), RpcRequest::ListVault).await;
        assert!(matches!(legacy_list, RpcResponse::Vault { ref items, .. } if items.len() == 1));
        let legacy_item = handle_rpc(
            shared.clone(),
            RpcRequest::GetVaultItem {
                id: "item-1".into(),
            },
        )
        .await;
        assert!(matches!(legacy_item, RpcResponse::VaultItem(ref it) if it.id == "item-1"));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn update_and_delete_vault_item_enforce_session_revision_and_ssh_guard() {
        let dir = test_temp_dir("update-delete-guards");
        let shared = make_test_shared(&dir);
        let item = VaultItem {
            id: "item-1".into(),
            kind: vkey_core::VaultItemKind::Login,
            name: "Example".into(),
            folder_id: None,
            favorite: false,
            revision_date: Some("2026-12-18T14:32:00Z".into()),
            notes: None,
            username: Some("alice".into()),
            password: Some("secret".into()),
            totp_secret: None,
            uris: vec![],
            password_history: vec![],
            cardholder_name: None,
            card_brand: None,
            card_number: None,
            card_exp_month: None,
            card_exp_year: None,
            card_code: None,
            identity_full_name: None,
            identity_email: None,
            identity_phone: None,
            identity_company: None,
            ssh_algorithm: None,
            ssh_fingerprint: None,
            ssh_public_key: None,
        };
        {
            let mut vault = shared.vault.lock().unwrap();
            vault.unlock(
                42,
                "https://vault.bitwarden.com".into(),
                "alice@studio.dev".into(),
                UserSymmetricKey::from_bytes(&[1u8; 64]).unwrap(),
                Zeroizing::new("access".into()),
                None,
                vec![],
                vec![item.clone()],
                vec![],
            );
        }

        // Wrong session rejected
        let wrong_sess = handle_rpc(
            shared.clone(),
            RpcRequest::UpdateVaultItem {
                expected_session_id: 999,
                expected_revision_date: item.revision_date.clone(),
                item: Box::new(item.clone()),
            },
        )
        .await;
        assert!(matches!(wrong_sess, RpcResponse::Error { ref message } if message.contains("会话")));

        // Stale revision rejected before any network call
        let stale_rev = handle_rpc(
            shared.clone(),
            RpcRequest::UpdateVaultItem {
                expected_session_id: 42,
                expected_revision_date: Some("2026-01-01T00:00:00Z".into()),
                item: Box::new(item.clone()),
            },
        )
        .await;
        assert!(matches!(stale_rev, RpcResponse::Error { ref message } if message.contains("版本冲突")));

        // SSH key editing rejected
        let mut ssh_item = item.clone();
        ssh_item.kind = vkey_core::VaultItemKind::SshKey;
        let ssh_err = handle_rpc(
            shared.clone(),
            RpcRequest::UpdateVaultItem {
                expected_session_id: 42,
                expected_revision_date: ssh_item.revision_date.clone(),
                item: Box::new(ssh_item),
            },
        )
        .await;
        assert!(matches!(ssh_err, RpcResponse::Error { ref message } if message.contains("SSH")));

        // Wrong session delete rejected
        let wrong_del = handle_rpc(
            shared.clone(),
            RpcRequest::DeleteVaultItem {
                expected_session_id: 999,
                id: "item-1".into(),
            },
        )
        .await;
        assert!(matches!(wrong_del, RpcResponse::Error { ref message } if message.contains("会话")));

        // remove_item_for_session immediately revokes item
        {
            let mut vault = shared.vault.lock().unwrap();
            assert!(vault.remove_item_for_session(42, "item-1"));
            assert!(vault.items().is_empty());
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    async fn spawn_mock_sync_server(
        status_code: Arc<std::sync::atomic::AtomicU16>,
        hits: Arc<std::sync::atomic::AtomicUsize>,
        hit_notify: Arc<Notify>,
    ) -> (String, tokio::task::JoinHandle<()>) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let url = format!("http://{addr}");
        let handle = tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                let st = status_code.clone();
                let h = hits.clone();
                let notify = hit_notify.clone();
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    let _ = sock.read(&mut buf).await;
                    let code = st.load(Ordering::SeqCst);
                    let (status_line, body) = match code {
                        200 => ("200 OK", r#"{"folders":[],"ciphers":[]}"#),
                        401 => ("401 Unauthorized", r#"{"message":"token expired"}"#),
                        _ => ("500 Internal Server Error", r#"{"message":"temporary failure"}"#),
                    };
                    let resp = format!(
                        "HTTP/1.1 {status_line}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                    let _ = sock.shutdown().await;
                    h.fetch_add(1, Ordering::SeqCst);
                    notify.notify_waiters();
                });
            }
        });
        (url, handle)
    }

    async fn wait_for_sync_revision(shared: &DaemonShared, min_rev: u64, timeout: Duration) {
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            if shared.status().sync_revision >= min_rev {
                return;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "timed out waiting for sync_revision >= {min_rev} (current={})",
                shared.status().sync_revision
            );
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }

    async fn wait_for_hits(
        hits: &Arc<std::sync::atomic::AtomicUsize>,
        hit_notify: &Arc<Notify>,
        expected: usize,
        timeout: Duration,
    ) {
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            if hits.load(Ordering::SeqCst) >= expected {
                return;
            }
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            assert!(
                !remaining.is_zero(),
                "timed out waiting for hits >= {expected} (current={})",
                hits.load(Ordering::SeqCst)
            );
            let _ = tokio::time::timeout(remaining.min(Duration::from_millis(20)), hit_notify.notified()).await;
        }
    }

    #[tokio::test]
    async fn auto_sync_skips_when_locked_or_busy_and_does_not_touch_activity() {
        let dir = test_temp_dir("auto-sync-core");
        let shared = make_test_shared(&dir);
        let status_code = Arc::new(std::sync::atomic::AtomicU16::new(200));
        let hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let hit_notify = Arc::new(Notify::new());
        let (server_url, srv_handle) =
            spawn_mock_sync_server(status_code.clone(), hits.clone(), hit_notify.clone()).await;

        // 1. Locked vault -> AutoSkippedLocked, does not mark failure or hit network.
        assert!(matches!(
            perform_sync(&shared, SyncTriggerMode::Auto).await,
            SyncOutcome::AutoSkippedLocked
        ));
        assert_eq!(hits.load(Ordering::SeqCst), 0);
        assert!(!shared.status().last_sync_failed);

        // Unlock vault with an item and configure an already-expired lock policy.
        let sample_item = VaultItem {
            id: "item-1".into(),
            kind: vkey_core::VaultItemKind::Login,
            name: "Example".into(),
            folder_id: None,
            favorite: false,
            revision_date: None,
            notes: None,
            username: Some("alice".into()),
            password: Some("secret".into()),
            totp_secret: None,
            uris: vec![],
            password_history: vec![],
            cardholder_name: None,
            card_brand: None,
            card_number: None,
            card_exp_month: None,
            card_exp_year: None,
            card_code: None,
            identity_full_name: None,
            identity_email: None,
            identity_phone: None,
            identity_company: None,
            ssh_algorithm: None,
            ssh_fingerprint: None,
            ssh_public_key: None,
        };
        {
            let mut vault = shared.vault.lock().unwrap();
            vault.unlock(
                101,
                server_url.clone(),
                "alice@example.com".into(),
                UserSymmetricKey::from_bytes(&[7u8; 64]).unwrap(),
                Zeroizing::new("tok-1".into()),
                None,
                vec![],
                vec![sample_item.clone()],
                vec![],
            );
            let mut policy = shared.lock_policy.lock().unwrap();
            *policy = LockPolicy::new(
                vkey_core::LockTimeout::Minutes(5),
                Instant::now() - Duration::from_secs(600),
            );
        }

        // 2. Passive GetVaultItemForSession (touch_activity = false) MUST NOT reset lock_policy.
        let passive_resp = handle_rpc(
            shared.clone(),
            RpcRequest::GetVaultItemForSession {
                id: "item-1".into(),
                expected_session_id: 101,
                touch_activity: false,
            },
        )
        .await;
        assert!(matches!(passive_resp, RpcResponse::VaultItem(ref it) if it.id == "item-1"));
        assert!(
            shared.lock_policy.lock().unwrap().should_lock(Instant::now()),
            "passive UI detail refresh must not reset inactivity auto-lock timer"
        );

        // 3. Busy sync_op_lock -> AutoSkippedBusy without queuing or network call.
        {
            let _guard = shared.sync_op_lock.lock().await;
            assert!(matches!(
                perform_sync(&shared, SyncTriggerMode::Auto).await,
                SyncOutcome::AutoSkippedBusy
            ));
            assert_eq!(hits.load(Ordering::SeqCst), 0);
        }

        // 4. Auto sync succeeds, updates cache & sync_revision, and MUST NOT reset lock_policy.
        let rev_before = shared.status().sync_revision;
        assert!(matches!(
            perform_sync(&shared, SyncTriggerMode::Auto).await,
            SyncOutcome::AutoSuccess
        ));
        assert_eq!(hits.load(Ordering::SeqCst), 1);
        assert_eq!(shared.status().sync_revision, rev_before + 1);
        assert!(shared.vault_cache_path.exists());
        assert!(
            shared.lock_policy.lock().unwrap().should_lock(Instant::now()),
            "background auto-sync must not reset inactivity auto-lock timer"
        );

        // 5. Manual sync DOES touch activity and resets inactivity timer.
        assert!(matches!(
            perform_sync(&shared, SyncTriggerMode::Manual).await,
            SyncOutcome::Manual(ref resp) if matches!(resp.as_ref(), RpcResponse::Ok { .. })
        ));
        assert_eq!(hits.load(Ordering::SeqCst), 2);
        assert!(!shared.lock_policy.lock().unwrap().should_lock(Instant::now()));

        srv_handle.abort();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn auto_sync_scheduler_state_machine_is_deterministic_across_all_transitions() {
        let timing = AutoSyncTiming {
            unlock_delay: Duration::from_secs(2),
            resume_delay: Duration::from_secs(3),
            event_cooldown: Duration::from_secs(60),
            retry_backoffs: [Duration::from_secs(30), Duration::from_secs(120)],
            periodic_interval_override: None,
        };
        let mut st = AutoSyncSchedulerState::new(timing);
        let t0 = tokio::time::Instant::now();
        let interval = Some(Duration::from_secs(900));

        // 1. M1a: Expired persisted cache timestamp + Unlocked schedules ONLY the 2s unlock sync.
        let snap_expired = SchedulerSnapshot {
            interval,
            session_id: Some(10),
            last_sync_elapsed: None,
            last_sync_at: Some(1_000_000),
        };
        st.on_signal(AutoSyncSignal::Unlocked, snap_expired, t0);
        assert_eq!(st.next_deadline(snap_expired, t0, 2_000_000), Some(t0 + Duration::from_secs(2)));

        // Firing unlock sync succeeds -> next deadline is full 900s interval (no duplicate sync).
        let t1 = t0 + Duration::from_secs(2);
        let fired = st.on_deadline_fired(snap_expired, t1).unwrap();
        assert_eq!(fired, Some(PendingEventKind::Unlock));
        st.on_sync_outcome(fired, &SyncOutcome::AutoSuccess, t1);
        let snap_fresh = SchedulerSnapshot {
            interval,
            session_id: Some(10),
            last_sync_elapsed: Some(Duration::ZERO),
            last_sync_at: Some(2_000_002),
        };
        assert_eq!(
            st.next_deadline(snap_fresh, t1, 2_000_002),
            Some(t1 + Duration::from_secs(900))
        );

        // 2. M2a + M2b: Event failure establishes 30s backoff, clamping an almost-due periodic
        //    deadline (1s remaining), then 120s second backoff, then exhausts back to periodic.
        let t2 = t1 + Duration::from_secs(899);
        let snap_almost_due = SchedulerSnapshot {
            interval,
            session_id: Some(10),
            last_sync_elapsed: Some(Duration::from_secs(899)),
            last_sync_at: Some(2_000_002),
        };
        st.on_signal(AutoSyncSignal::SystemResumed, snap_almost_due, t2);
        // Periodic (t2 + 1s) fires before Resume (t2 + 3s) -> simulate periodic transient error (M1b).
        let t3 = t2 + Duration::from_secs(1);
        let snap_due = SchedulerSnapshot {
            interval,
            session_id: Some(10),
            last_sync_elapsed: Some(Duration::from_secs(900)),
            last_sync_at: Some(2_000_002),
        };
        let fired_periodic = st.on_deadline_fired(snap_due, t3).unwrap();
        assert_eq!(fired_periodic, None);
        st.on_sync_outcome(fired_periodic, &SyncOutcome::AutoTransientError, t3);
        // Pending Resume event MUST be deferred to at least t3 + 30s (cannot fire 2s later!).
        assert_eq!(
            st.next_deadline(snap_due, t3, 2_000_902),
            Some(t3 + Duration::from_secs(30))
        );

        // M2c: ConfigChanged (e.g. switching to 5m interval) MUST NOT clear backoff or attempt anchor.
        let snap_5m = SchedulerSnapshot {
            interval: Some(Duration::from_secs(300)),
            session_id: Some(10),
            last_sync_elapsed: Some(Duration::from_secs(900)),
            last_sync_at: Some(2_000_002),
        };
        st.on_signal(AutoSyncSignal::ConfigChanged, snap_5m, t3 + Duration::from_secs(5));
        assert_eq!(
            st.next_deadline(snap_5m, t3 + Duration::from_secs(5), 2_000_907),
            Some(t3 + Duration::from_secs(30))
        );

        // Advance to t4 = t3 + 30s: deferred Resume event fires and fails -> 1st retry at +30s.
        let t4 = t3 + Duration::from_secs(30);
        let fired_ev1 = st.on_deadline_fired(snap_5m, t4).unwrap();
        assert_eq!(fired_ev1, Some(PendingEventKind::Resume));
        st.on_sync_outcome(fired_ev1, &SyncOutcome::AutoTransientError, t4);
        assert_eq!(st.next_deadline(snap_5m, t4, 2_000_932), Some(t4 + Duration::from_secs(30)));

        // Advance to t5 = t4 + 30s: 1st retry fails -> 2nd retry at +120s.
        let t5 = t4 + Duration::from_secs(30);
        let fired_r1 = st.on_deadline_fired(snap_5m, t5).unwrap();
        assert_eq!(fired_r1, Some(PendingEventKind::Retry));
        st.on_sync_outcome(fired_r1, &SyncOutcome::AutoTransientError, t5);
        assert_eq!(st.next_deadline(snap_5m, t5, 2_000_962), Some(t5 + Duration::from_secs(120)));

        // Advance to t6 = t5 + 120s: 2nd retry fails (exhausted) -> returns to full 300s period
        // with a 30s unified backoff floor.
        let t6 = t5 + Duration::from_secs(120);
        let fired_r2 = st.on_deadline_fired(snap_5m, t6).unwrap();
        assert_eq!(fired_r2, Some(PendingEventKind::Retry));
        st.on_sync_outcome(fired_r2, &SyncOutcome::AutoTransientError, t6);
        assert_eq!(st.next_deadline(snap_5m, t6, 2_001_082), Some(t6 + Duration::from_secs(300)));

        // M2 (round 3): Toggling Disabled -> Enabled during active backoff MUST preserve
        // retry_not_before so SystemResumed cannot bypass the remaining 30s backoff floor.
        let snap_disabled_s10 = SchedulerSnapshot {
            interval: None,
            ..snap_5m
        };
        st.on_signal(AutoSyncSignal::ConfigChanged, snap_disabled_s10, t6 + Duration::from_secs(5));
        assert_eq!(st.next_deadline(snap_disabled_s10, t6 + Duration::from_secs(5), 2_001_087), None);
        st.on_signal(AutoSyncSignal::ConfigChanged, snap_5m, t6 + Duration::from_secs(6));
        st.on_signal(AutoSyncSignal::SystemResumed, snap_5m, t6 + Duration::from_secs(6));
        assert_eq!(
            st.next_deadline(snap_5m, t6 + Duration::from_secs(6), 2_001_088),
            Some(t6 + Duration::from_secs(30))
        );

        // 3. M3: SyncSucceeded cancels any pending retry immediately.
        st.on_signal(AutoSyncSignal::SystemResumed, snap_5m, t6 + Duration::from_secs(40));
        assert!(st.pending_event.is_some());
        st.on_signal(AutoSyncSignal::SyncSucceeded, snap_5m, t6 + Duration::from_secs(41));
        assert!(st.pending_event.is_none());
        assert_eq!(st.retry_attempt, 0);
        assert!(st.retry_not_before.is_none());

        // 4. M4: 401 halt persists across CacheOrSessionReset & ConfigChanged on the same session,
        //    and clears on a new session Unlocked.
        st.on_sync_outcome(None, &SyncOutcome::AutoAuthRequired { session_id: 10 }, t6 + Duration::from_secs(50));
        assert_eq!(st.next_deadline(snap_5m, t6 + Duration::from_secs(50), 2_001_132), None);
        st.on_signal(AutoSyncSignal::CacheOrSessionReset, snap_5m, t6 + Duration::from_secs(51));
        st.on_signal(AutoSyncSignal::ConfigChanged, snap_5m, t6 + Duration::from_secs(52));
        assert_eq!(st.next_deadline(snap_5m, t6 + Duration::from_secs(52), 2_001_134), None);

        let snap_new_session = SchedulerSnapshot {
            interval: Some(Duration::from_secs(300)),
            session_id: Some(11),
            last_sync_elapsed: None,
            last_sync_at: None,
        };
        let t7 = t6 + Duration::from_secs(60);
        st.on_signal(AutoSyncSignal::Unlocked, snap_new_session, t7);
        assert_eq!(
            st.next_deadline(snap_new_session, t7, 2_001_142),
            Some(t7 + Duration::from_secs(2))
        );

        // 5. Disabled interval produces None deadline and clears pending events.
        let snap_disabled = SchedulerSnapshot {
            interval: None,
            session_id: Some(11),
            last_sync_elapsed: None,
            last_sync_at: None,
        };
        st.on_signal(AutoSyncSignal::ConfigChanged, snap_disabled, t7 + Duration::from_secs(1));
        assert_eq!(st.next_deadline(snap_disabled, t7 + Duration::from_secs(1), 2_001_143), None);
        assert!(st.pending_event.is_none());
    }

    #[tokio::test]
    async fn in_flight_401_during_clear_cache_still_returns_auth_required() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let dir = test_temp_dir("in-flight-401-clear-cache");
        let shared = make_test_shared(&dir);
        let req_received = Arc::new(Notify::new());
        let allow_reply = Arc::new(Notify::new());
        let req_received_srv = req_received.clone();
        let allow_reply_srv = allow_reply.clone();

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server_url = format!("http://{addr}");
        let srv_handle = tokio::spawn(async move {
            if let Ok((mut sock, _)) = listener.accept().await {
                let mut buf = [0u8; 4096];
                let _ = sock.read(&mut buf).await;
                req_received_srv.notify_one();
                allow_reply_srv.notified().await;
                let body = r#"{"message":"unauthorized"}"#;
                let resp = format!(
                    "HTTP/1.1 401 Unauthorized\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
                let _ = sock.shutdown().await;
            }
        });

        {
            let mut vault = shared.vault.lock().unwrap();
            vault.unlock(
                303,
                server_url,
                "alice@example.com".into(),
                UserSymmetricKey::from_bytes(&[3u8; 64]).unwrap(),
                Zeroizing::new("expired-tok".into()),
                None,
                vec![],
                vec![],
                vec![],
            );
        }

        let shared_sync = shared.clone();
        let sync_task = tokio::spawn(async move {
            perform_sync(&shared_sync, SyncTriggerMode::Auto).await
        });

        // Wait until the HTTP 401 request is in flight, then ClearCache bumps cache_generation.
        tokio::time::timeout(Duration::from_secs(5), req_received.notified())
            .await
            .expect("timed out waiting for mock server to receive sync request");
        let clear_resp = handle_rpc(shared.clone(), RpcRequest::ClearCache).await;
        assert!(matches!(clear_resp, RpcResponse::Ok { .. }));
        allow_reply.notify_one();

        let outcome = tokio::time::timeout(Duration::from_secs(5), sync_task)
            .await
            .expect("timed out waiting for in-flight auto-sync task to complete")
            .unwrap();
        assert!(
            matches!(outcome, SyncOutcome::AutoAuthRequired { session_id: 303 }),
            "in-flight 401 during ClearCache must still halt the same session"
        );
        // ClearCache status must not be dirtied by the superseded cache_generation failure.
        assert!(!shared.status().last_sync_failed);

        srv_handle.abort();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn auto_sync_scheduler_end_to_end_drives_unlocked_sync_and_clean_shutdown() {
        let dir = test_temp_dir("auto-sync-scheduler-e2e");
        let (auto_sync_tx, auto_sync_rx) = mpsc::unbounded_channel();
        let config_path = dir.join("config.json");
        let wrapped_key_path = dir.join("wrapped.dpapi");
        let vault_cache_path = dir.join("vault.cache");
        let status_code = Arc::new(std::sync::atomic::AtomicU16::new(200));
        let hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let hit_notify = Arc::new(Notify::new());
        let (server_url, srv_handle) =
            spawn_mock_sync_server(status_code.clone(), hits.clone(), hit_notify.clone()).await;

        let shared = Arc::new(DaemonShared {
            lock_policy: Mutex::new(LockPolicy::new(
                vkey_core::LockTimeout::Never,
                Instant::now(),
            )),
            agent_pipe_status: Mutex::new(AgentPipeStatus::Listening {
                pipe_name: "test".into(),
            }),
            update_state: Mutex::new(UpdateCheckState::initial()),
            staged_update: Mutex::new(None),
            config: Mutex::new(VkeyConfig {
                server_url: server_url.clone(),
                email: "alice@example.com".into(),
                sync_interval: vkey_core::SyncInterval::Minutes(15),
                ..VkeyConfig::default()
            }),
            config_path,
            wrapped_key_path,
            vault_cache_path,
            ipc_token: Zeroizing::new("test-token".into()),
            vault: Arc::new(Mutex::new(VaultState::Locked)),
            lock_generation: AtomicU64::new(0),
            cache_generation: AtomicU64::new(0),
            dpapi_persist_dirty: AtomicBool::new(false),
            sync_op_lock: tokio::sync::Mutex::new(()),
            settings_op_lock: tokio::sync::Mutex::new(()),
            update_op_lock: tokio::sync::Mutex::new(()),
            update_committed: AtomicBool::new(false),
            shutdown_signaled: AtomicBool::new(false),
            sync_status: Mutex::new(SyncStatusState::default()),
            auto_sync_tx,
            shutdown: Notify::new(),
        });

        let timing = AutoSyncTiming {
            unlock_delay: Duration::from_millis(10),
            resume_delay: Duration::from_millis(10),
            event_cooldown: Duration::from_secs(60),
            retry_backoffs: [Duration::from_secs(30), Duration::from_secs(120)],
            periodic_interval_override: Some(Duration::from_secs(60)),
        };
        let sched_handle = tokio::spawn(run_auto_sync_scheduler(
            shared.clone(),
            auto_sync_rx,
            timing,
        ));

        {
            let mut vault = shared.vault.lock().unwrap();
            vault.unlock(
                201,
                server_url,
                "alice@example.com".into(),
                UserSymmetricKey::from_bytes(&[9u8; 64]).unwrap(),
                Zeroizing::new("tok-a".into()),
                None,
                vec![],
                vec![],
                vec![],
            );
        }
        shared.notify_auto_sync(AutoSyncSignal::Unlocked);
        wait_for_hits(&hits, &hit_notify, 1, Duration::from_secs(2)).await;
        wait_for_sync_revision(&shared, 1, Duration::from_secs(2)).await;
        assert_eq!(hits.load(Ordering::SeqCst), 1);
        assert!(shared.vault_cache_path.exists());

        shared.request_shutdown();
        tokio::time::timeout(Duration::from_secs(2), sched_handle)
            .await
            .expect("scheduler did not shut down in time")
            .unwrap();
        srv_handle.abort();
        let _ = std::fs::remove_dir_all(&dir);
    }
}
