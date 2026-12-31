//! `vkey-ui`: On-demand GPU-rendered UI built with `anomalyco/rune`,
//! 1:1 matched to the 3 Stitch screens (`UnlockLogin`, `VaultMain`, `Settings`).
//! Exits completely on window close so wgpu and GPU driver memory are never resident in the background.

mod components;
mod icons;
mod screen_settings;
mod screen_unlock;
mod screen_vault;
mod theme;

use rune::{AppSpec, Cx, El, Key, KeyEvent, TextEdit, Tx, Waker};
use std::sync::mpsc::{self, Receiver, Sender};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use theme::Palette;
use vkey_core::{VaultFolder, VaultItem, VaultItemKind, VaultItemSummary, VkeyConfig};
use vkey_ipc::{DaemonStatus, RpcRequest, RpcResponse, SecretString, control_pipe_name, send_ctl_request};
use vkey_win::pipe::current_user_sid;
use zeroize::Zeroizing;

const COPY_TOAST_TTL: Duration = Duration::from_secs(3);
pub(crate) const UI_VERSION: &str = env!("CARGO_PKG_VERSION");
const APP_ICON_PNG: &[u8] = include_bytes!("../../../assets/vkey-icon.png");

pub(crate) fn format_version_mismatch_banner(daemon_version: &str) -> String {
    format!(
        "界面版本 (v{UI_VERSION}) 与后台服务版本 (v{daemon_version}) 不一致，请从系统托盘完全退出 VKey 后重新启动"
    )
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RelativeSyncTime {
    JustNow,
    Minutes(u64),
    Hours(u64),
    Days(u64),
    ClockSkew,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct SyncPillDisplayKey {
    pub(crate) last_sync_at: Option<u64>,
    pub(crate) relative: Option<RelativeSyncTime>,
    pub(crate) last_sync_error: bool,
    pub(crate) sync_revision: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum AsyncRpcKind {
    Login,
    HelloUnlock,
    Sync,
    CheckUpdate,
    ApplyUpdate,
    BackgroundStatus,
}

struct AsyncRpcEvent {
    generation: u64,
    kind: AsyncRpcKind,
    result: Result<RpcResponse, String>,
}

#[derive(Debug, Clone)]
pub(crate) struct UpdateHandoffConfirm {
    pub(crate) started_at: Instant,
    pub(crate) min_bg_generation: u64,
    pub(crate) pre_daemon_version: String,
    pub(crate) expected_version: Option<String>,
    pub(crate) original_error: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Screen {
    Unlock,
    Vault,
    Settings,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VaultFilter {
    All,
    Favorites,
    Kind(VaultItemKind),
    Folder(String),
}

pub(crate) fn single_line_edit(initial: &str, secure: bool) -> TextEdit {
    let mut e = TextEdit::new(initial);
    if secure {
        e.set_secure(true);
    }
    e.set_single_line(true);
    e
}

pub(crate) fn normalize_server_url(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(vkey_core::config::DEFAULT_SERVER_URL.to_string());
    }
    if trimmed.chars().any(char::is_whitespace) {
        return Err("服务器地址不能包含空白字符".into());
    }
    let (scheme, rest) = if let Some((s, r)) = trimmed.split_once("://") {
        let lower = s.to_ascii_lowercase();
        if lower != "https" && lower != "http" {
            return Err(format!("不支持的服务器协议 \"{s}://\"，仅支持 https:// 或 http://"));
        }
        (lower, r)
    } else if trimmed.contains(":/") {
        return Err("服务器地址协议格式无效，请使用 https:// 或 http://".into());
    } else {
        ("https".to_string(), trimmed)
    };

    let (authority, path_and_more) = match rest.find(['/', '?', '#']) {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, ""),
    };
    if authority.is_empty() {
        return Err("请输入有效的服务器主机地址".into());
    }
    if authority.contains('@') {
        return Err("服务器地址不应包含用户名或 @ 符号".into());
    }

    let normalized_authority = if let Some(after_open) = authority.strip_prefix('[') {
        let Some((ipv6_str, tail)) = after_open.split_once(']') else {
            return Err("无效的 IPv6 地址格式".into());
        };
        if ipv6_str.parse::<std::net::Ipv6Addr>().is_err() {
            return Err("无效的 IPv6 主机地址".into());
        }
        if tail.is_empty() {
            format!("[{}]", ipv6_str.to_ascii_lowercase())
        } else if let Some(port_str) = tail.strip_prefix(':') {
            if port_str.is_empty() || !port_str.bytes().all(|b| b.is_ascii_digit()) {
                return Err("无效的服务器端口号".into());
            }
            let port: u16 = port_str
                .parse()
                .map_err(|_| "无效的服务器端口号".to_string())?;
            if port == 0 {
                return Err("无效的服务器端口号".into());
            }
            format!("[{}]:{port}", ipv6_str.to_ascii_lowercase())
        } else {
            return Err("无效的服务器主机地址".into());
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
            return Err("请输入有效的服务器主机名或 IP 地址".into());
        }
        let host_lower = host.to_ascii_lowercase();
        if let Some(port_str) = port_opt {
            if port_str.is_empty() || !port_str.bytes().all(|b| b.is_ascii_digit()) {
                return Err("无效的服务器端口号".into());
            }
            let port: u16 = port_str
                .parse()
                .map_err(|_| "无效的服务器端口号".to_string())?;
            if port == 0 {
                return Err("无效的服务器端口号".into());
            }
            format!("{host_lower}:{port}")
        } else {
            host_lower
        }
    };

    let clean_path = path_and_more.trim_end_matches('/');
    Ok(format!("{scheme}://{normalized_authority}{clean_path}"))
}

pub struct UiState {
    pub(crate) ctl_pipe: Option<String>,
    pub(crate) ipc_token_path: std::path::PathBuf,
    pub(crate) screen: Screen,
    pub(crate) status: Option<DaemonStatus>,
    pub(crate) active_session_id: Option<u64>,
    pub(crate) last_session_check: Instant,
    pub(crate) folders: Vec<VaultFolder>,
    pub(crate) items: Vec<VaultItemSummary>,
    pub(crate) filter: VaultFilter,
    pub(crate) selected_item_id: Option<String>,
    pub(crate) selected_detail: Option<VaultItem>,
    pub(crate) search_input: TextEdit,
    pub(crate) last_search_query: String,
    pub(crate) detail_password_revealed: bool,
    pub(crate) copy_toast: Option<(String, Instant)>,
    pub(crate) last_totp_tick: u64,

    pub(crate) config: VkeyConfig,
    /// Confirmed server URL used for login (never mutated by an unconfirmed draft).
    pub(crate) server_url: String,
    /// Isolated draft editor for custom self-hosted server URL.
    pub(crate) custom_server_draft: TextEdit,
    pub(crate) email_input: TextEdit,
    pub(crate) password_input: TextEdit,
    pub(crate) show_password: bool,
    pub(crate) totp_input: TextEdit,
    pub(crate) need_totp: bool,
    pub(crate) pending_login_identity: Option<(String, String)>,
    pub(crate) server_dropdown_open: bool,
    pub(crate) custom_server_open: bool,
    pub(crate) editing_account: bool,
    pub(crate) confirm_clear_cache: bool,
    pub(crate) confirm_logout: bool,
    /// `(is_error, message)` transient feedback banner.
    pub(crate) banner: Option<(bool, String)>,
    /// Independent typed mismatch state when `DaemonStatus::update.current_version != UI_VERSION`.
    /// Rendered separately from `banner` so transient notifications can never mask it.
    pub(crate) daemon_version_mismatch: Option<String>,
    /// Tracks a daemon version mismatch the user explicitly dismissed so it doesn't pop back
    /// on every status refresh unless the daemon version changes again.
    pub(crate) dismissed_mismatch_version: Option<String>,
    /// Last observed daemon version string for watchdog redraw detection across all screens.
    pub(crate) last_observed_daemon_version: Option<String>,
    /// Tracks whether the most recent sync attempt failed (shown inside the top status pill).
    pub(crate) last_sync_error: bool,
    /// Last `DaemonStatus::sync_revision` observed from daemon (used to clear stale UI errors after tray sync).
    pub(crate) last_seen_sync_revision: u64,
    /// `last_seen_sync_revision` captured when the current UI sync started, so a stale failure
    /// cannot overwrite a newer daemon sync revision (e.g. from tray sync).
    pub(crate) pending_sync_base_revision: u64,
    /// Tracks rendered sync pill state so the watchdog only marks dirty when visible state changes.
    pub(crate) last_sync_display_key: Option<SyncPillDisplayKey>,
    /// Non-empty while a background RPC (Argon2id login, Windows Hello, Sync, Update) is in flight.
    pub(crate) busy_label: Option<&'static str>,
    pub(crate) busy_kind: Option<AsyncRpcKind>,
    pub(crate) bg_status_in_flight: bool,
    pub(crate) bg_status_generation: u64,
    pub(crate) pending_quit: bool,
    /// Set when `do_apply_update` clears cached folders/items so returning to Vault after a
    /// failed update always reloads both folders and items (even for an empty vault with folders).
    pub(crate) vault_view_cleared_for_update: bool,
    /// Snapshot of `(daemon_version, available_version)` captured right before `ApplyUpdate`.
    pub(crate) pending_update_versions: Option<(String, Option<String>)>,
    /// Active when `ApplyUpdate` hit a transport error (e.g. broken pipe during daemon shutdown)
    /// and the UI is briefly probing `Status` to confirm whether the replacement daemon came up.
    pub(crate) update_handoff_confirming: Option<UpdateHandoffConfirm>,
    pub(crate) rpc_generation: u64,
    /// Separate generation counter for `ApplyUpdate` so vault lock / `wipe_vault_view()` during
    /// daemon update handoff never discards the committed update completion response.
    pub(crate) update_rpc_generation: u64,
    rpc_tx: Sender<AsyncRpcEvent>,
    rpc_rx: Receiver<AsyncRpcEvent>,
    waker: Option<Waker>,
}

impl Default for UiState {
    fn default() -> Self {
        let ctl_pipe = current_user_sid().ok().map(|sid| control_pipe_name(&sid));
        let (rpc_tx, rpc_rx) = mpsc::channel();
        let mut s = Self {
            ctl_pipe,
            ipc_token_path: VkeyConfig::ipc_token_path(),
            screen: Screen::Unlock,
            status: None,
            active_session_id: None,
            last_session_check: Instant::now(),
            folders: Vec::new(),
            items: Vec::new(),
            filter: VaultFilter::All,
            selected_item_id: None,
            selected_detail: None,
            search_input: single_line_edit("", false),
            last_search_query: String::new(),
            detail_password_revealed: false,
            copy_toast: None,
            last_totp_tick: 0,
            config: VkeyConfig::default(),
            server_url: vkey_core::config::DEFAULT_SERVER_URL.to_string(),
            custom_server_draft: single_line_edit("", false),
            email_input: single_line_edit("", false),
            password_input: single_line_edit("", true),
            show_password: false,
            totp_input: single_line_edit("", false),
            need_totp: false,
            pending_login_identity: None,
            server_dropdown_open: false,
            custom_server_open: false,
            editing_account: false,
            confirm_clear_cache: false,
            confirm_logout: false,
            banner: None,
            daemon_version_mismatch: None,
            dismissed_mismatch_version: None,
            last_observed_daemon_version: None,
            last_sync_error: false,
            last_seen_sync_revision: 0,
            pending_sync_base_revision: 0,
            last_sync_display_key: None,
            busy_label: None,
            busy_kind: None,
            bg_status_in_flight: false,
            bg_status_generation: 0,
            pending_quit: false,
            vault_view_cleared_for_update: false,
            pending_update_versions: None,
            update_handoff_confirming: None,
            rpc_generation: 0,
            update_rpc_generation: 0,
            rpc_tx,
            rpc_rx,
            waker: None,
        };
        s.refresh_from_daemon();
        s
    }
}

impl UiState {
    fn rpc(&self, req: RpcRequest) -> Result<RpcResponse, String> {
        let pipe = self
            .ctl_pipe
            .as_deref()
            .ok_or_else(|| "无法获取当前用户 SID，已拒绝不安全的控制管道连接".to_string())?;
        let token = Zeroizing::new(
            std::fs::read_to_string(&self.ipc_token_path).map_err(|e| {
                format!("无法读取后台 IPC 认证令牌（请确认 vkey-daemon 正在运行）: {e}")
            })?,
        );
        send_ctl_request(pipe, token.trim(), req).map_err(|e| format!("无法连接 vkey-daemon: {e}"))
    }

    pub(crate) fn invalidate_in_flight_rpcs(&mut self) {
        self.rpc_generation = self.rpc_generation.wrapping_add(1);
        // Preserve in-flight `ApplyUpdate` busy state across vault lock / `wipe_vault_view()`
        // so another RPC cannot launch while update handoff is completing.
        if self.busy_kind != Some(AsyncRpcKind::ApplyUpdate) {
            self.busy_label = None;
            self.busy_kind = None;
        }
    }

    pub(crate) fn dismiss_version_mismatch(&mut self) {
        if let Some(ver) = self.daemon_version_mismatch.take() {
            self.dismissed_mismatch_version = Some(ver);
        }
    }

    pub(crate) fn set_server_url(&mut self, url: &str) {
        let changed = self.server_url.trim() != url.trim();
        self.server_url = url.trim().to_string();
        if changed {
            self.invalidate_pending_login_if_identity_changed();
        }
    }

    pub(crate) fn open_custom_server_editor(&mut self) {
        self.server_dropdown_open = false;
        self.custom_server_open = true;
        let cur = self.server_url.trim().trim_end_matches('/');
        let draft_init = if cur.eq_ignore_ascii_case("https://vault.bitwarden.com")
            || cur.eq_ignore_ascii_case("https://vault.bitwarden.eu")
        {
            ""
        } else {
            cur
        };
        self.custom_server_draft = single_line_edit(draft_init, false);
    }

    pub(crate) fn cancel_custom_server_editor(&mut self) {
        self.custom_server_open = false;
        self.custom_server_draft = single_line_edit("", false);
    }

    pub(crate) fn apply_custom_server_draft(&mut self) {
        if self.busy_label.is_some() {
            return;
        }
        if self.custom_server_draft.text.trim().is_empty() {
            self.banner = Some((true, "请输入自托管服务器地址".into()));
            return;
        }
        match normalize_server_url(&self.custom_server_draft.text) {
            Ok(normalized) => {
                self.set_server_url(&normalized);
                self.custom_server_open = false;
                self.custom_server_draft = single_line_edit("", false);
                self.banner = None;
            }
            Err(msg) => {
                self.banner = Some((true, msg));
            }
        }
    }

    pub(crate) fn set_copy_toast(&mut self, msg: String) {
        self.copy_toast = Some((msg, Instant::now()));
    }

    pub(crate) fn copy_toast_text(&self) -> Option<&str> {
        self.copy_toast.as_ref().map(|(msg, _)| msg.as_str())
    }

    pub(crate) fn clear_sensitive_inputs(&mut self) {
        self.password_input.clear();
        self.password_input = single_line_edit("", true);
        self.show_password = false;
        self.totp_input.clear();
        self.totp_input = single_line_edit("", false);
        self.need_totp = false;
        self.pending_login_identity = None;
    }

    pub(crate) fn invalidate_pending_login_if_identity_changed(&mut self) {
        let Some((ref bound_server, ref bound_email)) = self.pending_login_identity else {
            return;
        };
        let cur_server_norm = normalize_server_url(&self.server_url).ok();
        let cur_email = self.email_input.text.trim();
        let same_server = cur_server_norm.as_deref() == Some(bound_server.as_str());
        let same_email = cur_email.eq_ignore_ascii_case(bound_email);
        if !same_server || !same_email {
            if self.busy_kind == Some(AsyncRpcKind::Login) {
                self.invalidate_in_flight_rpcs();
            }
            self.clear_sensitive_inputs();
        }
    }

    pub(crate) fn clear_search(&mut self) {
        self.search_input = single_line_edit("", false);
        self.last_search_query.clear();
        self.ensure_valid_selection();
    }

    pub(crate) fn navigate_to(&mut self, target: Screen) {
        if self.screen != target {
            self.banner = None;
            self.confirm_clear_cache = false;
            self.confirm_logout = false;
            if self.screen == Screen::Unlock && target != Screen::Unlock {
                self.clear_sensitive_inputs();
            }
            if self.screen == Screen::Vault && target != Screen::Vault {
                self.detail_password_revealed = false;
                self.copy_toast = None;
            }
            self.screen = target;
        }
    }

    pub(crate) fn is_busy_with(&self, kind: AsyncRpcKind) -> bool {
        self.busy_kind == Some(kind)
    }

    pub(crate) fn is_update_handoff_active(&self) -> bool {
        self.is_busy_with(AsyncRpcKind::ApplyUpdate)
            || self.pending_quit
            || self.update_handoff_confirming.is_some()
    }

    pub(crate) fn return_from_settings(&mut self) {
        if self.is_update_handoff_active() {
            return;
        }
        if self.verify_active_session() {
            if self.vault_view_cleared_for_update && !self.reload_vault_items() {
                return;
            }
            self.navigate_to(Screen::Vault);
        } else {
            self.navigate_to(Screen::Unlock);
        }
    }

    pub(crate) fn apply_daemon_status(&mut self, st: DaemonStatus) {
        if self.status.is_none() || st.sync_revision != self.last_seen_sync_revision {
            self.last_seen_sync_revision = st.sync_revision;
            self.last_sync_error = st.last_sync_failed;
            if !st.last_sync_failed
                && self
                    .banner
                    .as_ref()
                    .is_some_and(|(is_err, msg)| *is_err && is_sync_relogin_guidance(msg))
            {
                self.banner = None;
            }
        }
        let daemon_ver = st.update.current_version.trim().trim_start_matches('v');
        if !daemon_ver.is_empty() && daemon_ver != UI_VERSION {
            if self.dismissed_mismatch_version.as_deref() != Some(daemon_ver) {
                self.daemon_version_mismatch = Some(daemon_ver.to_string());
                self.dismissed_mismatch_version = None;
            }
        } else {
            self.daemon_version_mismatch = None;
            self.dismissed_mismatch_version = None;
        }
        self.status = Some(st);
    }

    pub(crate) fn sync_pill_content(&self, p: &Palette) -> (String, rune::Color) {
        self.sync_pill_content_at(p, current_unix_secs())
    }

    pub(crate) fn sync_pill_content_at(&self, p: &Palette, now_secs: u64) -> (String, rune::Color) {
        if self.is_busy_with(AsyncRpcKind::Sync) {
            return ("正在同步…".to_string(), p.warning);
        }
        if self.last_sync_error || self.status.as_ref().is_some_and(|st| st.last_sync_failed) {
            return ("同步失败".to_string(), p.error);
        }
        let Some(st) = &self.status else {
            return ("后台未连接".to_string(), p.error);
        };
        match st.last_sync_at {
            Some(ts) => (format_last_sync(ts, now_secs), p.secondary),
            None => ("尚未同步".to_string(), p.on_surface_variant),
        }
    }

    fn current_sync_display_key(&self, now_secs: u64) -> SyncPillDisplayKey {
        let last_sync_at = self.status.as_ref().and_then(|st| st.last_sync_at);
        let relative = last_sync_at.map(|ts| relative_sync_time(ts, now_secs));
        let last_sync_error =
            self.last_sync_error || self.status.as_ref().is_some_and(|st| st.last_sync_failed);
        let sync_revision = self.status.as_ref().map_or(0, |st| st.sync_revision);
        SyncPillDisplayKey {
            last_sync_at,
            relative,
            last_sync_error,
            sync_revision,
        }
    }

    pub(crate) fn wipe_vault_view(&mut self) {
        self.invalidate_in_flight_rpcs();
        self.folders.clear();
        self.items.clear();
        self.filter = VaultFilter::All;
        self.selected_item_id = None;
        self.selected_detail = None;
        self.active_session_id = None;
        self.search_input.clear();
        self.search_input = single_line_edit("", false);
        self.last_search_query.clear();
        self.detail_password_revealed = false;
        self.copy_toast = None;
        self.confirm_clear_cache = false;
        self.confirm_logout = false;
        self.last_sync_error = false;
        self.last_seen_sync_revision = 0;
        self.pending_sync_base_revision = 0;
        self.last_sync_display_key = None;
        self.vault_view_cleared_for_update = false;
        self.clear_sensitive_inputs();
        self.navigate_to(Screen::Unlock);
    }

    pub(crate) fn reload_vault_items(&mut self) -> bool {
        match self.rpc(RpcRequest::ListVault) {
            Ok(RpcResponse::Vault { folders, items }) => {
                self.folders = folders;
                self.items = items;
                self.vault_view_cleared_for_update = false;
                self.selected_detail = None;
                self.detail_password_revealed = false;
                self.ensure_valid_filter();
                self.ensure_valid_selection();
                true
            }
            Ok(RpcResponse::Error { message }) | Err(message) => {
                self.wipe_vault_view();
                self.banner = Some((true, message));
                false
            }
            _ => {
                self.wipe_vault_view();
                false
            }
        }
    }

    /// Revalidates that the daemon is still unlocked under the exact same `session_id`
    /// before revealing or copying any sensitive credential. Fails closed by wiping the UI
    /// if the daemon was locked externally (inactivity/tray/session lock) or terminated.
    pub(crate) fn verify_active_session(&mut self) -> bool {
        self.last_session_check = Instant::now();
        match self.rpc(RpcRequest::Status) {
            Ok(RpcResponse::Status(st))
                if st.unlocked && st.session_id.is_some() && st.session_id == self.active_session_id =>
            {
                let external_sync_succeeded = self.status.is_some()
                    && st.sync_revision != self.last_seen_sync_revision
                    && !st.last_sync_failed
                    && st.last_sync_at.is_some();
                self.apply_daemon_status(st);
                if external_sync_succeeded {
                    return self.reload_vault_items();
                }
                true
            }
            Ok(RpcResponse::Status(st)) => {
                self.wipe_vault_view();
                self.apply_daemon_status(st);
                self.banner = Some((true, "后台保险库已锁定或会话已变更，请重新解锁".into()));
                false
            }
            Ok(RpcResponse::Error { message }) | Err(message) => {
                self.wipe_vault_view();
                self.status = None;
                self.banner = Some((true, message));
                false
            }
            _ => {
                self.wipe_vault_view();
                false
            }
        }
    }

    pub fn refresh_from_daemon(&mut self) {
        let unlocked = match self.rpc(RpcRequest::Status) {
            Ok(RpcResponse::Status(st)) => {
                let is_unlocked = st.unlocked;
                if !is_unlocked {
                    self.wipe_vault_view();
                } else {
                    if self.active_session_id != st.session_id {
                        self.selected_detail = None;
                        self.detail_password_revealed = false;
                    }
                    self.active_session_id = st.session_id;
                    if self.screen == Screen::Unlock {
                        self.navigate_to(Screen::Vault);
                    }
                }
                self.apply_daemon_status(st);
                is_unlocked
            }
            Ok(RpcResponse::Error { message }) | Err(message) => {
                // Fail closed: wipe any sensitive state held in UI if daemon status cannot be verified.
                self.wipe_vault_view();
                self.status = None;
                self.banner = Some((true, message));
                return;
            }
            _ => {
                self.wipe_vault_view();
                return;
            }
        };

        if let Ok(RpcResponse::Settings(cfg)) = self.rpc(RpcRequest::GetSettings) {
            self.server_url = cfg.server_url.clone();
            self.email_input = single_line_edit(&cfg.email, false);
            if cfg.email.trim().is_empty() {
                self.editing_account = true;
            }
            self.config = cfg;
        }

        if !unlocked {
            return;
        }

        let _ = self.reload_vault_items();
    }

    pub(crate) fn ensure_valid_filter(&mut self) {
        if let VaultFilter::Folder(ref fid) = self.filter
            && !self.folders.iter().any(|f| f.id == *fid)
        {
            self.filter = VaultFilter::All;
        }
    }

    pub(crate) fn filtered_items(&self) -> Vec<&VaultItemSummary> {
        let q = self.search_input.text.trim().to_lowercase();
        self.items
            .iter()
            .filter(|item| match &self.filter {
                VaultFilter::All => true,
                VaultFilter::Favorites => item.favorite,
                VaultFilter::Kind(k) => item.kind == *k,
                VaultFilter::Folder(fid) => item.folder_id.as_deref() == Some(fid.as_str()),
            })
            .filter(|item| {
                if q.is_empty() {
                    return true;
                }
                item.name.to_lowercase().contains(&q) || item.subtitle.to_lowercase().contains(&q)
            })
            .collect()
    }

    pub(crate) fn filter_title(&self) -> String {
        match &self.filter {
            VaultFilter::All => "全部项目".into(),
            VaultFilter::Favorites => "收藏夹".into(),
            VaultFilter::Kind(k) => k.label().into(),
            VaultFilter::Folder(fid) => self
                .folders
                .iter()
                .find(|f| f.id == *fid)
                .map(|f| f.name.clone())
                .unwrap_or_else(|| "文件夹".into()),
        }
    }

    pub(crate) fn ensure_valid_selection(&mut self) {
        let visible_ids: Vec<String> = self
            .filtered_items()
            .into_iter()
            .map(|i| i.id.clone())
            .collect();
        let valid = self
            .selected_item_id
            .as_ref()
            .is_some_and(|id| visible_ids.contains(id));
        if !valid {
            self.selected_item_id = visible_ids.into_iter().next();
            self.selected_detail = None;
            self.detail_password_revealed = false;
            self.copy_toast = None;
        }
        self.load_selected_detail();
    }

    pub(crate) fn select_item(&mut self, id: String) {
        self.selected_item_id = Some(id);
        self.selected_detail = None;
        self.detail_password_revealed = false;
        self.copy_toast = None;
        self.load_selected_detail();
    }

    pub(crate) fn load_selected_detail(&mut self) {
        let Some(id) = self.selected_item_id.clone() else {
            self.selected_detail = None;
            return;
        };
        if self.selected_detail.as_ref().is_some_and(|d| d.id == id) {
            return;
        }
        if self.status.as_ref().is_none_or(|st| !st.unlocked) {
            return;
        }
        match self.rpc(RpcRequest::GetVaultItem { id }) {
            Ok(RpcResponse::VaultItem(item)) => {
                self.selected_detail = Some(item);
            }
            Ok(RpcResponse::Error { message }) | Err(message) => {
                // Fail closed: if daemon locked or rejected reveal, wipe UI vault view immediately.
                self.wipe_vault_view();
                self.banner = Some((true, message));
            }
            _ => {
                self.selected_detail = None;
            }
        }
    }

    pub(crate) fn selected_item(&self) -> Option<&VaultItem> {
        self.selected_detail.as_ref()
    }

    fn spawn_async_rpc(&mut self, busy_label: &'static str, kind: AsyncRpcKind, req: RpcRequest) {
        if self.busy_label.is_some() {
            return;
        }
        self.banner = None;
        let Some(pipe) = self.ctl_pipe.clone() else {
            if kind == AsyncRpcKind::Login {
                self.clear_sensitive_inputs();
            }
            if kind == AsyncRpcKind::Sync {
                self.last_sync_error = true;
            } else {
                self.banner = Some((true, "无法获取当前用户 SID，已拒绝不安全的控制管道连接".into()));
            }
            return;
        };
        let generation = if kind == AsyncRpcKind::ApplyUpdate {
            self.update_rpc_generation = self.update_rpc_generation.wrapping_add(1);
            self.update_rpc_generation
        } else {
            self.rpc_generation = self.rpc_generation.wrapping_add(1);
            self.rpc_generation
        };
        self.busy_label = Some(busy_label);
        self.busy_kind = Some(kind);
        let tx = self.rpc_tx.clone();
        let waker = self.waker.clone();
        let token_path = self.ipc_token_path.clone();
        std::thread::spawn(move || {
            let result = std::fs::read_to_string(&token_path)
                .map(Zeroizing::new)
                .map_err(|e| format!("无法读取后台 IPC 认证令牌（请确认 vkey-daemon 正在运行）: {e}"))
                .and_then(|token| {
                    send_ctl_request(&pipe, token.trim(), req)
                        .map_err(|e| format!("无法连接 vkey-daemon: {e}"))
                });
            let _ = tx.send(AsyncRpcEvent {
                generation,
                kind,
                result,
            });
            if let Some(w) = waker {
                w();
            }
        });
    }

    fn spawn_background_status_poll(&mut self) {
        if self.bg_status_in_flight {
            return;
        }
        let Some(pipe) = self.ctl_pipe.clone() else {
            return;
        };
        self.bg_status_in_flight = true;
        self.bg_status_generation = self.bg_status_generation.wrapping_add(1);
        let generation = self.bg_status_generation;
        let tx = self.rpc_tx.clone();
        let waker = self.waker.clone();
        let token_path = self.ipc_token_path.clone();
        std::thread::spawn(move || {
            let result = std::fs::read_to_string(&token_path)
                .map(Zeroizing::new)
                .map_err(|e| e.to_string())
                .and_then(|token| {
                    send_ctl_request(&pipe, token.trim(), RpcRequest::Status)
                        .map_err(|e| e.to_string())
                });
            let _ = tx.send(AsyncRpcEvent {
                generation,
                kind: AsyncRpcKind::BackgroundStatus,
                result,
            });
            if let Some(w) = waker {
                w();
            }
        });
    }

    fn handle_async_rpc_event(&mut self, ev: AsyncRpcEvent) {
        if ev.kind == AsyncRpcKind::BackgroundStatus {
            self.bg_status_in_flight = false;
            if let Some(confirm) = self.update_handoff_confirming.clone() {
                // Ignore any BackgroundStatus poll initiated before confirmation began so a stale
                // response from the old daemon cannot prematurely abort handoff confirmation.
                if ev.generation <= confirm.min_bg_generation {
                    self.last_session_check = Instant::now();
                    self.spawn_background_status_poll();
                    return;
                }
                match ev.result {
                    Ok(RpcResponse::Status(st)) => {
                        let daemon_ver = st.update.current_version.trim().trim_start_matches('v');
                        let upgraded = !daemon_ver.is_empty()
                            && daemon_ver != confirm.pre_daemon_version
                            && confirm
                                .expected_version
                                .as_deref()
                                .is_none_or(|exp| daemon_ver == exp);
                        if upgraded {
                            self.update_handoff_confirming = None;
                            self.pending_update_versions = None;
                            self.banner = Some((
                                false,
                                format!("后台服务已升级至 v{daemon_ver}，正在重启界面…"),
                            ));
                            self.pending_quit = true;
                        } else if confirm.started_at.elapsed() >= Duration::from_secs(2) {
                            self.update_handoff_confirming = None;
                            self.pending_update_versions = None;
                            self.apply_daemon_status(st);
                            self.banner = Some((true, confirm.original_error));
                        }
                    }
                    _ => {
                        if confirm.started_at.elapsed() >= Duration::from_secs(5) {
                            self.update_handoff_confirming = None;
                            self.pending_update_versions = None;
                            self.status = None;
                            self.banner = Some((true, confirm.original_error));
                        }
                    }
                }
                return;
            }
            if let Ok(RpcResponse::Status(st)) = ev.result {
                self.apply_daemon_status(st);
            }
            return;
        }
        // Re-check login identity before processing in-flight Login responses
        // so direct edits to email_input before the next watchdog tick invalidate stale responses.
        if ev.kind == AsyncRpcKind::Login {
            self.invalidate_pending_login_if_identity_changed();
        }
        // Discard stale responses from RPCs invalidated by lock, logout, or identity change.
        // `ApplyUpdate` uses its own generation counter so daemon vault locking during update
        // handoff never discards the committed update completion response.
        let expected_gen = if ev.kind == AsyncRpcKind::ApplyUpdate {
            self.update_rpc_generation
        } else {
            self.rpc_generation
        };
        if ev.generation != expected_gen {
            return;
        }
        if self.busy_kind == Some(ev.kind) {
            self.busy_label = None;
            self.busy_kind = None;
        }
        match ev.kind {
            AsyncRpcKind::Login => match ev.result {
                Ok(RpcResponse::Ok { message }) => {
                    self.clear_sensitive_inputs();
                    self.editing_account = false;
                    self.navigate_to(Screen::Vault);
                    self.banner = Some((false, message));
                    self.refresh_from_daemon();
                }
                Ok(RpcResponse::TwoFactorRequired { .. }) => {
                    if self.pending_login_identity.is_none() {
                        self.clear_sensitive_inputs();
                        return;
                    }
                    self.totp_input.clear();
                    self.totp_input = single_line_edit("", false);
                    self.show_password = false;
                    self.password_input.set_revealed(false);
                    self.need_totp = true;
                    self.banner = Some((false, "需要两步验证，请输入 6 位 TOTP 验证码后再次点击解锁".into()));
                }
                Ok(RpcResponse::Error { message }) | Err(message) => {
                    // Fail closed on any login error or transport failure: clear held master password.
                    self.clear_sensitive_inputs();
                    self.banner = Some((true, message));
                }
                _ => {
                    self.clear_sensitive_inputs();
                    self.banner = Some((true, "收到非预期的后台响应，请重试".into()));
                }
            },
            AsyncRpcKind::HelloUnlock => match ev.result {
                Ok(RpcResponse::Ok { message }) => {
                    self.clear_sensitive_inputs();
                    self.navigate_to(Screen::Vault);
                    self.banner = Some((false, message));
                    self.refresh_from_daemon();
                }
                Ok(RpcResponse::Error { message }) | Err(message) => {
                    self.banner = Some((true, message));
                }
                _ => {}
            },
            AsyncRpcKind::Sync => match ev.result {
                Ok(RpcResponse::Ok { .. }) => {
                    self.last_sync_error = false;
                    if self
                        .banner
                        .as_ref()
                        .is_some_and(|(is_err, msg)| *is_err && is_sync_relogin_guidance(msg))
                    {
                        self.banner = None;
                    }
                    self.refresh_from_daemon();
                }
                Ok(RpcResponse::SyncError {
                    message,
                    sync_revision,
                    relogin_required,
                }) => {
                    // Compare the daemon-assigned sync_revision directly against the latest
                    // observed revision so an intervening earlier tray sync success can never
                    // suppress a newer UI sync failure, while a strictly newer tray sync success
                    // still suppresses a stale failure.
                    if sync_revision >= self.last_seen_sync_revision {
                        self.last_seen_sync_revision = sync_revision;
                        self.last_sync_error = true;
                        if relogin_required {
                            self.banner = Some((true, message));
                        }
                    }
                }
                Ok(RpcResponse::Error { .. }) | Err(_) | Ok(_) => {
                    let superseded_by_success = self.last_seen_sync_revision
                        != self.pending_sync_base_revision
                        && !self.last_sync_error;
                    if !superseded_by_success {
                        self.last_sync_error = true;
                    }
                }
            },
            AsyncRpcKind::CheckUpdate => match ev.result {
                Ok(RpcResponse::Update(u)) => {
                    self.banner = Some((
                        false,
                        match u.available_version {
                            Some(v) => format!("发现新版本 v{v}（当前 v{}）", u.current_version),
                            None => format!("已是最新版本 v{}", u.current_version),
                        },
                    ));
                    self.refresh_from_daemon();
                }
                Ok(RpcResponse::Error { message }) | Err(message) => {
                    self.banner = Some((true, message));
                }
                _ => {}
            },
            AsyncRpcKind::ApplyUpdate => match ev.result {
                Ok(RpcResponse::Ok { message }) => {
                    self.update_handoff_confirming = None;
                    self.pending_update_versions = None;
                    self.banner = Some((false, message));
                    self.pending_quit = true;
                }
                Ok(RpcResponse::Error { message }) => {
                    self.update_handoff_confirming = None;
                    self.pending_update_versions = None;
                    self.banner = Some((true, message));
                }
                Err(message) => {
                    // Transport failure may mean the daemon already committed the update and
                    // shut down before the client finished reading the reply. Probe briefly for
                    // the replacement daemon before surfacing a disconnect error, comparing
                    // against the pre-update daemon version and expected target version.
                    let (pre_daemon_version, expected_version) = self
                        .pending_update_versions
                        .clone()
                        .unwrap_or_else(|| (UI_VERSION.to_string(), None));
                    let min_bg_generation = self.bg_status_generation;
                    self.update_handoff_confirming = Some(UpdateHandoffConfirm {
                        started_at: Instant::now(),
                        min_bg_generation,
                        pre_daemon_version,
                        expected_version,
                        original_error: message,
                    });
                    self.banner = Some((false, "后台服务正在重启，正在确认新版本状态…".into()));
                    self.last_session_check = Instant::now();
                    self.spawn_background_status_poll();
                }
                _ => {}
            },
            AsyncRpcKind::BackgroundStatus => {}
        }
    }

    pub(crate) fn do_login(&mut self) {
        if self.busy_label.is_some() {
            return;
        }
        self.invalidate_pending_login_if_identity_changed();

        let email = self.email_input.text.trim().to_string();
        if email.is_empty() {
            self.editing_account = true;
            self.banner = Some((true, "请输入邮箱账号".into()));
            return;
        }
        if self.password_input.text.is_empty() {
            self.banner = Some((true, "请输入主密码".into()));
            return;
        }
        let server_url = match normalize_server_url(&self.server_url) {
            Ok(url) => url,
            Err(msg) => {
                self.banner = Some((true, msg));
                return;
            }
        };
        self.server_url = server_url.clone();
        self.server_dropdown_open = false;
        self.cancel_custom_server_editor();

        // Mask password immediately on submit and clear one-time TOTP code.
        self.show_password = false;
        self.password_input.set_revealed(false);
        let pw = self.password_input.text.clone();
        let totp_raw = Zeroizing::new(std::mem::take(&mut self.totp_input.text));
        self.totp_input = single_line_edit("", false);
        let totp_trimmed = totp_raw.trim().to_string();

        self.pending_login_identity = Some((
            server_url.trim_end_matches('/').to_string(),
            email.clone(),
        ));

        let req = RpcRequest::Login {
            server_url,
            email,
            master_password: SecretString(pw),
            totp_code: (!totp_trimmed.is_empty()).then(|| SecretString(totp_trimmed)),
        };
        self.spawn_async_rpc("正在派生密钥并登录同步…", AsyncRpcKind::Login, req);
    }

    pub(crate) fn do_hello_unlock(&mut self) {
        if self.busy_label.is_some() {
            return;
        }
        let fg = vkey_win::hello::foreground_hwnd();
        let hwnd = (fg != 0).then_some(fg);
        self.spawn_async_rpc(
            "正在等待 Windows Hello 验证…",
            AsyncRpcKind::HelloUnlock,
            RpcRequest::UnlockWithHello { hwnd },
        );
    }

    pub(crate) fn do_lock(&mut self) {
        if self.is_update_handoff_active() {
            return;
        }
        match self.rpc(RpcRequest::Lock) {
            Ok(RpcResponse::Ok { message }) => {
                self.wipe_vault_view();
                self.banner = Some((false, message));
                self.refresh_from_daemon();
            }
            Ok(RpcResponse::Error { message }) | Err(message) => {
                self.wipe_vault_view();
                self.banner = Some((true, message));
            }
            _ => {}
        }
    }

    pub(crate) fn do_sync(&mut self) {
        if self.busy_label.is_some() {
            return;
        }
        self.last_sync_error = false;
        self.pending_sync_base_revision = self.last_seen_sync_revision;
        self.spawn_async_rpc("正在同步密码库…", AsyncRpcKind::Sync, RpcRequest::Sync);
    }

    pub(crate) fn update_config(&mut self, mutate: impl FnOnce(&mut VkeyConfig)) {
        if self.is_update_handoff_active() {
            return;
        }
        let prev = self.config.clone();
        mutate(&mut self.config);
        match self.rpc(RpcRequest::UpdateSettings {
            config: self.config.clone(),
        }) {
            Ok(RpcResponse::Ok { message }) => self.banner = Some((false, message)),
            Ok(RpcResponse::Error { message }) | Err(message) => {
                // Strictly roll back if UpdateSettings failed, even when GetSettings also fails.
                if let Ok(RpcResponse::Settings(cfg)) = self.rpc(RpcRequest::GetSettings) {
                    self.config = cfg;
                } else {
                    self.config = prev;
                }
                self.banner = Some((true, message));
            }
            _ => {
                self.config = prev;
                self.banner = Some((true, "保存设置时收到非预期的后台响应，已回滚".into()));
            }
        }
    }

    pub(crate) fn do_clear_cache(&mut self) {
        if self.busy_label.is_some() {
            return;
        }
        self.confirm_clear_cache = false;
        match self.rpc(RpcRequest::ClearCache) {
            Ok(RpcResponse::Ok { message }) => {
                self.last_sync_error = false;
                self.last_sync_display_key = None;
                self.banner = Some((false, message));
                self.refresh_from_daemon();
            }
            Ok(RpcResponse::Error { message }) | Err(message) => self.banner = Some((true, message)),
            _ => {}
        }
    }

    pub(crate) fn do_logout(&mut self) {
        if self.busy_label.is_some() {
            return;
        }
        self.confirm_logout = false;
        self.clear_sensitive_inputs();
        match self.rpc(RpcRequest::Logout) {
            Ok(RpcResponse::Ok { message }) => {
                self.wipe_vault_view();
                self.editing_account = true;
                self.banner = Some((false, message));
                self.refresh_from_daemon();
            }
            Ok(RpcResponse::Error { message }) | Err(message) => self.banner = Some((true, message)),
            _ => {}
        }
    }

    pub(crate) fn do_check_update(&mut self) {
        self.spawn_async_rpc(
            "正在检查更新…",
            AsyncRpcKind::CheckUpdate,
            RpcRequest::CheckUpdate,
        );
    }

    pub(crate) fn do_apply_update(&mut self) {
        if self.busy_label.is_some() || self.is_update_handoff_active() {
            return;
        }
        // Snapshot the current daemon version and expected target version before sending
        // `ApplyUpdate` so transport-error confirmation never misinterprets a pre-existing
        // UI/daemon version mismatch as a completed upgrade.
        let pre_daemon_ver = self
            .status
            .as_ref()
            .map(|st| st.update.current_version.trim().trim_start_matches('v'))
            .filter(|v| !v.is_empty())
            .unwrap_or(UI_VERSION)
            .to_string();
        let expected_ver = self
            .status
            .as_ref()
            .and_then(|st| st.update.available_version.as_deref())
            .map(|v| v.trim().trim_start_matches('v'))
            .filter(|v| !v.is_empty())
            .map(ToOwned::to_owned);
        self.pending_update_versions = Some((pre_daemon_ver, expected_ver));

        // Clear any decrypted vault items and sensitive inputs from UI memory immediately before
        // starting the update so no sensitive data can linger while session polling is paused.
        self.folders.clear();
        self.items.clear();
        self.vault_view_cleared_for_update = true;
        self.selected_item_id = None;
        self.selected_detail = None;
        self.detail_password_revealed = false;
        self.copy_toast = None;
        self.clear_sensitive_inputs();
        self.spawn_async_rpc(
            "正在下载并验签更新…",
            AsyncRpcKind::ApplyUpdate,
            RpcRequest::ApplyUpdate,
        );
    }
}

pub fn view(s: &UiState, cx: &mut Cx<UiState>) -> El {
    let p = Palette::resolve(s.config.theme_mode, cx.system_dark());
    match s.screen {
        Screen::Unlock => screen_unlock::view_unlock(s, &p),
        Screen::Vault => screen_vault::view_vault(s, &p),
        Screen::Settings => screen_settings::view_settings(s, &p),
    }
}

fn setup_session_watchdog(s: &mut UiState, waker: Waker) {
    s.waker = Some(waker.clone());
    std::thread::spawn(move || {
        loop {
            std::thread::sleep(Duration::from_secs(1));
            waker();
        }
    });
}

fn current_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn is_sync_relogin_guidance(msg: &str) -> bool {
    msg.contains("登录会话已过期") && msg.contains("重新登录")
}

pub(crate) const fn relative_sync_time(last_sync_at: u64, now_secs: u64) -> RelativeSyncTime {
    if last_sync_at > now_secs.saturating_add(60) {
        return RelativeSyncTime::ClockSkew;
    }
    let elapsed = now_secs.saturating_sub(last_sync_at);
    if elapsed < 60 {
        RelativeSyncTime::JustNow
    } else if elapsed < 3600 {
        RelativeSyncTime::Minutes(elapsed / 60)
    } else if elapsed < 86_400 {
        RelativeSyncTime::Hours(elapsed / 3600)
    } else {
        RelativeSyncTime::Days(elapsed / 86_400)
    }
}

pub(crate) fn format_last_sync(last_sync_at: u64, now_secs: u64) -> String {
    match relative_sync_time(last_sync_at, now_secs) {
        RelativeSyncTime::JustNow => "上次同步 刚刚".to_string(),
        RelativeSyncTime::Minutes(m) => format!("上次同步 {m} 分钟前"),
        RelativeSyncTime::Hours(h) => format!("上次同步 {h} 小时前"),
        RelativeSyncTime::Days(d) => format!("上次同步 {d} 天前"),
        RelativeSyncTime::ClockSkew => "已同步 · 时钟偏差".to_string(),
    }
}

pub(crate) fn poll_session_watchdog(s: &mut UiState, _now: f64, tx: &mut Tx) -> bool {
    let dirty = poll_session_watchdog_at(s, current_unix_secs());
    if s.pending_quit {
        tx.quit();
    }
    dirty
}

pub(crate) fn poll_session_watchdog_at(s: &mut UiState, now_sec: u64) -> bool {
    let mut dirty = false;
    while let Ok(ev) = s.rpc_rx.try_recv() {
        s.handle_async_rpc_event(ev);
        dirty = true;
    }

    // If the user edits server or email while a 2FA password is held, drop it immediately.
    if s.screen == Screen::Unlock && s.pending_login_identity.is_some() {
        let had_pw = !s.password_input.text.is_empty() || s.need_totp;
        s.invalidate_pending_login_if_identity_changed();
        if had_pw && s.pending_login_identity.is_none() {
            dirty = true;
        }
    }

    // Keep right-hand detail panel synced when search query changes.
    if s.screen == Screen::Vault && s.search_input.text != s.last_search_query {
        s.last_search_query = s.search_input.text.clone();
        s.ensure_valid_selection();
        dirty = true;
    }

    // Auto-dismiss copy toast after TTL.
    if let Some((_, shown_at)) = &s.copy_toast
        && shown_at.elapsed() >= COPY_TOAST_TTL
    {
        s.copy_toast = None;
        dirty = true;
    }

    // Refresh TOTP countdown & code every second while viewing an item with TOTP.
    if s.screen == Screen::Vault
        && s.selected_detail.as_ref().is_some_and(VaultItem::has_totp)
        && now_sec != s.last_totp_tick
    {
        s.last_totp_tick = now_sec;
        dirty = true;
    }

    // Revalidate daemon session BEFORE computing sync pill display state so tray sync /
    // external cache clears are reflected on the very same watchdog tick.
    // During an update handoff, pause destructive session checks (UI vault secrets were already
    // cleared on `do_apply_update`), and if confirming a transport disconnect, poll briefly for
    // the replacement daemon version.
    if let Some(confirm) = s.update_handoff_confirming.clone() {
        if confirm.started_at.elapsed() >= Duration::from_secs(5) {
            s.update_handoff_confirming = None;
            s.pending_update_versions = None;
            s.status = None;
            s.banner = Some((true, confirm.original_error));
            dirty = true;
        } else if s.last_session_check.elapsed() >= Duration::from_millis(500) {
            s.last_session_check = Instant::now();
            s.spawn_background_status_poll();
        }
    } else if !s.is_update_handoff_active() {
        let has_live_session =
            s.active_session_id.is_some() || s.selected_detail.is_some() || !s.items.is_empty();
        if has_live_session {
            if s.last_session_check.elapsed() >= Duration::from_secs(2)
                && !s.verify_active_session()
            {
                dirty = true;
            }
        } else if s.last_session_check.elapsed() >= Duration::from_secs(5) {
            s.last_session_check = Instant::now();
            s.spawn_background_status_poll();
        }
    }

    // Refresh sync badge whenever timestamp, relative bucket, failure state, or revision changes.
    if matches!(s.screen, Screen::Vault | Screen::Settings) {
        let next_key = s.current_sync_display_key(now_sec);
        if s.last_sync_display_key != Some(next_key) {
            s.last_sync_display_key = Some(next_key);
            dirty = true;
        }
    }

    // Ensure daemon version / mismatch changes always trigger a redraw on every screen.
    let observed_ver = s
        .status
        .as_ref()
        .map(|st| st.update.current_version.trim().to_string());
    if s.last_observed_daemon_version != observed_ver {
        s.last_observed_daemon_version = observed_ver;
        dirty = true;
    }

    dirty
}

pub(crate) fn handle_global_key(s: &mut UiState, ev: &KeyEvent, tx: &mut Tx) -> bool {
    if s.screen == Screen::Vault && ev.is_command('k') {
        tx.focus("vault-search-input", true);
        return true;
    }
    if ev.key == Key::Escape {
        match s.screen {
            Screen::Unlock => {
                if s.server_dropdown_open {
                    s.server_dropdown_open = false;
                    return true;
                }
                if s.custom_server_open {
                    s.cancel_custom_server_editor();
                    return true;
                }
                if s.banner.is_some() {
                    s.banner = None;
                    return true;
                }
            }
            Screen::Vault => {
                if !s.search_input.text.is_empty() {
                    s.clear_search();
                    return true;
                }
                if s.copy_toast.is_some() {
                    s.copy_toast = None;
                    return true;
                }
                if s.banner.is_some() {
                    s.banner = None;
                    return true;
                }
            }
            Screen::Settings => {
                if s.is_update_handoff_active() {
                    return true;
                }
                if s.confirm_clear_cache || s.confirm_logout {
                    s.confirm_clear_cache = false;
                    s.confirm_logout = false;
                    return true;
                }
                if s.banner.is_some() {
                    s.banner = None;
                    return true;
                }
                s.return_from_settings();
                return true;
            }
        }
    }
    false
}

/// Launches the on-demand Rune GPU window; returns (and terminates `vkey-ui`) when the window closes.
pub fn run() {
    if let Err(err) = rune::set_app_icon(APP_ICON_PNG) {
        tracing::warn!(%err, "failed to set window/taskbar app icon");
    }
    let mut spec = AppSpec::<UiState>::new(
        vkey_win::startup::UI_WINDOW_TITLE,
        (1040.0, 680.0),
        UiState::default,
        view,
    );
    spec.min_size = Some((900.0, 580.0));
    spec.setup = Some(setup_session_watchdog);
    spec.poll = Some(poll_session_watchdog);
    spec.on_key = Some(handle_global_key);
    rune::run(spec);
}

#[cfg(test)]
mod tests {
    use super::*;
    use rune::{Env, Runtime};
    use vkey_core::ThemeMode;

    fn sample_state(screen: Screen) -> UiState {
        let item_ssh = VaultItem {
            id: "ssh-1".into(),
            kind: VaultItemKind::SshKey,
            name: "Work Ed25519".into(),
            folder_id: None,
            favorite: true,
            revision_date: Some("2026-12-30".into()),
            notes: None,
            username: None,
            password: None,
            totp_secret: None,
            uris: vec![],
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
            ssh_algorithm: Some("ssh-ed25519".into()),
            ssh_fingerprint: Some("SHA256:test".into()),
            ssh_public_key: Some("ssh-ed25519 AAAA test".into()),
        };
        let item_login = VaultItem {
            id: "login-1".into(),
            kind: VaultItemKind::Login,
            name: "GitHub Enterprise".into(),
            folder_id: None,
            favorite: false,
            revision_date: None,
            notes: Some("YubiKey".into()),
            username: Some("alice@studio.dev".into()),
            password: Some("super-secret-pw".into()),
            totp_secret: Some("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ".into()),
            uris: vec!["https://github.com".into()],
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
        let summaries = vec![item_ssh.summary(), item_login.summary()];
        let (rpc_tx, rpc_rx) = mpsc::channel();
        UiState {
            ctl_pipe: Some("/tmp/nonexistent-vkey-test.sock".into()),
            ipc_token_path: std::path::PathBuf::from("/tmp/nonexistent-vkey-test.token"),
            screen,
            status: None,
            active_session_id: None,
            last_session_check: Instant::now(),
            folders: vec![],
            items: summaries,
            filter: VaultFilter::All,
            selected_item_id: Some("ssh-1".into()),
            selected_detail: Some(item_ssh),
            search_input: single_line_edit("", false),
            last_search_query: String::new(),
            detail_password_revealed: false,
            copy_toast: None,
            last_totp_tick: 0,
            config: VkeyConfig::default(),
            server_url: vkey_core::config::DEFAULT_SERVER_URL.to_string(),
            custom_server_draft: single_line_edit("", false),
            email_input: single_line_edit("alice@studio.dev", false),
            password_input: single_line_edit("", true),
            show_password: false,
            totp_input: single_line_edit("", false),
            need_totp: false,
            pending_login_identity: None,
            server_dropdown_open: false,
            custom_server_open: false,
            editing_account: false,
            confirm_clear_cache: false,
            confirm_logout: false,
            banner: None,
            daemon_version_mismatch: None,
            dismissed_mismatch_version: None,
            last_observed_daemon_version: None,
            last_sync_error: false,
            last_seen_sync_revision: 0,
            pending_sync_base_revision: 0,
            last_sync_display_key: None,
            busy_label: None,
            busy_kind: None,
            bg_status_in_flight: false,
            bg_status_generation: 0,
            pending_quit: false,
            vault_view_cleared_for_update: false,
            pending_update_versions: None,
            update_handoff_confirming: None,
            rpc_generation: 0,
            update_rpc_generation: 0,
            rpc_tx,
            rpc_rx,
            waker: None,
        }
    }

    #[test]
    fn unlock_screen_toggles_server_dropdown_and_password_visibility() {
        let env = Env {
            system_dark: false,
            scale: 1.0,
        };
        let mut rt = Runtime::new(sample_state(Screen::Unlock), view, (1040.0, 680.0), env);
        rt.frame(0.0);
        let (x, y) = rt.find("server-toggle-btn").unwrap();
        rt.pointer_down(x, y);
        rt.pointer_up(x, y);
        rt.frame(1.0 / 60.0);
        assert!(rt.state.server_dropdown_open);

        let (px, py) = rt.find("toggle-password-btn").unwrap();
        rt.pointer_down(px, py);
        rt.pointer_up(px, py);
        rt.frame(1.0 / 60.0);
        assert!(rt.state.show_password);
    }

    #[test]
    fn unlock_password_input_masks_one_dot_per_char_not_multiline_mask() {
        let mut st = sample_state(Screen::Unlock);
        st.password_input = single_line_edit("a", true);
        let env = Env {
            system_dark: false,
            scale: 1.0,
        };
        let mut rt = Runtime::new(st, view, (1040.0, 680.0), env);
        rt.frame(0.0);
        assert!(!rt.state.password_input.is_hidden_multiline());
        let (x, y) = rt.find("input-password").unwrap();
        rt.pointer_down(x, y);
        rt.pointer_up(x, y);
        rt.frame(1.0 / 60.0);
        // Verify typing another char keeps single-line per-char bullet masking.
        rt.key(KeyEvent {
            key: Key::Text("b".into()),
            mods: rune::Mods::default(),
        });
        rt.frame(1.0 / 60.0);
        assert_eq!(rt.state.password_input.text, "ab");
        assert!(!rt.state.password_input.is_hidden_multiline());
    }

    #[test]
    fn vault_screen_switches_items_and_opens_settings() {
        let env = Env {
            system_dark: true,
            scale: 1.0,
        };
        let mut rt = Runtime::new(sample_state(Screen::Vault), view, (1040.0, 680.0), env);
        rt.frame(0.0);
        assert_eq!(rt.state.config.theme_mode, ThemeMode::System);

        let (x, y) = rt.find("item-login-1").unwrap();
        rt.pointer_down(x, y);
        rt.pointer_up(x, y);
        rt.frame(1.0 / 60.0);
        assert_eq!(rt.state.selected_item_id.as_deref(), Some("login-1"));

        let (sx, sy) = rt.find("hdr-settings").unwrap();
        rt.pointer_down(sx, sy);
        rt.pointer_up(sx, sy);
        rt.frame(1.0 / 60.0);
        assert_eq!(rt.state.screen, Screen::Settings);
    }

    #[test]
    fn wipe_vault_view_clears_all_secrets_and_returns_to_unlock() {
        let mut st = sample_state(Screen::Vault);
        st.active_session_id = Some(42);
        st.search_input = single_line_edit("secret-query", false);
        st.last_search_query = "secret-query".into();
        st.filter = VaultFilter::Folder("f-1".into());
        st.password_input = single_line_edit("pw", true);
        st.show_password = true;
        st.totp_input = single_line_edit("123456", false);
        st.need_totp = true;
        st.pending_login_identity = Some((
            "https://vault.bitwarden.com".into(),
            "alice@studio.dev".into(),
        ));
        st.set_copy_toast("已复制密码".into());
        st.busy_label = Some("正在同步…");
        st.busy_kind = Some(AsyncRpcKind::Sync);
        let gen_before = st.rpc_generation;

        st.wipe_vault_view();

        assert!(st.items.is_empty());
        assert!(st.selected_detail.is_none());
        assert!(st.selected_item_id.is_none());
        assert!(st.active_session_id.is_none());
        assert!(st.search_input.text.is_empty());
        assert!(st.last_search_query.is_empty());
        assert_eq!(st.filter, VaultFilter::All);
        assert!(st.password_input.text.is_empty());
        assert!(!st.show_password);
        assert!(st.totp_input.text.is_empty());
        assert!(!st.need_totp);
        assert!(st.pending_login_identity.is_none());
        assert!(st.copy_toast.is_none());
        assert!(st.busy_label.is_none());
        assert!(st.busy_kind.is_none());
        assert_ne!(st.rpc_generation, gen_before);
        assert_eq!(st.screen, Screen::Unlock);
    }

    #[test]
    fn normalize_server_url_validates_schemes_hosts_ipv6_and_ports() {
        assert_eq!(
            normalize_server_url("").unwrap(),
            vkey_core::config::DEFAULT_SERVER_URL
        );
        assert_eq!(
            normalize_server_url("HTTPS://Vault.Example.COM:8443/TenantA/").unwrap(),
            "https://vault.example.com:8443/TenantA"
        );
        assert_eq!(
            normalize_server_url("vault.example.com").unwrap(),
            "https://vault.example.com"
        );
        assert_eq!(
            normalize_server_url("http://[::1]:8080/").unwrap(),
            "http://[::1]:8080"
        );

        for bad in [
            "ftp://example.com",
            "http:/example.com",
            "https://",
            "https://user@example.com",
            "https://[invalid]",
            "https://example.com:+443",
            "https://example.com:0",
            "https://example.com:abc",
            "https://-bad.example.com",
            "https://bad-.example.com",
            "https://example .com",
        ] {
            assert!(
                normalize_server_url(bad).is_err(),
                "expected invalid url to fail: {bad}"
            );
        }
    }

    #[test]
    fn login_validation_and_2fa_retention_fail_closed() {
        let mut st = sample_state(Screen::Unlock);
        st.email_input = single_line_edit("", false);
        st.password_input = single_line_edit("secret", true);
        st.do_login();
        assert!(st.banner.as_ref().is_some_and(|(err, _)| *err));
        assert!(st.busy_label.is_none());

        st.email_input = single_line_edit("alice@studio.dev", false);
        st.password_input = single_line_edit("", true);
        st.do_login();
        assert!(st.banner.as_ref().is_some_and(|(err, _)| *err));
        assert!(st.busy_label.is_none());

        // Simulate 2FA challenge retaining password bound to identity, then clearing on identity change.
        st.password_input = single_line_edit("my-master-pw", true);
        st.show_password = true;
        st.pending_login_identity = Some((
            "https://vault.bitwarden.com".into(),
            "alice@studio.dev".into(),
        ));
        let gen1 = st.rpc_generation;
        st.handle_async_rpc_event(AsyncRpcEvent {
            generation: gen1,
            kind: AsyncRpcKind::Login,
            result: Ok(RpcResponse::TwoFactorRequired {
                providers: vec!["0".into()],
            }),
        });
        assert!(st.need_totp);
        assert!(!st.show_password);
        assert_eq!(st.password_input.text, "my-master-pw");

        // Changing server URL invalidates held password.
        st.set_server_url("https://vault.bitwarden.eu");
        assert!(st.password_input.text.is_empty());
        assert!(!st.need_totp);

        // Unexpected Login response fails closed and wipes password.
        st.password_input = single_line_edit("my-master-pw", true);
        st.need_totp = true;
        let gen2 = st.rpc_generation;
        st.handle_async_rpc_event(AsyncRpcEvent {
            generation: gen2,
            kind: AsyncRpcKind::Login,
            result: Ok(RpcResponse::Keys(vec![])),
        });
        assert!(st.password_input.text.is_empty());
        assert!(!st.need_totp);
        assert!(st.banner.as_ref().is_some_and(|(err, _)| *err));
    }

    #[test]
    fn custom_server_draft_cancel_preserves_confirmed_server_url() {
        let mut st = sample_state(Screen::Unlock);
        let original = st.server_url.clone();
        st.open_custom_server_editor();
        assert!(st.custom_server_open);
        assert_eq!(st.server_url, original);

        st.custom_server_draft = single_line_edit("https://unconfirmed.example.com", false);
        let mut tx = Tx::default();
        let esc = KeyEvent {
            key: Key::Escape,
            mods: rune::Mods::default(),
        };
        assert!(handle_global_key(&mut st, &esc, &mut tx));
        assert!(!st.custom_server_open);
        assert_eq!(st.server_url, original);
        assert!(st.custom_server_draft.text.is_empty());
    }

    #[test]
    fn async_rpc_generation_discards_stale_sync_and_login_responses() {
        // Stale sync response arriving after lock must be ignored.
        let mut st = sample_state(Screen::Vault);
        st.busy_label = Some("正在同步…");
        st.busy_kind = Some(AsyncRpcKind::Sync);
        let stale_gen = st.rpc_generation;
        st.wipe_vault_view();
        st.banner = Some((false, "已锁定".into()));
        st.handle_async_rpc_event(AsyncRpcEvent {
            generation: stale_gen,
            kind: AsyncRpcKind::Sync,
            result: Ok(RpcResponse::Ok {
                message: "同步成功".into(),
            }),
        });
        assert_eq!(st.screen, Screen::Unlock);
        assert_eq!(st.banner.as_ref().map(|(_, m)| m.as_str()), Some("已锁定"));

        // Stale 2FA response arriving after identity changed must be ignored.
        let mut st2 = sample_state(Screen::Unlock);
        st2.busy_kind = Some(AsyncRpcKind::Login);
        st2.busy_label = Some("登录中…");
        st2.pending_login_identity = Some((
            "https://vault.bitwarden.com".into(),
            "alice@studio.dev".into(),
        ));
        let login_gen = st2.rpc_generation;
        st2.set_server_url("https://vault.bitwarden.eu");
        st2.handle_async_rpc_event(AsyncRpcEvent {
            generation: login_gen,
            kind: AsyncRpcKind::Login,
            result: Ok(RpcResponse::TwoFactorRequired {
                providers: vec!["0".into()],
            }),
        });
        // Stale Login Ok response arriving after direct email edit (before watchdog tick) must be ignored.
        let mut st3 = sample_state(Screen::Unlock);
        st3.busy_kind = Some(AsyncRpcKind::Login);
        st3.busy_label = Some("登录中…");
        st3.email_input = single_line_edit("alice@studio.dev", false);
        st3.password_input = single_line_edit("pw", true);
        st3.pending_login_identity = Some((
            "https://vault.bitwarden.com".into(),
            "alice@studio.dev".into(),
        ));
        let login_gen3 = st3.rpc_generation;
        st3.email_input = single_line_edit("bob@studio.dev", false);
        st3.handle_async_rpc_event(AsyncRpcEvent {
            generation: login_gen3,
            kind: AsyncRpcKind::Login,
            result: Ok(RpcResponse::Ok {
                message: "已解锁".into(),
            }),
        });
        assert_eq!(st3.screen, Screen::Unlock);
        assert!(st3.password_input.text.is_empty());
        assert!(st3.pending_login_identity.is_none());
    }

    #[test]
    fn settings_update_rolls_back_on_rpc_failure_and_deleted_folder_resets_filter() {
        let mut st = sample_state(Screen::Settings);
        assert!(!st.config.lock_on_suspend);
        st.update_config(|cfg| cfg.lock_on_suspend = true);
        // ctl_pipe points to nonexistent socket -> UpdateSettings & GetSettings both fail -> must roll back!
        assert!(!st.config.lock_on_suspend);
        assert!(st.banner.as_ref().is_some_and(|(err, _)| *err));

        st.folders = vec![VaultFolder {
            id: "f-keep".into(),
            name: "Keep".into(),
        }];
        st.filter = VaultFilter::Folder("f-deleted".into());
        st.ensure_valid_filter();
        assert_eq!(st.filter, VaultFilter::All);
    }

    #[test]
    fn minimum_window_size_renders_all_screens_with_reachable_controls() {
        let env = Env {
            system_dark: true,
            scale: 1.0,
        };
        for screen in [Screen::Unlock, Screen::Vault, Screen::Settings] {
            let mut rt = Runtime::new(sample_state(screen), view, (900.0, 580.0), env);
            rt.frame(0.0);
            match screen {
                Screen::Unlock => {
                    let (x, y) = rt.find("unlock-submit-btn").unwrap();
                    assert!(x > 0.0 && x < 900.0 && y > 0.0 && y < 580.0);
                }
                Screen::Vault => {
                    let (x, y) = rt.find("vault-search-input").unwrap();
                    assert!(x > 0.0 && x < 900.0 && y > 0.0 && y < 580.0);
                }
                Screen::Settings => {
                    let (x, y) = rt.find("btn-back-vault").unwrap();
                    assert!(x > 0.0 && x < 900.0 && y > 0.0 && y < 580.0);
                }
            }
        }
    }

    #[test]
    fn vault_screen_handles_many_items_card_cvv_and_search_sync() {
        let mut st = sample_state(Screen::Vault);
        let card_item = VaultItem {
            id: "card-1".into(),
            kind: VaultItemKind::Card,
            name: "Corporate Visa".into(),
            folder_id: None,
            favorite: true,
            revision_date: Some("2026-12-30".into()),
            notes: Some("Travel expenses".into()),
            username: None,
            password: None,
            totp_secret: None,
            uris: vec![],
            cardholder_name: Some("Alice".into()),
            card_brand: Some("Visa".into()),
            card_number: Some("4242424242424242".into()),
            card_exp_month: Some("12".into()),
            card_exp_year: Some("2029".into()),
            card_code: Some("987".into()),
            identity_full_name: None,
            identity_email: None,
            identity_phone: None,
            identity_company: None,
            ssh_algorithm: None,
            ssh_fingerprint: None,
            ssh_public_key: None,
        };
        st.items.push(card_item.summary());
        for i in 0..30 {
            st.items.push(VaultItemSummary {
                id: format!("extra-{i}"),
                kind: VaultItemKind::SecureNote,
                name: format!("Note #{i} with a very long title to test truncation"),
                subtitle: "安全笔记".into(),
                avatar_initials: "N".into(),
                folder_id: None,
                favorite: false,
                has_totp: false,
                ssh_algorithm: None,
                ssh_fingerprint: None,
                ssh_public_key: None,
                revision_date: None,
            });
        }
        st.selected_item_id = Some("card-1".into());
        st.selected_detail = Some(card_item);

        let env = Env {
            system_dark: false,
            scale: 1.0,
        };
        let mut rt = Runtime::new(st, view, (1040.0, 680.0), env);
        rt.frame(0.0);
        // Card CVV reveal button must exist.
        assert!(rt.find("toggle-card-cvv").is_some());

        // Search change syncs selection and clears stale toast.
        rt.state.set_copy_toast("已复制卡号到剪贴板".into());
        rt.state.search_input = single_line_edit("GitHub", false);
        let mut tx = Tx::default();
        assert!(poll_session_watchdog(&mut rt.state, 0.0, &mut tx));
        assert_eq!(rt.state.selected_item_id.as_deref(), Some("login-1"));
        assert!(rt.state.copy_toast.is_none());
    }

    #[test]
    fn watchdog_refreshes_totp_and_expires_copy_toast() {
        let mut st = sample_state(Screen::Vault);
        let login_item = VaultItem {
            id: "login-1".into(),
            kind: VaultItemKind::Login,
            name: "GitHub".into(),
            folder_id: None,
            favorite: false,
            revision_date: None,
            notes: None,
            username: Some("alice".into()),
            password: Some("pw".into()),
            totp_secret: Some("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ".into()),
            uris: vec![],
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
        st.selected_item_id = Some("login-1".into());
        st.selected_detail = Some(login_item);
        st.last_totp_tick = 0;
        st.copy_toast = Some(("已复制".into(), Instant::now() - Duration::from_secs(5)));

        let mut tx = Tx::default();
        assert!(poll_session_watchdog(&mut st, 0.0, &mut tx));
        assert!(st.copy_toast.is_none());
        assert!(st.last_totp_tick > 0);
    }

    #[test]
    fn settings_screen_inline_confirm_is_mutually_exclusive_and_cancellable() {
        let mut st = sample_state(Screen::Settings);
        st.status = Some(DaemonStatus {
            unlocked: true,
            session_id: Some(1),
            email: "alice@studio.dev".into(),
            server_url: vkey_core::config::DEFAULT_SERVER_URL.into(),
            key_count: 1,
            item_count: 2,
            cache_bytes: 2048,
            last_sync_at: Some(1_700_000_000),
            last_sync_failed: false,
            sync_revision: 1,
            agent_pipe: vkey_ipc::AgentPipeStatus::Listening {
                pipe_name: r"\\.\pipe\openssh-ssh-agent".into(),
            },
            windows_hello_available: true,
            windows_hello_enabled: true,
            has_dpapi_wrapped_key: true,
            session_monitor_active: true,
            update: vkey_ipc::UpdateInfo {
                current_version: "0.1.0".into(),
                available_version: None,
                release_notes: None,
                ready_to_apply: false,
            },
        });

        let env = Env {
            system_dark: true,
            scale: 1.0,
        };
        let mut rt = Runtime::new(st, view, (1040.0, 680.0), env);
        rt.frame(0.0);

        let (cx, cy) = rt.find("btn-clear-cache").unwrap();
        rt.pointer_down(cx, cy);
        rt.pointer_up(cx, cy);
        rt.frame(1.0 / 60.0);
        assert!(rt.state.confirm_clear_cache);
        assert!(!rt.state.confirm_logout);

        let (lx, ly) = rt.find("btn-logout").unwrap();
        rt.pointer_down(lx, ly);
        rt.pointer_up(lx, ly);
        rt.frame(1.0 / 60.0);
        assert!(!rt.state.confirm_clear_cache);
        assert!(rt.state.confirm_logout);

        let (kx, ky) = rt.find("btn-cancel-logout").unwrap();
        rt.pointer_down(kx, ky);
        rt.pointer_up(kx, ky);
        rt.frame(1.0 / 60.0);
        assert!(!rt.state.confirm_logout);
    }

    #[test]
    fn global_shortcuts_ctrl_k_and_escape_work() {
        let mut st = sample_state(Screen::Vault);
        let mut tx = Tx::default();
        let ctrl_k = KeyEvent {
            key: Key::Command('k'),
            mods: rune::Mods::default(),
        };
        assert!(handle_global_key(&mut st, &ctrl_k, &mut tx));

        st.search_input = single_line_edit("abc", false);
        let esc = KeyEvent {
            key: Key::Escape,
            mods: rune::Mods::default(),
        };
        assert!(handle_global_key(&mut st, &esc, &mut tx));
        assert!(st.search_input.text.is_empty());
    }

    #[test]
    fn format_last_sync_covers_all_relative_ranges_and_clock_skew() {
        assert_eq!(format_last_sync(1_000, 1_000), "上次同步 刚刚");
        assert_eq!(format_last_sync(1_000, 1_059), "上次同步 刚刚");
        // Small forward skew (<= 60s) treated as JustNow
        assert_eq!(format_last_sync(1_060, 1_000), "上次同步 刚刚");
        // Large forward skew (> 60s) explicitly reported as clock skew
        assert_eq!(format_last_sync(1_061, 1_000), "已同步 · 时钟偏差");
        assert_eq!(format_last_sync(90_000, 1_000), "已同步 · 时钟偏差");
        assert_eq!(format_last_sync(1_000, 1_060), "上次同步 1 分钟前");
        assert_eq!(format_last_sync(1_000, 4_599), "上次同步 59 分钟前");
        assert_eq!(format_last_sync(1_000, 4_600), "上次同步 1 小时前");
        assert_eq!(format_last_sync(1_000, 87_399), "上次同步 23 小时前");
        assert_eq!(format_last_sync(1_000, 87_400), "上次同步 1 天前");
        assert_eq!(format_last_sync(1_000, 260_200), "上次同步 3 天前");
    }

    #[test]
    fn sync_pill_priority_colors_rendering_and_watchdog_transitions() {
        let p = Palette::light();
        let base_ts = 1_750_000_000u64;
        let mut st = sample_state(Screen::Vault);
        st.status = Some(DaemonStatus {
            unlocked: true,
            session_id: Some(7),
            email: "alice@studio.dev".into(),
            server_url: vkey_core::config::DEFAULT_SERVER_URL.into(),
            key_count: 1,
            item_count: 2,
            cache_bytes: 1024,
            last_sync_at: None,
            last_sync_failed: false,
            sync_revision: 0,
            // Even when SSH pipe has a conflict, sync pill must stay dedicated to sync state.
            agent_pipe: vkey_ipc::AgentPipeStatus::Conflict {
                pipe_name: r"\\.\pipe\openssh-ssh-agent".into(),
                openssh_service_running: true,
                message: "occupied".into(),
            },
            windows_hello_available: false,
            windows_hello_enabled: false,
            has_dpapi_wrapped_key: false,
            session_monitor_active: true,
            update: vkey_ipc::UpdateInfo {
                current_version: UI_VERSION.into(),
                available_version: None,
                release_notes: None,
                ready_to_apply: false,
            },
        });

        // 1. Never synced
        assert_eq!(
            st.sync_pill_content_at(&p, base_ts),
            ("尚未同步".to_string(), p.on_surface_variant)
        );

        // 2. While syncing -> amber warning dot
        st.busy_label = Some("正在同步密码库…");
        st.busy_kind = Some(AsyncRpcKind::Sync);
        assert_eq!(
            st.sync_pill_content_at(&p, base_ts),
            ("正在同步…".to_string(), p.warning)
        );

        // 3. Sync failure -> red error dot, NO external banner for ordinary network error
        let gen_err = st.rpc_generation;
        st.handle_async_rpc_event(AsyncRpcEvent {
            generation: gen_err,
            kind: AsyncRpcKind::Sync,
            result: Ok(RpcResponse::Error {
                message: "network timeout".into(),
            }),
        });
        assert!(st.last_sync_error);
        assert!(st.banner.is_none());
        assert_eq!(
            st.sync_pill_content_at(&p, base_ts),
            ("同步失败".to_string(), p.error)
        );

        // 3b. Intervening earlier tray sync succeeds (rev 1) before queued UI sync fails (rev 2):
        // SyncError with rev 2 >= last_seen_sync_revision (1) MUST still surface re-login banner.
        st.pending_sync_base_revision = 0;
        let mut earlier_tray_ok = st.status.clone().unwrap();
        earlier_tray_ok.last_sync_at = Some(base_ts);
        earlier_tray_ok.last_sync_failed = false;
        earlier_tray_ok.sync_revision = 1;
        st.apply_daemon_status(earlier_tray_ok);
        let gen_relogin = st.rpc_generation;
        st.handle_async_rpc_event(AsyncRpcEvent {
            generation: gen_relogin,
            kind: AsyncRpcKind::Sync,
            result: Ok(RpcResponse::SyncError {
                message: "登录会话已过期（401），当前本地会话缺少刷新令牌，请锁定后使用主密码重新登录以启用自动续期".into(),
                sync_revision: 2,
                relogin_required: true,
            }),
        });
        assert!(st.last_sync_error);
        assert_eq!(st.last_seen_sync_revision, 2);
        assert!(matches!(
            st.banner,
            Some((true, ref msg)) if msg.contains("登录会话已过期") && msg.contains("重新登录")
        ));

        // 4. Newer tray sync succeeds in background (sync_revision = 3, last_sync_failed = false)
        // -> clears UI last_sync_error AND clears stale re-login banner, showing green dot.
        let mut updated = st.status.clone().unwrap();
        updated.last_sync_at = Some(base_ts);
        updated.last_sync_failed = false;
        updated.sync_revision = 3;
        st.apply_daemon_status(updated);
        assert!(!st.last_sync_error);
        assert!(st.banner.is_none());
        assert_eq!(
            st.sync_pill_content_at(&p, base_ts + 30),
            ("上次同步 刚刚".to_string(), p.secondary)
        );

        // 5. Out-of-order stale UI SyncError (rev 2 < 3) does NOT overwrite newer tray sync success
        let stale_err_gen = st.rpc_generation;
        st.handle_async_rpc_event(AsyncRpcEvent {
            generation: stale_err_gen,
            kind: AsyncRpcKind::Sync,
            result: Ok(RpcResponse::SyncError {
                message: "登录会话已过期（401），请锁定后使用主密码重新登录".into(),
                sync_revision: 2,
                relogin_required: true,
            }),
        });
        assert!(!st.last_sync_error);
        assert!(st.banner.is_none());
        assert_eq!(
            st.sync_pill_content_at(&p, base_ts + 30),
            ("上次同步 刚刚".to_string(), p.secondary)
        );

        // 5b. Non-relogin SyncError (relogin_required == false) NEVER displays raw message in banner
        let non_relogin_gen = st.rpc_generation;
        st.handle_async_rpc_event(AsyncRpcEvent {
            generation: non_relogin_gen,
            kind: AsyncRpcKind::Sync,
            result: Ok(RpcResponse::SyncError {
                message: "登录会话已过期 重新登录 spoofed server error".into(),
                sync_revision: 4,
                relogin_required: false,
            }),
        });
        assert!(st.last_sync_error);
        assert!(st.banner.is_none());

        // 6. Missing ctl_pipe on sync clears stale banner and marks sync error
        st.ctl_pipe = None;
        st.banner = Some((false, "stale banner".into()));
        st.do_sync();
        assert!(st.banner.is_none());
        assert!(st.last_sync_error);
        assert_eq!(
            st.sync_pill_content_at(&p, base_ts + 30),
            ("同步失败".to_string(), p.error)
        );

        // Clear error for watchdog boundary tests
        let mut cleared = st.status.clone().unwrap();
        cleared.sync_revision = 2;
        cleared.last_sync_failed = false;
        st.apply_daemon_status(cleared);

        // 7. Watchdog time boundary transitions & same-bucket no-op
        st.last_sync_display_key = None;
        assert!(poll_session_watchdog_at(&mut st, base_ts + 59));
        // Still in JustNow bucket -> no extra dirty
        assert!(!poll_session_watchdog_at(&mut st, base_ts + 59));
        // Cross 59s -> 60s (JustNow -> Minutes(1)) -> dirty
        assert!(poll_session_watchdog_at(&mut st, base_ts + 60));
        // Still in Minutes(1) bucket -> no extra dirty
        assert!(!poll_session_watchdog_at(&mut st, base_ts + 90));
        // Cross 3599s -> 3600s (Minutes(59) -> Hours(1)) -> dirty
        assert!(poll_session_watchdog_at(&mut st, base_ts + 3599));
        assert!(poll_session_watchdog_at(&mut st, base_ts + 3600));
        // Cross 86399s -> 86400s (Hours(23) -> Days(1)) -> dirty
        assert!(poll_session_watchdog_at(&mut st, base_ts + 86_399));
        assert!(poll_session_watchdog_at(&mut st, base_ts + 86_400));

        // 8. Some -> None (external cache clear) marks dirty
        let mut cleared_cache = st.status.clone().unwrap();
        cleared_cache.last_sync_at = None;
        cleared_cache.sync_revision = 3;
        st.apply_daemon_status(cleared_cache);
        assert!(poll_session_watchdog_at(&mut st, base_ts + 86_400));
        assert!(!poll_session_watchdog_at(&mut st, base_ts + 86_401));

        // 9. Real UI rendering on Vault & Settings at 900x580 min window size with long label:
        //    sync-status-pill and ALL toolbar actions stay within bounds, ordered left-to-right,
        //    and no external banner is rendered.
        let mut long_days = st.status.clone().unwrap();
        long_days.last_sync_at = Some(1);
        long_days.sync_revision = 4;
        st.apply_daemon_status(long_days);
        let env = Env {
            system_dark: false,
            scale: 1.0,
        };

        let mut vault_state = sample_state(Screen::Vault);
        vault_state.status = st.status.clone();
        vault_state.last_seen_sync_revision = st.last_seen_sync_revision;
        let mut vrt = Runtime::new(vault_state, view, (900.0, 580.0), env);
        vrt.frame(0.0);
        let vault_rects = [
            vrt.presented("vault-search-input").unwrap().0,
            vrt.presented("sync-status-pill").unwrap().0,
            vrt.presented("hdr-sync").unwrap().0,
            vrt.presented("hdr-lock").unwrap().0,
            vrt.presented("hdr-settings").unwrap().0,
        ];
        for [x, y, w, h] in vault_rects {
            assert!(x >= 0.0 && y >= 0.0 && w > 0.0 && h > 0.0);
            assert!(x + w <= 900.0 && y + h <= 100.0);
        }
        // Badge must remain readable and not crushed
        assert!(vault_rects[1][2] >= 80.0);
        // Adjacent toolbar controls must not overlap horizontally
        for pair in vault_rects.windows(2) {
            assert!(pair[0][0] + pair[0][2] <= pair[1][0] + 0.5);
        }
        assert!(vrt.find("vault-banner").is_none());

        let mut settings_state = sample_state(Screen::Settings);
        settings_state.status = st.status.clone();
        settings_state.last_seen_sync_revision = st.last_seen_sync_revision;
        let mut srt = Runtime::new(settings_state, view, (900.0, 580.0), env);
        srt.frame(0.0);
        let settings_rects = [
            srt.presented("btn-back-vault").unwrap().0,
            srt.presented("sync-status-pill").unwrap().0,
            srt.presented("set-sync").unwrap().0,
            srt.presented("set-lock").unwrap().0,
        ];
        for [x, y, w, h] in settings_rects {
            assert!(x >= 0.0 && y >= 0.0 && w > 0.0 && h > 0.0);
            assert!(x + w <= 900.0 && y + h <= 100.0);
        }
        assert!(settings_rects[1][2] >= 80.0);
        for pair in settings_rects.windows(2) {
            assert!(pair[0][0] + pair[0][2] <= pair[1][0] + 0.5);
        }
        assert!(srt.find("settings-banner").is_none());
    }

    #[test]
    fn sync_success_fails_closed_when_post_sync_daemon_refresh_fails() {
        let mut st = sample_state(Screen::Vault);
        st.active_session_id = Some(99);
        st.busy_label = Some("正在同步密码库…");
        st.busy_kind = Some(AsyncRpcKind::Sync);
        let rpc_gen = st.rpc_generation;

        // ctl_pipe points to nonexistent socket -> refresh_from_daemon() fails -> must fail closed!
        st.handle_async_rpc_event(AsyncRpcEvent {
            generation: rpc_gen,
            kind: AsyncRpcKind::Sync,
            result: Ok(RpcResponse::Ok {
                message: "同步完成".into(),
            }),
        });
        assert_eq!(st.screen, Screen::Unlock);
        assert!(st.items.is_empty());
        assert!(st.selected_detail.is_none());
    }

    #[cfg(unix)]
    #[test]
    fn sync_success_event_refreshes_daemon_status_without_showing_banner() {
        use std::io::{Read, Write};
        use std::os::unix::net::UnixListener;
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, Ordering};
        use vkey_ipc::{
            IpcRequestEnvelope, IpcResponseEnvelope, compute_server_proof, verify_client_proof,
        };

        struct TempDirGuard(std::path::PathBuf);
        impl Drop for TempDirGuard {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }

        let unique_nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let temp_dir = TempDirGuard(std::env::temp_dir().join(format!(
            "vkey-ui-sync-test-{}-{unique_nanos}",
            std::process::id()
        )));
        std::fs::create_dir_all(&temp_dir.0).unwrap();

        let sock_path = temp_dir.0.join("ctl.sock");
        let token_path = temp_dir.0.join("ipc.token");
        let test_token = "unit-test-sync-token-0123456789abcdef";
        std::fs::write(&token_path, test_token).unwrap();

        let listener = UnixListener::bind(&sock_path).unwrap();
        listener.set_nonblocking(true).unwrap();

        let stop = Arc::new(AtomicBool::new(false));
        let stop_srv = stop.clone();
        let synced_ts = current_unix_secs();
        let server_handle = std::thread::spawn(move || {
            let deadline = Instant::now() + Duration::from_secs(5);
            let mut handled = 0usize;
            while handled < 3 && !stop_srv.load(Ordering::Relaxed) && Instant::now() < deadline {
                let mut stream = match listener.accept() {
                    Ok((s, _)) => s,
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(5));
                        continue;
                    }
                    Err(e) => panic!("accept failed: {e}"),
                };
                stream.set_nonblocking(false).unwrap();
                stream
                    .set_read_timeout(Some(Duration::from_secs(2)))
                    .unwrap();
                stream
                    .set_write_timeout(Some(Duration::from_secs(2)))
                    .unwrap();

                let mut len_buf = [0u8; 4];
                stream.read_exact(&mut len_buf).unwrap();
                let mut buf = vec![0u8; u32::from_be_bytes(len_buf) as usize];
                stream.read_exact(&mut buf).unwrap();
                let IpcRequestEnvelope::Challenge { client_nonce } =
                    serde_json::from_slice(&buf).unwrap()
                else {
                    panic!("expected challenge");
                };
                let server_nonce = "srv-nonce-1234";
                let proof = compute_server_proof(test_token, &client_nonce, server_nonce);
                let resp1 = serde_json::to_vec(&IpcResponseEnvelope::ChallengeResponse {
                    server_nonce: server_nonce.into(),
                    server_proof: proof,
                })
                .unwrap();
                stream.write_all(&(resp1.len() as u32).to_be_bytes()).unwrap();
                stream.write_all(&resp1).unwrap();

                stream.read_exact(&mut len_buf).unwrap();
                let mut buf2 = vec![0u8; u32::from_be_bytes(len_buf) as usize];
                stream.read_exact(&mut buf2).unwrap();
                let IpcRequestEnvelope::Call {
                    client_proof,
                    request_json,
                } = serde_json::from_slice(&buf2).unwrap()
                else {
                    panic!("expected call");
                };
                assert!(verify_client_proof(
                    test_token,
                    &client_nonce,
                    server_nonce,
                    &request_json.0,
                    &client_proof
                ));
                let req: RpcRequest = serde_json::from_str(&request_json.0).unwrap();
                let response = match req {
                    RpcRequest::Status => RpcResponse::Status(DaemonStatus {
                        unlocked: true,
                        session_id: Some(99),
                        email: "alice@studio.dev".into(),
                        server_url: vkey_core::config::DEFAULT_SERVER_URL.into(),
                        key_count: 1,
                        item_count: 0,
                        cache_bytes: 256,
                        last_sync_at: Some(synced_ts),
                        last_sync_failed: false,
                        sync_revision: 5,
                        agent_pipe: vkey_ipc::AgentPipeStatus::Listening {
                            pipe_name: r"\\.\pipe\openssh-ssh-agent".into(),
                        },
                        windows_hello_available: false,
                        windows_hello_enabled: false,
                        has_dpapi_wrapped_key: false,
                        session_monitor_active: true,
                        update: vkey_ipc::UpdateInfo {
                            current_version: UI_VERSION.into(),
                            available_version: None,
                            release_notes: None,
                            ready_to_apply: false,
                        },
                    }),
                    RpcRequest::GetSettings => RpcResponse::Settings(VkeyConfig::default()),
                    RpcRequest::ListVault => RpcResponse::Vault {
                        folders: vec![],
                        items: vec![],
                    },
                    other => panic!("unexpected rpc: {other:?}"),
                };
                let resp2 = serde_json::to_vec(&IpcResponseEnvelope::Response { response }).unwrap();
                stream.write_all(&(resp2.len() as u32).to_be_bytes()).unwrap();
                stream.write_all(&resp2).unwrap();
                handled += 1;
            }
            assert_eq!(handled, 3, "expected Status, GetSettings, and ListVault RPCs");
        });

        let mut st = sample_state(Screen::Vault);
        st.ctl_pipe = Some(sock_path.to_string_lossy().into_owned());
        st.ipc_token_path = token_path;
        st.active_session_id = Some(99);
        st.last_sync_error = true;
        st.busy_label = Some("正在同步密码库…");
        st.busy_kind = Some(AsyncRpcKind::Sync);
        let rpc_gen = st.rpc_generation;

        st.handle_async_rpc_event(AsyncRpcEvent {
            generation: rpc_gen,
            kind: AsyncRpcKind::Sync,
            result: Ok(RpcResponse::Ok {
                message: "同步完成".into(),
            }),
        });

        stop.store(true, Ordering::Relaxed);
        server_handle.join().unwrap();

        assert!(st.banner.is_none());
        assert!(!st.last_sync_error);
        assert_eq!(st.last_seen_sync_revision, 5);
        assert_eq!(
            st.status.as_ref().and_then(|s| s.last_sync_at),
            Some(synced_ts)
        );
        let p = Palette::light();
        assert_eq!(
            st.sync_pill_content_at(&p, synced_ts),
            ("上次同步 刚刚".to_string(), p.secondary)
        );
    }

    #[test]
    fn apply_update_ok_marks_ui_for_clean_quit() {
        let mut st = sample_state(Screen::Settings);
        st.busy_label = Some("正在下载并验证更新…");
        st.busy_kind = Some(AsyncRpcKind::ApplyUpdate);
        let update_gen = st.update_rpc_generation;

        st.handle_async_rpc_event(AsyncRpcEvent {
            generation: update_gen,
            kind: AsyncRpcKind::ApplyUpdate,
            result: Ok(RpcResponse::Ok {
                message: "更新已验证并替换，正在重启 vkey-daemon".into(),
            }),
        });

        assert!(st.pending_quit);
        assert!(matches!(st.banner, Some((false, _))));
    }

    #[test]
    fn apply_update_response_survives_session_invalidation_wipe() {
        let mut st = sample_state(Screen::Settings);
        st.active_session_id = Some(42);
        st.update_rpc_generation = 7;
        st.busy_label = Some("正在下载并验证更新…");
        st.busy_kind = Some(AsyncRpcKind::ApplyUpdate);

        // Daemon locks vault during update handoff, triggering wipe_vault_view() before
        // ApplyUpdate Ok is processed by the UI. Busy state must be preserved for ApplyUpdate.
        st.wipe_vault_view();
        assert_eq!(st.busy_kind, Some(AsyncRpcKind::ApplyUpdate));
        assert!(st.busy_label.is_some());

        st.handle_async_rpc_event(AsyncRpcEvent {
            generation: 7,
            kind: AsyncRpcKind::ApplyUpdate,
            result: Ok(RpcResponse::Ok {
                message: "更新已验证并替换，正在重启 vkey-daemon".into(),
            }),
        });

        assert!(st.pending_quit);
        assert!(st.busy_kind.is_none());
        assert!(st.busy_label.is_none());
    }

    #[test]
    fn apply_update_error_keeps_ui_open() {
        let mut st = sample_state(Screen::Settings);
        st.busy_label = Some("正在下载并验证更新…");
        st.busy_kind = Some(AsyncRpcKind::ApplyUpdate);
        let update_gen = st.update_rpc_generation;

        st.handle_async_rpc_event(AsyncRpcEvent {
            generation: update_gen,
            kind: AsyncRpcKind::ApplyUpdate,
            result: Ok(RpcResponse::Error {
                message: "验签失败".into(),
            }),
        });

        assert!(!st.pending_quit);
        assert_eq!(st.banner, Some((true, "验签失败".into())));
    }

    #[test]
    fn watchdog_skips_session_check_during_apply_update_and_pending_quit() {
        let mut st = sample_state(Screen::Settings);
        st.active_session_id = Some(42);
        st.last_session_check = Instant::now() - Duration::from_secs(10);
        st.busy_label = Some("正在下载并验签更新…");
        st.busy_kind = Some(AsyncRpcKind::ApplyUpdate);

        // Even though ctl_pipe points to a nonexistent socket and 10s elapsed, watchdog must
        // NOT call verify_active_session() or show a disconnect error during ApplyUpdate.
        poll_session_watchdog_at(&mut st, 1_700_000_000);
        assert_eq!(st.screen, Screen::Settings);
        assert_eq!(st.active_session_id, Some(42));
        assert!(st.banner.is_none());

        // Once ApplyUpdate succeeds and sets pending_quit, watchdog must continue skipping polls.
        st.busy_label = None;
        st.busy_kind = None;
        st.pending_quit = true;
        poll_session_watchdog_at(&mut st, 1_700_000_001);
        assert_eq!(st.screen, Screen::Settings);
        assert_eq!(st.active_session_id, Some(42));
        assert!(st.banner.is_none());

        // Once neither ApplyUpdate nor pending_quit is active, watchdog resumes fail-closed checks.
        st.pending_quit = false;
        poll_session_watchdog_at(&mut st, 1_700_000_002);
        assert_eq!(st.screen, Screen::Unlock);
        assert!(st.active_session_id.is_none());
        assert!(st.banner.as_ref().is_some_and(|(is_err, _)| *is_err));
    }

    #[test]
    fn do_apply_update_clears_sensitive_vault_view_and_blocks_navigation() {
        let mut st = sample_state(Screen::Settings);
        st.active_session_id = Some(42);
        assert!(!st.items.is_empty());
        assert!(st.selected_detail.is_some());

        st.do_apply_update();
        assert!(st.items.is_empty());
        assert!(st.selected_detail.is_none());
        assert!(st.selected_item_id.is_none());
        assert_eq!(st.screen, Screen::Settings);
        assert!(st.is_update_handoff_active());

        // Attempting to return to vault during update handoff must be a no-op.
        st.return_from_settings();
        assert_eq!(st.screen, Screen::Settings);
    }

    #[test]
    fn apply_update_transport_error_confirms_replacement_daemon_and_quits() {
        let mut st = sample_state(Screen::Settings);
        st.busy_label = Some("正在下载并验签更新…");
        st.busy_kind = Some(AsyncRpcKind::ApplyUpdate);
        let update_gen = st.update_rpc_generation;

        // Simulate BrokenPipe during daemon shutdown handoff.
        st.handle_async_rpc_event(AsyncRpcEvent {
            generation: update_gen,
            kind: AsyncRpcKind::ApplyUpdate,
            result: Err("无法连接 vkey-daemon: broken pipe".into()),
        });
        assert!(!st.pending_quit);
        assert!(st.update_handoff_confirming.is_some());
        assert!(matches!(st.banner, Some((false, _))));

        // Replacement daemon comes up with a newer version -> UI confirms and quits cleanly.
        let new_status = DaemonStatus {
            unlocked: false,
            session_id: None,
            email: "alice@studio.dev".into(),
            server_url: vkey_core::config::DEFAULT_SERVER_URL.into(),
            key_count: 0,
            item_count: 0,
            cache_bytes: 0,
            last_sync_at: None,
            last_sync_failed: false,
            sync_revision: 0,
            agent_pipe: vkey_ipc::AgentPipeStatus::Listening {
                pipe_name: r"\\.\pipe\openssh-ssh-agent".into(),
            },
            windows_hello_available: false,
            windows_hello_enabled: false,
            has_dpapi_wrapped_key: false,
            session_monitor_active: true,
            update: vkey_ipc::UpdateInfo {
                current_version: "9.9.9".into(),
                available_version: None,
                release_notes: None,
                ready_to_apply: false,
            },
        };
        st.handle_async_rpc_event(AsyncRpcEvent {
            generation: st.bg_status_generation,
            kind: AsyncRpcKind::BackgroundStatus,
            result: Ok(RpcResponse::Status(new_status)),
        });
        assert!(st.pending_quit);
        assert!(st.update_handoff_confirming.is_none());
        assert!(matches!(st.banner, Some((false, _))));
    }

    #[test]
    fn apply_update_transport_error_ignores_stale_status_and_surfaces_after_grace() {
        let mut st = sample_state(Screen::Settings);
        st.bg_status_generation = 10;
        st.bg_status_in_flight = true; // Simulate an older poll already in flight.
        st.busy_label = Some("正在下载并验签更新…");
        st.busy_kind = Some(AsyncRpcKind::ApplyUpdate);
        let update_gen = st.update_rpc_generation;

        st.handle_async_rpc_event(AsyncRpcEvent {
            generation: update_gen,
            kind: AsyncRpcKind::ApplyUpdate,
            result: Err("无法连接 vkey-daemon: timeout".into()),
        });
        assert!(st.update_handoff_confirming.is_some());

        let same_status = DaemonStatus {
            unlocked: false,
            session_id: None,
            email: "alice@studio.dev".into(),
            server_url: vkey_core::config::DEFAULT_SERVER_URL.into(),
            key_count: 0,
            item_count: 0,
            cache_bytes: 0,
            last_sync_at: None,
            last_sync_failed: false,
            sync_revision: 0,
            agent_pipe: vkey_ipc::AgentPipeStatus::Listening {
                pipe_name: r"\\.\pipe\openssh-ssh-agent".into(),
            },
            windows_hello_available: false,
            windows_hello_enabled: false,
            has_dpapi_wrapped_key: false,
            session_monitor_active: true,
            update: vkey_ipc::UpdateInfo {
                current_version: UI_VERSION.into(),
                available_version: None,
                release_notes: None,
                ready_to_apply: false,
            },
        };

        // 1. Stale poll (generation 10 <= min_gen 10) must be ignored even if elapsed time passed.
        st.update_handoff_confirming = Some(UpdateHandoffConfirm {
            started_at: Instant::now() - Duration::from_secs(3),
            min_bg_generation: 10,
            pre_daemon_version: UI_VERSION.into(),
            expected_version: Some("9.9.9".into()),
            original_error: "无法连接 vkey-daemon: timeout".into(),
        });
        st.handle_async_rpc_event(AsyncRpcEvent {
            generation: 10,
            kind: AsyncRpcKind::BackgroundStatus,
            result: Ok(RpcResponse::Status(same_status.clone())),
        });
        assert!(st.update_handoff_confirming.is_some());
        assert!(!st.pending_quit);

        // 2. Fresh poll (generation > 10) after grace window confirms same version still running.
        st.handle_async_rpc_event(AsyncRpcEvent {
            generation: st.bg_status_generation,
            kind: AsyncRpcKind::BackgroundStatus,
            result: Ok(RpcResponse::Status(same_status)),
        });
        assert!(!st.pending_quit);
        assert!(st.update_handoff_confirming.is_none());
        assert_eq!(st.banner, Some((true, "无法连接 vkey-daemon: timeout".into())));
    }

    #[test]
    fn apply_update_confirmation_does_not_misread_preexisting_version_mismatch_as_success() {
        let mut st = sample_state(Screen::Settings);
        // Simulate UI running UI_VERSION while daemon was already on 8.8.8, updating to 9.9.9.
        let mut mismatched_daemon = DaemonStatus {
            unlocked: false,
            session_id: None,
            email: "alice@studio.dev".into(),
            server_url: vkey_core::config::DEFAULT_SERVER_URL.into(),
            key_count: 0,
            item_count: 0,
            cache_bytes: 0,
            last_sync_at: None,
            last_sync_failed: false,
            sync_revision: 0,
            agent_pipe: vkey_ipc::AgentPipeStatus::Listening {
                pipe_name: r"\\.\pipe\openssh-ssh-agent".into(),
            },
            windows_hello_available: false,
            windows_hello_enabled: false,
            has_dpapi_wrapped_key: false,
            session_monitor_active: true,
            update: vkey_ipc::UpdateInfo {
                current_version: "8.8.8".into(),
                available_version: Some("9.9.9".into()),
                release_notes: None,
                ready_to_apply: true,
            },
        };
        st.status = Some(mismatched_daemon.clone());
        st.do_apply_update();
        let update_gen = st.update_rpc_generation;

        st.handle_async_rpc_event(AsyncRpcEvent {
            generation: update_gen,
            kind: AsyncRpcKind::ApplyUpdate,
            result: Err("无法连接 vkey-daemon: broken pipe".into()),
        });
        let Some(ref mut confirm) = st.update_handoff_confirming else {
            panic!("expected confirmation state");
        };
        assert_eq!(confirm.pre_daemon_version, "8.8.8");
        assert_eq!(confirm.expected_version.as_deref(), Some("9.9.9"));
        confirm.started_at = Instant::now() - Duration::from_secs(3);

        // Old daemon 8.8.8 still responds (despite != UI_VERSION): must NOT treat as upgraded!
        st.handle_async_rpc_event(AsyncRpcEvent {
            generation: st.bg_status_generation,
            kind: AsyncRpcKind::BackgroundStatus,
            result: Ok(RpcResponse::Status(mismatched_daemon.clone())),
        });
        assert!(!st.pending_quit);
        assert!(st.update_handoff_confirming.is_none());
        assert_eq!(
            st.banner,
            Some((true, "无法连接 vkey-daemon: broken pipe".into()))
        );

        // Now verify target version 9.9.9 DOES confirm upgrade and quits cleanly.
        st.update_handoff_confirming = Some(UpdateHandoffConfirm {
            started_at: Instant::now(),
            min_bg_generation: st.bg_status_generation,
            pre_daemon_version: "8.8.8".into(),
            expected_version: Some("9.9.9".into()),
            original_error: "无法连接 vkey-daemon: broken pipe".into(),
        });
        st.bg_status_generation += 1;
        mismatched_daemon.update.current_version = "9.9.9".into();
        st.handle_async_rpc_event(AsyncRpcEvent {
            generation: st.bg_status_generation,
            kind: AsyncRpcKind::BackgroundStatus,
            result: Ok(RpcResponse::Status(mismatched_daemon)),
        });
        assert!(st.pending_quit);
        assert!(st.update_handoff_confirming.is_none());
    }

    #[test]
    fn daemon_version_mismatch_is_independent_of_banner_and_triggers_watchdog_redraw() {
        let mut st = sample_state(Screen::Settings);
        st.banner = Some((false, "已复制密码".into()));
        let mut daemon_st = DaemonStatus {
            unlocked: true,
            session_id: Some(1),
            email: "alice@studio.dev".into(),
            server_url: "https://vault.bitwarden.com".into(),
            key_count: 1,
            item_count: 1,
            cache_bytes: 128,
            last_sync_at: None,
            last_sync_failed: false,
            sync_revision: 0,
            agent_pipe: vkey_ipc::AgentPipeStatus::Listening {
                pipe_name: r"\\.\pipe\openssh-ssh-agent".into(),
            },
            windows_hello_available: false,
            windows_hello_enabled: false,
            has_dpapi_wrapped_key: false,
            session_monitor_active: true,
            update: vkey_ipc::UpdateInfo {
                current_version: "9.9.9".into(),
                available_version: None,
                release_notes: None,
                ready_to_apply: false,
            },
        };

        st.apply_daemon_status(daemon_st.clone());
        // Independent mismatch state is recorded without being masked by or overwriting `banner`.
        assert_eq!(st.daemon_version_mismatch.as_deref(), Some("9.9.9"));
        assert_eq!(st.banner, Some((false, "已复制密码".into())));
        assert!(format_version_mismatch_banner("9.9.9").contains("系统托盘完全退出"));
        assert!(poll_session_watchdog_at(&mut st, 1_700_000_000));
        assert!(!poll_session_watchdog_at(&mut st, 1_700_000_000));
        assert_eq!(
            screen_settings::format_settings_version(Some("9.9.9")),
            format!("v{UI_VERSION}（后台 v9.9.9）")
        );
        assert_eq!(
            screen_settings::format_settings_version(None),
            format!("v{UI_VERSION}")
        );
        assert_eq!(
            screen_settings::format_settings_version(Some("  ")),
            format!("v{UI_VERSION}")
        );

        // Dismissing mismatch keeps it dismissed across repeated refreshes of the same version,
        // but reappears if the daemon version changes to another mismatched version.
        st.dismiss_version_mismatch();
        assert!(st.daemon_version_mismatch.is_none());
        st.apply_daemon_status(daemon_st.clone());
        assert!(st.daemon_version_mismatch.is_none());
        daemon_st.update.current_version = "9.9.10".into();
        st.apply_daemon_status(daemon_st.clone());
        assert_eq!(st.daemon_version_mismatch.as_deref(), Some("9.9.10"));

        // Once daemon version matches UI_VERSION again, mismatch clears and watchdog redraws.
        daemon_st.update.current_version = UI_VERSION.into();
        st.apply_daemon_status(daemon_st);
        assert!(st.daemon_version_mismatch.is_none());
        assert!(poll_session_watchdog_at(&mut st, 1_700_000_000));
        assert_eq!(
            screen_settings::format_settings_version(Some(UI_VERSION)),
            format!("v{UI_VERSION}")
        );
    }

    #[test]
    fn app_icon_png_asset_decodes_in_rune() {
        assert!(APP_ICON_PNG.starts_with(b"\x89PNG\r\n\x1a\n"));
        assert!(rune::set_app_icon(APP_ICON_PNG).is_ok());
    }
}
