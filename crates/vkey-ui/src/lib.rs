//! `vkey-ui`: On-demand GPU-rendered UI built with `anomalyco/rune`,
//! 1:1 matched to the 3 Stitch screens (`UnlockLogin`, `VaultMain`, `Settings`).
//! Exits completely on window close so wgpu and GPU driver memory are never resident in the background.

mod components;
mod icons;
mod screen_settings;
mod screen_unlock;
mod screen_vault;
mod theme;

use rune::{AppSpec, Cursor, Cx, Drag, El, Key, KeyEvent, Phase, TextEdit, Tx, Waker};
use std::collections::HashSet;
use std::sync::mpsc::{self, Receiver, Sender};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use theme::Palette;
use vkey_core::config::{
    DEFAULT_VAULT_LIST_WIDTH, DEFAULT_VAULT_SIDEBAR_WIDTH, MAX_VAULT_LIST_WIDTH,
    MAX_VAULT_SIDEBAR_WIDTH, MIN_VAULT_INSPECTOR_WIDTH, MIN_VAULT_LIST_WIDTH,
    MIN_VAULT_SIDEBAR_WIDTH,
};
use vkey_core::{UiLayoutPrefs, VaultFolder, VaultItem, VaultItemKind, VaultItemSummary, VkeyConfig};
use vkey_ipc::{DaemonStatus, RpcRequest, RpcResponse, SecretString, control_pipe_name, send_ctl_request};
use vkey_win::pipe::current_user_sid;
use zeroize::{Zeroize, Zeroizing};

const COPY_TOAST_TTL: Duration = Duration::from_secs(3);
const UPDATE_UP_TO_DATE_TTL: Duration = Duration::from_secs(3);
pub(crate) const UI_VERSION: &str = vkey_core::APP_VERSION;
const APP_ICON_PNG: &[u8] = include_bytes!("../../../assets/vkey-icon.png");
pub(crate) const VAULT_DIVIDER_WIDTH: f32 = 1.0;
pub(crate) const VAULT_SPLITTER_HIT_WIDTH: f32 = 8.0;
/// Matches Rune's 4 pt click-run slop so 1-3 px hand jitter during the first click of a
/// double-click never starts a drag or mutates adjacent columns.
pub(crate) const VAULT_SPLITTER_DRAG_THRESHOLD: f32 = 4.0;

fn window_width_changed(current: f32, started: f32) -> bool {
    current.is_finite()
        && current > 0.0
        && started.is_finite()
        && started > 0.0
        && ((current - started).abs() >= 1.0
            || (vault_fixed_budget(current) - vault_fixed_budget(started)).abs() >= 0.5)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum VaultSplitter {
    Left,
    Right,
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct SplitterDragState {
    pub(crate) splitter: VaultSplitter,
    pub(crate) start_sidebar_width: f32,
    pub(crate) start_list_width: f32,
    pub(crate) preview_sidebar_width: f32,
    pub(crate) preview_list_width: f32,
    pub(crate) list_cascaded: bool,
    pub(crate) moved_horizontally: bool,
    pub(crate) window_width: f32,
}

pub(crate) fn vault_fixed_budget(window_width: f32) -> f32 {
    let avail = (window_width - 2.0 * VAULT_DIVIDER_WIDTH).floor().max(0.0);
    (avail - MIN_VAULT_INSPECTOR_WIDTH).floor().max(0.0)
}

pub(crate) fn resolve_vault_column_widths(
    window_width: f32,
    desired_sidebar: f32,
    desired_list: f32,
) -> (f32, f32) {
    let mut sidebar = if desired_sidebar.is_finite() {
        desired_sidebar
            .clamp(MIN_VAULT_SIDEBAR_WIDTH, MAX_VAULT_SIDEBAR_WIDTH)
            .round()
    } else {
        DEFAULT_VAULT_SIDEBAR_WIDTH
    };
    let mut list = if desired_list.is_finite() {
        desired_list
            .clamp(MIN_VAULT_LIST_WIDTH, MAX_VAULT_LIST_WIDTH)
            .round()
    } else {
        DEFAULT_VAULT_LIST_WIDTH
    };
    if !window_width.is_finite() || window_width <= 0.0 {
        return (sidebar, list);
    }
    let max_fixed = vault_fixed_budget(window_width);
    let total_fixed = sidebar + list;
    if total_fixed > max_fixed {
        let mut excess = total_fixed - max_fixed;
        let list_shrink = (list - MIN_VAULT_LIST_WIDTH).max(0.0).min(excess);
        list -= list_shrink;
        excess -= list_shrink;
        if excess > 0.0 {
            let sidebar_shrink = (sidebar - MIN_VAULT_SIDEBAR_WIDTH).max(0.0).min(excess);
            sidebar -= sidebar_shrink;
        }
    }
    (sidebar, list)
}

pub(crate) fn format_version_mismatch_banner(daemon_version: &str) -> String {
    format!(
        "界面版本 ({}) 与后台服务版本 ({}) 不一致，请从系统托盘完全退出 VKey 后重新启动",
        vkey_core::format_display_version(UI_VERSION),
        vkey_core::format_display_version(daemon_version)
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
    UpdateItem,
    DeleteItem,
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

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum VaultSort {
    #[default]
    Recent,
    NameAsc,
    NameDesc,
}

impl VaultSort {
    pub fn label(self) -> &'static str {
        match self {
            Self::Recent => "最近修改",
            Self::NameAsc => "名称 A-Z",
            Self::NameDesc => "名称 Z-A",
        }
    }
}

pub(crate) struct VaultEditDraft {
    pub(crate) session_id: u64,
    pub(crate) item_id: String,
    pub(crate) kind: VaultItemKind,
    pub(crate) original_revision_date: Option<String>,
    pub(crate) name: TextEdit,
    pub(crate) folder_id: Option<String>,
    pub(crate) folder_dropdown_open: bool,
    pub(crate) username: TextEdit,
    pub(crate) password: TextEdit,
    pub(crate) password_revealed: bool,
    pub(crate) totp_secret: TextEdit,
    pub(crate) uri: TextEdit,
    pub(crate) notes: TextEdit,
    pub(crate) cardholder_name: TextEdit,
    pub(crate) card_brand: TextEdit,
    pub(crate) card_number: TextEdit,
    pub(crate) card_exp_month: TextEdit,
    pub(crate) card_exp_year: TextEdit,
    pub(crate) card_code: TextEdit,
    pub(crate) identity_full_name: TextEdit,
    pub(crate) identity_email: TextEdit,
    pub(crate) identity_phone: TextEdit,
    pub(crate) identity_company: TextEdit,
}

impl VaultEditDraft {
    pub(crate) fn from_item(session_id: u64, item: &VaultItem) -> Self {
        let mut notes = TextEdit::new(item.notes.as_deref().unwrap_or(""));
        notes.set_single_line(false);
        Self {
            session_id,
            item_id: item.id.clone(),
            kind: item.kind,
            original_revision_date: item.revision_date.clone(),
            name: single_line_edit(&item.name, false),
            folder_id: item.folder_id.clone(),
            folder_dropdown_open: false,
            username: single_line_edit(item.username.as_deref().unwrap_or(""), false),
            password: single_line_edit(item.password.as_deref().unwrap_or(""), true),
            password_revealed: false,
            totp_secret: single_line_edit(item.totp_secret.as_deref().unwrap_or(""), false),
            uri: single_line_edit(item.uris.first().map(String::as_str).unwrap_or(""), false),
            notes,
            cardholder_name: single_line_edit(item.cardholder_name.as_deref().unwrap_or(""), false),
            card_brand: single_line_edit(item.card_brand.as_deref().unwrap_or(""), false),
            card_number: single_line_edit(item.card_number.as_deref().unwrap_or(""), false),
            card_exp_month: single_line_edit(item.card_exp_month.as_deref().unwrap_or(""), false),
            card_exp_year: single_line_edit(item.card_exp_year.as_deref().unwrap_or(""), false),
            card_code: single_line_edit(item.card_code.as_deref().unwrap_or(""), true),
            identity_full_name: single_line_edit(
                item.identity_full_name.as_deref().unwrap_or(""),
                false,
            ),
            identity_email: single_line_edit(item.identity_email.as_deref().unwrap_or(""), false),
            identity_phone: single_line_edit(item.identity_phone.as_deref().unwrap_or(""), false),
            identity_company: single_line_edit(
                item.identity_company.as_deref().unwrap_or(""),
                false,
            ),
        }
    }

    pub(crate) fn clear(&mut self) {
        for ed in [
            &mut self.name,
            &mut self.username,
            &mut self.password,
            &mut self.totp_secret,
            &mut self.uri,
            &mut self.notes,
            &mut self.cardholder_name,
            &mut self.card_brand,
            &mut self.card_number,
            &mut self.card_exp_month,
            &mut self.card_exp_year,
            &mut self.card_code,
            &mut self.identity_full_name,
            &mut self.identity_email,
            &mut self.identity_phone,
            &mut self.identity_company,
        ] {
            ed.text.zeroize();
            ed.clear();
        }
    }

    pub(crate) fn to_updated_item(&self, original: &VaultItem) -> VaultItem {
        let opt_trim_if_changed = |edited: &str, orig: Option<&str>| -> Option<String> {
            if edited == orig.unwrap_or("") {
                return orig.map(ToOwned::to_owned);
            }
            let t = edited.trim();
            (!t.is_empty()).then(|| t.to_string())
        };
        let opt_raw = |s: &str| (!s.is_empty()).then(|| s.to_string());
        let mut updated = original.clone();
        updated.name = if self.name.text == original.name {
            original.name.clone()
        } else {
            self.name.text.trim().to_string()
        };
        updated.folder_id = self.folder_id.clone().filter(|f| !f.trim().is_empty());
        updated.notes = opt_raw(&self.notes.text);
        match self.kind {
            VaultItemKind::Login => {
                updated.username = opt_trim_if_changed(&self.username.text, original.username.as_deref());
                updated.password = opt_raw(&self.password.text);
                updated.totp_secret =
                    opt_trim_if_changed(&self.totp_secret.text, original.totp_secret.as_deref());
                let orig_first = original.uris.first().map(String::as_str);
                if self.uri.text == orig_first.unwrap_or("") {
                    updated.uris = original.uris.clone();
                } else {
                    let mut uris = Vec::new();
                    let trimmed_uri = self.uri.text.trim();
                    if !trimmed_uri.is_empty() {
                        uris.push(trimmed_uri.to_string());
                    }
                    if original.uris.len() > 1 {
                        uris.extend(original.uris.iter().skip(1).cloned());
                    }
                    updated.uris = uris;
                }
            }
            VaultItemKind::Card => {
                updated.cardholder_name = opt_trim_if_changed(
                    &self.cardholder_name.text,
                    original.cardholder_name.as_deref(),
                );
                updated.card_brand =
                    opt_trim_if_changed(&self.card_brand.text, original.card_brand.as_deref());
                updated.card_number =
                    opt_trim_if_changed(&self.card_number.text, original.card_number.as_deref());
                updated.card_exp_month = opt_trim_if_changed(
                    &self.card_exp_month.text,
                    original.card_exp_month.as_deref(),
                );
                updated.card_exp_year = opt_trim_if_changed(
                    &self.card_exp_year.text,
                    original.card_exp_year.as_deref(),
                );
                updated.card_code =
                    opt_trim_if_changed(&self.card_code.text, original.card_code.as_deref());
            }
            VaultItemKind::Identity => {
                updated.identity_full_name = opt_trim_if_changed(
                    &self.identity_full_name.text,
                    original.identity_full_name.as_deref(),
                );
                updated.identity_email = opt_trim_if_changed(
                    &self.identity_email.text,
                    original.identity_email.as_deref(),
                );
                updated.identity_phone = opt_trim_if_changed(
                    &self.identity_phone.text,
                    original.identity_phone.as_deref(),
                );
                updated.identity_company = opt_trim_if_changed(
                    &self.identity_company.text,
                    original.identity_company.as_deref(),
                );
            }
            VaultItemKind::SecureNote | VaultItemKind::SshKey => {}
        }
        updated
    }
}

impl Drop for VaultEditDraft {
    fn drop(&mut self) {
        self.clear();
    }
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
    pub(crate) vault_sort: VaultSort,
    pub(crate) sort_dropdown_open: bool,
    pub(crate) selected_item_id: Option<String>,
    pub(crate) selected_detail: Option<VaultItem>,
    pub(crate) edit_draft: Option<VaultEditDraft>,
    /// Inert fallback sink for delayed/stale edit events arriving after `edit_draft` is cleared;
    /// zeroized and cleared on every watchdog tick and never read or persisted.
    pub(crate) stale_edit_sink: TextEdit,
    pub(crate) confirm_delete_item: bool,
    pub(crate) password_history_open: bool,
    pub(crate) revealed_history_indices: HashSet<usize>,
    pub(crate) search_input: TextEdit,
    pub(crate) last_search_query: String,
    pub(crate) detail_password_revealed: bool,
    pub(crate) copy_toast: Option<(String, Instant)>,
    /// Temporary inline feedback `(version, expires_at)` shown inside the toolbar update button
    /// after a manual check confirms the app is already up to date.
    pub(crate) update_up_to_date: Option<(String, Instant)>,
    pub(crate) last_totp_tick: u64,
    pub(crate) ui_layout_path: Option<std::path::PathBuf>,
    pub(crate) sidebar_width: f32,
    pub(crate) list_width: f32,
    pub(crate) active_splitter_drag: Option<SplitterDragState>,
    pub(crate) pending_cursor_clear: bool,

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
    /// Last observed daemon update state `(current_version, available_version, ready_to_apply)`
    /// for watchdog redraw detection across all screens.
    pub(crate) last_observed_update_state: Option<(String, Option<String>, bool)>,
    /// Tracks whether the most recent sync attempt failed (shown inside the top status pill).
    pub(crate) last_sync_error: bool,
    /// Last `DaemonStatus::sync_revision` observed from daemon (used to clear stale UI errors after tray sync).
    pub(crate) last_seen_sync_revision: u64,
    /// Last `DaemonStatus::vault_revision` observed from daemon (tracks committed vault content changes
    /// even if a subsequent sync attempt fails before the next UI poll).
    pub(crate) last_seen_vault_revision: u64,
    /// `last_seen_sync_revision` captured when the current UI sync started, so a stale failure
    /// cannot overwrite a newer daemon sync revision (e.g. from tray sync).
    pub(crate) pending_sync_base_revision: u64,
    /// Tracks rendered sync pill state so the watchdog only marks dirty when visible state changes.
    pub(crate) last_sync_display_key: Option<SyncPillDisplayKey>,
    /// Deferred vault reload flag set when a background sync completes while `edit_draft` is active.
    pub(crate) pending_vault_reload: bool,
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
        let ui_layout_path = VkeyConfig::ui_layout_path();
        let layout_prefs = match UiLayoutPrefs::load_or_default(&ui_layout_path) {
            Ok(prefs) => prefs,
            Err(err) => {
                tracing::warn!(%err, path = %ui_layout_path.display(), "failed to load ui_layout.json, using defaults");
                UiLayoutPrefs::default()
            }
        };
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
            vault_sort: VaultSort::Recent,
            sort_dropdown_open: false,
            selected_item_id: None,
            selected_detail: None,
            edit_draft: None,
            stale_edit_sink: single_line_edit("", false),
            confirm_delete_item: false,
            password_history_open: false,
            revealed_history_indices: HashSet::new(),
            search_input: single_line_edit("", false),
            last_search_query: String::new(),
            detail_password_revealed: false,
            copy_toast: None,
            update_up_to_date: None,
            last_totp_tick: 0,
            ui_layout_path: Some(ui_layout_path),
            sidebar_width: layout_prefs.sidebar_width,
            list_width: layout_prefs.list_width,
            active_splitter_drag: None,
            pending_cursor_clear: false,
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
            last_observed_update_state: None,
            last_sync_error: false,
            last_seen_sync_revision: 0,
            last_seen_vault_revision: 0,
            pending_sync_base_revision: 0,
            last_sync_display_key: None,
            pending_vault_reload: false,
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

    pub(crate) fn edit_draft_field_mut(
        &mut self,
        select: impl FnOnce(&mut VaultEditDraft) -> &mut TextEdit,
    ) -> &mut TextEdit {
        if let Some(draft) = self.edit_draft.as_mut() {
            select(draft)
        } else {
            self.stale_edit_sink.text.zeroize();
            self.stale_edit_sink.clear();
            &mut self.stale_edit_sink
        }
    }

    pub(crate) fn cancel_edit(&mut self) {
        if let Some(mut draft) = self.edit_draft.take() {
            draft.clear();
        }
        self.stale_edit_sink.text.zeroize();
        self.stale_edit_sink.clear();
    }

    pub(crate) fn dismiss_edit(&mut self) {
        self.cancel_edit();
        if self.pending_vault_reload && self.active_session_id.is_some() {
            self.pending_vault_reload = false;
            let _ = self.reload_vault_items();
        }
    }

    pub(crate) fn start_edit_selected(&mut self) {
        if self.busy_label.is_some() || self.is_update_handoff_active() {
            return;
        }
        let Some((expected_id, expected_rev)) = self
            .selected_detail
            .as_ref()
            .map(|d| (d.id.clone(), d.revision_date.clone()))
        else {
            return;
        };
        if !self.verify_active_session_for_item(&expected_id, expected_rev.as_deref()) {
            return;
        }
        let Some(session_id) = self.active_session_id else {
            self.wipe_vault_view();
            return;
        };
        let Some(item) = self.selected_detail.as_ref() else {
            return;
        };
        if item.kind == VaultItemKind::SshKey {
            self.banner = Some((
                true,
                "SSH 密钥条目暂不支持原地编辑，请使用 Bitwarden 官方客户端修改".into(),
            ));
            return;
        }
        self.confirm_delete_item = false;
        self.password_history_open = false;
        self.revealed_history_indices.clear();
        self.sort_dropdown_open = false;
        self.banner = None;
        self.edit_draft = Some(VaultEditDraft::from_item(session_id, item));
    }

    pub(crate) fn regenerate_draft_password(&mut self) {
        let Some(draft) = self.edit_draft.as_mut() else {
            return;
        };
        let generated = vkey_core::generate_strong_password(18);
        let revealed = draft.password_revealed;
        draft.password.text.zeroize();
        draft.password.clear();
        let mut ed = single_line_edit(&generated, true);
        ed.set_revealed(revealed);
        draft.password = ed;
    }

    pub(crate) fn save_edit(&mut self) {
        if self.busy_label.is_some() || self.is_update_handoff_active() {
            return;
        }
        let Some(expected_session_id) = self.active_session_id else {
            self.wipe_vault_view();
            return;
        };
        let (Some(draft), Some(original)) = (self.edit_draft.as_ref(), self.selected_detail.as_ref())
        else {
            return;
        };
        if draft.session_id != expected_session_id
            || draft.item_id != original.id
            || draft.kind != original.kind
        {
            self.cancel_edit();
            self.banner = Some((true, "编辑会话或目标凭据已变更，已安全取消本次保存".into()));
            return;
        }
        if draft.original_revision_date != original.revision_date {
            self.banner = Some((
                true,
                "该凭据在编辑期间已被更新（版本冲突），请取消并重新加载最新内容后再编辑".into(),
            ));
            return;
        }
        if draft.name.text.trim().is_empty() {
            self.banner = Some((true, "凭据名称不能为空".into()));
            return;
        }
        let expected_revision_date = draft.original_revision_date.clone();
        let updated = draft.to_updated_item(original);
        self.spawn_async_rpc(
            "正在保存凭据修改…",
            AsyncRpcKind::UpdateItem,
            RpcRequest::UpdateVaultItem {
                expected_session_id,
                expected_revision_date,
                item: Box::new(updated),
            },
        );
    }

    pub(crate) fn do_delete_selected(&mut self) {
        if self.busy_label.is_some() || self.is_update_handoff_active() {
            return;
        }
        let Some(expected_session_id) = self.active_session_id else {
            self.wipe_vault_view();
            return;
        };
        let Some(id) = self.selected_item_id.clone() else {
            return;
        };
        self.confirm_delete_item = false;
        self.cancel_edit();
        self.spawn_async_rpc(
            "正在移至回收站…",
            AsyncRpcKind::DeleteItem,
            RpcRequest::DeleteVaultItem {
                expected_session_id,
                id,
            },
        );
    }

    pub(crate) fn open_external_uri(&mut self, raw_uri: &str) {
        if !self.verify_active_session() {
            return;
        }
        if let Err(err) = vkey_win::open_external_url(raw_uri) {
            self.banner = Some((true, format!("无法打开网址：{err}")));
        }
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
        if self.is_update_handoff_active() {
            return;
        }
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
                self.cancel_edit();
                self.confirm_delete_item = false;
                self.password_history_open = false;
                self.revealed_history_indices.clear();
                self.sort_dropdown_open = false;
                self.cancel_vault_splitter_drag();
            }
            self.screen = target;
        }
    }

    /// Cancels any active column-splitter drag without committing or persisting preview widths,
    /// and schedules an explicit cursor reset on the next watchdog tick if no `Tx` is available.
    pub(crate) fn cancel_vault_splitter_drag(&mut self) {
        if self.active_splitter_drag.take().is_some() {
            self.pending_cursor_clear = true;
        }
    }

    /// Returns the effective `(sidebar_width, list_width)` to render at `window_width`,
    /// using the live drag preview when a splitter drag is active without mutating persisted preferences.
    pub(crate) fn effective_vault_column_widths(&self, window_width: f32) -> (f32, f32) {
        let (desired_sidebar, desired_list) = match self.active_splitter_drag {
            Some(drag) => (drag.preview_sidebar_width, drag.preview_list_width),
            None => (self.sidebar_width, self.list_width),
        };
        resolve_vault_column_widths(window_width, desired_sidebar, desired_list)
    }

    pub(crate) fn persist_ui_layout(&self) {
        let Some(path) = &self.ui_layout_path else {
            return;
        };
        let prefs = UiLayoutPrefs {
            sidebar_width: self.sidebar_width,
            list_width: self.list_width,
        }
        .sanitized();
        if let Err(err) = prefs.save(path) {
            tracing::warn!(%err, path = %path.display(), "failed to save ui_layout.json");
        }
    }

    pub(crate) fn handle_vault_splitter_drag(
        &mut self,
        splitter: VaultSplitter,
        window_width: f32,
        d: &mut Drag,
        tx: &mut Tx,
    ) {
        match d.phase {
            Phase::Down => {
                if self.is_update_handoff_active() {
                    self.cancel_vault_splitter_drag();
                    self.pending_cursor_clear = false;
                    tx.set_cursor(None);
                    return;
                }
                let (eff_sidebar, eff_list) = resolve_vault_column_widths(
                    window_width,
                    self.sidebar_width,
                    self.list_width,
                );
                self.active_splitter_drag = Some(SplitterDragState {
                    splitter,
                    start_sidebar_width: eff_sidebar,
                    start_list_width: eff_list,
                    preview_sidebar_width: eff_sidebar,
                    preview_list_width: eff_list,
                    list_cascaded: false,
                    moved_horizontally: false,
                    window_width,
                });
                self.pending_cursor_clear = false;
                tx.set_cursor(Some(Cursor::ResizeColumn));
            }
            Phase::Move => {
                if self.is_update_handoff_active() {
                    self.cancel_vault_splitter_drag();
                    self.pending_cursor_clear = false;
                    tx.set_cursor(None);
                    tx.cancel_pointer();
                    return;
                }
                let Some(mut drag) = self.active_splitter_drag else {
                    return;
                };
                // If the window resized mid-drag, abort cleanly instead of mixing baselines.
                if window_width_changed(window_width, drag.window_width) {
                    self.cancel_vault_splitter_drag();
                    self.pending_cursor_clear = false;
                    tx.set_cursor(None);
                    tx.cancel_pointer();
                    return;
                }
                if !d.dx.is_finite() {
                    return;
                }
                if !drag.moved_horizontally && d.dx.abs() < VAULT_SPLITTER_DRAG_THRESHOLD {
                    return;
                }
                drag.moved_horizontally = true;
                let max_fixed = vault_fixed_budget(drag.window_width);
                match drag.splitter {
                    VaultSplitter::Left => {
                        let max_sidebar = (max_fixed - MIN_VAULT_LIST_WIDTH)
                            .clamp(MIN_VAULT_SIDEBAR_WIDTH, MAX_VAULT_SIDEBAR_WIDTH)
                            .floor();
                        let next_sidebar = (drag.start_sidebar_width + d.dx)
                            .clamp(MIN_VAULT_SIDEBAR_WIDTH, max_sidebar)
                            .round();
                        // Compute preview list width from persisted `self.list_width` so releasing
                        // on a narrow window never causes a layout jump when wide-screen prefs
                        // remain preserved.
                        let (_, preview_list) = resolve_vault_column_widths(
                            drag.window_width,
                            next_sidebar,
                            self.list_width,
                        );
                        let cascaded = preview_list < drag.start_list_width;
                        drag.preview_sidebar_width = next_sidebar;
                        drag.preview_list_width = preview_list;
                        drag.list_cascaded = cascaded;
                    }
                    VaultSplitter::Right => {
                        let max_list = (max_fixed - drag.start_sidebar_width)
                            .clamp(MIN_VAULT_LIST_WIDTH, MAX_VAULT_LIST_WIDTH)
                            .floor();
                        let next_list = (drag.start_list_width + d.dx)
                            .clamp(MIN_VAULT_LIST_WIDTH, max_list)
                            .round();
                        drag.preview_sidebar_width = drag.start_sidebar_width;
                        drag.preview_list_width = next_list;
                        drag.list_cascaded = false;
                    }
                }
                self.active_splitter_drag = Some(drag);
            }
            Phase::Up => {
                self.pending_cursor_clear = false;
                tx.set_cursor(None);
                let Some(drag) = self.active_splitter_drag.take() else {
                    return;
                };
                if d.cancelled()
                    || self.is_update_handoff_active()
                    || window_width_changed(window_width, drag.window_width)
                {
                    return;
                }
                let prev = (self.sidebar_width, self.list_width);
                if d.clicks >= 2 && d.dx.abs() < 4.0 {
                    match drag.splitter {
                        VaultSplitter::Left => self.sidebar_width = DEFAULT_VAULT_SIDEBAR_WIDTH,
                        VaultSplitter::Right => self.list_width = DEFAULT_VAULT_LIST_WIDTH,
                    }
                } else if drag.moved_horizontally {
                    match drag.splitter {
                        VaultSplitter::Left => {
                            if (drag.preview_sidebar_width - drag.start_sidebar_width).abs() >= 0.5
                            {
                                self.sidebar_width = drag.preview_sidebar_width;
                            }
                            if drag.list_cascaded
                                && (drag.preview_list_width - drag.start_list_width).abs() >= 0.5
                            {
                                self.list_width = drag.preview_list_width;
                            }
                        }
                        VaultSplitter::Right => {
                            if (drag.preview_list_width - drag.start_list_width).abs() >= 0.5 {
                                self.list_width = drag.preview_list_width;
                            }
                        }
                    }
                }
                if (self.sidebar_width - prev.0).abs() >= 0.5
                    || (self.list_width - prev.1).abs() >= 0.5
                {
                    self.persist_ui_layout();
                }
            }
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
        if self.status.is_none() || st.vault_revision != self.last_seen_vault_revision {
            self.last_seen_vault_revision = st.vault_revision;
        }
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
        let daemon_ver = vkey_core::normalize_version_str(&st.update.current_version);
        let ui_ver = vkey_core::normalize_version_str(UI_VERSION);
        let channel_mismatch = st.update.current_channel != vkey_core::current_build_channel();
        if (!daemon_ver.is_empty() && daemon_ver != ui_ver) || channel_mismatch {
            let mismatch_key = if channel_mismatch && daemon_ver == ui_ver {
                format!("{daemon_ver} ({})", st.update.current_channel.label())
            } else {
                daemon_ver.to_string()
            };
            if self.dismissed_mismatch_version.as_deref() != Some(mismatch_key.as_str()) {
                self.daemon_version_mismatch = Some(mismatch_key);
                self.dismissed_mismatch_version = None;
            }
        } else {
            self.daemon_version_mismatch = None;
            self.dismissed_mismatch_version = None;
        }
        self.status = Some(st);
    }

    pub(crate) fn set_update_up_to_date(&mut self, version: String) {
        self.set_update_up_to_date_with_ttl(version, UPDATE_UP_TO_DATE_TTL);
    }

    fn set_update_up_to_date_with_ttl(&mut self, version: String, ttl: Duration) {
        let expires_at = Instant::now() + ttl;
        self.update_up_to_date = Some((version, expires_at));
        if let Some(waker) = self.waker.clone() {
            std::thread::spawn(move || {
                // Compute remaining duration against the shared `expires_at` deadline so thread
                // spawn latency never extends the wakeup past `expires_at + 15ms`.
                let remaining = expires_at.saturating_duration_since(Instant::now());
                if !remaining.is_zero() {
                    std::thread::sleep(remaining + Duration::from_millis(15));
                }
                waker();
            });
        }
    }

    pub(crate) fn expire_update_up_to_date_at(&mut self, now: Instant) -> bool {
        if let Some((_, expires_at)) = &self.update_up_to_date
            && now >= *expires_at
        {
            self.update_up_to_date = None;
            return true;
        }
        false
    }

    pub(crate) fn toolbar_update_descriptor(
        &self,
    ) -> (String, String, components::ToolbarUpdateStyle, bool, bool) {
        self.toolbar_update_descriptor_at(Instant::now())
    }

    pub(crate) fn toolbar_update_descriptor_at(
        &self,
        now: Instant,
    ) -> (String, String, components::ToolbarUpdateStyle, bool, bool) {
        let update_handoff = self.is_update_handoff_active();
        let any_busy = self.busy_label.is_some() || update_handoff;
        let daemon_disconnected = self.status.is_none();
        let rpc_disabled = any_busy || daemon_disconnected;
        let check_busy = self.is_busy_with(AsyncRpcKind::CheckUpdate);
        let apply_busy = self.is_busy_with(AsyncRpcKind::ApplyUpdate);
        let available_ver = self
            .status
            .as_ref()
            .and_then(|st| st.update.available_version.as_deref())
            .map(vkey_core::normalize_version_str)
            .filter(|v| !v.is_empty());
        let can_apply_update = self
            .status
            .as_ref()
            .is_some_and(|st| st.update.ready_to_apply || available_ver.is_some());
        let up_to_date_ver = (!daemon_disconnected)
            .then(|| {
                self.update_up_to_date
                    .as_ref()
                    .filter(|(_, expires_at)| now < *expires_at)
                    .map(|(v, _)| vkey_core::normalize_version_str(v))
            })
            .flatten();

        if self.pending_quit || self.update_handoff_confirming.is_some() {
            (
                "正在重启以完成更新".to_string(),
                "正在重启…".to_string(),
                components::ToolbarUpdateStyle::Highlight,
                true,
                true,
            )
        } else if apply_busy {
            (
                "正在下载并应用更新".to_string(),
                "更新中…".to_string(),
                components::ToolbarUpdateStyle::Highlight,
                true,
                true,
            )
        } else if check_busy {
            (
                "正在检查更新".to_string(),
                "检查中…".to_string(),
                components::ToolbarUpdateStyle::Default,
                true,
                false,
            )
        } else if can_apply_update {
            let (a11y_label, label) = match available_ver {
                Some(v) => {
                    let disp = vkey_core::format_display_version(v);
                    (format!("应用更新，版本 {disp}"), format!("更新 {disp}"))
                }
                None => ("立即应用更新".to_string(), "立即更新".to_string()),
            };
            (
                a11y_label,
                label,
                components::ToolbarUpdateStyle::Highlight,
                rpc_disabled,
                true,
            )
        } else if let Some(ver) = up_to_date_ver {
            let (a11y_label, label) = if ver.is_empty() {
                (
                    "已是最新版本，重新检查更新".to_string(),
                    "已是最新".to_string(),
                )
            } else {
                let disp = vkey_core::format_display_version(ver);
                (
                    format!("已是最新版本 {disp}，重新检查更新"),
                    format!("已是最新 {disp}"),
                )
            };
            (
                a11y_label,
                label,
                components::ToolbarUpdateStyle::UpToDate,
                rpc_disabled,
                false,
            )
        } else {
            (
                "检查更新".to_string(),
                "检查更新".to_string(),
                components::ToolbarUpdateStyle::Default,
                rpc_disabled,
                false,
            )
        }
    }

    pub(crate) fn toolbar_update_button(&self, key: &'static str, p: &Palette) -> El {
        let (a11y_label, label, style, disabled, is_apply) = self.toolbar_update_descriptor();
        if is_apply {
            components::toolbar_update_btn(
                key,
                a11y_label,
                label,
                style,
                disabled,
                p,
                UiState::do_apply_update,
            )
        } else {
            components::toolbar_update_btn(
                key,
                a11y_label,
                label,
                style,
                disabled,
                p,
                UiState::do_check_update,
            )
        }
    }

    fn restore_vault_after_failed_update(&mut self, error_msg: String) {
        if self.screen == Screen::Vault && self.vault_view_cleared_for_update {
            if !self.verify_active_session() {
                if self.banner.is_none() {
                    self.banner = Some((true, error_msg));
                }
                return;
            }
            if self.vault_view_cleared_for_update && !self.reload_vault_items() {
                if self.banner.is_none() {
                    self.banner = Some((true, error_msg));
                }
                return;
            }
            self.banner = Some((true, error_msg));
            return;
        }
        self.banner = Some((true, error_msg));
    }

    fn finish_update_handoff_timeout(&mut self, error_msg: String) {
        self.update_handoff_confirming = None;
        self.pending_update_versions = None;
        if self.vault_view_cleared_for_update
            || self.active_session_id.is_some()
            || self.screen == Screen::Vault
        {
            self.wipe_vault_view();
        }
        self.status = None;
        self.banner = Some((true, error_msg));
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
        self.update_up_to_date = None;
        self.cancel_edit();
        self.confirm_delete_item = false;
        self.password_history_open = false;
        self.revealed_history_indices.clear();
        self.sort_dropdown_open = false;
        self.confirm_clear_cache = false;
        self.confirm_logout = false;
        self.last_sync_error = false;
        self.last_seen_sync_revision = 0;
        self.last_seen_vault_revision = 0;
        self.pending_sync_base_revision = 0;
        self.last_sync_display_key = None;
        self.pending_vault_reload = false;
        self.vault_view_cleared_for_update = false;
        self.clear_sensitive_inputs();
        self.navigate_to(Screen::Unlock);
    }

    pub(crate) fn reload_vault_items(&mut self) -> bool {
        self.reload_vault_items_with_activity(true)
    }

    pub(crate) fn reload_vault_items_with_activity(&mut self, touch_activity: bool) -> bool {
        let Some(expected_session_id) = self.active_session_id else {
            self.wipe_vault_view();
            return false;
        };
        if self.edit_draft.is_some() {
            // Never clear `selected_detail` or overwrite items while an edit draft is open;
            // keep `pending_vault_reload` set so the view reloads cleanly once editing ends.
            self.pending_vault_reload = true;
            return true;
        }
        match self.rpc(RpcRequest::ListVaultForSession {
            expected_session_id,
        }) {
            Ok(RpcResponse::Vault { folders, items }) => {
                self.folders = folders;
                self.items = items;
                self.pending_vault_reload = false;
                self.vault_view_cleared_for_update = false;
                self.selected_detail = None;
                self.detail_password_revealed = false;
                self.revealed_history_indices.clear();
                self.ensure_valid_filter();
                self.ensure_valid_selection_with_activity(touch_activity)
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
                    && (st.vault_revision != self.last_seen_vault_revision
                        || (st.vault_revision == 0
                            && st.sync_revision != self.last_seen_sync_revision
                            && !st.last_sync_failed
                            && st.last_sync_at.is_some()));
                self.apply_daemon_status(st);
                if external_sync_succeeded {
                    self.pending_vault_reload = true;
                }
                let ok = if self.pending_vault_reload && self.edit_draft.is_none() {
                    self.pending_vault_reload = false;
                    self.reload_vault_items_with_activity(false)
                } else {
                    true
                };
                // Measure the next periodic session check from completion so a slow Status/reload
                // RPC never immediately triggers a back-to-back check in the same watchdog tick.
                self.last_session_check = Instant::now();
                ok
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

    /// Verifies the active session AND ensures the currently selected item & detail still match
    /// `expected_item_id` and `expected_revision_date` after any passive external-sync reload,
    /// preventing copy/reveal/edit actions from silently operating on a different credential or
    /// shifted index (e.g. password history / URIs) if the item changed remotely.
    pub(crate) fn verify_active_session_for_item(
        &mut self,
        expected_item_id: &str,
        expected_revision_date: Option<&str>,
    ) -> bool {
        let prev_sync_rev = self.last_seen_sync_revision;
        let prev_vault_rev = self.last_seen_vault_revision;
        if !self.verify_active_session() {
            return false;
        }
        let vault_changed = self.last_seen_vault_revision != prev_vault_rev
            || (self.last_seen_vault_revision == 0
                && self.last_seen_sync_revision != prev_sync_rev
                && self
                    .status
                    .as_ref()
                    .is_some_and(|st| !st.last_sync_failed && st.last_sync_at.is_some()));
        let still_same = self.selected_item_id.as_deref() == Some(expected_item_id)
            && self.selected_detail.as_ref().is_some_and(|d| {
                d.id == expected_item_id
                    && d.revision_date.as_deref() == expected_revision_date
                    && !(expected_revision_date.is_none() && vault_changed)
            });
        if !still_same {
            self.banner = Some((true, "该凭据已被其他客户端删除或变更，操作已取消".into()));
        }
        still_same
    }

    fn refresh_preserving_active_session(&mut self, reload_items: bool) {
        if self.active_session_id.is_some() {
            let had_status = self.status.is_some();
            let prev_rev = self.last_seen_sync_revision;
            if self.verify_active_session() && reload_items {
                let already_reloaded = had_status
                    && self.last_seen_sync_revision != prev_rev
                    && self
                        .status
                        .as_ref()
                        .is_some_and(|st| !st.last_sync_failed && st.last_sync_at.is_some());
                if !already_reloaded {
                    let _ = self.reload_vault_items();
                }
            }
        } else {
            self.refresh_from_daemon();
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
                        self.revealed_history_indices.clear();
                        self.cancel_edit();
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
        let mut list: Vec<&VaultItemSummary> = self
            .items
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
            .collect();
        match self.vault_sort {
            VaultSort::Recent => {
                list.sort_by(|a, b| b.revision_date.cmp(&a.revision_date));
            }
            VaultSort::NameAsc => {
                list.sort_by_key(|a| a.name.to_lowercase());
            }
            VaultSort::NameDesc => {
                list.sort_by_key(|a| std::cmp::Reverse(a.name.to_lowercase()));
            }
        }
        list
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

    pub(crate) fn ensure_valid_selection(&mut self) -> bool {
        self.ensure_valid_selection_with_activity(true)
    }

    pub(crate) fn ensure_valid_selection_with_activity(&mut self, touch_activity: bool) -> bool {
        let visible_ids: Vec<String> = self
            .filtered_items()
            .into_iter()
            .map(|i| i.id.clone())
            .collect();
        let valid = self
            .selected_item_id
            .as_ref()
            .is_some_and(|id| visible_ids.contains(id));
        if valid && self.edit_draft.is_some() {
            // Current edited item still matches the active search/filter: preserve unsaved draft
            // and keep `pending_vault_reload` deferred until the user finishes or leaves edit mode.
            return true;
        }
        if self.pending_vault_reload && self.active_session_id.is_some() {
            // Current edited item is no longer visible (or not editing): consume deferred reload
            // BEFORE selecting from potentially stale items so we never request a deleted item.
            self.pending_vault_reload = false;
            self.cancel_edit();
            return self.reload_vault_items_with_activity(touch_activity);
        }
        if !valid {
            self.selected_item_id = visible_ids.into_iter().next();
            self.selected_detail = None;
            self.detail_password_revealed = false;
            self.copy_toast = None;
            self.cancel_edit();
            self.confirm_delete_item = false;
            self.password_history_open = false;
            self.revealed_history_indices.clear();
        }
        self.load_selected_detail_with_activity(touch_activity)
    }

    pub(crate) fn select_item(&mut self, id: String) {
        self.selected_item_id = Some(id);
        self.selected_detail = None;
        self.detail_password_revealed = false;
        self.copy_toast = None;
        self.cancel_edit();
        self.confirm_delete_item = false;
        self.password_history_open = false;
        self.revealed_history_indices.clear();
        self.sort_dropdown_open = false;
        if self.pending_vault_reload && self.active_session_id.is_some() {
            // Flush deferred reload BEFORE fetching the clicked item's detail so clicking an item
            // that was deleted remotely during an active edit never triggers a fail-closed wipe.
            self.pending_vault_reload = false;
            let _ = self.reload_vault_items_with_activity(true);
        } else {
            self.load_selected_detail();
        }
    }

    pub(crate) fn load_selected_detail(&mut self) -> bool {
        self.load_selected_detail_with_activity(true)
    }

    pub(crate) fn load_selected_detail_with_activity(&mut self, touch_activity: bool) -> bool {
        let Some(id) = self.selected_item_id.clone() else {
            self.selected_detail = None;
            return true;
        };
        if self.selected_detail.as_ref().is_some_and(|d| d.id == id) {
            return true;
        }
        if self.status.as_ref().is_none_or(|st| !st.unlocked) {
            return true;
        }
        let Some(expected_session_id) = self.active_session_id else {
            self.wipe_vault_view();
            return false;
        };
        match self.rpc(RpcRequest::GetVaultItemForSession {
            id,
            expected_session_id,
            touch_activity,
        }) {
            Ok(RpcResponse::VaultItem(item)) => {
                self.selected_detail = Some(item);
                self.revealed_history_indices.clear();
                true
            }
            Ok(RpcResponse::Error { message }) | Err(message) => {
                // Fail closed: if daemon locked or rejected reveal, wipe UI vault view immediately.
                self.wipe_vault_view();
                self.banner = Some((true, message));
                false
            }
            _ => {
                self.wipe_vault_view();
                self.banner = Some((
                    true,
                    "读取保险库详情时收到非预期的后台响应，请重新解锁".into(),
                ));
                false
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
                    if confirm.started_at.elapsed() >= Duration::from_secs(5) {
                        self.finish_update_handoff_timeout(confirm.original_error);
                    } else {
                        self.last_session_check = Instant::now();
                        self.spawn_background_status_poll();
                    }
                    return;
                }
                match ev.result {
                    Ok(RpcResponse::Status(st)) => {
                        let daemon_ver =
                            vkey_core::normalize_version_str(&st.update.current_version);
                        let upgraded = !daemon_ver.is_empty()
                            && daemon_ver != confirm.pre_daemon_version
                            && confirm
                                .expected_version
                                .as_deref()
                                .is_none_or(|exp| daemon_ver == exp);
                        if upgraded {
                            let disp = vkey_core::format_display_version(daemon_ver);
                            self.update_handoff_confirming = None;
                            self.pending_update_versions = None;
                            self.banner = Some((
                                false,
                                format!("后台服务已升级至 {disp}，正在重启界面…"),
                            ));
                            self.pending_quit = true;
                        } else if confirm.started_at.elapsed() >= Duration::from_secs(5) {
                            self.finish_update_handoff_timeout(confirm.original_error);
                        } else if confirm.started_at.elapsed() >= Duration::from_secs(2) {
                            self.update_handoff_confirming = None;
                            self.pending_update_versions = None;
                            self.apply_daemon_status(st);
                            self.restore_vault_after_failed_update(confirm.original_error);
                        }
                    }
                    _ => {
                        if confirm.started_at.elapsed() >= Duration::from_secs(5) {
                            self.finish_update_handoff_timeout(confirm.original_error);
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
                    if message.contains("服务端已移至回收站") {
                        self.confirm_delete_item = false;
                        self.cancel_edit();
                        self.selected_item_id = None;
                        self.selected_detail = None;
                        self.detail_password_revealed = false;
                        self.revealed_history_indices.clear();
                        self.refresh_preserving_active_session(true);
                    }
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
                    self.refresh_preserving_active_session(true);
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
            AsyncRpcKind::UpdateItem => match ev.result {
                Ok(RpcResponse::Ok { message }) => {
                    self.cancel_edit();
                    self.refresh_preserving_active_session(true);
                    if message.contains("但本地同步刷新失败") {
                        self.banner = Some((true, message));
                    } else {
                        self.set_copy_toast(message);
                    }
                }
                Ok(RpcResponse::Error { message }) | Err(message) => {
                    if message.contains("服务端已移至回收站") {
                        self.confirm_delete_item = false;
                        self.cancel_edit();
                        self.selected_item_id = None;
                        self.selected_detail = None;
                        self.detail_password_revealed = false;
                        self.revealed_history_indices.clear();
                        self.refresh_preserving_active_session(true);
                    }
                    self.banner = Some((true, message));
                }
                _ => {
                    self.banner = Some((true, "保存凭据时收到非预期的后台响应".into()));
                }
            },
            AsyncRpcKind::DeleteItem => match ev.result {
                Ok(RpcResponse::Ok { message }) => {
                    self.confirm_delete_item = false;
                    self.cancel_edit();
                    self.selected_item_id = None;
                    self.selected_detail = None;
                    self.refresh_preserving_active_session(true);
                    if message.contains("但本地同步刷新失败") {
                        self.banner = Some((true, message));
                    } else {
                        self.set_copy_toast(message);
                    }
                }
                Ok(RpcResponse::Error { message }) | Err(message) => {
                    if message.contains("服务端已移至回收站") {
                        self.confirm_delete_item = false;
                        self.cancel_edit();
                        self.selected_item_id = None;
                        self.selected_detail = None;
                        self.detail_password_revealed = false;
                        self.revealed_history_indices.clear();
                        self.refresh_preserving_active_session(true);
                    }
                    self.banner = Some((true, message));
                }
                _ => {
                    self.banner = Some((true, "删除凭据时收到非预期的后台响应".into()));
                }
            },
            AsyncRpcKind::CheckUpdate => match ev.result {
                Ok(RpcResponse::Update(u)) => match u.available_version {
                    Some(v) => {
                        self.update_up_to_date = None;
                        self.banner = Some((
                            false,
                            format!(
                                "发现新版本 {}（当前 {}）",
                                vkey_core::format_display_version(&v),
                                vkey_core::format_display_version(&u.current_version)
                            ),
                        ));
                        self.refresh_preserving_active_session(false);
                    }
                    None => {
                        // Refresh daemon status BEFORE starting the visible 3s TTL timer so slow
                        // status IPC never eats into the feedback window, and session invalidation
                        // during refresh never leaves stale inline feedback behind.
                        self.refresh_preserving_active_session(false);
                        let still_up_to_date = self.screen != Screen::Unlock
                            && self.status.as_ref().is_some_and(|st| {
                                !st.update.ready_to_apply
                                    && st
                                        .update
                                        .available_version
                                        .as_deref()
                                        .is_none_or(|v| vkey_core::normalize_version_str(v).is_empty())
                            });
                        if still_up_to_date {
                            self.set_update_up_to_date(u.current_version);
                        }
                    }
                },
                Ok(RpcResponse::Error { message }) | Err(message) => {
                    self.update_up_to_date = None;
                    if message.contains("服务端已移至回收站") {
                        self.confirm_delete_item = false;
                        self.cancel_edit();
                        self.selected_item_id = None;
                        self.selected_detail = None;
                        self.detail_password_revealed = false;
                        self.revealed_history_indices.clear();
                        self.refresh_preserving_active_session(true);
                    }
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
                    self.restore_vault_after_failed_update(message);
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
                _ => {
                    self.update_handoff_confirming = None;
                    self.pending_update_versions = None;
                    self.restore_vault_after_failed_update(
                        "更新时收到非预期的后台响应，请重试".into(),
                    );
                }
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
            Ok(RpcResponse::Ok { message }) => {
                if prev.update_channel != self.config.update_channel {
                    self.rpc_generation = self.rpc_generation.wrapping_add(1);
                    self.update_up_to_date = None;
                    if let Some(status) = self.status.as_mut() {
                        status.update.checked_channel = None;
                        status.update.available_version = None;
                        status.update.available_channel = None;
                        status.update.release_notes = None;
                        status.update.ready_to_apply = false;
                    }
                }
                self.banner = Some((false, message));
            }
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
                self.refresh_preserving_active_session(false);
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
        self.update_up_to_date = None;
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
        self.update_up_to_date = None;
        // Snapshot the current daemon version and expected target version before sending
        // `ApplyUpdate` so transport-error confirmation never misinterprets a pre-existing
        // UI/daemon version mismatch as a completed upgrade.
        let pre_daemon_ver = self
            .status
            .as_ref()
            .map(|st| vkey_core::normalize_version_str(&st.update.current_version))
            .filter(|v| !v.is_empty())
            .unwrap_or_else(|| vkey_core::normalize_version_str(UI_VERSION))
            .to_string();
        let expected_ver = self
            .status
            .as_ref()
            .and_then(|st| st.update.available_version.as_deref())
            .map(vkey_core::normalize_version_str)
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
        self.cancel_edit();
        self.confirm_delete_item = false;
        self.password_history_open = false;
        self.sort_dropdown_open = false;
        self.cancel_vault_splitter_drag();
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
        Screen::Vault => screen_vault::view_vault(s, &p, cx.window_width()),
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
    let mut dirty = poll_session_watchdog_at(s, current_unix_secs());
    if s.pending_cursor_clear {
        s.pending_cursor_clear = false;
        tx.set_cursor(None);
        tx.cancel_pointer();
        dirty = true;
    }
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

    // Always zeroize any stale delayed input sink.
    if !s.stale_edit_sink.text.is_empty() {
        s.stale_edit_sink.text.zeroize();
        s.stale_edit_sink.clear();
    }

    // Auto-dismiss copy/save toast after TTL.
    if let Some((_, shown_at)) = &s.copy_toast
        && shown_at.elapsed() >= COPY_TOAST_TTL
    {
        s.copy_toast = None;
        dirty = true;
    }

    // Auto-dismiss temporary "already up to date" update button feedback after TTL.
    if s.expire_update_up_to_date_at(Instant::now()) {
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
            s.finish_update_handoff_timeout(confirm.original_error);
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

    // Ensure daemon version, mismatch, or newly discovered update availability always triggers a
    // redraw on every screen (including when detected via tray/auto-check in the background).
    let observed_update = s.status.as_ref().map(|st| {
        (
            st.update.current_version.trim().to_string(),
            st.update
                .available_version
                .as_deref()
                .map(|v| v.trim().to_string()),
            st.update.ready_to_apply,
        )
    });
    if s.last_observed_update_state != observed_update {
        s.last_observed_update_state = observed_update;
        dirty = true;
    }

    dirty
}

pub(crate) fn handle_global_key(s: &mut UiState, ev: &KeyEvent, tx: &mut Tx) -> bool {
    if s.screen == Screen::Vault && ev.is_command('k') {
        if s.is_update_handoff_active() {
            return true;
        }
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
                if s.is_update_handoff_active() {
                    return true;
                }
                if s.active_splitter_drag.is_some() {
                    s.cancel_vault_splitter_drag();
                    s.pending_cursor_clear = false;
                    tx.set_cursor(None);
                    tx.cancel_pointer();
                    return true;
                }
                if s.sort_dropdown_open {
                    s.sort_dropdown_open = false;
                    return true;
                }
                if s.confirm_delete_item {
                    s.confirm_delete_item = false;
                    return true;
                }
                if s.edit_draft.is_some() {
                    s.dismiss_edit();
                    return true;
                }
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
            vault_sort: VaultSort::Recent,
            sort_dropdown_open: false,
            selected_item_id: Some("ssh-1".into()),
            selected_detail: Some(item_ssh),
            edit_draft: None,
            stale_edit_sink: single_line_edit("", false),
            confirm_delete_item: false,
            password_history_open: false,
            revealed_history_indices: HashSet::new(),
            search_input: single_line_edit("", false),
            last_search_query: String::new(),
            detail_password_revealed: false,
            copy_toast: None,
            update_up_to_date: None,
            last_totp_tick: 0,
            ui_layout_path: None,
            sidebar_width: DEFAULT_VAULT_SIDEBAR_WIDTH,
            list_width: DEFAULT_VAULT_LIST_WIDTH,
            active_splitter_drag: None,
            pending_cursor_clear: false,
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
            last_observed_update_state: None,
            last_sync_error: false,
            last_seen_sync_revision: 0,
            last_seen_vault_revision: 0,
            pending_sync_base_revision: 0,
            last_sync_display_key: None,
            pending_vault_reload: false,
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
            password_history: vec![],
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
        st.selected_item_id = Some("login-1".into());
        st.selected_detail = Some(login_item);
        st.last_totp_tick = 0;
        st.copy_toast = Some(("已复制".into(), Instant::now() - Duration::from_secs(35)));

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
            vault_revision: 0,
            agent_pipe: vkey_ipc::AgentPipeStatus::Listening {
                pipe_name: r"\\.\pipe\openssh-ssh-agent".into(),
            },
            windows_hello_available: true,
            windows_hello_enabled: true,
            has_dpapi_wrapped_key: true,
            session_monitor_active: true,
            update: vkey_ipc::UpdateInfo {
                current_version: "0.1.0".into(),
                current_channel: vkey_core::current_build_channel(),
                checked_channel: None,
                available_version: None,
                available_channel: None,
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
            vault_revision: 0,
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
                current_channel: vkey_core::current_build_channel(),
                checked_channel: None,
                available_version: None,
                available_channel: None,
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
            vrt.presented("hdr-update").unwrap().0,
            vrt.presented("hdr-sync").unwrap().0,
            vrt.presented("hdr-lock").unwrap().0,
            vrt.presented("hdr-settings").unwrap().0,
        ];
        for [x, y, w, h] in vault_rects {
            assert!(x >= 0.0 && y >= 0.0 && w > 0.0 && h > 0.0);
            assert!(x + w <= 900.0 && y + h <= 100.0);
        }
        // Search input and badges must remain readable and not crushed
        assert!(vault_rects[0][2] >= 120.0);
        assert!(vault_rects[1][2] >= 80.0);
        assert!(vault_rects[2][2] >= 60.0);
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
            srt.presented("set-update").unwrap().0,
            srt.presented("set-sync").unwrap().0,
            srt.presented("set-lock").unwrap().0,
        ];
        for [x, y, w, h] in settings_rects {
            assert!(x >= 0.0 && y >= 0.0 && w > 0.0 && h > 0.0);
            assert!(x + w <= 900.0 && y + h <= 100.0);
        }
        assert!(settings_rects[1][2] >= 80.0);
        assert!(settings_rects[2][2] >= 60.0);
        for pair in settings_rects.windows(2) {
            assert!(pair[0][0] + pair[0][2] <= pair[1][0] + 0.5);
        }
        assert!(srt.find("settings-banner").is_none());
        assert!(srt.find("btn-check-update").is_none());
        assert!(srt.find("btn-apply-update").is_none());
        assert!(srt.find("settings-version-row").is_some());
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
            while handled < 2 && !stop_srv.load(Ordering::Relaxed) && Instant::now() < deadline {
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
                        vault_revision: 0,
                        agent_pipe: vkey_ipc::AgentPipeStatus::Listening {
                            pipe_name: r"\\.\pipe\openssh-ssh-agent".into(),
                        },
                        windows_hello_available: false,
                        windows_hello_enabled: false,
                        has_dpapi_wrapped_key: false,
                        session_monitor_active: true,
                        update: vkey_ipc::UpdateInfo {
                            current_version: UI_VERSION.into(),
                            current_channel: vkey_core::current_build_channel(),
                            checked_channel: None,
                            available_version: None,
                            available_channel: None,
                            release_notes: None,
                            ready_to_apply: false,
                        },
                    }),
                    RpcRequest::GetSettings => RpcResponse::Settings(VkeyConfig::default()),
                    RpcRequest::ListVaultForSession { .. } => RpcResponse::Vault {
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
            assert_eq!(handled, 2, "expected Status and ListVaultForSession RPCs");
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
            vault_revision: 0,
            agent_pipe: vkey_ipc::AgentPipeStatus::Listening {
                pipe_name: r"\\.\pipe\openssh-ssh-agent".into(),
            },
            windows_hello_available: false,
            windows_hello_enabled: false,
            has_dpapi_wrapped_key: false,
            session_monitor_active: true,
            update: vkey_ipc::UpdateInfo {
                current_version: "9.9.9".into(),
                current_channel: vkey_core::current_build_channel(),
                checked_channel: None,
                available_version: None,
                available_channel: None,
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
            vault_revision: 0,
            agent_pipe: vkey_ipc::AgentPipeStatus::Listening {
                pipe_name: r"\\.\pipe\openssh-ssh-agent".into(),
            },
            windows_hello_available: false,
            windows_hello_enabled: false,
            has_dpapi_wrapped_key: false,
            session_monitor_active: true,
            update: vkey_ipc::UpdateInfo {
                current_version: UI_VERSION.into(),
                current_channel: vkey_core::current_build_channel(),
                checked_channel: None,
                available_version: None,
                available_channel: None,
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
            vault_revision: 0,
            agent_pipe: vkey_ipc::AgentPipeStatus::Listening {
                pipe_name: r"\\.\pipe\openssh-ssh-agent".into(),
            },
            windows_hello_available: false,
            windows_hello_enabled: false,
            has_dpapi_wrapped_key: false,
            session_monitor_active: true,
            update: vkey_ipc::UpdateInfo {
                current_version: "8.8.8".into(),
                current_channel: vkey_core::current_build_channel(),
                checked_channel: None,
                available_version: Some("9.9.9".into()),
                available_channel: Some(vkey_core::UpdateChannel::Stable),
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
            vault_revision: 0,
            agent_pipe: vkey_ipc::AgentPipeStatus::Listening {
                pipe_name: r"\\.\pipe\openssh-ssh-agent".into(),
            },
            windows_hello_available: false,
            windows_hello_enabled: false,
            has_dpapi_wrapped_key: false,
            session_monitor_active: true,
            update: vkey_ipc::UpdateInfo {
                current_version: "9.9.9".into(),
                current_channel: vkey_core::current_build_channel(),
                checked_channel: None,
                available_version: None,
                available_channel: None,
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
        let ui_disp = vkey_core::format_display_version(UI_VERSION);
        let default_channel_suffix = match vkey_core::current_build_channel() {
            vkey_core::UpdateChannel::Stable => "",
            vkey_core::UpdateChannel::Snapshot => "（快照版）",
        };
        assert_eq!(
            screen_settings::format_settings_version(Some("9.9.9"), None),
            format!("{ui_disp}（后台 v9.9.9）")
        );
        assert_eq!(
            screen_settings::format_settings_version(None, None),
            format!("{ui_disp}{default_channel_suffix}")
        );
        assert_eq!(
            screen_settings::format_settings_version(Some("  "), None),
            format!("{ui_disp}{default_channel_suffix}")
        );
        assert_eq!(
            screen_settings::format_settings_version(
                Some(UI_VERSION),
                Some(vkey_core::UpdateChannel::Snapshot)
            ),
            format!("{ui_disp}（快照版）")
        );
        assert_eq!(
            screen_settings::format_settings_version(Some("a1b2c3d"), None),
            if vkey_core::normalize_version_str(UI_VERSION) == "a1b2c3d" {
                format!("{ui_disp}{default_channel_suffix}")
            } else {
                format!("{ui_disp}（后台 a1b2c3d）")
            }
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

        // Once daemon version & channel match UI again, mismatch clears and watchdog redraws.
        daemon_st.update.current_version = UI_VERSION.into();
        daemon_st.update.current_channel = vkey_core::current_build_channel();
        st.apply_daemon_status(daemon_st);
        assert!(st.daemon_version_mismatch.is_none());
        assert!(poll_session_watchdog_at(&mut st, 1_700_000_000));
        assert_eq!(
            screen_settings::format_settings_version(Some(UI_VERSION), None),
            format!("{ui_disp}{default_channel_suffix}")
        );
    }

    #[test]
    fn toolbar_update_button_layout_and_actions_on_vault_and_settings() {
        let env = Env {
            system_dark: false,
            scale: 1.0,
        };
        let make_status = |available_version: Option<&str>, ready_to_apply: bool| DaemonStatus {
            unlocked: true,
            session_id: Some(7),
            email: "alice@studio.dev".into(),
            server_url: "https://vault.bitwarden.com".into(),
            key_count: 1,
            item_count: 2,
            cache_bytes: 128,
            last_sync_at: Some(1_700_000_000),
            last_sync_failed: false,
            sync_revision: 1,
            vault_revision: 0,
            agent_pipe: vkey_ipc::AgentPipeStatus::Listening {
                pipe_name: r"\\.\pipe\openssh-ssh-agent".into(),
            },
            windows_hello_available: false,
            windows_hello_enabled: false,
            has_dpapi_wrapped_key: false,
            session_monitor_active: true,
            update: vkey_ipc::UpdateInfo {
                current_version: UI_VERSION.into(),
                current_channel: vkey_core::current_build_channel(),
                checked_channel: None,
                available_version: available_version.map(ToOwned::to_owned),
                available_channel: available_version.map(|_| vkey_core::UpdateChannel::Stable),
                release_notes: Some("Bug fixes".into()),
                ready_to_apply,
            },
        };

        // 1. No update available: clicking `hdr-update` triggers CheckUpdate.
        let mut vault_idle = sample_state(Screen::Vault);
        vault_idle.active_session_id = Some(7);
        vault_idle.status = Some(make_status(None, false));
        let mut vrt_idle = Runtime::new(vault_idle, view, (900.0, 580.0), env);
        vrt_idle.frame(0.0);
        vrt_idle.click("hdr-update");
        assert_eq!(vrt_idle.state.busy_kind, Some(AsyncRpcKind::CheckUpdate));

        // 2. Long pre-release available version: layout stays clean at 900x580 and click triggers ApplyUpdate.
        let mut vault_avail = sample_state(Screen::Vault);
        vault_avail.active_session_id = Some(7);
        vault_avail.status = Some(make_status(Some("9.9.9-beta.123456"), true));
        let mut vrt_avail = Runtime::new(vault_avail, view, (900.0, 580.0), env);
        vrt_avail.frame(0.0);
        let vault_rects = [
            vrt_avail.presented("vault-search-input").unwrap().0,
            vrt_avail.presented("sync-status-pill").unwrap().0,
            vrt_avail.presented("hdr-update").unwrap().0,
            vrt_avail.presented("hdr-sync").unwrap().0,
            vrt_avail.presented("hdr-lock").unwrap().0,
            vrt_avail.presented("hdr-settings").unwrap().0,
        ];
        for [x, y, w, h] in vault_rects {
            assert!(x >= 0.0 && y >= 0.0 && w > 0.0 && h > 0.0);
            assert!(x + w <= 900.0 && y + h <= 100.0);
        }
        assert!(vault_rects[0][2] >= 120.0);
        assert!(vault_rects[2][2] <= 140.5);
        for pair in vault_rects.windows(2) {
            assert!(pair[0][0] + pair[0][2] <= pair[1][0] + 0.5);
        }

        vrt_avail.click("hdr-update");
        assert_eq!(vrt_avail.state.busy_kind, Some(AsyncRpcKind::ApplyUpdate));
        assert!(vrt_avail.state.items.is_empty());
        assert!(vrt_avail.state.vault_view_cleared_for_update);

        // During update handoff on Vault, clicking `hdr-settings` must be disabled.
        vrt_avail.frame(0.0);
        vrt_avail.click("hdr-settings");
        assert_eq!(vrt_avail.state.screen, Screen::Vault);

        // 3. Settings screen: toolbar has `set-update`, card removes old buttons but keeps version & badge.
        let mut settings_avail = sample_state(Screen::Settings);
        settings_avail.status = Some(make_status(Some("9.9.9"), true));
        let mut srt = Runtime::new(settings_avail, view, (900.0, 580.0), env);
        srt.frame(0.0);
        assert!(srt.find("set-update").is_some());
        assert!(srt.find("btn-check-update").is_none());
        assert!(srt.find("btn-apply-update").is_none());
        assert!(srt.find("settings-version-row").is_some());
        assert!(srt.find("update-available-badge").is_some());
    }

    #[test]
    fn watchdog_redraws_when_available_update_changes_in_background() {
        let mut st = sample_state(Screen::Vault);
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
            vault_revision: 0,
            agent_pipe: vkey_ipc::AgentPipeStatus::Listening {
                pipe_name: r"\\.\pipe\openssh-ssh-agent".into(),
            },
            windows_hello_available: false,
            windows_hello_enabled: false,
            has_dpapi_wrapped_key: false,
            session_monitor_active: true,
            update: vkey_ipc::UpdateInfo {
                current_version: UI_VERSION.into(),
                current_channel: vkey_core::current_build_channel(),
                checked_channel: None,
                available_version: None,
                available_channel: None,
                release_notes: None,
                ready_to_apply: false,
            },
        };
        st.apply_daemon_status(daemon_st.clone());
        assert!(poll_session_watchdog_at(&mut st, 1_700_000_000));
        assert!(!poll_session_watchdog_at(&mut st, 1_700_000_000));

        // Background auto-check discovers a new version while current_version stays unchanged.
        daemon_st.update.available_version = Some("9.9.9".into());
        st.apply_daemon_status(daemon_st.clone());
        assert!(poll_session_watchdog_at(&mut st, 1_700_000_000));
        assert!(!poll_session_watchdog_at(&mut st, 1_700_000_000));

        // Marking ready_to_apply also triggers a redraw.
        daemon_st.update.ready_to_apply = true;
        st.apply_daemon_status(daemon_st);
        assert!(poll_session_watchdog_at(&mut st, 1_700_000_000));
    }

    #[test]
    fn vault_failed_apply_update_fails_closed_when_reload_fails() {
        let mut st = sample_state(Screen::Vault);
        st.active_session_id = Some(42);
        st.do_apply_update();
        let update_gen = st.update_rpc_generation;
        assert!(st.vault_view_cleared_for_update);
        assert!(st.items.is_empty());

        // ApplyUpdate returns error while ctl_pipe points to nonexistent socket -> verify_active_session
        // fails closed to Unlock instead of leaving an empty Vault screen.
        st.handle_async_rpc_event(AsyncRpcEvent {
            generation: update_gen,
            kind: AsyncRpcKind::ApplyUpdate,
            result: Ok(RpcResponse::Error {
                message: "验签失败".into(),
            }),
        });
        assert!(!st.pending_quit);
        assert_eq!(st.screen, Screen::Unlock);
        assert!(!st.vault_view_cleared_for_update);
        assert!(st.banner.as_ref().is_some_and(|(is_err, _)| *is_err));
    }

    #[cfg(unix)]
    struct MockCtlServer {
        _temp_dir: std::path::PathBuf,
        sock_path: String,
        token_path: std::path::PathBuf,
        stop: std::sync::Arc<std::sync::atomic::AtomicBool>,
        handle: Option<std::thread::JoinHandle<()>>,
    }

    #[cfg(unix)]
    impl MockCtlServer {
        fn start<F>(max_requests: usize, handler: F) -> Self
        where
            F: Fn(RpcRequest) -> RpcResponse + Send + 'static,
        {
            use std::io::{Read, Write};
            use std::os::unix::net::UnixListener;
            use std::sync::Arc;
            use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
            use vkey_ipc::{
                IpcRequestEnvelope, IpcResponseEnvelope, compute_server_proof, verify_client_proof,
            };

            static COUNTER: AtomicU64 = AtomicU64::new(0);
            let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
            let unique_nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos());
            let temp_dir = std::env::temp_dir().join(format!(
                "vkey-ui-mock-ctl-{}-{unique_nanos}-{seq}",
                std::process::id()
            ));
            std::fs::create_dir_all(&temp_dir).unwrap();
            let sock_path = temp_dir.join("ctl.sock");
            let token_path = temp_dir.join("ipc.token");
            let test_token = "unit-test-mock-token-0123456789abcdef";
            std::fs::write(&token_path, test_token).unwrap();

            let listener = UnixListener::bind(&sock_path).unwrap();
            listener.set_nonblocking(true).unwrap();
            let stop = Arc::new(AtomicBool::new(false));
            let stop_srv = stop.clone();

            let handle = std::thread::spawn(move || {
                let deadline = Instant::now() + Duration::from_secs(5);
                let mut handled = 0usize;
                while handled < max_requests
                    && !stop_srv.load(Ordering::Relaxed)
                    && Instant::now() < deadline
                {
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
                    let server_nonce = format!("srv-nonce-{handled}");
                    let proof = compute_server_proof(test_token, &client_nonce, &server_nonce);
                    let resp1 = serde_json::to_vec(&IpcResponseEnvelope::ChallengeResponse {
                        server_nonce: server_nonce.clone(),
                        server_proof: proof,
                    })
                    .unwrap();
                    stream
                        .write_all(&(resp1.len() as u32).to_be_bytes())
                        .unwrap();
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
                        &server_nonce,
                        &request_json.0,
                        &client_proof
                    ));

                    let request: RpcRequest = serde_json::from_str(&request_json.0).unwrap();
                    let rpc_resp = handler(request);
                    let resp2 = serde_json::to_vec(&IpcResponseEnvelope::Response {
                        response: rpc_resp,
                    })
                    .unwrap();
                    stream
                        .write_all(&(resp2.len() as u32).to_be_bytes())
                        .unwrap();
                    stream.write_all(&resp2).unwrap();
                    handled += 1;
                }
            });

            Self {
                _temp_dir: temp_dir,
                sock_path: sock_path.to_string_lossy().into_owned(),
                token_path,
                stop,
                handle: Some(handle),
            }
        }
    }

    #[cfg(unix)]
    impl Drop for MockCtlServer {
        fn drop(&mut self) {
            self.stop
                .store(true, std::sync::atomic::Ordering::Relaxed);
            if let Some(h) = self.handle.take() {
                let _ = h.join();
            }
            let _ = std::fs::remove_dir_all(&self._temp_dir);
        }
    }

    fn make_test_daemon_status(
        unlocked: bool,
        session_id: Option<u64>,
        current_version: &str,
        available_version: Option<&str>,
        ready_to_apply: bool,
    ) -> DaemonStatus {
        DaemonStatus {
            unlocked,
            session_id,
            email: "alice@studio.dev".into(),
            server_url: "https://vault.bitwarden.com".into(),
            key_count: 1,
            item_count: 1,
            cache_bytes: 128,
            last_sync_at: Some(1_700_000_000),
            last_sync_failed: false,
            sync_revision: 1,
            vault_revision: 0,
            agent_pipe: vkey_ipc::AgentPipeStatus::Listening {
                pipe_name: r"\\.\pipe\openssh-ssh-agent".into(),
            },
            windows_hello_available: false,
            windows_hello_enabled: false,
            has_dpapi_wrapped_key: false,
            session_monitor_active: true,
            update: vkey_ipc::UpdateInfo {
                current_version: current_version.into(),
                current_channel: vkey_core::current_build_channel(),
                checked_channel: None,
                available_version: available_version.map(ToOwned::to_owned),
                available_channel: available_version.map(|_| vkey_core::UpdateChannel::Stable),
                release_notes: Some("Security & stability improvements".into()),
                ready_to_apply,
            },
        }
    }

    #[cfg(unix)]
    #[test]
    fn vault_failed_apply_update_restores_items_when_original_session_valid() {
        let mut st = sample_state(Screen::Vault);
        let original_item = st.selected_detail.clone().unwrap();
        let original_summaries = st.items.clone();
        let srv = MockCtlServer::start(3, move |req| match req {
            RpcRequest::Status => RpcResponse::Status(make_test_daemon_status(
                true,
                Some(42),
                UI_VERSION,
                Some("9.9.9"),
                true,
            )),
            RpcRequest::ListVaultForSession {
                expected_session_id,
            } => {
                assert_eq!(expected_session_id, 42);
                RpcResponse::Vault {
                    folders: vec![],
                    items: original_summaries.clone(),
                }
            }
            RpcRequest::GetVaultItemForSession {
                expected_session_id,
                ..
            } => {
                assert_eq!(expected_session_id, 42);
                RpcResponse::VaultItem(original_item.clone())
            }
            other => panic!("unexpected rpc: {other:?}"),
        });
        st.ctl_pipe = Some(srv.sock_path.clone());
        st.ipc_token_path = srv.token_path.clone();
        st.active_session_id = Some(42);
        st.status = Some(make_test_daemon_status(
            true,
            Some(42),
            UI_VERSION,
            Some("9.9.9"),
            true,
        ));
        st.vault_view_cleared_for_update = true;
        st.items.clear();
        st.selected_detail = None;
        st.busy_label = Some("正在下载并验签更新…");
        st.busy_kind = Some(AsyncRpcKind::ApplyUpdate);
        let update_gen = st.update_rpc_generation;

        st.handle_async_rpc_event(AsyncRpcEvent {
            generation: update_gen,
            kind: AsyncRpcKind::ApplyUpdate,
            result: Ok(RpcResponse::Error {
                message: "验签失败".into(),
            }),
        });

        assert_eq!(st.screen, Screen::Vault);
        assert!(!st.vault_view_cleared_for_update);
        assert_eq!(st.items.len(), 2);
        assert_eq!(st.banner, Some((true, "验签失败".into())));
    }

    #[cfg(unix)]
    #[test]
    fn vault_failed_apply_update_fails_closed_when_daemon_session_changed_or_locked() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, Ordering};

        // Case A: daemon session changed from 42 -> 99 -> must NOT call ListVault and must return to Unlock.
        let list_called = Arc::new(AtomicBool::new(false));
        let list_called_srv = list_called.clone();
        let srv_changed = MockCtlServer::start(2, move |req| match req {
            RpcRequest::Status => RpcResponse::Status(make_test_daemon_status(
                true,
                Some(99),
                UI_VERSION,
                Some("9.9.9"),
                true,
            )),
            RpcRequest::ListVaultForSession { .. } => {
                list_called_srv.store(true, Ordering::SeqCst);
                RpcResponse::Vault {
                    folders: vec![],
                    items: vec![],
                }
            }
            other => panic!("unexpected rpc: {other:?}"),
        });
        let mut st = sample_state(Screen::Vault);
        st.ctl_pipe = Some(srv_changed.sock_path.clone());
        st.ipc_token_path = srv_changed.token_path.clone();
        st.active_session_id = Some(42);
        st.vault_view_cleared_for_update = true;
        st.items.clear();
        st.busy_label = Some("正在下载并验签更新…");
        st.busy_kind = Some(AsyncRpcKind::ApplyUpdate);
        let update_gen = st.update_rpc_generation;

        st.handle_async_rpc_event(AsyncRpcEvent {
            generation: update_gen,
            kind: AsyncRpcKind::ApplyUpdate,
            result: Ok(RpcResponse::Error {
                message: "验签失败".into(),
            }),
        });
        assert_eq!(st.screen, Screen::Unlock);
        assert!(st.active_session_id.is_none());
        assert!(st.items.is_empty());
        assert!(!list_called.load(Ordering::SeqCst));
        assert!(
            st.banner
                .as_ref()
                .is_some_and(|(is_err, msg)| *is_err && msg.contains("会话已变更"))
        );

        // Case B: daemon locked -> fails closed to Unlock.
        let srv_locked = MockCtlServer::start(1, move |req| match req {
            RpcRequest::Status => RpcResponse::Status(make_test_daemon_status(
                false,
                None,
                UI_VERSION,
                Some("9.9.9"),
                true,
            )),
            other => panic!("unexpected rpc: {other:?}"),
        });
        let mut st2 = sample_state(Screen::Vault);
        st2.ctl_pipe = Some(srv_locked.sock_path.clone());
        st2.ipc_token_path = srv_locked.token_path.clone();
        st2.active_session_id = Some(42);
        st2.vault_view_cleared_for_update = true;
        st2.items.clear();
        st2.busy_label = Some("正在下载并验签更新…");
        st2.busy_kind = Some(AsyncRpcKind::ApplyUpdate);
        let update_gen2 = st2.update_rpc_generation;

        st2.handle_async_rpc_event(AsyncRpcEvent {
            generation: update_gen2,
            kind: AsyncRpcKind::ApplyUpdate,
            result: Ok(RpcResponse::Error {
                message: "验签失败".into(),
            }),
        });
        assert_eq!(st2.screen, Screen::Unlock);
        assert!(st2.active_session_id.is_none());
        assert!(!st2.vault_view_cleared_for_update);

        // Case C: TOCTOU between Status (ok, session 42) and ListVault (daemon rejects mismatched session).
        let srv_toctou = MockCtlServer::start(2, move |req| match req {
            RpcRequest::Status => RpcResponse::Status(make_test_daemon_status(
                true,
                Some(42),
                UI_VERSION,
                Some("9.9.9"),
                true,
            )),
            RpcRequest::ListVaultForSession {
                expected_session_id,
            } => {
                assert_eq!(expected_session_id, 42);
                RpcResponse::Error {
                    message: "后台保险库会话已变更，请重新解锁".into(),
                }
            }
            other => panic!("unexpected rpc: {other:?}"),
        });
        let mut st3 = sample_state(Screen::Vault);
        st3.ctl_pipe = Some(srv_toctou.sock_path.clone());
        st3.ipc_token_path = srv_toctou.token_path.clone();
        st3.active_session_id = Some(42);
        st3.vault_view_cleared_for_update = true;
        st3.items.clear();
        st3.busy_label = Some("正在下载并验签更新…");
        st3.busy_kind = Some(AsyncRpcKind::ApplyUpdate);
        let update_gen3 = st3.update_rpc_generation;

        st3.handle_async_rpc_event(AsyncRpcEvent {
            generation: update_gen3,
            kind: AsyncRpcKind::ApplyUpdate,
            result: Ok(RpcResponse::Error {
                message: "验签失败".into(),
            }),
        });
        assert_eq!(st3.screen, Screen::Unlock);
        assert!(st3.active_session_id.is_none());
        assert!(st3.items.is_empty());
        assert!(
            st3.banner
                .as_ref()
                .is_some_and(|(is_err, msg)| *is_err && msg.contains("会话已变更"))
        );
    }

    #[cfg(unix)]
    #[test]
    fn check_update_success_fails_closed_when_daemon_session_changed() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, Ordering};

        let list_called = Arc::new(AtomicBool::new(false));
        let list_called_srv = list_called.clone();
        let srv = MockCtlServer::start(2, move |req| match req {
            RpcRequest::Status => RpcResponse::Status(make_test_daemon_status(
                true,
                Some(99),
                UI_VERSION,
                Some("9.9.9"),
                false,
            )),
            RpcRequest::ListVault | RpcRequest::ListVaultForSession { .. } => {
                list_called_srv.store(true, Ordering::SeqCst);
                RpcResponse::Vault {
                    folders: vec![],
                    items: vec![],
                }
            }
            other => panic!("unexpected rpc: {other:?}"),
        });

        let mut st = sample_state(Screen::Vault);
        st.ctl_pipe = Some(srv.sock_path.clone());
        st.ipc_token_path = srv.token_path.clone();
        st.active_session_id = Some(42);
        st.busy_label = Some("正在检查更新…");
        st.busy_kind = Some(AsyncRpcKind::CheckUpdate);
        let rpc_gen = st.rpc_generation;

        st.handle_async_rpc_event(AsyncRpcEvent {
            generation: rpc_gen,
            kind: AsyncRpcKind::CheckUpdate,
            result: Ok(RpcResponse::Update(vkey_ipc::UpdateInfo {
                current_version: UI_VERSION.into(),
                current_channel: vkey_core::current_build_channel(),
                checked_channel: None,
                available_version: Some("9.9.9".into()),
                available_channel: Some(vkey_core::UpdateChannel::Stable),
                release_notes: None,
                ready_to_apply: false,
            })),
        });

        assert_eq!(st.screen, Screen::Unlock);
        assert!(st.active_session_id.is_none());
        assert!(st.items.is_empty());
        assert!(st.selected_detail.is_none());
        assert!(!list_called.load(Ordering::SeqCst));
        assert!(
            st.banner
                .as_ref()
                .is_some_and(|(is_err, msg)| *is_err && msg.contains("会话已变更"))
        );
    }

    #[cfg(unix)]
    #[test]
    fn detail_load_failure_during_reload_propagates_fail_closed_on_vault_and_settings() {
        // 1. Vault recovery: Status ok -> ListVault ok -> GetVaultItem returns locked error.
        let mut st_vault = sample_state(Screen::Vault);
        let summaries = st_vault.items.clone();
        let srv_lock = MockCtlServer::start(3, move |req| match req {
            RpcRequest::Status => RpcResponse::Status(make_test_daemon_status(
                true,
                Some(42),
                UI_VERSION,
                Some("9.9.9"),
                true,
            )),
            RpcRequest::ListVaultForSession { .. } => RpcResponse::Vault {
                folders: vec![],
                items: summaries.clone(),
            },
            RpcRequest::GetVaultItemForSession { .. } => RpcResponse::Error {
                message: "Vault 已锁定，请先解锁".into(),
            },
            other => panic!("unexpected rpc: {other:?}"),
        });
        st_vault.ctl_pipe = Some(srv_lock.sock_path.clone());
        st_vault.ipc_token_path = srv_lock.token_path.clone();
        st_vault.active_session_id = Some(42);
        st_vault.vault_view_cleared_for_update = true;
        st_vault.items.clear();
        st_vault.selected_detail = None;
        st_vault.busy_label = Some("正在下载并验签更新…");
        st_vault.busy_kind = Some(AsyncRpcKind::ApplyUpdate);
        let gen_v = st_vault.update_rpc_generation;

        st_vault.handle_async_rpc_event(AsyncRpcEvent {
            generation: gen_v,
            kind: AsyncRpcKind::ApplyUpdate,
            result: Ok(RpcResponse::Error {
                message: "验签失败".into(),
            }),
        });
        assert_eq!(st_vault.screen, Screen::Unlock);
        assert!(st_vault.active_session_id.is_none());
        assert!(st_vault.items.is_empty());
        assert_eq!(
            st_vault.banner,
            Some((true, "Vault 已锁定，请先解锁".into()))
        );

        // 2. Settings return_from_settings: Status ok -> ListVault ok -> GetVaultItem transport error.
        let mut st_set = sample_state(Screen::Settings);
        let summaries2 = st_set.items.clone();
        let srv_eof = MockCtlServer::start(2, move |req| match req {
            RpcRequest::Status => RpcResponse::Status(make_test_daemon_status(
                true,
                Some(42),
                UI_VERSION,
                Some("9.9.9"),
                true,
            )),
            RpcRequest::ListVaultForSession { .. } => RpcResponse::Vault {
                folders: vec![],
                items: summaries2.clone(),
            },
            other => panic!("unexpected rpc: {other:?}"),
        });
        st_set.ctl_pipe = Some(srv_eof.sock_path.clone());
        st_set.ipc_token_path = srv_eof.token_path.clone();
        st_set.active_session_id = Some(42);
        st_set.vault_view_cleared_for_update = true;
        st_set.items.clear();
        st_set.selected_detail = None;

        st_set.return_from_settings();
        assert_eq!(st_set.screen, Screen::Unlock);
        assert!(st_set.active_session_id.is_none());
        assert!(st_set.items.is_empty());
        assert!(st_set.banner.as_ref().is_some_and(|(is_err, _)| *is_err));

        // 3. Vault recovery: GetVaultItemForSession returns unexpected RpcResponse::Ok ->
        //    must fail closed to Unlock (not silently treat detail load as succeeded).
        let mut st_unexp = sample_state(Screen::Vault);
        let summaries3 = st_unexp.items.clone();
        let srv_unexp = MockCtlServer::start(3, move |req| match req {
            RpcRequest::Status => RpcResponse::Status(make_test_daemon_status(
                true,
                Some(42),
                UI_VERSION,
                Some("9.9.9"),
                true,
            )),
            RpcRequest::ListVaultForSession { .. } => RpcResponse::Vault {
                folders: vec![],
                items: summaries3.clone(),
            },
            RpcRequest::GetVaultItemForSession { .. } => RpcResponse::Ok {
                message: "unexpected ok".into(),
            },
            other => panic!("unexpected rpc: {other:?}"),
        });
        st_unexp.ctl_pipe = Some(srv_unexp.sock_path.clone());
        st_unexp.ipc_token_path = srv_unexp.token_path.clone();
        st_unexp.active_session_id = Some(42);
        st_unexp.vault_view_cleared_for_update = true;
        st_unexp.items.clear();
        st_unexp.selected_detail = None;
        st_unexp.busy_label = Some("正在下载并验签更新…");
        st_unexp.busy_kind = Some(AsyncRpcKind::ApplyUpdate);
        let gen_u = st_unexp.update_rpc_generation;

        st_unexp.handle_async_rpc_event(AsyncRpcEvent {
            generation: gen_u,
            kind: AsyncRpcKind::ApplyUpdate,
            result: Ok(RpcResponse::Error {
                message: "验签失败".into(),
            }),
        });
        assert_eq!(st_unexp.screen, Screen::Unlock);
        assert!(st_unexp.active_session_id.is_none());
        assert!(st_unexp.items.is_empty());
        assert!(
            st_unexp
                .banner
                .as_ref()
                .is_some_and(|(is_err, msg)| *is_err && msg.contains("非预期"))
        );
    }

    #[cfg(unix)]
    #[test]
    fn settings_failed_apply_update_return_to_vault_verifies_session_and_reloads() {
        let mut st = sample_state(Screen::Settings);
        let original_item = st.selected_detail.clone().unwrap();
        let original_summaries = st.items.clone();
        let srv = MockCtlServer::start(3, move |req| match req {
            RpcRequest::Status => RpcResponse::Status(make_test_daemon_status(
                true,
                Some(42),
                UI_VERSION,
                Some("9.9.9"),
                true,
            )),
            RpcRequest::ListVaultForSession {
                expected_session_id,
            } => {
                assert_eq!(expected_session_id, 42);
                RpcResponse::Vault {
                    folders: vec![],
                    items: original_summaries.clone(),
                }
            }
            RpcRequest::GetVaultItemForSession {
                expected_session_id,
                ..
            } => {
                assert_eq!(expected_session_id, 42);
                RpcResponse::VaultItem(original_item.clone())
            }
            other => panic!("unexpected rpc: {other:?}"),
        });
        st.ctl_pipe = Some(srv.sock_path.clone());
        st.ipc_token_path = srv.token_path.clone();
        st.active_session_id = Some(42);
        st.status = Some(make_test_daemon_status(
            true,
            Some(42),
            UI_VERSION,
            Some("9.9.9"),
            true,
        ));
        st.vault_view_cleared_for_update = true;
        st.items.clear();
        st.selected_detail = None;

        st.return_from_settings();
        assert_eq!(st.screen, Screen::Vault);
        assert!(!st.vault_view_cleared_for_update);
        assert_eq!(st.items.len(), 2);
    }

    #[test]
    fn update_handoff_timeout_and_unexpected_response_never_leave_empty_vault() {
        // 1. 5s timeout via watchdog tick wipes vault view to Unlock instead of empty Vault.
        let mut st = sample_state(Screen::Vault);
        st.active_session_id = Some(42);
        st.vault_view_cleared_for_update = true;
        st.items.clear();
        st.update_handoff_confirming = Some(UpdateHandoffConfirm {
            started_at: Instant::now() - Duration::from_secs(6),
            min_bg_generation: 1,
            pre_daemon_version: UI_VERSION.into(),
            expected_version: Some("9.9.9".into()),
            original_error: "无法连接 vkey-daemon: broken pipe".into(),
        });
        assert!(poll_session_watchdog_at(&mut st, 1_700_000_000));
        assert!(st.update_handoff_confirming.is_none());
        assert_eq!(st.screen, Screen::Unlock);
        assert!(st.active_session_id.is_none());
        assert!(!st.vault_view_cleared_for_update);
        assert!(st.status.is_none());
        assert_eq!(
            st.banner,
            Some((true, "无法连接 vkey-daemon: broken pipe".into()))
        );

        // 2. 5s timeout via BackgroundStatus Err also wipes vault view to Unlock.
        let mut st2 = sample_state(Screen::Vault);
        st2.active_session_id = Some(42);
        st2.vault_view_cleared_for_update = true;
        st2.items.clear();
        st2.update_handoff_confirming = Some(UpdateHandoffConfirm {
            started_at: Instant::now() - Duration::from_secs(6),
            min_bg_generation: 1,
            pre_daemon_version: UI_VERSION.into(),
            expected_version: Some("9.9.9".into()),
            original_error: "无法连接 vkey-daemon: timeout".into(),
        });
        st2.handle_async_rpc_event(AsyncRpcEvent {
            generation: 2,
            kind: AsyncRpcKind::BackgroundStatus,
            result: Err("connect refused".into()),
        });
        assert_eq!(st2.screen, Screen::Unlock);
        assert!(st2.active_session_id.is_none());
        assert!(!st2.vault_view_cleared_for_update);
        assert!(st2.status.is_none());
        assert_eq!(
            st2.banner,
            Some((true, "无法连接 vkey-daemon: timeout".into()))
        );

        // 3. Late non-upgraded BackgroundStatus arriving after >= 5s must also hit unified timeout.
        let mut st_late = sample_state(Screen::Vault);
        st_late.active_session_id = Some(42);
        st_late.vault_view_cleared_for_update = true;
        st_late.items.clear();
        st_late.update_handoff_confirming = Some(UpdateHandoffConfirm {
            started_at: Instant::now() - Duration::from_secs(6),
            min_bg_generation: 1,
            pre_daemon_version: UI_VERSION.into(),
            expected_version: Some("9.9.9".into()),
            original_error: "无法连接 vkey-daemon: late".into(),
        });
        st_late.handle_async_rpc_event(AsyncRpcEvent {
            generation: 2,
            kind: AsyncRpcKind::BackgroundStatus,
            result: Ok(RpcResponse::Status(make_test_daemon_status(
                true,
                Some(42),
                UI_VERSION,
                Some("9.9.9"),
                true,
            ))),
        });
        assert!(st_late.update_handoff_confirming.is_none());
        assert_eq!(st_late.screen, Screen::Unlock);
        assert!(st_late.active_session_id.is_none());
        assert!(st_late.status.is_none());
        assert_eq!(
            st_late.banner,
            Some((true, "无法连接 vkey-daemon: late".into()))
        );

        // 4. Stale generation (generation <= min_bg_generation) arriving after >= 5s must also hit
        //    the unified timeout exit instead of spawning another poll forever.
        let mut st_stale = sample_state(Screen::Vault);
        st_stale.active_session_id = Some(42);
        st_stale.vault_view_cleared_for_update = true;
        st_stale.pending_update_versions = Some((UI_VERSION.into(), Some("9.9.9".into())));
        st_stale.items.clear();
        st_stale.update_handoff_confirming = Some(UpdateHandoffConfirm {
            started_at: Instant::now() - Duration::from_secs(6),
            min_bg_generation: 10,
            pre_daemon_version: UI_VERSION.into(),
            expected_version: Some("9.9.9".into()),
            original_error: "无法连接 vkey-daemon: stale-timeout".into(),
        });
        st_stale.handle_async_rpc_event(AsyncRpcEvent {
            generation: 10,
            kind: AsyncRpcKind::BackgroundStatus,
            result: Ok(RpcResponse::Status(make_test_daemon_status(
                true,
                Some(42),
                UI_VERSION,
                Some("9.9.9"),
                true,
            ))),
        });
        assert!(st_stale.update_handoff_confirming.is_none());
        assert!(st_stale.pending_update_versions.is_none());
        assert_eq!(st_stale.screen, Screen::Unlock);
        assert!(st_stale.active_session_id.is_none());
        assert!(st_stale.status.is_none());
        assert_eq!(
            st_stale.banner,
            Some((true, "无法连接 vkey-daemon: stale-timeout".into()))
        );
    }

    #[cfg(unix)]
    #[test]
    fn apply_update_unexpected_response_cleans_up_and_recovers_safely() {
        let mut st3 = sample_state(Screen::Vault);
        let original_item = st3.selected_detail.clone().unwrap();
        let original_summaries = st3.items.clone();
        let srv = MockCtlServer::start(3, move |req| match req {
            RpcRequest::Status => RpcResponse::Status(make_test_daemon_status(
                true,
                Some(42),
                UI_VERSION,
                Some("9.9.9"),
                true,
            )),
            RpcRequest::ListVaultForSession { .. } => RpcResponse::Vault {
                folders: vec![],
                items: original_summaries.clone(),
            },
            RpcRequest::GetVaultItemForSession { .. } => RpcResponse::VaultItem(original_item.clone()),
            other => panic!("unexpected rpc: {other:?}"),
        });
        st3.ctl_pipe = Some(srv.sock_path.clone());
        st3.ipc_token_path = srv.token_path.clone();
        st3.active_session_id = Some(42);
        st3.status = Some(make_test_daemon_status(
            true,
            Some(42),
            UI_VERSION,
            Some("9.9.9"),
            true,
        ));
        st3.vault_view_cleared_for_update = true;
        st3.pending_update_versions = Some((UI_VERSION.into(), Some("9.9.9".into())));
        st3.items.clear();
        st3.selected_detail = None;
        st3.busy_label = Some("正在下载并验签更新…");
        st3.busy_kind = Some(AsyncRpcKind::ApplyUpdate);
        let gen3 = st3.update_rpc_generation;

        st3.handle_async_rpc_event(AsyncRpcEvent {
            generation: gen3,
            kind: AsyncRpcKind::ApplyUpdate,
            result: Ok(RpcResponse::Settings(VkeyConfig::default())),
        });
        assert!(st3.pending_update_versions.is_none());
        assert_eq!(st3.screen, Screen::Vault);
        assert!(!st3.vault_view_cleared_for_update);
        assert_eq!(st3.items.len(), 2);
        assert!(
            st3.banner
                .as_ref()
                .is_some_and(|(is_err, msg)| *is_err && msg.contains("非预期"))
        );
    }

    #[test]
    fn toolbar_update_state_matrix_handoff_locks_and_extreme_layout_light_dark() {
        let env_light = Env {
            system_dark: false,
            scale: 1.0,
        };
        let env_dark = Env {
            system_dark: true,
            scale: 1.0,
        };

        // 0. Dynamic accessibility labels & descriptors across all 6 states.
        let mut desc_st = sample_state(Screen::Vault);
        desc_st.status = Some(make_test_daemon_status(true, Some(1), UI_VERSION, None, false));
        assert_eq!(desc_st.toolbar_update_descriptor().0, "检查更新");
        desc_st.busy_kind = Some(AsyncRpcKind::CheckUpdate);
        desc_st.busy_label = Some("正在检查更新…");
        assert_eq!(desc_st.toolbar_update_descriptor().0, "正在检查更新");
        assert!(desc_st.toolbar_update_descriptor().3);
        desc_st.busy_kind = None;
        desc_st.busy_label = None;
        desc_st.status = Some(make_test_daemon_status(
            true,
            Some(1),
            UI_VERSION,
            Some("9.9.9-beta.1"),
            false,
        ));
        assert_eq!(
            desc_st.toolbar_update_descriptor().0,
            "应用更新，版本 v9.9.9-beta.1"
        );
        desc_st.status = Some(make_test_daemon_status(true, Some(1), UI_VERSION, None, true));
        assert_eq!(desc_st.toolbar_update_descriptor().0, "立即应用更新");
        desc_st.busy_kind = Some(AsyncRpcKind::ApplyUpdate);
        desc_st.busy_label = Some("正在下载并验签更新…");
        assert_eq!(desc_st.toolbar_update_descriptor().0, "正在下载并应用更新");
        desc_st.pending_quit = true;
        assert_eq!(desc_st.toolbar_update_descriptor().0, "正在重启以完成更新");

        // 1. Settings toolbar click: idle -> CheckUpdate; available (ready_to_apply=false) -> ApplyUpdate;
        //    ready_to_apply=true without version -> ApplyUpdate; disconnected -> disabled.
        let mut s_idle = sample_state(Screen::Settings);
        s_idle.status = Some(make_test_daemon_status(true, Some(1), UI_VERSION, None, false));
        let mut rt = Runtime::new(s_idle, view, (900.0, 580.0), env_light);
        rt.frame(0.0);
        rt.click("set-update");
        assert_eq!(rt.state.busy_kind, Some(AsyncRpcKind::CheckUpdate));
        // While checking, clicking set-sync must be ignored.
        rt.frame(0.0);
        rt.click("set-sync");
        assert_eq!(rt.state.busy_kind, Some(AsyncRpcKind::CheckUpdate));

        let mut s_avail_not_ready = sample_state(Screen::Settings);
        s_avail_not_ready.status = Some(make_test_daemon_status(
            true,
            Some(1),
            UI_VERSION,
            Some("9.9.9"),
            false,
        ));
        let mut rt2 = Runtime::new(s_avail_not_ready, view, (900.0, 580.0), env_light);
        rt2.frame(0.0);
        rt2.click("set-update");
        assert_eq!(rt2.state.busy_kind, Some(AsyncRpcKind::ApplyUpdate));

        let mut s_ready_no_ver = sample_state(Screen::Settings);
        s_ready_no_ver.status = Some(make_test_daemon_status(true, Some(1), UI_VERSION, None, true));
        let mut rt3 = Runtime::new(s_ready_no_ver, view, (900.0, 580.0), env_light);
        rt3.frame(0.0);
        rt3.click("set-update");
        assert_eq!(rt3.state.busy_kind, Some(AsyncRpcKind::ApplyUpdate));

        let s_disc = sample_state(Screen::Settings);
        let mut rt4 = Runtime::new(s_disc, view, (900.0, 580.0), env_light);
        rt4.frame(0.0);
        rt4.click("set-update");
        assert!(rt4.state.busy_kind.is_none());

        // 2. All 3 handoff phases (ApplyUpdate, update_handoff_confirming, pending_quit) block
        //    Vault & Settings toolbar buttons, search clear, and shortcuts.
        for phase in 0..3 {
            let mut v_handoff = sample_state(Screen::Vault);
            v_handoff.status = Some(make_test_daemon_status(
                true,
                Some(1),
                UI_VERSION,
                Some("9.9.9"),
                true,
            ));
            v_handoff.search_input = single_line_edit("github", false);
            match phase {
                0 => {
                    v_handoff.busy_label = Some("正在下载并验签更新…");
                    v_handoff.busy_kind = Some(AsyncRpcKind::ApplyUpdate);
                }
                1 => {
                    v_handoff.update_handoff_confirming = Some(UpdateHandoffConfirm {
                        started_at: Instant::now(),
                        min_bg_generation: 0,
                        pre_daemon_version: UI_VERSION.into(),
                        expected_version: Some("9.9.9".into()),
                        original_error: "pipe closed".into(),
                    });
                }
                _ => {
                    v_handoff.pending_quit = true;
                }
            }
            let mut rt_vh = Runtime::new(v_handoff, view, (900.0, 580.0), env_light);
            rt_vh.frame(0.0);
            let before_v = (
                rt_vh.state.update_rpc_generation,
                rt_vh.state.rpc_generation,
                rt_vh.state.busy_kind,
                rt_vh.state.pending_quit,
                rt_vh.state.update_handoff_confirming.is_some(),
            );
            rt_vh.click("hdr-update");
            assert_eq!(
                (
                    rt_vh.state.update_rpc_generation,
                    rt_vh.state.rpc_generation,
                    rt_vh.state.busy_kind,
                    rt_vh.state.pending_quit,
                    rt_vh.state.update_handoff_confirming.is_some(),
                ),
                before_v
            );
            rt_vh.click("vault-search-clear");
            assert_eq!(rt_vh.state.search_input.text, "github");
            rt_vh.click("hdr-settings");
            assert_eq!(rt_vh.state.screen, Screen::Vault);
            rt_vh.click("hdr-lock");
            assert_eq!(rt_vh.state.screen, Screen::Vault);
            rt_vh.click("hdr-sync");
            assert_ne!(rt_vh.state.busy_kind, Some(AsyncRpcKind::Sync));
            let mut tx = Tx::default();
            assert!(handle_global_key(
                &mut rt_vh.state,
                &KeyEvent {
                    key: Key::Escape,
                    mods: rune::Mods::default(),
                },
                &mut tx
            ));
            assert_eq!(rt_vh.state.search_input.text, "github");
            assert!(handle_global_key(
                &mut rt_vh.state,
                &KeyEvent {
                    key: Key::Command('k'),
                    mods: rune::Mods::default(),
                },
                &mut tx
            ));

            let mut s_handoff = sample_state(Screen::Settings);
            s_handoff.status = Some(make_test_daemon_status(
                true,
                Some(1),
                UI_VERSION,
                Some("9.9.9"),
                true,
            ));
            match phase {
                0 => {
                    s_handoff.busy_label = Some("正在下载并验签更新…");
                    s_handoff.busy_kind = Some(AsyncRpcKind::ApplyUpdate);
                }
                1 => {
                    s_handoff.update_handoff_confirming = Some(UpdateHandoffConfirm {
                        started_at: Instant::now(),
                        min_bg_generation: 0,
                        pre_daemon_version: UI_VERSION.into(),
                        expected_version: Some("9.9.9".into()),
                        original_error: "pipe closed".into(),
                    });
                }
                _ => {
                    s_handoff.pending_quit = true;
                }
            }
            let mut rt_sh = Runtime::new(s_handoff, view, (900.0, 580.0), env_light);
            rt_sh.frame(0.0);
            let before_s = (
                rt_sh.state.update_rpc_generation,
                rt_sh.state.rpc_generation,
                rt_sh.state.busy_kind,
                rt_sh.state.pending_quit,
                rt_sh.state.update_handoff_confirming.is_some(),
            );
            rt_sh.click("set-update");
            assert_eq!(
                (
                    rt_sh.state.update_rpc_generation,
                    rt_sh.state.rpc_generation,
                    rt_sh.state.busy_kind,
                    rt_sh.state.pending_quit,
                    rt_sh.state.update_handoff_confirming.is_some(),
                ),
                before_s
            );
            rt_sh.click("btn-back-vault");
            assert_eq!(rt_sh.state.screen, Screen::Settings);
            rt_sh.click("set-lock");
            assert_eq!(rt_sh.state.screen, Screen::Settings);
            rt_sh.click("set-sync");
            assert_ne!(rt_sh.state.busy_kind, Some(AsyncRpcKind::Sync));
            assert!(handle_global_key(
                &mut rt_sh.state,
                &KeyEvent {
                    key: Key::Escape,
                    mods: rune::Mods::default(),
                },
                &mut tx
            ));
            assert_eq!(rt_sh.state.screen, Screen::Settings);
        }

        // 3. Extreme length sync label + extreme version + real version mismatch banner + release notes at 900x580 in Light & Dark.
        let extreme_ver = "9.9.9-beta.20261231.build.1234567890abcdef";
        let mut extreme_status = make_test_daemon_status(
            true,
            Some(1),
            "8.8.8-rc.999999999",
            Some(extreme_ver),
            true,
        );
        extreme_status.last_sync_at = Some(1);

        for env in [env_light, env_dark] {
            let mut vst = sample_state(Screen::Vault);
            vst.apply_daemon_status(extreme_status.clone());
            assert!(vst.daemon_version_mismatch.is_some());
            let mut vrt = Runtime::new(vst, view, (900.0, 580.0), env);
            vrt.frame(0.0);
            assert!(vrt.find("vault-version-mismatch").is_some());
            let vrects = [
                vrt.presented("vault-search-input").unwrap().0,
                vrt.presented("sync-status-pill").unwrap().0,
                vrt.presented("hdr-update").unwrap().0,
                vrt.presented("hdr-sync").unwrap().0,
                vrt.presented("hdr-lock").unwrap().0,
                vrt.presented("hdr-settings").unwrap().0,
            ];
            for [x, y, w, h] in vrects {
                assert!(x >= 0.0 && y >= 0.0 && w > 0.0 && h > 0.0);
                assert!(x + w <= 900.0 && y + h <= 100.0);
            }
            assert!(vrects[0][2] >= 120.0);
            assert!(vrects[2][2] >= 60.0 && vrects[2][2] <= 140.5);
            for pair in vrects.windows(2) {
                assert!(pair[0][0] + pair[0][2] <= pair[1][0] + 0.5);
            }

            let mut sst = sample_state(Screen::Settings);
            sst.apply_daemon_status(extreme_status.clone());
            assert!(sst.daemon_version_mismatch.is_some());
            let mut srt = Runtime::new(sst, view, (900.0, 580.0), env);
            srt.frame(0.0);
            assert!(srt.find("settings-version-mismatch").is_some());
            let srects = [
                srt.presented("btn-back-vault").unwrap().0,
                srt.presented("sync-status-pill").unwrap().0,
                srt.presented("set-update").unwrap().0,
                srt.presented("set-sync").unwrap().0,
                srt.presented("set-lock").unwrap().0,
            ];
            for [x, y, w, h] in srects {
                assert!(x >= 0.0 && y >= 0.0 && w > 0.0 && h > 0.0);
                assert!(x + w <= 900.0 && y + h <= 100.0);
            }
            assert!(srects[2][2] >= 60.0 && srects[2][2] <= 140.5);
            for pair in srects.windows(2) {
                assert!(pair[0][0] + pair[0][2] <= pair[1][0] + 0.5);
            }
            let badge_rect = srt.presented("update-available-badge").unwrap().0;
            assert!(badge_rect[2] <= 280.5 && badge_rect[0] + badge_rect[2] <= 900.0);
            assert!(srt.find("sw-auto-update").is_some());
            assert!(srt.find("update-release-notes").is_some());
            assert!(srt.find("btn-check-update").is_none());
            assert!(srt.find("btn-apply-update").is_none());
        }
    }

    #[test]
    fn app_icon_png_asset_decodes_in_rune() {
        assert!(APP_ICON_PNG.starts_with(b"\x89PNG\r\n\x1a\n"));
        assert!(rune::set_app_icon(APP_ICON_PNG).is_ok());
    }

    fn settle_vault_layout(rt: &mut Runtime<UiState>) {
        let mut prev: Option<([f32; 4], [f32; 4], [f32; 4])> = None;
        for _ in 0..180 {
            rt.frame(1.0 / 60.0);
            let cur = (
                rt.presented("vault-sidebar").unwrap().0,
                rt.presented("vault-mid-col").unwrap().0,
                rt.presented("vault-right-col").unwrap().0,
            );
            if let Some(p) = prev {
                let same = [p.0, p.1, p.2]
                    .iter()
                    .zip([cur.0, cur.1, cur.2].iter())
                    .all(|(a, b)| a.iter().zip(b.iter()).all(|(x, y)| (x - y).abs() < 0.05));
                if same {
                    return;
                }
            }
            prev = Some(cur);
        }
        panic!("vault layout did not settle within 180 frames");
    }

    #[test]
    fn vault_column_widths_clamping_fractional_budget_and_runtime_window_resize() {
        assert_eq!(
            resolve_vault_column_widths(1040.0, DEFAULT_VAULT_SIDEBAR_WIDTH, DEFAULT_VAULT_LIST_WIDTH),
            (196.0, 268.0)
        );
        assert_eq!(
            resolve_vault_column_widths(1040.0, f32::NAN, f32::INFINITY),
            (196.0, 268.0)
        );
        // Fractional desired widths and fractional window widths must never violate MIN_VAULT_INSPECTOR_WIDTH.
        for win_w in [900.0_f32, 900.4, 900.9, 1040.3] {
            let (s, l) = resolve_vault_column_widths(win_w, 300.5, 277.5);
            assert!(
                win_w - 2.0 * VAULT_DIVIDER_WIDTH - s - l >= MIN_VAULT_INSPECTOR_WIDTH,
                "win_w={win_w} s={s} l={l}"
            );
        }
        // At 900px min window width, avail = 898px, max_fixed = 578px so inspector >= 320px.
        let (s, l) = resolve_vault_column_widths(900.0, MAX_VAULT_SIDEBAR_WIDTH, MAX_VAULT_LIST_WIDTH);
        assert_eq!(s, 360.0);
        assert_eq!(l, 218.0);
        assert!(900.0 - 2.0 - s - l >= MIN_VAULT_INSPECTOR_WIDTH);

        // Real Runtime viewport shrink & restore preserves user's wide-screen preferences.
        let env = Env {
            system_dark: false,
            scale: 1.0,
        };
        let mut st = sample_state(Screen::Vault);
        st.sidebar_width = MAX_VAULT_SIDEBAR_WIDTH;
        st.list_width = MAX_VAULT_LIST_WIDTH;
        let mut rt = Runtime::new(st, view, (1400.0, 720.0), env);
        settle_vault_layout(&mut rt);
        assert!((rt.presented("vault-sidebar").unwrap().0[2] - 360.0).abs() <= 0.5);
        assert!((rt.presented("vault-mid-col").unwrap().0[2] - 480.0).abs() <= 0.5);

        rt.set_viewport((900.0, 580.0), 1.0);
        settle_vault_layout(&mut rt);
        assert!((rt.presented("vault-mid-col").unwrap().0[2] - 218.0).abs() <= 0.5);
        assert!(rt.presented("vault-right-col").unwrap().0[2] >= MIN_VAULT_INSPECTOR_WIDTH - 0.5);
        assert_eq!(rt.state.list_width, MAX_VAULT_LIST_WIDTH);

        rt.set_viewport((1400.0, 720.0), 1.0);
        settle_vault_layout(&mut rt);
        assert!((rt.presented("vault-mid-col").unwrap().0[2] - 480.0).abs() <= 0.5);
    }

    #[test]
    fn vault_drag_left_and_right_splitters_resizes_all_three_columns_and_aligns_hit_areas() {
        let env = Env {
            system_dark: false,
            scale: 1.0,
        };
        let mut rt = Runtime::new(sample_state(Screen::Vault), view, (1040.0, 680.0), env);
        rt.frame(0.0);

        // Verify splitter hit-area centers align with the actual 1px divider centers.
        let sb_r = rt.presented("vault-sidebar").unwrap().0;
        let mid_r = rt.presented("vault-mid-col").unwrap().0;
        let left_r = rt.presented("vault-splitter-left").unwrap().0;
        let right_r = rt.presented("vault-splitter-right").unwrap().0;
        let expected_left_center = sb_r[0] + sb_r[2] + VAULT_DIVIDER_WIDTH * 0.5;
        let expected_right_center = mid_r[0] + mid_r[2] + VAULT_DIVIDER_WIDTH * 0.5;
        assert!(((left_r[0] + left_r[2] * 0.5) - expected_left_center).abs() <= 0.5);
        assert!(((right_r[0] + right_r[2] * 0.5) - expected_right_center).abs() <= 0.5);

        let lx = expected_left_center;
        let ly = sb_r[1] + sb_r[3] * 0.5;

        // Hover at the true column boundary shows column-resize cursor.
        rt.pointer_move(lx, ly);
        rt.frame(1.0 / 60.0);
        assert_eq!(rt.cursor(), Cursor::ResizeColumn);

        // Drag left splitter +64px right.
        rt.pointer_down(lx, ly);
        rt.frame(1.0 / 60.0);
        rt.pointer_move(lx + 64.0, ly);
        rt.frame(1.0 / 60.0);
        rt.pointer_up(lx + 64.0, ly);
        rt.frame(1.0 / 60.0);

        assert!((rt.state.sidebar_width - 260.0).abs() <= 1.0);
        assert!((rt.state.list_width - 268.0).abs() <= 1.0);
        let sidebar_w = rt.presented("vault-sidebar").unwrap().0[2];
        let mid_w = rt.presented("vault-mid-col").unwrap().0[2];
        let right_w = rt.presented("vault-right-col").unwrap().0[2];
        assert!((sidebar_w - 260.0).abs() <= 1.0);
        assert!((mid_w - 268.0).abs() <= 1.0);
        assert!((right_w - (1040.0 - 2.0 - sidebar_w - mid_w)).abs() <= 1.0);

        // Drag right splitter +90px right to widen middle list and narrow inspector.
        let mid_r2 = rt.presented("vault-mid-col").unwrap().0;
        let rx = mid_r2[0] + mid_r2[2] + VAULT_DIVIDER_WIDTH * 0.5;
        let ry = mid_r2[1] + mid_r2[3] * 0.5;
        rt.pointer_move(rx, ry);
        rt.pointer_down(rx, ry);
        rt.frame(1.0 / 60.0);
        rt.pointer_move(rx + 90.0, ry);
        rt.frame(1.0 / 60.0);
        rt.pointer_up(rx + 90.0, ry);
        rt.frame(1.0 / 60.0);

        assert!((rt.state.list_width - 358.0).abs() <= 1.0);
        assert!(rt.presented("vault-right-col").unwrap().0[2] >= MIN_VAULT_INSPECTOR_WIDTH - 0.5);

        // Drag right splitter far right (+500px) and verify inspector never shrinks below MIN_VAULT_INSPECTOR_WIDTH.
        let mid_r3 = rt.presented("vault-mid-col").unwrap().0;
        let rx2 = mid_r3[0] + mid_r3[2] + VAULT_DIVIDER_WIDTH * 0.5;
        rt.pointer_move(rx2, ry);
        rt.pointer_down(rx2, ry);
        rt.frame(1.0 / 60.0);
        rt.pointer_move(rx2 + 500.0, ry);
        rt.frame(1.0 / 60.0);
        rt.pointer_up(rx2 + 500.0, ry);
        rt.frame(1.0 / 60.0);

        assert!(rt.presented("vault-right-col").unwrap().0[2] >= MIN_VAULT_INSPECTOR_WIDTH - 0.5);
        // Move cursor onto normal area and ensure ResizeColumn cursor is released.
        rt.pointer_move(20.0, 20.0);
        rt.frame(1.0 / 60.0);
        assert_ne!(rt.cursor(), Cursor::ResizeColumn);
    }

    #[test]
    fn vault_splitter_double_click_resets_default_width_handles_jitter_and_is_idempotent() {
        let dir = std::env::temp_dir().join(format!(
            "vkey-ui-dblclick-test-{}",
            std::time::SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let layout_path = dir.join("ui_layout.json");
        let env = Env {
            system_dark: false,
            scale: 1.0,
        };
        let mut st = sample_state(Screen::Vault);
        st.ui_layout_path = Some(layout_path.clone());
        // Already at default: double-clicking must NOT create ui_layout.json.
        let mut rt = Runtime::new(st, view, (900.0, 580.0), env);
        rt.frame(0.0);
        let left_r = rt.presented("vault-splitter-left").unwrap().0;
        let (lx, ly) = (left_r[0] + left_r[2] * 0.5, left_r[1] + left_r[3] * 0.5);
        rt.pointer_move(lx, ly);
        rt.pointer_down(lx, ly);
        rt.pointer_up(lx, ly);
        rt.frame(0.05);
        rt.pointer_down(lx, ly);
        rt.pointer_up(lx, ly);
        rt.frame(0.05);
        assert!(!layout_path.exists());

        // Now set tight widths where +2px on left would cascade into middle, and double-click
        // with 2px jitter on BOTH the first click and second click.
        rt.update(|st, _| {
            st.sidebar_width = 300.0;
            st.list_width = 278.0;
        });
        settle_vault_layout(&mut rt);

        let left_r2 = rt.presented("vault-splitter-left").unwrap().0;
        let (lx2, ly2) = (left_r2[0] + left_r2[2] * 0.5, left_r2[1] + left_r2[3] * 0.5);
        rt.pointer_move(lx2, ly2);
        rt.pointer_down(lx2, ly2);
        rt.pointer_move(lx2 + 2.0, ly2);
        rt.pointer_up(lx2 + 2.0, ly2);
        rt.frame(0.05);
        // First click jitter within 4px slop must not commit or cascade into list_width.
        assert_eq!(rt.state.sidebar_width, 300.0);
        assert_eq!(rt.state.list_width, 278.0);
        assert!(!layout_path.exists());

        rt.pointer_down(lx2 + 2.0, ly2);
        rt.pointer_move(lx2 + 3.0, ly2);
        rt.pointer_up(lx2 + 3.0, ly2);
        rt.frame(0.05);
        assert_eq!(rt.state.sidebar_width, DEFAULT_VAULT_SIDEBAR_WIDTH);
        assert_eq!(rt.state.list_width, 278.0, "jitter during double-click must not mutate list_width");

        settle_vault_layout(&mut rt);

        let right_r = rt.presented("vault-splitter-right").unwrap().0;
        let (rx, ry) = (right_r[0] + right_r[2] * 0.5, right_r[1] + right_r[3] * 0.5);
        rt.pointer_move(rx, ry);
        rt.frame(0.01);
        assert_eq!(rt.cursor(), Cursor::ResizeColumn);
        rt.pointer_down(rx, ry);
        rt.pointer_up(rx, ry);
        rt.frame(0.10);
        rt.pointer_down(rx, ry);
        rt.pointer_up(rx, ry);
        rt.frame(0.10);
        assert_eq!(rt.state.list_width, DEFAULT_VAULT_LIST_WIDTH);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn vault_splitter_escape_cancels_cascade_drag_restores_both_columns_and_cursor() {
        let dir = std::env::temp_dir().join(format!(
            "vkey-ui-esc-test-{}",
            std::time::SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let layout_path = dir.join("ui_layout.json");
        let env = Env {
            system_dark: false,
            scale: 1.0,
        };
        let mut st = sample_state(Screen::Vault);
        st.ui_layout_path = Some(layout_path.clone());
        st.sidebar_width = 300.0;
        st.list_width = 278.0;
        st.search_input = single_line_edit("github", false);
        let mut rt = Runtime::new(st, view, (900.0, 580.0), env);
        rt.frame(0.0);

        // Drag left splitter +40px right, which cascades and shrinks list_width preview from 278 -> 238.
        let left_r = rt.presented("vault-splitter-left").unwrap().0;
        let (lx, ly) = (left_r[0] + left_r[2] * 0.5, left_r[1] + left_r[3] * 0.5);
        rt.pointer_move(lx, ly);
        rt.pointer_down(lx, ly);
        rt.frame(1.0 / 60.0);
        rt.pointer_move(lx + 40.0, ly);
        rt.frame(1.0 / 60.0);
        assert!((rt.presented("vault-sidebar").unwrap().0[2] - 340.0).abs() <= 1.0);
        assert!((rt.presented("vault-mid-col").unwrap().0[2] - 238.0).abs() <= 1.0);
        // Persisted prefs remain untouched during active drag.
        assert_eq!(rt.state.sidebar_width, 300.0);
        assert_eq!(rt.state.list_width, 278.0);

        rt.key(KeyEvent {
            key: Key::Escape,
            mods: rune::Mods::default(),
        });
        rt.frame(1.0 / 60.0);
        assert_eq!(rt.state.sidebar_width, 300.0);
        assert_eq!(rt.state.list_width, 278.0);
        assert!(rt.state.active_splitter_drag.is_none());
        assert_eq!(rt.state.search_input.text, "github");
        assert!(!layout_path.exists());

        // Subsequent mouse moves/up after cancel must not mutate widths, and cursor must release
        // immediately BEFORE pointer_up.
        rt.pointer_move(20.0, 20.0);
        rt.frame(1.0 / 60.0);
        assert_ne!(rt.cursor(), Cursor::ResizeColumn);
        rt.pointer_up(20.0, 20.0);
        rt.frame(1.0 / 60.0);
        assert_eq!(rt.state.sidebar_width, 300.0);
        assert_eq!(rt.state.list_width, 278.0);
        assert_ne!(rt.cursor(), Cursor::ResizeColumn);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn vault_splitter_narrow_screen_preserves_widescreen_prefs_on_noop_and_non_cascade_drag() {
        let dir = std::env::temp_dir().join(format!(
            "vkey-ui-narrow-test-{}",
            std::time::SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let layout_path = dir.join("ui_layout.json");
        let env = Env {
            system_dark: false,
            scale: 1.0,
        };
        let mut st = sample_state(Screen::Vault);
        st.ui_layout_path = Some(layout_path.clone());
        st.sidebar_width = 360.0;
        st.list_width = 480.0;
        let mut rt = Runtime::new(st, view, (900.0, 580.0), env);
        rt.frame(0.0);

        // 1. Vertical-only Move on right splitter must NOT overwrite list_width (480) or write disk.
        let right_r = rt.presented("vault-splitter-right").unwrap().0;
        let (rx, ry) = (right_r[0] + right_r[2] * 0.5, right_r[1] + right_r[3] * 0.5);
        rt.pointer_move(rx, ry);
        rt.pointer_down(rx, ry);
        rt.frame(1.0 / 60.0);
        rt.pointer_move(rx, ry + 30.0);
        rt.frame(1.0 / 60.0);
        rt.pointer_up(rx, ry + 30.0);
        rt.frame(1.0 / 60.0);
        assert_eq!(rt.state.sidebar_width, 360.0);
        assert_eq!(rt.state.list_width, 480.0);
        assert!(!layout_path.exists());

        // 2. Dragging left splitter away and back to origin must NOT write disk or alter prefs.
        let left_r = rt.presented("vault-splitter-left").unwrap().0;
        let (lx, ly) = (left_r[0] + left_r[2] * 0.5, left_r[1] + left_r[3] * 0.5);
        rt.pointer_move(lx, ly);
        rt.pointer_down(lx, ly);
        rt.frame(1.0 / 60.0);
        rt.pointer_move(lx - 40.0, ly);
        rt.frame(1.0 / 60.0);
        rt.pointer_move(lx, ly);
        rt.frame(1.0 / 60.0);
        rt.pointer_up(lx, ly);
        rt.frame(1.0 / 60.0);
        assert_eq!(rt.state.sidebar_width, 360.0);
        assert_eq!(rt.state.list_width, 480.0);
        assert!(!layout_path.exists());

        // 3. Shrinking left splitter by 20px does NOT cascade into list, so list_width stays 480,
        // AND preview layout before release matches committed layout after release with zero jump!
        rt.pointer_move(lx, ly);
        rt.pointer_down(lx, ly);
        rt.frame(1.0 / 60.0);
        rt.pointer_move(lx - 20.0, ly);
        rt.frame(1.0 / 60.0);
        let preview_sb_w = rt.presented("vault-sidebar").unwrap().0[2];
        let preview_mid_w = rt.presented("vault-mid-col").unwrap().0[2];
        let preview_right_w = rt.presented("vault-right-col").unwrap().0[2];
        assert!((preview_sb_w - 340.0).abs() <= 0.5);
        assert!((preview_mid_w - 238.0).abs() <= 0.5);
        assert!((preview_right_w - 320.0).abs() <= 0.5);

        rt.pointer_up(lx - 20.0, ly);
        rt.frame(1.0 / 60.0);
        assert!((rt.presented("vault-sidebar").unwrap().0[2] - preview_sb_w).abs() <= 0.5);
        assert!((rt.presented("vault-mid-col").unwrap().0[2] - preview_mid_w).abs() <= 0.5);
        assert!((rt.presented("vault-right-col").unwrap().0[2] - preview_right_w).abs() <= 0.5);
        assert_eq!(rt.state.sidebar_width, 340.0);
        assert_eq!(rt.state.list_width, 480.0);
        let saved = UiLayoutPrefs::load_or_default(&layout_path).unwrap();
        assert_eq!(saved.sidebar_width, 340.0);
        assert_eq!(saved.list_width, 480.0);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn vault_splitter_drag_cancels_cleanly_on_navigation_lock_update_and_window_resize() {
        let dir = std::env::temp_dir().join(format!(
            "vkey-ui-cancel-paths-test-{}",
            std::time::SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let layout_path = dir.join("ui_layout.json");
        let env = Env {
            system_dark: true,
            scale: 1.0,
        };
        let mut st = sample_state(Screen::Vault);
        st.ui_layout_path = Some(layout_path.clone());
        let mut rt = Runtime::new(st, view, (1040.0, 680.0), env);
        rt.frame(0.0);

        // 1. Mid-drag screen navigation rolls back preview, clears drag state, and watchdog clears cursor
        // WITHOUT any pointer_up ever being dispatched.
        let left_r = rt.presented("vault-splitter-left").unwrap().0;
        let (lx, ly) = (left_r[0] + left_r[2] * 0.5, left_r[1] + left_r[3] * 0.5);
        rt.pointer_move(lx, ly);
        rt.pointer_down(lx, ly);
        rt.frame(1.0 / 60.0);
        rt.pointer_move(lx + 70.0, ly);
        rt.frame(1.0 / 60.0);
        assert!(rt.state.active_splitter_drag.is_some());
        rt.update(|st, _| st.navigate_to(Screen::Settings));
        assert!(rt.state.active_splitter_drag.is_none());
        assert!(rt.state.pending_cursor_clear);
        assert_eq!(rt.state.sidebar_width, DEFAULT_VAULT_SIDEBAR_WIDTH);
        assert!(!layout_path.exists());
        // Run watchdog against the real Runtime Tx without sending pointer_up:
        // pending_cursor_clear must be consumed and rt.cursor() must release ResizeColumn.
        let mut watchdog_dirty = false;
        rt.update(|st, tx| {
            watchdog_dirty = poll_session_watchdog(st, 0.0, tx);
        });
        assert!(watchdog_dirty);
        assert!(!rt.state.pending_cursor_clear);
        rt.pointer_move(20.0, 20.0);
        rt.frame(1.0 / 60.0);
        assert_ne!(rt.cursor(), Cursor::ResizeColumn);

        // Return to Vault, verify clean state, then test mid-drag wipe_vault_view (lock).
        rt.update(|st, _| st.navigate_to(Screen::Vault));
        rt.pointer_up(20.0, 20.0);
        settle_vault_layout(&mut rt);
        let left_r2 = rt.presented("vault-splitter-left").unwrap().0;
        let (lx2, ly2) = (left_r2[0] + left_r2[2] * 0.5, left_r2[1] + left_r2[3] * 0.5);
        rt.pointer_move(lx2, ly2);
        rt.pointer_down(lx2, ly2);
        rt.frame(1.0 / 60.0);
        rt.pointer_move(lx2 + 50.0, ly2);
        rt.frame(1.0 / 60.0);
        rt.update(|st, _| st.wipe_vault_view());
        assert!(rt.state.active_splitter_drag.is_none());
        assert!(rt.state.pending_cursor_clear);
        assert_eq!(rt.state.sidebar_width, DEFAULT_VAULT_SIDEBAR_WIDTH);
        assert!(!layout_path.exists());
        rt.update(|st, tx| {
            watchdog_dirty = poll_session_watchdog(st, 0.0, tx);
        });
        assert!(watchdog_dirty);
        assert!(!rt.state.pending_cursor_clear);
        rt.pointer_move(20.0, 20.0);
        rt.frame(1.0 / 60.0);
        assert_ne!(rt.cursor(), Cursor::ResizeColumn);

        // 2. Mid-drag update handoff cancels drag and disables splitter without persisting.
        rt.update(|st, _| st.screen = Screen::Vault);
        rt.pointer_up(20.0, 20.0);
        settle_vault_layout(&mut rt);
        let left_r3 = rt.presented("vault-splitter-left").unwrap().0;
        let (lx3, ly3) = (left_r3[0] + left_r3[2] * 0.5, left_r3[1] + left_r3[3] * 0.5);
        rt.pointer_move(lx3, ly3);
        rt.pointer_down(lx3, ly3);
        rt.frame(1.0 / 60.0);
        rt.pointer_move(lx3 + 50.0, ly3);
        rt.frame(1.0 / 60.0);
        rt.update(|st, _| st.do_apply_update());
        assert!(rt.state.active_splitter_drag.is_none());
        assert!(rt.state.pending_cursor_clear);
        assert_eq!(rt.state.sidebar_width, DEFAULT_VAULT_SIDEBAR_WIDTH);
        assert!(!layout_path.exists());
        rt.update(|st, tx| {
            watchdog_dirty = poll_session_watchdog(st, 0.0, tx);
        });
        assert!(watchdog_dirty);
        assert!(!rt.state.pending_cursor_clear);
        rt.pointer_move(20.0, 20.0);
        rt.frame(1.0 / 60.0);
        assert_ne!(rt.cursor(), Cursor::ResizeColumn);

        // 3. Mid-drag viewport resize after establishing a live preview, followed by DIRECT
        // pointer_up (no pointer_move after resize), must cancel cleanly without committing.
        rt.update(|st, _| {
            st.busy_label = None;
            st.busy_kind = None;
            st.pending_quit = false;
            st.update_handoff_confirming = None;
        });
        rt.pointer_up(20.0, 20.0);
        settle_vault_layout(&mut rt);
        let right_r = rt.presented("vault-splitter-right").unwrap().0;
        let (rx, ry) = (right_r[0] + right_r[2] * 0.5, right_r[1] + right_r[3] * 0.5);
        rt.pointer_move(rx, ry);
        rt.pointer_down(rx, ry);
        rt.frame(1.0 / 60.0);
        rt.pointer_move(rx + 60.0, ry);
        rt.frame(1.0 / 60.0);
        assert!((rt.presented("vault-mid-col").unwrap().0[2] - 328.0).abs() <= 1.0);
        rt.set_viewport((900.0, 580.0), 1.0);
        rt.frame(1.0 / 60.0);
        rt.pointer_up(rx + 60.0, ry);
        rt.frame(1.0 / 60.0);
        assert!(rt.state.active_splitter_drag.is_none());
        assert_eq!(rt.state.list_width, DEFAULT_VAULT_LIST_WIDTH);
        assert!(!layout_path.exists());

        // 4. Mid-drag viewport resize followed by pointer_move (before pointer_up) must cancel
        // immediately in Phase::Move, roll back preview, release cursor, and never write disk.
        rt.set_viewport((1040.0, 680.0), 1.0);
        settle_vault_layout(&mut rt);
        let right_r2 = rt.presented("vault-splitter-right").unwrap().0;
        let (rx2, ry2) = (right_r2[0] + right_r2[2] * 0.5, right_r2[1] + right_r2[3] * 0.5);
        rt.pointer_move(rx2, ry2);
        rt.pointer_down(rx2, ry2);
        rt.frame(1.0 / 60.0);
        rt.pointer_move(rx2 + 50.0, ry2);
        rt.frame(1.0 / 60.0);
        assert!(rt.state.active_splitter_drag.is_some());
        assert!((rt.presented("vault-mid-col").unwrap().0[2] - 318.0).abs() <= 1.0);
        rt.set_viewport((900.0, 580.0), 1.0);
        rt.frame(1.0 / 60.0);
        rt.pointer_move(20.0, 20.0);
        settle_vault_layout(&mut rt);
        assert!(rt.state.active_splitter_drag.is_none());
        assert_ne!(rt.cursor(), Cursor::ResizeColumn);
        assert_eq!(rt.state.list_width, DEFAULT_VAULT_LIST_WIDTH);
        assert!((rt.presented("vault-mid-col").unwrap().0[2] - DEFAULT_VAULT_LIST_WIDTH).abs() <= 0.5);
        assert!(!layout_path.exists());
        rt.pointer_up(20.0, 20.0);
        rt.frame(1.0 / 60.0);
        assert_ne!(rt.cursor(), Cursor::ResizeColumn);

        // 5. Sub-logical-pixel high-DPI resize crossing floor() budget (901.0 -> 900.5 at 2x DPI)
        // followed by direct pointer_up must also cancel cleanly without committing.
        rt.set_viewport((901.0, 580.0), 2.0);
        settle_vault_layout(&mut rt);
        let right_r3 = rt.presented("vault-splitter-right").unwrap().0;
        let (rx3, ry3) = (right_r3[0] + right_r3[2] * 0.5, right_r3[1] + right_r3[3] * 0.5);
        rt.pointer_move(rx3, ry3);
        rt.pointer_down(rx3, ry3);
        rt.frame(1.0 / 60.0);
        rt.pointer_move(rx3 + 40.0, ry3);
        rt.frame(1.0 / 60.0);
        assert!((rt.presented("vault-mid-col").unwrap().0[2] - 308.0).abs() <= 1.0);
        rt.set_viewport((900.5, 580.0), 2.0);
        rt.frame(1.0 / 60.0);
        rt.pointer_up(rx3 + 40.0, ry3);
        rt.frame(1.0 / 60.0);
        assert!(rt.state.active_splitter_drag.is_none());
        assert_eq!(rt.state.list_width, DEFAULT_VAULT_LIST_WIDTH);
        assert!(!layout_path.exists());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn vault_splitter_persists_widths_to_ui_layout_json() {
        let dir = std::env::temp_dir().join(format!(
            "vkey-ui-layout-test-{}",
            std::time::SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let layout_path = dir.join("ui_layout.json");

        let env = Env {
            system_dark: false,
            scale: 1.0,
        };
        let mut st = sample_state(Screen::Vault);
        st.ui_layout_path = Some(layout_path.clone());
        let mut rt = Runtime::new(st, view, (1040.0, 680.0), env);
        rt.frame(0.0);

        let left_r = rt.presented("vault-splitter-left").unwrap().0;
        let (lx, ly) = (left_r[0] + left_r[2] * 0.5, left_r[1] + left_r[3] * 0.5);
        rt.pointer_move(lx, ly);
        rt.pointer_down(lx, ly);
        rt.frame(1.0 / 60.0);
        rt.pointer_move(lx + 44.0, ly);
        rt.frame(1.0 / 60.0);
        rt.pointer_up(lx + 44.0, ly);
        rt.frame(1.0 / 60.0);

        let saved = UiLayoutPrefs::load_or_default(&layout_path).unwrap();
        assert!((saved.sidebar_width - 240.0).abs() <= 1.0);
        assert_eq!(saved.list_width, DEFAULT_VAULT_LIST_WIDTH);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn vault_splitter_cascade_drag_commits_and_persists_both_columns() {
        let dir = std::env::temp_dir().join(format!(
            "vkey-ui-cascade-commit-test-{}",
            std::time::SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let layout_path = dir.join("ui_layout.json");
        let env = Env {
            system_dark: false,
            scale: 1.0,
        };
        let mut st = sample_state(Screen::Vault);
        st.ui_layout_path = Some(layout_path.clone());
        st.sidebar_width = 300.0;
        st.list_width = 278.0;
        let mut rt = Runtime::new(st, view, (900.0, 580.0), env);
        rt.frame(0.0);

        let left_r = rt.presented("vault-splitter-left").unwrap().0;
        let (lx, ly) = (left_r[0] + left_r[2] * 0.5, left_r[1] + left_r[3] * 0.5);
        rt.pointer_move(lx, ly);
        rt.pointer_down(lx, ly);
        rt.frame(1.0 / 60.0);
        rt.pointer_move(lx + 40.0, ly);
        rt.frame(1.0 / 60.0);
        rt.pointer_up(lx + 40.0, ly);
        rt.frame(1.0 / 60.0);

        assert_eq!(rt.state.sidebar_width, 340.0);
        assert_eq!(rt.state.list_width, 238.0);
        let saved = UiLayoutPrefs::load_or_default(&layout_path).unwrap();
        assert_eq!(saved.sidebar_width, 340.0);
        assert_eq!(saved.list_width, 238.0);

        // Widening the window keeps the explicitly cascaded (340, 238) preferences.
        rt.set_viewport((1400.0, 720.0), 1.0);
        settle_vault_layout(&mut rt);
        assert!((rt.presented("vault-sidebar").unwrap().0[2] - 340.0).abs() <= 0.5);
        assert!((rt.presented("vault-mid-col").unwrap().0[2] - 238.0).abs() <= 0.5);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn vault_editing_mode_sort_menu_and_password_history_flow() {
        let mut st = sample_state(Screen::Vault);
        let login_item = VaultItem {
            id: "login-1".into(),
            kind: VaultItemKind::Login,
            name: "GitHub Enterprise".into(),
            folder_id: Some("f-1".into()),
            favorite: true,
            revision_date: Some("2026-12-18T14:32:00Z".into()),
            notes: Some("YubiKey 5C".into()),
            username: Some("chen.lin@studio.dev".into()),
            password: Some("K9#mP2$vL8!qR4xW@n".into()),
            totp_secret: Some("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ".into()),
            uris: vec!["https://github.com/login".into()],
            password_history: vec![vkey_core::PasswordHistoryEntry {
                password: "OldPassword#123".into(),
                last_used_date: Some("2026-11-01T10:00:00Z".into()),
            }],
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
        st.folders = vec![VaultFolder {
            id: "f-1".into(),
            name: "开发与运维".into(),
        }];
        st.selected_item_id = Some("login-1".into());
        st.selected_detail = Some(login_item.clone());

        let env = Env {
            system_dark: false,
            scale: 1.0,
        };
        let mut rt = Runtime::new(st, view, (1280.0, 760.0), env);
        rt.frame(0.0);

        // View mode controls present
        assert!(rt.find("inspector-edit-btn").is_some());
        assert!(rt.find("inspector-delete-btn").is_some());
        assert!(rt.find("vault-sort-btn").is_some());
        assert!(rt.find("open-uri-login-1-0").is_some());
        assert!(rt.find("toggle-pw-history-btn").is_some());

        // Toggle sort menu and switch sort order
        rt.click("vault-sort-btn");
        rt.frame(1.0 / 60.0);
        assert!(rt.state.sort_dropdown_open);
        rt.click("vault-sort-opt-NameAsc");
        rt.frame(1.0 / 60.0);
        assert_eq!(rt.state.vault_sort, VaultSort::NameAsc);
        assert!(!rt.state.sort_dropdown_open);

        // Expand password history
        rt.click("toggle-pw-history-btn");
        rt.frame(1.0 / 60.0);
        assert!(rt.state.password_history_open);
        assert!(rt.find("inspector-pw-history-card").is_some());

        // Open delete confirmation banner and cancel
        rt.click("inspector-delete-btn");
        rt.frame(1.0 / 60.0);
        assert!(rt.state.confirm_delete_item);
        assert!(rt.find("confirm-delete-banner").is_some());
        rt.click("confirm-delete-cancel");
        rt.frame(1.0 / 60.0);
        assert!(!rt.state.confirm_delete_item);

        // Enter edit mode and verify VaultMainEditing controls + metadata footer preserved
        let mut st_edit = rt.state;
        st_edit.active_session_id = Some(42);
        st_edit.edit_draft = Some(VaultEditDraft::from_item(42, &login_item));
        let mut rt = Runtime::new(st_edit, view, (1280.0, 760.0), env);
        rt.frame(0.0);
        assert!(rt.find("edit-title-input").is_some());
        assert!(rt.find("edit-folder-btn").is_some());
        assert!(rt.find("edit-username-input").is_some());
        assert!(rt.find("edit-password-input").is_some());
        assert!(rt.find("edit-pw-regen-btn").is_some());
        assert!(rt.find("edit-totp-input").is_some());
        assert!(rt.find("edit-uri-input").is_some());
        assert!(rt.find("edit-notes-input").is_some());
        assert!(rt.find("edit-save-btn").is_some());
        assert!(rt.find("edit-cancel-btn").is_some());
        assert!(rt.find("inspector-meta-footer").is_some());

        // Narrow 900x580 viewport: edit Save & Cancel buttons remain fully inside bounds
        rt.set_viewport((900.0, 580.0), 1.0);
        rt.frame(1.0 / 60.0);
        rt.frame(2.0 / 60.0);
        let save_rect = rt.presented("edit-save-btn").unwrap().0;
        let cancel_rect = rt.presented("edit-cancel-btn").unwrap().0;
        assert!(save_rect[2] > 40.0 && save_rect[0] + save_rect[2] <= 900.0);
        assert!(cancel_rect[2] > 40.0 && cancel_rect[0] + cancel_rect[2] <= 900.0);

        // Save rejects revision conflict and keeps draft
        rt.state.selected_detail.as_mut().unwrap().revision_date =
            Some("2026-12-31T23:59:59Z".into());
        rt.state.save_edit();
        assert!(rt.state.edit_draft.is_some());
        assert!(
            rt.state
                .banner
                .as_ref()
                .is_some_and(|(is_err, msg)| *is_err && msg.contains("版本冲突"))
        );

        // Regenerate password updates draft password
        let old_pw = rt.state.edit_draft.as_ref().unwrap().password.text.clone();
        rt.click("edit-pw-regen-btn");
        rt.frame(1.0 / 60.0);
        let new_pw = rt.state.edit_draft.as_ref().unwrap().password.text.clone();
        assert_ne!(old_pw, new_pw);
        assert_eq!(new_pw.chars().count(), 18);

        // Cancel edit exits cleanly
        rt.click("edit-cancel-btn");
        rt.frame(1.0 / 60.0);
        assert!(rt.state.edit_draft.is_none());
        assert!(rt.find("inspector-edit-btn").is_some());

        // Stale delayed edit sink never panics when draft is None
        let sink = rt.state.edit_draft_field_mut(|d| &mut d.password);
        assert!(sink.text.is_empty());

        // Post-write local sync failure surfaces as persistent error banner
        let rpc_gen = rt.state.rpc_generation;
        rt.state.handle_async_rpc_event(AsyncRpcEvent {
            generation: rpc_gen,
            kind: AsyncRpcKind::UpdateItem,
            result: Ok(RpcResponse::Ok {
                message: "服务端已保存「GitHub」，但本地同步刷新失败（timeout），请点击「立即同步」".into(),
            }),
        });
        assert!(
            rt.state
                .banner
                .as_ref()
                .is_some_and(|(is_err, msg)| *is_err && msg.contains("但本地同步刷新失败"))
        );
    }

    #[test]
    fn toolbar_update_up_to_date_boundaries_layout_themes_and_transitions() {
        use std::sync::Arc;

        // 1. Deterministic TTL boundaries (0ms, 2999ms -> UpToDate; 3000ms, 3001ms -> Default).
        let base = Instant::now();
        let deadline_3s = base + UPDATE_UP_TO_DATE_TTL;
        let ui_disp = vkey_core::format_display_version(UI_VERSION);
        let mut st = sample_state(Screen::Vault);
        st.status = Some(make_test_daemon_status(true, Some(1), UI_VERSION, None, false));
        st.update_up_to_date = Some((ui_disp.clone(), deadline_3s));

        for offset_ms in [0u64, 2999] {
            let t = base + Duration::from_millis(offset_ms);
            let (a11y, label, style, disabled, is_apply) = st.toolbar_update_descriptor_at(t);
            assert_eq!(a11y, format!("已是最新版本 {ui_disp}，重新检查更新"));
            assert_eq!(label, format!("已是最新 {ui_disp}"));
            assert_eq!(style, components::ToolbarUpdateStyle::UpToDate);
            assert!(!disabled);
            assert!(!is_apply);
            assert!(!st.expire_update_up_to_date_at(t));
            assert!(st.update_up_to_date.is_some());
        }

        // Empty version falls back cleanly without dangling "v".
        st.update_up_to_date = Some(("  ".into(), deadline_3s));
        let (a11y_empty, label_empty, style_empty, _, _) = st.toolbar_update_descriptor_at(base);
        assert_eq!(a11y_empty, "已是最新版本，重新检查更新");
        assert_eq!(label_empty, "已是最新");
        assert_eq!(style_empty, components::ToolbarUpdateStyle::UpToDate);

        // Exact 3000ms and 3001ms boundary revert to Default and expire cleanly.
        st.update_up_to_date = Some((UI_VERSION.into(), deadline_3s));
        let t_exact = deadline_3s;
        let t_after = deadline_3s + Duration::from_millis(1);
        for t in [t_exact, t_after] {
            let (a11y, label, style, _, _) = st.toolbar_update_descriptor_at(t);
            assert_eq!(a11y, "检查更新");
            assert_eq!(label, "检查更新");
            assert_eq!(style, components::ToolbarUpdateStyle::Default);
        }
        assert!(st.expire_update_up_to_date_at(t_exact));
        assert!(st.update_up_to_date.is_none());

        // 2. Background update discovery immediately overrides UpToDate with Highlight.
        st.update_up_to_date = Some((UI_VERSION.into(), deadline_3s));
        st.status = Some(make_test_daemon_status(
            true,
            Some(1),
            UI_VERSION,
            Some("9.9.9"),
            false,
        ));
        let (a11y, label, style, disabled, is_apply) = st.toolbar_update_descriptor_at(base);
        assert_eq!(a11y, "应用更新，版本 v9.9.9");
        assert_eq!(label, "更新 v9.9.9");
        assert_eq!(style, components::ToolbarUpdateStyle::Highlight);
        assert!(!disabled);
        assert!(is_apply);

        // 3. Disconnected daemon disables button and does not display stale UpToDate.
        st.status = None;
        let (a11y, label, style, disabled, is_apply) = st.toolbar_update_descriptor_at(base);
        assert_eq!(a11y, "检查更新");
        assert_eq!(label, "检查更新");
        assert_eq!(style, components::ToolbarUpdateStyle::Default);
        assert!(disabled);
        assert!(!is_apply);

        // 4. Vault <-> Settings bidirectional navigation preserves the exact original deadline;
        //    wipe_vault_view clears it.
        st.status = Some(make_test_daemon_status(true, Some(1), UI_VERSION, None, false));
        st.navigate_to(Screen::Settings);
        assert_eq!(st.update_up_to_date.as_ref().map(|(_, d)| *d), Some(deadline_3s));
        assert_eq!(
            st.toolbar_update_descriptor_at(base + Duration::from_millis(2999)).2,
            components::ToolbarUpdateStyle::UpToDate
        );
        st.navigate_to(Screen::Vault);
        assert_eq!(st.update_up_to_date.as_ref().map(|(_, d)| *d), Some(deadline_3s));
        assert_eq!(
            st.toolbar_update_descriptor_at(base + Duration::from_millis(2999)).2,
            components::ToolbarUpdateStyle::UpToDate
        );
        assert_eq!(
            st.toolbar_update_descriptor_at(deadline_3s).2,
            components::ToolbarUpdateStyle::Default
        );
        st.wipe_vault_view();
        assert!(st.update_up_to_date.is_none());

        // 5. One-shot waker fires once on or after the unified `expires_at` deadline and expires
        //    the state.
        let wake_times = Arc::new(std::sync::Mutex::new(Vec::<Instant>::new()));
        let wake_times_cb = wake_times.clone();
        st.waker = Some(Arc::new(move || {
            wake_times_cb.lock().unwrap().push(Instant::now());
        }));
        st.status = Some(make_test_daemon_status(true, Some(1), UI_VERSION, None, false));
        let ttl = Duration::from_millis(50);
        st.set_update_up_to_date_with_ttl(UI_VERSION.into(), ttl);
        let scheduled_deadline = st.update_up_to_date.as_ref().unwrap().1;
        assert_eq!(
            st.toolbar_update_descriptor_at(scheduled_deadline - Duration::from_millis(1)).2,
            components::ToolbarUpdateStyle::UpToDate
        );
        let wait_deadline = Instant::now() + Duration::from_secs(2);
        while wake_times.lock().unwrap().is_empty() && Instant::now() < wait_deadline {
            std::thread::sleep(Duration::from_millis(5));
        }
        let first_woke = {
            let times = wake_times.lock().unwrap();
            assert_eq!(times.len(), 1);
            times[0]
        };
        assert!(first_woke >= scheduled_deadline);
        assert!(st.expire_update_up_to_date_at(first_woke));
        assert!(st.update_up_to_date.is_none());
        std::thread::sleep(Duration::from_millis(60));
        assert_eq!(wake_times.lock().unwrap().len(), 1);

        // 6. Long version renders cleanly without overlap or overflow on Vault & Settings
        //    at 900x580 in both Light and Dark themes, and clicking triggers re-check.
        let long_ver = "9.9.9-beta.123456";
        for system_dark in [false, true] {
            let env = Env {
                system_dark,
                scale: 1.0,
            };
            let mut v_st = sample_state(Screen::Vault);
            v_st.active_session_id = Some(1);
            v_st.status = Some(make_test_daemon_status(true, Some(1), long_ver, None, false));
            v_st.update_up_to_date = Some((long_ver.into(), Instant::now() + UPDATE_UP_TO_DATE_TTL));
            let mut vrt = Runtime::new(v_st, view, (900.0, 580.0), env);
            vrt.frame(0.0);
            let vault_rects = [
                vrt.presented("vault-search-input").unwrap().0,
                vrt.presented("sync-status-pill").unwrap().0,
                vrt.presented("hdr-update").unwrap().0,
                vrt.presented("hdr-sync").unwrap().0,
                vrt.presented("hdr-lock").unwrap().0,
                vrt.presented("hdr-settings").unwrap().0,
            ];
            for [x, y, w, h] in vault_rects {
                assert!(x >= 0.0 && y >= 0.0 && w > 0.0 && h > 0.0);
                assert!(x + w <= 900.0 && y + h <= 100.0);
            }
            assert!(vault_rects[2][2] <= 140.5);
            for pair in vault_rects.windows(2) {
                assert!(pair[0][0] + pair[0][2] <= pair[1][0] + 0.5);
            }

            // Clicking while UpToDate clears it and starts a fresh CheckUpdate.
            vrt.click("hdr-update");
            assert!(vrt.state.update_up_to_date.is_none());
            assert_eq!(vrt.state.busy_kind, Some(AsyncRpcKind::CheckUpdate));

            // Settings toolbar at 900x580 also stays clean with no overlap.
            let mut s_st = sample_state(Screen::Settings);
            s_st.active_session_id = Some(1);
            s_st.status = Some(make_test_daemon_status(true, Some(1), long_ver, None, false));
            s_st.update_up_to_date = Some((long_ver.into(), Instant::now() + UPDATE_UP_TO_DATE_TTL));
            let mut srt = Runtime::new(s_st, view, (900.0, 580.0), env);
            srt.frame(0.0);
            let set_rects = [
                srt.presented("sync-status-pill").unwrap().0,
                srt.presented("set-update").unwrap().0,
                srt.presented("set-sync").unwrap().0,
                srt.presented("set-lock").unwrap().0,
            ];
            for [x, y, w, h] in set_rects {
                assert!(x >= 0.0 && y >= 0.0 && w > 0.0 && h > 0.0);
                assert!(x + w <= 900.0 && y + h <= 100.0);
            }
            assert!(set_rects[1][2] <= 140.5);
            for pair in set_rects.windows(2) {
                assert!(pair[0][0] + pair[0][2] <= pair[1][0] + 0.5);
            }
        }
    }

    #[cfg(unix)]
    #[test]
    fn check_update_up_to_date_rpc_flow_and_error_recovery() {
        use std::sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        };

        let status_calls = Arc::new(AtomicUsize::new(0));
        let status_calls_srv = status_calls.clone();
        let detail_item = sample_state(Screen::Vault).selected_detail.unwrap();
        let srv = MockCtlServer::start(3, move |req| match req {
            RpcRequest::Status => {
                status_calls_srv.fetch_add(1, Ordering::SeqCst);
                std::thread::sleep(Duration::from_millis(60));
                RpcResponse::Status(make_test_daemon_status(true, Some(1), UI_VERSION, None, false))
            }
            RpcRequest::GetVaultItem { .. } | RpcRequest::GetVaultItemForSession { .. } => {
                RpcResponse::VaultItem(detail_item.clone())
            }
            other => panic!("unexpected rpc: {other:?}"),
        });
        let mut st = sample_state(Screen::Vault);
        st.ctl_pipe = Some(srv.sock_path.clone());
        st.ipc_token_path = srv.token_path.clone();
        st.active_session_id = Some(1);
        st.last_seen_sync_revision = 1;
        st.status = Some(make_test_daemon_status(true, Some(1), UI_VERSION, None, false));
        st.busy_kind = Some(AsyncRpcKind::CheckUpdate);
        st.busy_label = Some("正在检查更新…");
        let rpc_gen = st.rpc_generation;

        // 1. CheckUpdate returning no available_version shows inline in the button, not a banner,
        //    and resets `last_session_check` on completion so the same watchdog tick does NOT
        //    immediately fire a redundant second Status RPC.
        let before_check = Instant::now();
        st.last_session_check = before_check - Duration::from_secs(10);
        st.rpc_tx
            .send(AsyncRpcEvent {
                generation: rpc_gen,
                kind: AsyncRpcKind::CheckUpdate,
                result: Ok(RpcResponse::Update(vkey_ipc::UpdateInfo {
                    current_version: UI_VERSION.into(),
                    current_channel: vkey_core::current_build_channel(),
                    checked_channel: None,
                    available_version: None,
                    available_channel: None,
                    release_notes: None,
                    ready_to_apply: false,
                })),
            })
            .unwrap();
        let now_sec = 1_700_000_010;
        assert!(poll_session_watchdog_at(&mut st, now_sec));
        assert_eq!(status_calls.load(Ordering::SeqCst), 1);
        assert!(st.last_session_check >= before_check + Duration::from_millis(50));
        assert!(st.banner.is_none());
        let saved_deadline = st.update_up_to_date.as_ref().map(|(_, d)| *d);
        assert!(saved_deadline.is_some());

        // Selecting another vault item must preserve the toolbar up-to-date deadline unchanged.
        st.select_item("login-1".into());
        assert_eq!(st.update_up_to_date.as_ref().map(|(_, d)| *d), saved_deadline);

        // Stabilize watchdog observation fields so the next dirty=true proves TTL expiry itself.
        assert!(!poll_session_watchdog_at(&mut st, now_sec));

        // After TTL expires, watchdog returns dirty=true and clears inline state.
        st.update_up_to_date = Some((
            UI_VERSION.into(),
            Instant::now() - Duration::from_millis(50),
        ));
        assert!(poll_session_watchdog_at(&mut st, now_sec));
        assert!(st.update_up_to_date.is_none());

        // 2. Stale CheckUpdate response with old generation is discarded.
        st.rpc_generation = st.rpc_generation.wrapping_add(1);
        st.handle_async_rpc_event(AsyncRpcEvent {
            generation: rpc_gen,
            kind: AsyncRpcKind::CheckUpdate,
            result: Ok(RpcResponse::Update(vkey_ipc::UpdateInfo {
                current_version: UI_VERSION.into(),
                current_channel: vkey_core::current_build_channel(),
                checked_channel: None,
                available_version: None,
                available_channel: None,
                release_notes: None,
                ready_to_apply: false,
            })),
        });
        assert!(st.update_up_to_date.is_none());

        // 3. Re-check failure clears any prior up-to-date feedback and surfaces error banner.
        st.update_up_to_date = Some((UI_VERSION.into(), Instant::now() + UPDATE_UP_TO_DATE_TTL));
        st.busy_kind = Some(AsyncRpcKind::CheckUpdate);
        st.busy_label = Some("正在检查更新…");
        let cur_gen = st.rpc_generation;
        st.handle_async_rpc_event(AsyncRpcEvent {
            generation: cur_gen,
            kind: AsyncRpcKind::CheckUpdate,
            result: Ok(RpcResponse::Error {
                message: "网络超时".into(),
            }),
        });
        assert!(st.update_up_to_date.is_none());
        assert!(
            st.banner
                .as_ref()
                .is_some_and(|(is_err, msg)| *is_err && msg == "网络超时")
        );

        // 4. Session invalidation during post-check refresh does not leave stale up-to-date state.
        let srv_changed = MockCtlServer::start(1, |req| match req {
            RpcRequest::Status => RpcResponse::Status(make_test_daemon_status(
                true,
                Some(99),
                UI_VERSION,
                None,
                false,
            )),
            other => panic!("unexpected rpc: {other:?}"),
        });
        st.ctl_pipe = Some(srv_changed.sock_path.clone());
        st.ipc_token_path = srv_changed.token_path.clone();
        st.banner = None;
        st.busy_kind = Some(AsyncRpcKind::CheckUpdate);
        st.busy_label = Some("正在检查更新…");
        let cur_gen = st.rpc_generation;
        st.handle_async_rpc_event(AsyncRpcEvent {
            generation: cur_gen,
            kind: AsyncRpcKind::CheckUpdate,
            result: Ok(RpcResponse::Update(vkey_ipc::UpdateInfo {
                current_version: UI_VERSION.into(),
                current_channel: vkey_core::current_build_channel(),
                checked_channel: None,
                available_version: None,
                available_channel: None,
                release_notes: None,
                ready_to_apply: false,
            })),
        });
        assert_eq!(st.screen, Screen::Unlock);
        assert!(st.update_up_to_date.is_none());
    }

    #[cfg(unix)]
    #[test]
    fn external_sync_defers_reload_during_edit_and_flushes_on_dismiss() {
        let mut st = sample_state(Screen::Vault);
        let original_item = st.selected_detail.clone().unwrap();
        let mut updated_item = original_item.clone();
        updated_item.name = "Updated Remote Name".into();
        let updated_summary = updated_item.summary();

        let list_calls = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let list_calls_srv = list_calls.clone();
        let updated_summary_srv = updated_summary.clone();
        let updated_item_srv = updated_item.clone();

        let srv = MockCtlServer::start(3, move |req| match req {
            RpcRequest::Status => {
                let mut dst = make_test_daemon_status(true, Some(1), UI_VERSION, None, false);
                dst.sync_revision = 2;
                dst.last_sync_at = Some(1_700_000_999);
                RpcResponse::Status(dst)
            }
            RpcRequest::ListVaultForSession { .. } => {
                list_calls_srv.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                RpcResponse::Vault {
                    folders: vec![],
                    items: vec![updated_summary_srv.clone()],
                }
            }
            RpcRequest::GetVaultItemForSession { .. } => {
                RpcResponse::VaultItem(updated_item_srv.clone())
            }
            other => panic!("unexpected rpc: {other:?}"),
        });

        st.ctl_pipe = Some(srv.sock_path.clone());
        st.ipc_token_path = srv.token_path.clone();
        st.active_session_id = Some(1);
        let mut initial_status = make_test_daemon_status(true, Some(1), UI_VERSION, None, false);
        initial_status.sync_revision = 1;
        initial_status.last_sync_at = Some(1_700_000_100);
        st.status = Some(initial_status);
        st.last_seen_sync_revision = 1;

        // Open edit draft and mutate its name field.
        let mut draft = VaultEditDraft::from_item(1, &original_item);
        draft.name.text = "Unsaved User Edit".into();
        st.edit_draft = Some(draft);

        // Background sync completion during active edit must NOT discard draft or reload yet.
        assert!(st.verify_active_session());
        assert!(st.pending_vault_reload);
        assert_eq!(list_calls.load(std::sync::atomic::Ordering::SeqCst), 0);
        assert_eq!(
            st.edit_draft.as_ref().map(|d| d.name.text.as_str()),
            Some("Unsaved User Edit")
        );
        assert_eq!(st.last_seen_sync_revision, 2);

        // Dismissing edit flushes the deferred vault reload immediately.
        st.dismiss_edit();
        assert!(st.edit_draft.is_none());
        assert!(!st.pending_vault_reload);
        assert_eq!(list_calls.load(std::sync::atomic::Ordering::SeqCst), 1);
        assert_eq!(st.items[0].name, "Updated Remote Name");
        assert_eq!(
            st.selected_detail.as_ref().map(|d| d.name.as_str()),
            Some("Updated Remote Name")
        );
    }

    #[cfg(unix)]
    #[test]
    fn passive_external_sync_reload_sets_touch_activity_false_and_select_item_handles_remote_delete() {
        // 1. Passive reload on external sync sends `touch_activity = false` (H1).
        let mut st = sample_state(Screen::Vault);
        let original_item = st.selected_detail.clone().unwrap();
        let original_summary = original_item.summary();
        let observed_touch = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(true));
        let observed_touch_srv = observed_touch.clone();
        let summary_srv = original_summary.clone();
        let item_srv = original_item.clone();

        let srv = MockCtlServer::start(3, move |req| match req {
            RpcRequest::Status => {
                let mut dst = make_test_daemon_status(true, Some(1), UI_VERSION, None, false);
                dst.sync_revision = 2;
                dst.last_sync_at = Some(1_700_000_500);
                RpcResponse::Status(dst)
            }
            RpcRequest::ListVaultForSession { .. } => RpcResponse::Vault {
                folders: vec![],
                items: vec![summary_srv.clone()],
            },
            RpcRequest::GetVaultItemForSession { touch_activity, .. } => {
                observed_touch_srv.store(touch_activity, std::sync::atomic::Ordering::SeqCst);
                RpcResponse::VaultItem(item_srv.clone())
            }
            other => panic!("unexpected rpc: {other:?}"),
        });

        st.ctl_pipe = Some(srv.sock_path.clone());
        st.ipc_token_path = srv.token_path.clone();
        st.active_session_id = Some(1);
        let mut init_st = make_test_daemon_status(true, Some(1), UI_VERSION, None, false);
        init_st.sync_revision = 1;
        init_st.last_sync_at = Some(1_700_000_100);
        st.status = Some(init_st);
        st.last_seen_sync_revision = 1;

        assert!(st.verify_active_session());
        assert!(
            !observed_touch.load(std::sync::atomic::Ordering::SeqCst),
            "passive external sync reload must send touch_activity = false"
        );

        // 2. Clicking a remotely deleted item while pending_vault_reload is set flushes reload
        //    instead of requesting the deleted ID and wiping the UI (M5).
        let mut deleted_item = original_item.clone();
        deleted_item.id = "deleted-remote-item".into();
        deleted_item.name = "Soon Deleted".into();
        st.items.push(deleted_item.summary());
        st.edit_draft = Some(VaultEditDraft::from_item(1, &original_item));
        st.pending_vault_reload = true;

        let item_srv2 = original_item.clone();
        let summary_srv2 = original_summary.clone();
        let srv2 = MockCtlServer::start(2, move |req| match req {
            RpcRequest::ListVaultForSession { .. } => RpcResponse::Vault {
                folders: vec![],
                items: vec![summary_srv2.clone()],
            },
            RpcRequest::GetVaultItemForSession {
                id,
                touch_activity,
                ..
            } => {
                assert_ne!(id, "deleted-remote-item", "must not request deleted item");
                assert!(touch_activity, "explicit user item selection touches activity");
                RpcResponse::VaultItem(item_srv2.clone())
            }
            other => panic!("unexpected rpc: {other:?}"),
        });
        st.ctl_pipe = Some(srv2.sock_path.clone());
        st.ipc_token_path = srv2.token_path.clone();

        st.select_item("deleted-remote-item".into());
        assert_eq!(st.screen, Screen::Vault);
        assert!(!st.pending_vault_reload);
        assert_eq!(st.items.len(), 1);
        assert_eq!(st.selected_item_id.as_deref(), Some(original_item.id.as_str()));

        // 3a. Search/filter change while edited item STILL matches must preserve unsaved draft
        //     and keep pending_vault_reload deferred (M3).
        let mut draft_keep = VaultEditDraft::from_item(1, &original_item);
        draft_keep.name.text = "Keep Unsaved Draft".into();
        st.edit_draft = Some(draft_keep);
        st.pending_vault_reload = true;
        st.filter = VaultFilter::All;
        assert!(st.ensure_valid_selection());
        assert!(st.pending_vault_reload);
        assert_eq!(
            st.edit_draft.as_ref().map(|d| d.name.text.as_str()),
            Some("Keep Unsaved Draft")
        );

        // 3b. Filter change that excludes the currently edited item flushes deferred reload
        //     before selecting a replacement item (no wipe on remotely deleted item).
        let mut deleted_card = deleted_item.clone();
        deleted_card.kind = VaultItemKind::Card;
        st.items.push(deleted_card.summary());
        st.filter = VaultFilter::Kind(VaultItemKind::Card);
        let mut card_item = original_item.clone();
        card_item.id = "card-live-1".into();
        card_item.kind = VaultItemKind::Card;
        card_item.name = "Live Card".into();
        let card_summary = card_item.summary();
        let card_item_srv = card_item.clone();
        let card_summary_srv = card_summary.clone();
        let srv3 = MockCtlServer::start(2, move |req| match req {
            RpcRequest::ListVaultForSession { .. } => RpcResponse::Vault {
                folders: vec![],
                items: vec![original_summary.clone(), card_summary_srv.clone()],
            },
            RpcRequest::GetVaultItemForSession { id, .. } => {
                assert_eq!(id, "card-live-1", "must not request remotely deleted card");
                RpcResponse::VaultItem(card_item_srv.clone())
            }
            other => panic!("unexpected rpc: {other:?}"),
        });
        st.ctl_pipe = Some(srv3.sock_path.clone());
        st.ipc_token_path = srv3.token_path.clone();

        assert!(st.ensure_valid_selection());
        assert_eq!(st.screen, Screen::Vault);
        assert!(!st.pending_vault_reload);
        assert!(st.edit_draft.is_none());
        assert_eq!(st.selected_item_id.as_deref(), Some("card-live-1"));
        st.filter = VaultFilter::All;
        st.selected_item_id = Some(original_item.id.clone());
        st.selected_detail = Some(original_item.clone());

        // 4a. verify_active_session_for_item aborts if the SAME item's revision_date changed
        //     remotely (e.g. password history or URIs shifted) (M1).
        let mut revised_same_item = original_item.clone();
        revised_same_item.revision_date = Some("2027-01-01T12:00:00Z".into());
        let revised_summary = revised_same_item.summary();
        let srv4a = MockCtlServer::start(3, move |req| match req {
            RpcRequest::Status => {
                let mut dst = make_test_daemon_status(true, Some(1), UI_VERSION, None, false);
                dst.sync_revision = 3;
                dst.last_sync_at = Some(1_700_000_800);
                RpcResponse::Status(dst)
            }
            RpcRequest::ListVaultForSession { .. } => RpcResponse::Vault {
                folders: vec![],
                items: vec![revised_summary.clone()],
            },
            RpcRequest::GetVaultItemForSession { id, .. } => {
                assert_eq!(id, revised_same_item.id);
                RpcResponse::VaultItem(revised_same_item.clone())
            }
            other => panic!("unexpected rpc: {other:?}"),
        });
        st.ctl_pipe = Some(srv4a.sock_path.clone());
        st.ipc_token_path = srv4a.token_path.clone();
        let original_id = original_item.id.clone();
        let original_rev = original_item.revision_date.clone();

        assert!(
            !st.verify_active_session_for_item(&original_id, original_rev.as_deref()),
            "must reject action when same item's revision_date changed during sync"
        );
        assert!(
            st.banner
                .as_ref()
                .is_some_and(|(is_err, msg)| *is_err && msg.contains("操作已取消"))
        );

        // 4b. verify_active_session_for_item aborts if background sync deleted the target item
        //     and shifted selection to a different item (H1).
        let mut other_item = original_item.clone();
        other_item.id = "item-b".into();
        other_item.name = "Item B".into();
        let other_summary = other_item.summary();

        let other_item_srv = other_item.clone();
        let srv4b = MockCtlServer::start(3, move |req| match req {
            RpcRequest::Status => {
                let mut dst = make_test_daemon_status(true, Some(1), UI_VERSION, None, false);
                dst.sync_revision = 4;
                dst.last_sync_at = Some(1_700_000_999);
                RpcResponse::Status(dst)
            }
            RpcRequest::ListVaultForSession { .. } => RpcResponse::Vault {
                folders: vec![],
                items: vec![other_summary.clone()],
            },
            RpcRequest::GetVaultItemForSession { id, .. } => {
                assert_eq!(id, "item-b");
                RpcResponse::VaultItem(other_item_srv.clone())
            }
            other => panic!("unexpected rpc: {other:?}"),
        });
        st.ctl_pipe = Some(srv4b.sock_path.clone());
        st.ipc_token_path = srv4b.token_path.clone();
        st.banner = None;

        assert!(
            !st.verify_active_session_for_item(&original_id, Some("2027-01-01T12:00:00Z")),
            "must reject action when background sync deleted original item and selected another"
        );
        assert_eq!(st.selected_item_id.as_deref(), Some("item-b"));
        assert!(
            st.banner
                .as_ref()
                .is_some_and(|(is_err, msg)| *is_err && msg.contains("操作已取消"))
        );

        // 5. Committed vault_revision change MUST trigger UI reload even if a subsequent sync
        //    failed (last_sync_failed = true) before the next poll (round 4 M1).
        let mut fresh_item = other_item.clone();
        fresh_item.name = "Fresh After Sync+Fail".into();
        let fresh_summary = fresh_item.summary();
        let srv5 = MockCtlServer::start(3, move |req| match req {
            RpcRequest::Status => {
                let mut dst = make_test_daemon_status(true, Some(1), UI_VERSION, None, false);
                dst.sync_revision = 6;
                dst.vault_revision = 2;
                dst.last_sync_failed = true;
                dst.last_sync_at = Some(1_700_001_000);
                RpcResponse::Status(dst)
            }
            RpcRequest::ListVaultForSession { .. } => RpcResponse::Vault {
                folders: vec![],
                items: vec![fresh_summary.clone()],
            },
            RpcRequest::GetVaultItemForSession { id, .. } => {
                assert_eq!(id, fresh_item.id);
                RpcResponse::VaultItem(fresh_item.clone())
            }
            other => panic!("unexpected rpc: {other:?}"),
        });
        st.ctl_pipe = Some(srv5.sock_path.clone());
        st.ipc_token_path = srv5.token_path.clone();
        st.last_seen_vault_revision = 1;
        assert!(st.verify_active_session());
        assert_eq!(st.last_seen_vault_revision, 2);
        assert_eq!(st.items[0].name, "Fresh After Sync+Fail");

        // 6. Calling reload_vault_items_with_activity while edit_draft is active MUST preserve
        //    selected_detail & edit_draft and defer reload (round 4 M2).
        let cur_detail = st.selected_detail.clone().unwrap();
        let mut edit_draft = VaultEditDraft::from_item(1, &cur_detail);
        edit_draft.name.text = "Still Editing".into();
        st.edit_draft = Some(edit_draft);
        st.pending_vault_reload = false;
        assert!(st.reload_vault_items_with_activity(true));
        assert!(st.pending_vault_reload);
        assert!(st.selected_detail.is_some());
        assert_eq!(
            st.edit_draft.as_ref().map(|d| d.name.text.as_str()),
            Some("Still Editing")
        );
    }

    #[test]
    fn vault_inspector_totp_and_action_buttons_never_overflow_narrow_inspector() {
        let env = Env::default();
        for (label, win_size, sidebar_w, list_w) in [
            ("900x580 default", (900.0, 580.0), DEFAULT_VAULT_SIDEBAR_WIDTH, DEFAULT_VAULT_LIST_WIDTH),
            ("900x580 min inspector", (900.0, 580.0), MAX_VAULT_SIDEBAR_WIDTH, MAX_VAULT_LIST_WIDTH),
            ("1280x800 wide", (1280.0, 800.0), DEFAULT_VAULT_SIDEBAR_WIDTH, DEFAULT_VAULT_LIST_WIDTH),
        ] {
            let mut st = sample_state(Screen::Vault);
            st.sidebar_width = sidebar_w;
            st.list_width = list_w;
            st.selected_item_id = Some("login-1".into());
            st.selected_detail = Some(VaultItem {
                id: "login-1".into(),
                kind: VaultItemKind::Login,
                name: "vercel.com".into(),
                folder_id: None,
                favorite: false,
                revision_date: Some("2026-12-30".into()),
                notes: Some("YubiKey".into()),
                username: Some("yaofq666666@gmail.com".into()),
                password: Some("Correct-Horse-Battery-Staple-2026!".into()),
                totp_secret: Some("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ".into()),
                uris: vec!["https://vercel.com/account/settings/authentication".into()],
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
            });

            let mut rt = Runtime::new(st, view, win_size, env);
            rt.frame(0.0);

            let right_col = rt.presented("vault-right-col").expect(label).0;
            let right_left = right_col[0];
            let right_edge = right_col[0] + right_col[2];
            assert!(right_edge <= win_size.0 + 0.5, "{label}: right col exceeds window");

            let totp_card = rt.presented("inspector-totp-card").expect(label).0;
            let totp_btn = rt.presented("copy-totp-login-1").expect(label).0;
            assert!(
                totp_card[0] >= right_left - 0.5 && totp_card[0] + totp_card[2] <= right_edge + 0.5,
                "{label}: totp_card {totp_card:?} overflows right_col {right_col:?}"
            );
            assert!(
                totp_btn[0] >= totp_card[0] - 0.5
                    && totp_btn[0] + totp_btn[2] <= totp_card[0] + totp_card[2] + 0.5,
                "{label}: copy-totp button {totp_btn:?} overflows totp_card {totp_card:?}"
            );

            let login_card = rt.presented("inspector-login-card").expect(label).0;
            for key in ["copy-user-login-1", "toggle-detail-pw", "copy-pw-login-1"] {
                let btn = rt.presented(key).expect(label).0;
                assert!(
                    btn[0] >= login_card[0] - 0.5
                        && btn[0] + btn[2] <= login_card[0] + login_card[2] + 0.5,
                    "{label}: {key} {btn:?} overflows login_card {login_card:?}"
                );
            }

            for key in [
                "inspector-edit-btn",
                "inspector-delete-btn",
                "open-uri-login-1-0",
                "copy-uri-login-1-0",
            ] {
                let btn = rt.presented(key).expect(label).0;
                assert!(
                    btn[0] >= right_left - 0.5 && btn[0] + btn[2] <= right_edge + 0.5,
                    "{label}: {key} {btn:?} overflows right_col {right_col:?}"
                );
            }
        }
    }
}
