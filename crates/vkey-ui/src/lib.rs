//! `vkey-ui`: On-demand GPU-rendered UI built with `anomalyco/rune`,
//! 1:1 matched to the 3 Stitch screens (`UnlockLogin`, `VaultMain`, `Settings`).
//! Exits completely on window close so wgpu and GPU driver memory are never resident in the background.

mod components;
mod icons;
mod screen_settings;
mod screen_unlock;
mod screen_vault;
mod theme;

use rune::{AppSpec, Cx, El, TextEdit, Tx, Waker};
use std::sync::mpsc::{self, Receiver, Sender};
use std::time::{Duration, Instant};
use theme::Palette;
use vkey_core::{VaultFolder, VaultItem, VaultItemKind, VaultItemSummary, VkeyConfig};
use vkey_ipc::{DaemonStatus, RpcRequest, RpcResponse, SecretString, control_pipe_name, send_ctl_request};
use vkey_win::pipe::current_user_sid;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AsyncRpcKind {
    Login,
    HelloUnlock,
    Sync,
    CheckUpdate,
    ApplyUpdate,
}

struct AsyncRpcEvent {
    kind: AsyncRpcKind,
    result: Result<RpcResponse, String>,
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

fn single_line_edit(initial: &str, secure: bool) -> TextEdit {
    let mut e = TextEdit::new(initial);
    if secure {
        e.set_secure(true);
    }
    e.set_single_line(true);
    e
}

pub struct UiState {
    pub(crate) ctl_pipe: Option<String>,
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
    pub(crate) detail_password_revealed: bool,
    pub(crate) copy_toast: Option<String>,

    pub(crate) config: VkeyConfig,
    pub(crate) server_url_input: TextEdit,
    pub(crate) email_input: TextEdit,
    pub(crate) password_input: TextEdit,
    pub(crate) show_password: bool,
    pub(crate) totp_input: TextEdit,
    pub(crate) need_totp: bool,
    pub(crate) server_dropdown_open: bool,
    pub(crate) custom_server_open: bool,
    pub(crate) editing_account: bool,
    /// `(is_error, message)`
    pub(crate) banner: Option<(bool, String)>,
    /// Non-empty while a background RPC (Argon2id login, Windows Hello, Sync, Update) is in flight.
    pub(crate) busy_label: Option<&'static str>,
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
            detail_password_revealed: false,
            copy_toast: None,
            config: VkeyConfig::default(),
            server_url_input: single_line_edit(vkey_core::config::DEFAULT_SERVER_URL, false),
            email_input: single_line_edit("", false),
            password_input: single_line_edit("", true),
            show_password: false,
            totp_input: single_line_edit("", false),
            need_totp: false,
            server_dropdown_open: false,
            custom_server_open: false,
            editing_account: false,
            banner: None,
            busy_label: None,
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
        let token = std::fs::read_to_string(VkeyConfig::ipc_token_path())
            .map_err(|e| format!("无法读取后台 IPC 认证令牌（请确认 vkey-daemon 正在运行）: {e}"))?;
        send_ctl_request(pipe, token.trim(), req).map_err(|e| format!("无法连接 vkey-daemon: {e}"))
    }

    pub(crate) fn set_server_url(&mut self, url: &str) {
        self.server_url_input = single_line_edit(url, false);
    }

    pub(crate) fn wipe_vault_view(&mut self) {
        self.folders.clear();
        self.items.clear();
        self.selected_item_id = None;
        self.selected_detail = None;
        self.active_session_id = None;
        self.detail_password_revealed = false;
        self.copy_toast = None;
        self.screen = Screen::Unlock;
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
                self.status = Some(st);
                true
            }
            Ok(RpcResponse::Status(st)) => {
                self.wipe_vault_view();
                self.status = Some(st);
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
                        self.screen = Screen::Vault;
                    }
                }
                self.status = Some(st);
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
            self.server_url_input = single_line_edit(&cfg.server_url, false);
            self.email_input = single_line_edit(&cfg.email, false);
            if cfg.email.trim().is_empty() {
                self.editing_account = true;
            }
            self.config = cfg;
        }

        if !unlocked {
            return;
        }

        match self.rpc(RpcRequest::ListVault) {
            Ok(RpcResponse::Vault { folders, items }) => {
                self.folders = folders;
                self.items = items;
                self.selected_detail = None;
                self.ensure_valid_selection();
            }
            Ok(RpcResponse::Error { message }) | Err(message) => {
                self.wipe_vault_view();
                self.banner = Some((true, message));
            }
            _ => {
                self.wipe_vault_view();
            }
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
        let Some(pipe) = self.ctl_pipe.clone() else {
            self.banner = Some((true, "无法获取当前用户 SID，已拒绝不安全的控制管道连接".into()));
            return;
        };
        self.busy_label = Some(busy_label);
        self.banner = None;
        let tx = self.rpc_tx.clone();
        let waker = self.waker.clone();
        std::thread::spawn(move || {
            let result = std::fs::read_to_string(VkeyConfig::ipc_token_path())
                .map_err(|e| format!("无法读取后台 IPC 认证令牌（请确认 vkey-daemon 正在运行）: {e}"))
                .and_then(|token| {
                    send_ctl_request(&pipe, token.trim(), req)
                        .map_err(|e| format!("无法连接 vkey-daemon: {e}"))
                });
            let _ = tx.send(AsyncRpcEvent { kind, result });
            if let Some(w) = waker {
                w();
            }
        });
    }

    fn handle_async_rpc_event(&mut self, ev: AsyncRpcEvent) {
        self.busy_label = None;
        match ev.kind {
            AsyncRpcKind::Login => match ev.result {
                Ok(RpcResponse::Ok { message }) => {
                    self.need_totp = false;
                    self.editing_account = false;
                    self.banner = Some((false, message));
                    self.screen = Screen::Vault;
                    self.refresh_from_daemon();
                }
                Ok(RpcResponse::TwoFactorRequired { .. }) => {
                    self.need_totp = true;
                    self.banner = Some((false, "需要两步验证，请输入 6 位 TOTP 验证码".into()));
                }
                Ok(RpcResponse::Error { message }) | Err(message) => {
                    self.banner = Some((true, message));
                }
                _ => {}
            },
            AsyncRpcKind::HelloUnlock => match ev.result {
                Ok(RpcResponse::Ok { message }) => {
                    self.banner = Some((false, message));
                    self.screen = Screen::Vault;
                    self.refresh_from_daemon();
                }
                Ok(RpcResponse::Error { message }) | Err(message) => {
                    self.banner = Some((true, message));
                }
                _ => {}
            },
            AsyncRpcKind::Sync => match ev.result {
                Ok(RpcResponse::Ok { message }) => {
                    self.banner = Some((false, message));
                    self.refresh_from_daemon();
                }
                Ok(RpcResponse::Error { message }) | Err(message) => {
                    self.banner = Some((true, message));
                }
                _ => {}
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
                Ok(RpcResponse::Ok { message }) => self.banner = Some((false, message)),
                Ok(RpcResponse::Error { message }) | Err(message) => {
                    self.banner = Some((true, message));
                }
                _ => {}
            },
        }
    }

    pub(crate) fn do_login(&mut self) {
        if self.busy_label.is_some() {
            return;
        }
        let pw = std::mem::take(&mut self.password_input.text);
        self.password_input = single_line_edit("", true);
        self.show_password = false;
        let totp = std::mem::take(&mut self.totp_input.text);
        self.totp_input = single_line_edit("", false);
        let totp_trimmed = totp.trim().to_string();
        let req = RpcRequest::Login {
            server_url: self.server_url_input.text.trim().to_string(),
            email: self.email_input.text.trim().to_string(),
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
        match self.rpc(RpcRequest::Lock) {
            Ok(RpcResponse::Ok { message }) => {
                self.banner = Some((false, message));
                self.wipe_vault_view();
                self.screen = Screen::Unlock;
                self.refresh_from_daemon();
            }
            Ok(RpcResponse::Error { message }) | Err(message) => {
                self.wipe_vault_view();
                self.screen = Screen::Unlock;
                self.banner = Some((true, message));
            }
            _ => {}
        }
    }

    pub(crate) fn do_sync(&mut self) {
        self.spawn_async_rpc("正在同步密码库…", AsyncRpcKind::Sync, RpcRequest::Sync);
    }

    pub(crate) fn save_settings(&mut self) {
        match self.rpc(RpcRequest::UpdateSettings {
            config: self.config.clone(),
        }) {
            Ok(RpcResponse::Ok { message }) => self.banner = Some((false, message)),
            Ok(RpcResponse::Error { message }) | Err(message) => {
                if let Ok(RpcResponse::Settings(cfg)) = self.rpc(RpcRequest::GetSettings) {
                    self.config = cfg;
                }
                self.banner = Some((true, message));
            }
            _ => {}
        }
    }

    pub(crate) fn do_clear_cache(&mut self) {
        match self.rpc(RpcRequest::ClearCache) {
            Ok(RpcResponse::Ok { message }) => {
                self.banner = Some((false, message));
                self.refresh_from_daemon();
            }
            Ok(RpcResponse::Error { message }) | Err(message) => self.banner = Some((true, message)),
            _ => {}
        }
    }

    pub(crate) fn do_logout(&mut self) {
        match self.rpc(RpcRequest::Logout) {
            Ok(RpcResponse::Ok { message }) => {
                self.wipe_vault_view();
                self.editing_account = true;
                self.screen = Screen::Unlock;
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
            std::thread::sleep(Duration::from_secs(2));
            waker();
        }
    });
}

fn poll_session_watchdog(s: &mut UiState, _now: f64, _tx: &mut Tx) -> bool {
    let mut dirty = false;
    while let Ok(ev) = s.rpc_rx.try_recv() {
        s.handle_async_rpc_event(ev);
        dirty = true;
    }
    let has_live_session =
        s.active_session_id.is_some() || s.selected_detail.is_some() || !s.items.is_empty();
    if has_live_session && s.last_session_check.elapsed() >= Duration::from_secs(2) {
        if !s.verify_active_session() {
            dirty = true;
        }
    }
    dirty
}

/// Launches the on-demand Rune GPU window; returns (and terminates `vkey-ui`) when the window closes.
pub fn run() {
    let mut spec = AppSpec::<UiState>::new(
        "VKey — Bitwarden & SSH Agent",
        (1040.0, 680.0),
        UiState::default,
        view,
    );
    spec.setup = Some(setup_session_watchdog);
    spec.poll = Some(poll_session_watchdog);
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
            detail_password_revealed: false,
            copy_toast: None,
            config: VkeyConfig::default(),
            server_url_input: single_line_edit(vkey_core::config::DEFAULT_SERVER_URL, false),
            email_input: single_line_edit("alice@studio.dev", false),
            password_input: single_line_edit("", true),
            show_password: false,
            totp_input: single_line_edit("", false),
            need_totp: false,
            server_dropdown_open: false,
            custom_server_open: false,
            editing_account: false,
            banner: None,
            busy_label: None,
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
        assert!(!st.items.is_empty());
        assert!(st.selected_detail.is_some());
        st.wipe_vault_view();
        assert!(st.items.is_empty());
        assert!(st.selected_detail.is_none());
        assert!(st.selected_item_id.is_none());
        assert_eq!(st.screen, Screen::Unlock);
    }
}
