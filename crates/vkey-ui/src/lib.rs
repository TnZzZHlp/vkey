//! `vkey-ui`: On-demand GPU-rendered UI built with `anomalyco/rune`,
//! 1:1 matched to the 3 Stitch screens (`UnlockLogin`, `VaultMain`, `Settings`).
//! Exits completely on window close so wgpu and GPU driver memory are never resident in the background.

mod components;
mod icons;
mod screen_settings;
mod screen_unlock;
mod screen_vault;
mod theme;

use rune::{AppSpec, Cx, El, TextEdit};
use theme::Palette;
use vkey_core::{VaultFolder, VaultItem, VaultItemKind, VkeyConfig};
use vkey_ipc::{DaemonStatus, RpcRequest, RpcResponse, SecretString, control_pipe_name, send_ctl_request};
use vkey_win::pipe::current_user_sid;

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
    pub(crate) folders: Vec<VaultFolder>,
    pub(crate) items: Vec<VaultItem>,
    pub(crate) filter: VaultFilter,
    pub(crate) selected_item_id: Option<String>,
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
}

impl Default for UiState {
    fn default() -> Self {
        let ctl_pipe = current_user_sid().ok().map(|sid| control_pipe_name(&sid));
        let mut s = Self {
            ctl_pipe,
            screen: Screen::Unlock,
            status: None,
            folders: Vec::new(),
            items: Vec::new(),
            filter: VaultFilter::All,
            selected_item_id: None,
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

    pub fn refresh_from_daemon(&mut self) {
        match self.rpc(RpcRequest::Status) {
            Ok(RpcResponse::Status(st)) => {
                if st.unlocked && self.screen == Screen::Unlock {
                    self.screen = Screen::Vault;
                } else if !st.unlocked && self.screen == Screen::Vault {
                    self.screen = Screen::Unlock;
                }
                self.status = Some(st);
            }
            Ok(RpcResponse::Error { message }) => self.banner = Some((true, message)),
            Err(e) => self.banner = Some((true, e)),
            _ => {}
        }

        if let Ok(RpcResponse::Settings(cfg)) = self.rpc(RpcRequest::GetSettings) {
            self.server_url_input = single_line_edit(&cfg.server_url, false);
            self.email_input = single_line_edit(&cfg.email, false);
            if cfg.email.trim().is_empty() {
                self.editing_account = true;
            }
            self.config = cfg;
        }

        if let Ok(RpcResponse::Vault { folders, items }) = self.rpc(RpcRequest::ListVault) {
            self.folders = folders;
            self.items = items;
            self.ensure_valid_selection();
        }
    }

    pub(crate) fn filtered_items(&self) -> Vec<&VaultItem> {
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
                item.name.to_lowercase().contains(&q)
                    || item.subtitle().to_lowercase().contains(&q)
                    || item
                        .notes
                        .as_deref()
                        .is_some_and(|n| n.to_lowercase().contains(&q))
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
            self.detail_password_revealed = false;
        }
    }

    pub(crate) fn selected_item(&self) -> Option<&VaultItem> {
        let id = self.selected_item_id.as_deref()?;
        self.items.iter().find(|i| i.id == id)
    }

    pub(crate) fn do_login(&mut self) {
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
        match self.rpc(req) {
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
        }
    }

    pub(crate) fn do_hello_unlock(&mut self) {
        let fg = vkey_win::hello::foreground_hwnd();
        let hwnd = (fg != 0).then_some(fg);
        match self.rpc(RpcRequest::UnlockWithHello { hwnd }) {
            Ok(RpcResponse::Ok { message }) => {
                self.banner = Some((false, message));
                self.screen = Screen::Vault;
                self.refresh_from_daemon();
            }
            Ok(RpcResponse::Error { message }) | Err(message) => {
                self.banner = Some((true, message));
            }
            _ => {}
        }
    }

    pub(crate) fn do_lock(&mut self) {
        match self.rpc(RpcRequest::Lock) {
            Ok(RpcResponse::Ok { message }) => {
                self.banner = Some((false, message));
                self.items.clear();
                self.folders.clear();
                self.selected_item_id = None;
                self.screen = Screen::Unlock;
                self.refresh_from_daemon();
            }
            Ok(RpcResponse::Error { message }) | Err(message) => self.banner = Some((true, message)),
            _ => {}
        }
    }

    pub(crate) fn do_sync(&mut self) {
        match self.rpc(RpcRequest::Sync) {
            Ok(RpcResponse::Ok { message }) => {
                self.banner = Some((false, message));
                self.refresh_from_daemon();
            }
            Ok(RpcResponse::Error { message }) | Err(message) => self.banner = Some((true, message)),
            _ => {}
        }
    }

    pub(crate) fn save_settings(&mut self) {
        match self.rpc(RpcRequest::UpdateSettings {
            config: self.config.clone(),
        }) {
            Ok(RpcResponse::Ok { message }) => self.banner = Some((false, message)),
            Ok(RpcResponse::Error { message }) | Err(message) => self.banner = Some((true, message)),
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
                self.items.clear();
                self.folders.clear();
                self.selected_item_id = None;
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
        match self.rpc(RpcRequest::CheckUpdate) {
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
            Ok(RpcResponse::Error { message }) | Err(message) => self.banner = Some((true, message)),
            _ => {}
        }
    }

    pub(crate) fn do_apply_update(&mut self) {
        match self.rpc(RpcRequest::ApplyUpdate) {
            Ok(RpcResponse::Ok { message }) => self.banner = Some((false, message)),
            Ok(RpcResponse::Error { message }) | Err(message) => self.banner = Some((true, message)),
            _ => {}
        }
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

/// Launches the on-demand Rune GPU window; returns (and terminates `vkey-ui`) when the window closes.
pub fn run() {
    rune::run(AppSpec::<UiState>::new(
        "VKey — Bitwarden & SSH Agent",
        (1040.0, 680.0),
        UiState::default,
        view,
    ));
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
        UiState {
            ctl_pipe: Some("/tmp/nonexistent-vkey-test.sock".into()),
            screen,
            status: None,
            folders: vec![],
            items: vec![item_ssh, item_login],
            filter: VaultFilter::All,
            selected_item_id: Some("ssh-1".into()),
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
}
