//! `vkey-ui`: On-demand GPU-rendered UI built with `anomalyco/rune` + `rune-kit`.
//! Exits completely on window close so wgpu and GPU driver memory are never resident in the background.

use rune::tok::{self, motion, type_};
use rune::{AppSpec, Cx, El, TextEdit, col, el, row, text, text_input};
use vkey_core::{LockTimeout, SshKeySummary, VkeyConfig};
use vkey_ipc::{
    AgentPipeStatus, DaemonStatus, RpcRequest, RpcResponse, SecretString, control_pipe_name,
    send_ctl_request,
};
use vkey_win::pipe::current_user_sid;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Tab {
    Keys,
    Login,
    Settings,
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
    ctl_pipe: Option<String>,
    tab: Tab,
    status: Option<DaemonStatus>,
    keys: Vec<SshKeySummary>,
    config: VkeyConfig,
    server_url_input: TextEdit,
    email_input: TextEdit,
    password_input: TextEdit,
    show_password: bool,
    totp_input: TextEdit,
    need_totp: bool,
    banner: Option<String>,
}

impl Default for UiState {
    fn default() -> Self {
        let ctl_pipe = current_user_sid().ok().map(|sid| control_pipe_name(&sid));
        let mut s = Self {
            ctl_pipe,
            tab: Tab::Keys,
            status: None,
            keys: Vec::new(),
            config: VkeyConfig::default(),
            server_url_input: single_line_edit(vkey_core::config::DEFAULT_SERVER_URL, false),
            email_input: single_line_edit("", false),
            password_input: single_line_edit("", true),
            show_password: false,
            totp_input: single_line_edit("", false),
            need_totp: false,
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

    pub fn refresh_from_daemon(&mut self) {
        match self.rpc(RpcRequest::Status) {
            Ok(RpcResponse::Status(st)) => {
                if !st.unlocked {
                    self.tab = Tab::Login;
                }
                self.status = Some(st);
            }
            Ok(RpcResponse::Error { message }) => self.banner = Some(message),
            Err(e) => self.banner = Some(e),
            _ => {}
        }

        if let Ok(RpcResponse::Settings(cfg)) = self.rpc(RpcRequest::GetSettings) {
            self.server_url_input = single_line_edit(&cfg.server_url, false);
            self.email_input = single_line_edit(&cfg.email, false);
            self.config = cfg;
        }

        if let Ok(RpcResponse::Keys(keys)) = self.rpc(RpcRequest::ListKeys) {
            self.keys = keys;
        }
    }

    fn do_login(&mut self) {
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
                self.totp_input = TextEdit::new("");
                self.banner = Some(message);
                self.tab = Tab::Keys;
                self.refresh_from_daemon();
            }
            Ok(RpcResponse::TwoFactorRequired { .. }) => {
                self.need_totp = true;
                self.banner = Some("需要两步验证，请输入 6 位 TOTP 验证码".into());
            }
            Ok(RpcResponse::Error { message }) | Err(message) => {
                self.banner = Some(message);
            }
            _ => {}
        }
    }

    fn do_hello_unlock(&mut self) {
        let fg = vkey_win::hello::foreground_hwnd();
        let hwnd = (fg != 0).then_some(fg);
        match self.rpc(RpcRequest::UnlockWithHello { hwnd }) {
            Ok(RpcResponse::Ok { message }) => {
                self.banner = Some(message);
                self.tab = Tab::Keys;
                self.refresh_from_daemon();
            }
            Ok(RpcResponse::Error { message }) | Err(message) => {
                self.banner = Some(message);
            }
            _ => {}
        }
    }

    fn do_lock(&mut self) {
        match self.rpc(RpcRequest::Lock) {
            Ok(RpcResponse::Ok { message }) => {
                self.banner = Some(message);
                self.keys.clear();
                self.tab = Tab::Login;
                self.refresh_from_daemon();
            }
            Ok(RpcResponse::Error { message }) | Err(message) => self.banner = Some(message),
            _ => {}
        }
    }

    fn do_sync(&mut self) {
        match self.rpc(RpcRequest::Sync) {
            Ok(RpcResponse::Ok { message }) => {
                self.banner = Some(message);
                self.refresh_from_daemon();
            }
            Ok(RpcResponse::Error { message }) | Err(message) => self.banner = Some(message),
            _ => {}
        }
    }

    fn save_settings(&mut self) {
        match self.rpc(RpcRequest::UpdateSettings {
            config: self.config.clone(),
        }) {
            Ok(RpcResponse::Ok { message }) => self.banner = Some(message),
            Ok(RpcResponse::Error { message }) | Err(message) => self.banner = Some(message),
            _ => {}
        }
    }

    fn do_check_update(&mut self) {
        match self.rpc(RpcRequest::CheckUpdate) {
            Ok(RpcResponse::Update(u)) => {
                self.banner = Some(match u.available_version {
                    Some(v) => format!("发现新版本 v{v}（当前 v{}）", u.current_version),
                    None => format!("已是最新版本 v{}", u.current_version),
                });
                self.refresh_from_daemon();
            }
            Ok(RpcResponse::Error { message }) | Err(message) => self.banner = Some(message),
            _ => {}
        }
    }

    fn do_apply_update(&mut self) {
        match self.rpc(RpcRequest::ApplyUpdate) {
            Ok(RpcResponse::Ok { message }) => self.banner = Some(message),
            Ok(RpcResponse::Error { message }) | Err(message) => self.banner = Some(message),
            _ => {}
        }
    }
}

fn nav_button(label: &'static str, active: bool, tab: Tab) -> El {
    let t = tok::theme(true);
    let accent = tok::accent(0, true);
    el().key(label)
        .px(12.0)
        .py(6.0)
        .radius(6.0)
        .fill(if active { accent } else { t.control_off })
        .focusable(true)
        .motion(motion::SNAPPY)
        .on_press(move |s: &mut UiState| s.tab = tab)
        .child(text(label).font(type_::LABEL).color(t.text))
}

fn action_button(key: &'static str, label: &'static str, primary: bool, on_click: fn(&mut UiState)) -> El {
    let t = tok::theme(true);
    let accent = tok::accent(0, true);
    el().key(key)
        .px(14.0)
        .py(8.0)
        .radius(6.0)
        .fill(if primary { accent } else { t.control_off })
        .focusable(true)
        .motion(motion::SNAPPY)
        .on_press(on_click)
        .child(text(label).font(type_::LABEL).color(t.text))
}

fn view_keys(s: &UiState) -> El {
    let t = tok::theme(true);
    let mut list = col().w_full().gap(8.0);

    if let Some(st) = &s.status {
        if let AgentPipeStatus::Conflict { message, .. } = &st.agent_pipe {
            list = list.child(
                el().w_full()
                    .padding(10.0)
                    .radius(6.0)
                    .fill(t.control_off)
                    .child(text(message.clone()).font(type_::LABEL).color(t.text)),
            );
        }
    }

    if s.keys.is_empty() {
        list = list.child(
            text("暂无已同步的 SSH 密钥（仅同步 Bitwarden type == 5 条目）")
                .font(type_::BODY)
                .color(t.text_secondary),
        );
    } else {
        for key in &s.keys {
            let item = col()
                .key(format!("ssh-key-{}", key.id))
                .w_full()
                .padding(10.0)
                .radius(8.0)
                .fill(t.control_off)
                .gap(4.0)
                .child(text(key.name.clone()).font(type_::BODY).color(t.text))
                .child(
                    text(format!("{} · {}", key.algorithm, key.fingerprint))
                        .font(type_::LABEL)
                        .color(t.text_secondary),
                );
            list = list.child(item);
        }
    }

    let toolbar = row()
        .w_full()
        .gap(8.0)
        .child(action_button("btn-sync", "同步密钥", true, UiState::do_sync))
        .child(action_button("btn-lock", "立即锁定", false, UiState::do_lock));

    col().key("panel-keys").w_full().gap(12.0).child(toolbar).child(list)
}

fn labeled_input(
    key: &'static str,
    label_text: &'static str,
    edit: &TextEdit,
    is_secure: bool,
    revealed: bool,
    accessor: fn(&mut UiState) -> &mut TextEdit,
) -> El {
    let t = tok::theme(true);
    let mut field = text_input(edit, type_::BODY)
        .key(key)
        .label(label_text)
        .w_full()
        .color(t.text)
        .on_edit(accessor);
    if is_secure {
        field = field.secure().revealed(revealed);
    }
    col()
        .w_full()
        .gap(4.0)
        .child(text(label_text).font(type_::LABEL).color(t.text_secondary))
        .child(
            el().w_full()
                .px(10.0)
                .py(6.0)
                .radius(6.0)
                .fill(t.control_off)
                .child(field),
        )
}

fn view_login(s: &UiState) -> El {
    let t = tok::theme(true);
    let mut panel = col()
        .key("panel-login")
        .w_full()
        .gap(10.0)
        .child(labeled_input(
            "input-server-url",
            "服务器 URL (Bitwarden / Vaultwarden)",
            &s.server_url_input,
            false,
            false,
            |st| &mut st.server_url_input,
        ))
        .child(labeled_input(
            "input-email",
            "邮箱账号",
            &s.email_input,
            false,
            false,
            |st| &mut st.email_input,
        ))
        .child(labeled_input(
            "input-password",
            "主密码（安全掩码 · 绝不落盘）",
            &s.password_input,
            true,
            s.show_password,
            |st| &mut st.password_input,
        ));

    if s.need_totp {
        panel = panel.child(labeled_input(
            "input-totp",
            "两步验证 TOTP (6 位)",
            &s.totp_input,
            false,
            false,
            |st| &mut st.totp_input,
        ));
    }

    let toggle_pw_label = if s.show_password {
        "隐藏密码"
    } else {
        "显示密码"
    };
    let mut actions = row()
        .gap(8.0)
        .child(action_button("btn-login", "主密码解锁 / 登录", true, UiState::do_login))
        .child(
            el().key("btn-toggle-pw")
                .px(12.0)
                .py(8.0)
                .radius(6.0)
                .fill(t.control_off)
                .focusable(true)
                .on_press(|st: &mut UiState| {
                    st.show_password = !st.show_password;
                    st.password_input.set_revealed(st.show_password);
                })
                .child(text(toggle_pw_label).font(type_::LABEL).color(t.text)),
        );

    if s.status.as_ref().is_some_and(|st| {
        st.windows_hello_available && st.windows_hello_enabled && st.has_dpapi_wrapped_key
    }) {
        actions = actions.child(action_button(
            "btn-hello",
            "Windows Hello 解锁",
            false,
            UiState::do_hello_unlock,
        ));
    }

    panel
        .child(actions)
        .child(
            text("安全提示：DPAPI 仅对同机同账户可解，管理员强制重置账户密码可能导致密文不可恢复，请妥善保管主密码。")
                .w_full()
                .font(type_::LABEL)
                .color(t.text_secondary),
        )
}

fn view_settings(s: &UiState) -> El {
    let t = tok::theme(true);
    let mut timeout_row = row().gap(6.0);
    for &preset in LockTimeout::PRESETS {
        let active = s.config.lock_timeout == preset;
        let btn = el()
            .key(format!("timeout-{:?}", preset))
            .px(10.0)
            .py(6.0)
            .radius(6.0)
            .fill(if active {
                tok::accent(0, true)
            } else {
                t.control_off
            })
            .focusable(true)
            .on_press(move |st: &mut UiState| {
                st.config.lock_timeout = preset;
                st.save_settings();
            })
            .child(text(preset.label()).font(type_::LABEL).color(t.text));
        timeout_row = timeout_row.child(btn);
    }

    let session_lock_label = if s.config.lock_on_session_lock {
        "Windows 锁屏时锁定 (Win+L)：已开启"
    } else {
        "Windows 锁屏时锁定 (Win+L)：已关闭"
    };
    let suspend_lock_label = if s.config.lock_on_suspend {
        "系统休眠时锁定：已开启"
    } else {
        "系统休眠时锁定：已关闭"
    };
    let hello_label = if s.config.windows_hello_enabled {
        "Windows Hello 快速解锁：已开启"
    } else {
        "Windows Hello 快速解锁：已关闭"
    };
    let dpapi_recover_label = if s.config.dpapi_auto_recover {
        "重启后自动恢复解锁 (DPAPI)：已开启"
    } else {
        "重启后自动恢复解锁 (DPAPI)：已关闭"
    };
    let startup_label = if s.config.launch_at_login {
        "开机自启 (HKCU\\...\\Run)：已开启"
    } else {
        "开机自启 (HKCU\\...\\Run)：已关闭"
    };

    let toggles = col()
        .gap(6.0)
        .child(
            el().key("toggle-session-lock")
                .px(12.0)
                .py(7.0)
                .radius(6.0)
                .fill(t.control_off)
                .focusable(true)
                .on_press(|st: &mut UiState| {
                    st.config.lock_on_session_lock = !st.config.lock_on_session_lock;
                    st.save_settings();
                })
                .child(text(session_lock_label).font(type_::BODY).color(t.text)),
        )
        .child(
            el().key("toggle-suspend-lock")
                .px(12.0)
                .py(7.0)
                .radius(6.0)
                .fill(t.control_off)
                .focusable(true)
                .on_press(|st: &mut UiState| {
                    st.config.lock_on_suspend = !st.config.lock_on_suspend;
                    st.save_settings();
                })
                .child(text(suspend_lock_label).font(type_::BODY).color(t.text)),
        )
        .child(
            el().key("toggle-hello")
                .px(12.0)
                .py(7.0)
                .radius(6.0)
                .fill(t.control_off)
                .focusable(true)
                .on_press(|st: &mut UiState| {
                    st.config.windows_hello_enabled = !st.config.windows_hello_enabled;
                    st.save_settings();
                })
                .child(text(hello_label).font(type_::BODY).color(t.text)),
        )
        .child(
            el().key("toggle-dpapi-recover")
                .px(12.0)
                .py(7.0)
                .radius(6.0)
                .fill(t.control_off)
                .focusable(true)
                .on_press(|st: &mut UiState| {
                    st.config.dpapi_auto_recover = !st.config.dpapi_auto_recover;
                    st.save_settings();
                })
                .child(text(dpapi_recover_label).font(type_::BODY).color(t.text)),
        )
        .child(
            el().key("toggle-startup")
                .px(12.0)
                .py(7.0)
                .radius(6.0)
                .fill(t.control_off)
                .focusable(true)
                .on_press(|st: &mut UiState| {
                    st.config.launch_at_login = !st.config.launch_at_login;
                    st.save_settings();
                })
                .child(text(startup_label).font(type_::BODY).color(t.text)),
        );

    let update_row = row()
        .gap(8.0)
        .child(action_button(
            "btn-check-update",
            "检查更新",
            false,
            UiState::do_check_update,
        ))
        .child(action_button(
            "btn-apply-update",
            "应用更新并重启",
            true,
            UiState::do_apply_update,
        ));

    col()
        .key("panel-settings")
        .w_full()
        .gap(12.0)
        .child(text("自动锁定超时").font(type_::BODY).color(t.text))
        .child(timeout_row)
        .child(toggles)
        .child(
            text(format!(
                "SSH Agent 管道: {}",
                s.config.effective_ssh_pipe_name()
            ))
            .font(type_::LABEL)
            .color(t.text_secondary),
        )
        .child(update_row)
}

pub fn view(s: &UiState, _: &mut Cx<UiState>) -> El {
    let t = tok::theme(true);
    let status_badge = match &s.status {
        Some(st) if st.unlocked => format!("已解锁 · {} 个密钥", st.key_count),
        Some(_) => "已锁定".to_string(),
        None => "未连接后台服务".to_string(),
    };

    let header = row()
        .w_full()
        .justify_between()
        .center_y()
        .child(text("vkey").font(type_::TITLE).color(t.text))
        .child(text(status_badge).font(type_::LABEL).color(t.text_secondary));

    let nav = row()
        .w_full()
        .gap(8.0)
        .child(nav_button("SSH 密钥", s.tab == Tab::Keys, Tab::Keys))
        .child(nav_button("登录 / 解锁", s.tab == Tab::Login, Tab::Login))
        .child(nav_button("设置", s.tab == Tab::Settings, Tab::Settings));

    let body = match s.tab {
        Tab::Keys => view_keys(s),
        Tab::Login => view_login(s),
        Tab::Settings => view_settings(s),
    };

    let mut root = col()
        .w_full()
        .h_full()
        .padding(20.0)
        .gap(14.0)
        .fill(t.bg)
        .child(header)
        .child(nav);

    if let Some(msg) = &s.banner {
        root = root.child(
            el().w_full()
                .padding(8.0)
                .radius(6.0)
                .fill(t.control_off)
                .child(text(msg.clone()).w_full().font(type_::LABEL).color(t.text)),
        );
    }

    root.child(body)
}

/// Launches the on-demand Rune GPU window; returns (and terminates `vkey-ui`) when the window closes.
pub fn run() {
    rune::run(AppSpec::<UiState>::new(
        "vkey — Bitwarden SSH Agent",
        (560.0, 560.0),
        UiState::default,
        view,
    ));
}

#[cfg(test)]
mod tests {
    use super::*;
    use rune::{Env, Runtime};

    #[test]
    fn ui_switches_tabs_headlessly() {
        let state = UiState {
            ctl_pipe: Some("/tmp/nonexistent-vkey-test.sock".into()),
            tab: Tab::Keys,
            status: None,
            keys: vec![],
            config: VkeyConfig::default(),
            server_url_input: single_line_edit(vkey_core::config::DEFAULT_SERVER_URL, false),
            email_input: single_line_edit("alice@example.com", false),
            password_input: single_line_edit("", true),
            show_password: false,
            totp_input: single_line_edit("", false),
            need_totp: false,
            banner: None,
        };
        let env = Env {
            system_dark: true,
            scale: 1.0,
        };
        let mut rt = Runtime::new(state, view, (560.0, 420.0), env);
        rt.frame(0.0);
        let (x, y) = rt.find("设置").unwrap();
        rt.pointer_down(x, y);
        rt.pointer_up(x, y);
        rt.frame(1.0 / 60.0);
        assert_eq!(rt.state.tab, Tab::Settings);
    }
}
