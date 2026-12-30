//! 1:1 Rune implementation of Stitch `screens/settings/Settings.html`.

use crate::components::{
    avatar_circle, brand_badge, card, destructive_btn, divider_h, divider_v, icon_btn,
    secondary_btn, sync_status_pill, toggle_switch,
};
use crate::icons::{self, ic};
use crate::theme::{
    BODY_SM, GUTTER_LG, GUTTER_MD, GUTTER_SM, GUTTER_XS, HEADLINE_MD, LABEL_LG, LABEL_SM, MONO_SM,
    Palette, R_DEFAULT, R_SM, TITLE_MD,
};
use crate::{Screen, UiState};
use rune::tok::motion;
use rune::{El, col, el, row, text};
use vkey_core::{LockTimeout, ThemeMode};

fn setting_row(left: El, right: El) -> El {
    row()
        .w_full()
        .px(GUTTER_MD)
        .py(12.0)
        .justify_between()
        .center_y()
        .gap(GUTTER_SM)
        .child(left)
        .child(right)
}

fn format_bytes(bytes: u64) -> String {
    if bytes >= 1024 * 1024 {
        format!("{:.1} MB", bytes as f64 / (1024.0 * 1024.0))
    } else if bytes >= 1024 {
        format!("{:.1} KB", bytes as f64 / 1024.0)
    } else {
        format!("{bytes} B")
    }
}

pub fn view_settings(s: &UiState, p: &Palette) -> El {
    // 1. Global Toolbar matching `Settings.html`
    let left_hdr = row()
        .gap(GUTTER_MD)
        .center_y()
        .child(secondary_btn(
            "btn-back-vault",
            "返回密码库",
            Some(&icons::ARROW_BACK),
            p,
            |st: &mut UiState| {
                st.screen = if st.verify_active_session() {
                    Screen::Vault
                } else {
                    Screen::Unlock
                };
            },
        ))
        .child(divider_v(p, 20.0))
        .child(
            row()
                .gap(GUTTER_SM)
                .center_y()
                .child(brand_badge(p, 32.0))
                .child(text("VKey").font(TITLE_MD).color(p.on_surface))
                .child(text("/").font(TITLE_MD).color(p.on_surface_variant))
                .child(text("设置").font(TITLE_MD).color(p.on_surface)),
        );

    let right_hdr = row()
        .gap(GUTTER_SM)
        .center_y()
        .child(sync_status_pill(p, "后台常驻中".into(), p.secondary))
        .child(icon_btn("set-sync", "立即同步", &icons::SYNC, p, UiState::do_sync))
        .child(icon_btn("set-lock", "锁定保险库", &icons::LOCK, p, UiState::do_lock));

    let toolbar = row()
        .w_full()
        .px(GUTTER_LG)
        .py(10.0)
        .justify_between()
        .center_y()
        .fill(p.surface_container_lowest)
        .child(left_hdr)
        .child(right_hdr);

    // 2. Left Column: Account & Sync + Appearance & Behavior
    let email = if s.config.email.is_empty() {
        "(未登录)".to_string()
    } else {
        s.config.email.clone()
    };
    let initials = email
        .chars()
        .next()
        .unwrap_or('V')
        .to_uppercase()
        .to_string();

    let account_card = card(p)
        .child(setting_row(
            row()
                .gap(GUTTER_SM)
                .center_y()
                .child(avatar_circle(p, initials, 36.0, true))
                .child(
                    col()
                        .gap(2.0)
                        .child(text("当前账号").font(LABEL_LG).color(p.on_surface))
                        .child(text(email).font(BODY_SM).color(p.on_surface_variant)),
                ),
            secondary_btn("set-switch-account", "切换账号", None, p, |st: &mut UiState| {
                st.do_lock();
                st.editing_account = true;
                st.screen = Screen::Unlock;
            }),
        ))
        .child(divider_h(p))
        .child(setting_row(
            text("服务器节点").font(LABEL_LG).color(p.on_surface),
            el().px(10.0)
                .py(5.0)
                .radius(R_DEFAULT)
                .fill(p.surface_container_low)
                .border(1.0, p.outline_variant)
                .child(
                    text(s.config.server_url.clone())
                        .font(MONO_SM)
                        .color(p.on_surface),
                ),
        ))
        .child(divider_h(p))
        .child(setting_row(
            text("手动同步保险库").font(LABEL_LG).color(p.on_surface),
            secondary_btn(
                "set-manual-sync",
                "立即同步",
                Some(&icons::SYNC),
                p,
                UiState::do_sync,
            ),
        ));

    // Theme Segmented Control (Light / Dark / System)
    let mut theme_group = row()
        .padding(GUTTER_XS)
        .gap(GUTTER_XS)
        .radius(R_DEFAULT)
        .fill(p.surface_container_low)
        .border(1.0, p.outline_variant);
    for mode in [ThemeMode::Light, ThemeMode::Dark, ThemeMode::System] {
        let active = s.config.theme_mode == mode;
        let mut btn = el()
            .key(format!("theme-{mode:?}"))
            .px(10.0)
            .py(4.0)
            .radius(R_SM)
            .fill(if active {
                p.surface_container_lowest
            } else {
                p.surface_container_low
            })
            .focusable(true)
            .motion(motion::SNAPPY)
            .on_press(move |st: &mut UiState| {
                st.config.theme_mode = mode;
                st.save_settings();
            })
            .child(
                text(mode.label())
                    .font(LABEL_SM)
                    .color(if active {
                        p.on_surface
                    } else {
                        p.on_surface_variant
                    }),
            );
        if active {
            btn = btn.border(1.0, p.outline_variant);
        }
        theme_group = theme_group.child(btn);
    }

    let appearance_card = card(p)
        .child(setting_row(
            text("界面主题").font(LABEL_LG).color(p.on_surface),
            theme_group,
        ))
        .child(divider_h(p))
        .child(setting_row(
            text("开机自动启动 (HKCU\\...\\Run)")
                .font(LABEL_LG)
                .color(p.on_surface),
            toggle_switch(
                "sw-startup",
                "开机自动启动",
                s.config.launch_at_login,
                p,
                |st: &mut UiState| {
                    st.config.launch_at_login = !st.config.launch_at_login;
                    st.save_settings();
                },
            ),
        ));

    let left_col = col()
        .grow(1.0)
        .gap(GUTTER_LG)
        .child(
            col()
                .w_full()
                .gap(GUTTER_SM)
                .child(text("账户与同步").font(HEADLINE_MD).color(p.on_surface))
                .child(account_card),
        )
        .child(
            col()
                .w_full()
                .gap(GUTTER_SM)
                .child(text("外观与行为").font(HEADLINE_MD).color(p.on_surface))
                .child(appearance_card),
        );

    // 3. Right Column: Security & Locking + Data & Updates
    let mut timeout_row = row().gap(GUTTER_XS);
    for &preset in LockTimeout::PRESETS {
        let active = s.config.lock_timeout == preset;
        let short_label = match preset {
            LockTimeout::Minutes(5) => "5m",
            LockTimeout::Minutes(15) => "15m",
            LockTimeout::Minutes(30) => "30m",
            LockTimeout::Minutes(60) => "1h",
            LockTimeout::Minutes(_) => "自定义",
            LockTimeout::Never => "从不",
        };
        timeout_row = timeout_row.child(
            el().key(format!("timeout-{preset:?}"))
                .px(8.0)
                .py(4.0)
                .radius(R_SM)
                .fill(if active { p.primary } else { p.surface_container_low })
                .border(1.0, if active { p.primary } else { p.outline_variant })
                .focusable(true)
                .on_press(move |st: &mut UiState| {
                    st.config.lock_timeout = preset;
                    st.save_settings();
                })
                .child(
                    text(short_label)
                        .font(LABEL_SM)
                        .color(if active { p.on_primary } else { p.on_surface }),
                ),
        );
    }

    let security_card = card(p)
        .child(setting_row(
            text("自动锁定超时").font(LABEL_LG).color(p.on_surface),
            timeout_row,
        ))
        .child(divider_h(p))
        .child(setting_row(
            text("Windows 锁屏时锁定 (Win+L)")
                .font(LABEL_LG)
                .color(p.on_surface),
            toggle_switch(
                "sw-session-lock",
                "Windows 锁屏时锁定",
                s.config.lock_on_session_lock,
                p,
                |st: &mut UiState| {
                    st.config.lock_on_session_lock = !st.config.lock_on_session_lock;
                    st.save_settings();
                },
            ),
        ))
        .child(divider_h(p))
        .child(setting_row(
            text("系统休眠时锁定").font(LABEL_LG).color(p.on_surface),
            toggle_switch(
                "sw-suspend-lock",
                "系统休眠时锁定",
                s.config.lock_on_suspend,
                p,
                |st: &mut UiState| {
                    st.config.lock_on_suspend = !st.config.lock_on_suspend;
                    st.save_settings();
                },
            ),
        ))
        .child(divider_h(p))
        .child(setting_row(
            row()
                .gap(GUTTER_SM)
                .center_y()
                .child(ic(&icons::FINGERPRINT, 18.0, p.on_surface_variant))
                .child(text("Windows Hello 快速解锁").font(LABEL_LG).color(p.on_surface)),
            toggle_switch(
                "sw-hello",
                "Windows Hello 快速解锁",
                s.config.windows_hello_enabled,
                p,
                |st: &mut UiState| {
                    st.config.windows_hello_enabled = !st.config.windows_hello_enabled;
                    st.save_settings();
                },
            ),
        ))
        .child(divider_h(p))
        .child(setting_row(
            text("重启后自动恢复解锁 (DPAPI)")
                .font(LABEL_LG)
                .color(p.on_surface),
            toggle_switch(
                "sw-dpapi",
                "重启后自动恢复解锁",
                s.config.dpapi_auto_recover,
                p,
                |st: &mut UiState| {
                    st.config.dpapi_auto_recover = !st.config.dpapi_auto_recover;
                    st.save_settings();
                },
            ),
        ));

    let cache_size = s
        .status
        .as_ref()
        .map(|st| format_bytes(st.cache_bytes))
        .unwrap_or_else(|| "0 B".into());

    let version_str = s
        .status
        .as_ref()
        .map(|st| format!("v{}", st.update.current_version))
        .unwrap_or_else(|| "v0.1.0".into());

    let danger_card = card(p)
        .child(setting_row(
            row()
                .gap(GUTTER_SM)
                .center_y()
                .child(text("本地加密缓存").font(LABEL_LG).color(p.on_surface))
                .child(text(cache_size).font(MONO_SM).color(p.on_surface_variant)),
            secondary_btn("btn-clear-cache", "清除缓存", None, p, UiState::do_clear_cache),
        ))
        .child(divider_h(p))
        .child(setting_row(
            row()
                .gap(GUTTER_SM)
                .center_y()
                .child(text("自动更新").font(LABEL_LG).color(p.on_surface))
                .child(text(version_str).font(MONO_SM).color(p.on_surface_variant)),
            row()
                .gap(GUTTER_XS)
                .child(secondary_btn(
                    "btn-check-update",
                    "检查更新",
                    None,
                    p,
                    UiState::do_check_update,
                ))
                .child(secondary_btn(
                    "btn-apply-update",
                    "应用更新",
                    None,
                    p,
                    UiState::do_apply_update,
                )),
        ))
        .child(divider_h(p))
        .child(setting_row(
            text("退出当前账号").font(LABEL_LG).color(p.error),
            destructive_btn("btn-logout", "退出登录", p, UiState::do_logout),
        ));

    let right_col = col()
        .grow(1.0)
        .gap(GUTTER_LG)
        .child(
            col()
                .w_full()
                .gap(GUTTER_SM)
                .child(text("安全与锁定").font(HEADLINE_MD).color(p.on_surface))
                .child(security_card),
        )
        .child(
            col()
                .w_full()
                .gap(GUTTER_SM)
                .child(text("数据与缓存").font(HEADLINE_MD).color(p.on_surface))
                .child(danger_card),
        );

    let mut content = col()
        .w_full()
        .grow(1.0)
        .padding(GUTTER_LG)
        .gap(GUTTER_MD)
        .fill(p.surface);

    if let Some((is_err, msg)) = &s.banner {
        let (bg, fg) = if *is_err {
            (p.error_container, p.on_error_container)
        } else {
            (p.secondary_container, p.on_secondary_container)
        };
        content = content.child(
            el().w_full()
                .px(GUTTER_MD)
                .py(GUTTER_SM)
                .radius(R_DEFAULT)
                .fill(bg)
                .child(text(msg.clone()).wrap().w_full().font(LABEL_SM).color(fg)),
        );
    }

    content = content.child(
        row()
            .w_full()
            .gap(GUTTER_LG)
            .child(left_col)
            .child(right_col),
    );

    col()
        .key("screen-settings")
        .w_full()
        .h_full()
        .fill(p.surface)
        .child(toolbar)
        .child(divider_h(p))
        .child(content)
}
