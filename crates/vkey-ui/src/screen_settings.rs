//! 1:1 Rune implementation of Stitch `screens/settings/Settings.html`.

use crate::components::{
    avatar_circle, brand_badge, card, destructive_btn_opt, divider_h, divider_v, feedback_banner,
    icon_btn_opt, secondary_btn, secondary_btn_opt, status_dot, sync_status_pill, toggle_switch,
};
use crate::icons::{self, ic};
use crate::theme::{
    BODY_SM, GUTTER_LG, GUTTER_MD, GUTTER_SM, GUTTER_XS, HEADLINE_MD, LABEL_LG, LABEL_SM, MONO_SM,
    Palette, R_DEFAULT, R_FULL, R_SM, TITLE_MD,
};
use crate::{AsyncRpcKind, UiState};
use rune::tok::motion;
use rune::{El, ScrollSpec, col, el, row, text};
use vkey_core::{LockTimeout, SyncInterval, ThemeMode, UpdateChannel, format_display_version};
use vkey_ipc::AgentPipeStatus;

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
    let update_handoff = s.is_update_handoff_active();
    let any_busy = s.busy_label.is_some() || update_handoff;
    let daemon_disconnected = s.status.is_none();
    let rpc_disabled = any_busy || daemon_disconnected;
    let sync_busy = s.is_busy_with(AsyncRpcKind::Sync);

    // 1. Global Toolbar matching `Settings.html`
    let left_hdr = row()
        .gap(GUTTER_MD)
        .center_y()
        .child(secondary_btn_opt(
            "btn-back-vault",
            "返回密码库",
            Some(&icons::ARROW_BACK),
            update_handoff,
            p,
            UiState::return_from_settings,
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

    let (pill_label, pill_dot) = s.sync_pill_content(p);

    let right_hdr = row()
        .gap(GUTTER_SM)
        .center_y()
        .child(sync_status_pill(p, pill_label, pill_dot))
        .child(s.toolbar_update_button("set-update", p))
        .child(icon_btn_opt(
            "set-sync",
            "立即同步",
            &icons::SYNC,
            rpc_disabled,
            p,
            UiState::do_sync,
        ))
        .child(icon_btn_opt(
            "set-lock",
            "锁定保险库",
            &icons::LOCK,
            update_handoff,
            p,
            UiState::do_lock,
        ));

    let toolbar = row()
        .key("settings-toolbar")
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

    let mut sync_interval_row = row().gap(GUTTER_XS);
    for &preset in SyncInterval::PRESETS {
        let active = s.config.sync_interval == preset;
        let short_label = match preset {
            SyncInterval::Minutes(5) => "5m",
            SyncInterval::Minutes(15) => "15m",
            SyncInterval::Minutes(30) => "30m",
            SyncInterval::Minutes(60) => "1h",
            SyncInterval::Minutes(_) => "自定义",
            SyncInterval::Disabled => "关闭",
        };
        sync_interval_row = sync_interval_row.child(
            el().key(format!("sync-interval-{preset:?}"))
                .px(8.0)
                .py(4.0)
                .radius(R_SM)
                .fill(if active {
                    p.primary
                } else {
                    p.surface_container_low
                })
                .border(1.0, if active { p.primary } else { p.outline_variant })
                .hover_fill(if active {
                    p.primary_hover
                } else {
                    p.hover_surface
                })
                .press_scale(0.96)
                .focusable(true)
                .motion(motion::SNAPPY)
                .on_press(move |st: &mut UiState| {
                    st.update_config(|cfg| cfg.sync_interval = preset);
                })
                .child(
                    text(short_label)
                        .font(LABEL_SM)
                        .color(if active { p.on_primary } else { p.on_surface }),
                ),
        );
    }

    let account_card = card(p)
        .key("settings-account-card")
        .child(setting_row(
            row()
                .min_w(0.0)
                .grow(1.0)
                .gap(GUTTER_SM)
                .center_y()
                .child(avatar_circle(p, initials, 36.0, true))
                .child(
                    col()
                        .min_w(0.0)
                        .grow(1.0)
                        .gap(2.0)
                        .child(text("当前账号").font(LABEL_LG).color(p.on_surface))
                        .child(
                            text(email)
                                .min_w(0.0)
                                .truncate()
                                .font(BODY_SM)
                                .color(p.on_surface_variant),
                        ),
                ),
            secondary_btn_opt(
                "set-switch-account",
                "切换账号",
                None,
                any_busy,
                p,
                |st: &mut UiState| {
                    st.do_lock();
                    st.editing_account = true;
                },
            ),
        ))
        .child(divider_h(p))
        .child(setting_row(
            text("服务器节点").font(LABEL_LG).color(p.on_surface),
            el().max_w(220.0)
                .px(10.0)
                .py(5.0)
                .radius(R_DEFAULT)
                .fill(p.surface_container_low)
                .border(1.0, p.outline_variant)
                .child(
                    text(s.config.server_url.clone())
                        .min_w(0.0)
                        .truncate()
                        .font(MONO_SM)
                        .color(p.on_surface),
                ),
        ))
        .child(divider_h(p))
        .child(setting_row(
            text("自动同步间隔").font(LABEL_LG).color(p.on_surface),
            sync_interval_row,
        ))
        .child(divider_h(p))
        .child(setting_row(
            text("手动同步保险库").font(LABEL_LG).color(p.on_surface),
            secondary_btn_opt(
                "set-manual-sync",
                if sync_busy { "同步中…" } else { "立即同步" },
                Some(&icons::SYNC),
                rpc_disabled,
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
            .hover_fill(if active {
                p.surface_container_lowest
            } else {
                p.hover_surface
            })
            .press_scale(0.97)
            .focusable(true)
            .motion(motion::SNAPPY)
            .on_press(move |st: &mut UiState| {
                st.update_config(|cfg| cfg.theme_mode = mode);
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
        .key("settings-appearance-card")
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
                    st.update_config(|cfg| cfg.launch_at_login = !cfg.launch_at_login);
                },
            ),
        ));

    // SSH Agent Pipe Status Card
    let (pipe_summary, pipe_ok) = match &s.status {
        None => ("后台服务未连接".to_string(), false),
        Some(st) => match &st.agent_pipe {
            AgentPipeStatus::Listening { pipe_name } => (format!("已就绪 · {pipe_name}"), true),
            AgentPipeStatus::Conflict { message, .. } => (message.clone(), false),
            AgentPipeStatus::Error { message } => (message.clone(), false),
        },
    };
    let pipe_card = card(p)
        .key("settings-pipe-card")
        .child(
            row()
                .w_full()
                .px(GUTTER_MD)
                .py(12.0)
                .gap(GUTTER_SM)
                .center_y()
                .fill(if pipe_ok {
                    p.surface_container_lowest
                } else {
                    p.error_container
                })
                .radius(R_DEFAULT)
                .child(status_dot(if pipe_ok { p.secondary } else { p.error }))
                .child(
                    text(pipe_summary)
                        .wrap_anywhere()
                        .min_w(0.0)
                        .grow(1.0)
                        .font(MONO_SM)
                        .color(if pipe_ok {
                            p.on_surface
                        } else {
                            p.on_error_container
                        }),
                ),
        );

    let left_col = col()
        .key("settings-left-col")
        .min_w(0.0)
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
        )
        .child(
            col()
                .w_full()
                .gap(GUTTER_SM)
                .child(text("SSH Agent 管道").font(HEADLINE_MD).color(p.on_surface))
                .child(pipe_card),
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
                .fill(if active {
                    p.primary
                } else {
                    p.surface_container_low
                })
                .border(1.0, if active { p.primary } else { p.outline_variant })
                .hover_fill(if active {
                    p.primary_hover
                } else {
                    p.hover_surface
                })
                .press_scale(0.96)
                .focusable(true)
                .motion(motion::SNAPPY)
                .on_press(move |st: &mut UiState| {
                    st.update_config(|cfg| cfg.lock_timeout = preset);
                })
                .child(
                    text(short_label)
                        .font(LABEL_SM)
                        .color(if active { p.on_primary } else { p.on_surface }),
                ),
        );
    }

    let security_card = card(p)
        .key("settings-security-card")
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
                    st.update_config(|cfg| cfg.lock_on_session_lock = !cfg.lock_on_session_lock);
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
                    st.update_config(|cfg| cfg.lock_on_suspend = !cfg.lock_on_suspend);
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
                    st.update_config(|cfg| cfg.windows_hello_enabled = !cfg.windows_hello_enabled);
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
                    st.update_config(|cfg| cfg.dpapi_auto_recover = !cfg.dpapi_auto_recover);
                },
            ),
        ));

    let cache_size = s
        .status
        .as_ref()
        .map(|st| format_bytes(st.cache_bytes))
        .unwrap_or_else(|| "0 B".into());

    let version_str = format_settings_version(
        s.status
            .as_ref()
            .map(|st| st.update.current_version.as_str()),
        s.status.as_ref().map(|st| st.update.current_channel),
    );
    let available_ver = s
        .status
        .as_ref()
        .and_then(|st| st.update.available_version.clone());
    let release_notes = s
        .status
        .as_ref()
        .and_then(|st| st.update.release_notes.clone())
        .filter(|n| !n.trim().is_empty());

    let cache_action = if s.confirm_clear_cache {
        row()
            .key("cache-confirm-group")
            .gap(GUTTER_XS)
            .center_y()
            .child(secondary_btn(
                "btn-cancel-clear-cache",
                "取消",
                None,
                p,
                |st: &mut UiState| st.confirm_clear_cache = false,
            ))
            .child(destructive_btn_opt(
                "btn-confirm-clear-cache",
                "确认清除",
                rpc_disabled,
                p,
                UiState::do_clear_cache,
            ))
    } else {
        row().key("cache-action-group").child(secondary_btn_opt(
            "btn-clear-cache",
            "清除缓存",
            None,
            rpc_disabled,
            p,
            |st: &mut UiState| {
                st.confirm_clear_cache = true;
                st.confirm_logout = false;
            },
        ))
    };

    let logout_action = if s.confirm_logout {
        row()
            .key("logout-confirm-group")
            .gap(GUTTER_XS)
            .center_y()
            .child(secondary_btn(
                "btn-cancel-logout",
                "取消",
                None,
                p,
                |st: &mut UiState| st.confirm_logout = false,
            ))
            .child(destructive_btn_opt(
                "btn-confirm-logout",
                "确认退出",
                rpc_disabled,
                p,
                UiState::do_logout,
            ))
    } else {
        row().key("logout-action-group").child(destructive_btn_opt(
            "btn-logout",
            "退出登录",
            rpc_disabled,
            p,
            |st: &mut UiState| {
                st.confirm_logout = true;
                st.confirm_clear_cache = false;
            },
        ))
    };

    let mut version_col = col()
        .key("settings-version-row")
        .w_full()
        .px(GUTTER_MD)
        .py(12.0)
        .gap(GUTTER_XS)
        .child(
            row()
                .w_full()
                .min_w(0.0)
                .justify_between()
                .center_y()
                .gap(GUTTER_SM)
                .child(text("应用版本").font(LABEL_LG).color(p.on_surface))
                .child(
                    text(version_str)
                        .min_w(0.0)
                        .truncate()
                        .font(MONO_SM)
                        .color(p.on_surface_variant),
                ),
        );
    if let Some(ver) = available_ver
        .as_deref()
        .map(format_display_version)
        .filter(|v| !v.is_empty())
    {
        version_col = version_col.child(
            el().key("update-available-badge")
                .label(format!("发现新版本 {ver}"))
                .max_w(280.0)
                .px(GUTTER_SM)
                .py(2.0)
                .radius(R_FULL)
                .fill(p.secondary_container)
                .child(
                    text(format!("新版本 {ver}"))
                        .min_w(0.0)
                        .truncate()
                        .font(MONO_SM)
                        .color(p.on_secondary_container),
                ),
        );
    }

    let mut channel_group = row()
        .padding(GUTTER_XS)
        .gap(GUTTER_XS)
        .radius(R_DEFAULT)
        .fill(p.surface_container_low)
        .border(1.0, p.outline_variant);
    for &channel in UpdateChannel::ALL {
        let active = s.config.update_channel == channel;
        let mut btn = el()
            .key(format!("update-channel-{}", channel.as_str()))
            .px(10.0)
            .py(4.0)
            .radius(R_SM)
            .fill(if active {
                p.surface_container_lowest
            } else {
                p.surface_container_low
            })
            .hover_fill(if active || any_busy {
                if active {
                    p.surface_container_lowest
                } else {
                    p.surface_container_low
                }
            } else {
                p.hover_surface
            })
            .focusable(!any_busy)
            .motion(motion::SNAPPY)
            .child(
                text(channel.label())
                    .font(LABEL_SM)
                    .color(if active {
                        p.on_surface
                    } else {
                        p.on_surface_variant
                    }),
            );
        if !any_busy {
            btn = btn.press_scale(0.97).on_press(move |st: &mut UiState| {
                if st.config.update_channel != channel {
                    st.update_config(|cfg| cfg.update_channel = channel);
                }
            });
        }
        if active {
            btn = btn.border(1.0, p.outline_variant);
        }
        channel_group = channel_group.child(btn);
    }

    let mut danger_card = card(p)
        .key("settings-danger-card")
        .child(setting_row(
            row()
                .gap(GUTTER_SM)
                .center_y()
                .child(text("本地加密缓存").font(LABEL_LG).color(p.on_surface))
                .child(text(cache_size).font(MONO_SM).color(p.on_surface_variant)),
            cache_action,
        ))
        .child(divider_h(p))
        .child(setting_row(
            text("启动时自动检查更新").font(LABEL_LG).color(p.on_surface),
            toggle_switch(
                "sw-auto-update",
                "启动时自动检查更新",
                s.config.auto_check_updates,
                p,
                |st: &mut UiState| {
                    st.update_config(|cfg| cfg.auto_check_updates = !cfg.auto_check_updates);
                },
            ),
        ))
        .child(divider_h(p))
        .child(setting_row(
            text("更新通道").font(LABEL_LG).color(p.on_surface),
            channel_group,
        ))
        .child(divider_h(p))
        .child(version_col);

    if let Some(notes) = release_notes {
        danger_card = danger_card.child(
            el().key("update-release-notes")
                .w_full()
                .px(GUTTER_MD)
                .py(GUTTER_SM)
                .child(
                    text(notes)
                        .wrap()
                        .w_full()
                        .font(BODY_SM)
                        .color(p.on_surface_variant),
                ),
        );
    }

    danger_card = danger_card
        .child(divider_h(p).key("logout-div"))
        .child(
            setting_row(
                text("退出当前账号").font(LABEL_LG).color(p.error),
                logout_action,
            )
            .key("logout-row"),
        );

    let right_col = col()
        .key("settings-right-col")
        .min_w(0.0)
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
                .child(text("数据与更新").font(HEADLINE_MD).color(p.on_surface))
                .child(danger_card),
        );

    let mut content = col()
        .key("settings-scroll-body")
        .w_full()
        .min_h(0.0)
        .grow(1.0)
        .scroll(ScrollSpec::default())
        .padding(GUTTER_LG)
        .gap(GUTTER_MD)
        .fill(p.surface);

    if let Some(daemon_ver) = &s.daemon_version_mismatch {
        content = content.child(feedback_banner(
            "settings-version-mismatch",
            true,
            crate::format_version_mismatch_banner(daemon_ver),
            p,
            |st: &mut UiState| st.dismiss_version_mismatch(),
        ));
    }

    if let Some((is_err, msg)) = &s.banner {
        content = content.child(feedback_banner(
            "settings-banner",
            *is_err,
            msg.clone(),
            p,
            |st: &mut UiState| st.banner = None,
        ));
    }

    content = content.child(
        row()
            .key("settings-grid")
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
        .child(divider_h(p).key("settings-toolbar-div"))
        .child(content)
}

pub(crate) fn format_settings_version(
    daemon_version: Option<&str>,
    daemon_channel: Option<UpdateChannel>,
) -> String {
    let ui_disp = format_display_version(crate::UI_VERSION);
    let channel_suffix = match daemon_channel.unwrap_or_else(vkey_core::current_build_channel) {
        UpdateChannel::Stable => "",
        UpdateChannel::Snapshot => "（快照版）",
    };
    match daemon_version
        .map(vkey_core::normalize_version_str)
        .filter(|v| !v.is_empty())
    {
        Some(v) if v != vkey_core::normalize_version_str(crate::UI_VERSION) => {
            format!("{ui_disp}（后台 {}）", format_display_version(v))
        }
        _ => format!("{ui_disp}{channel_suffix}"),
    }
}
