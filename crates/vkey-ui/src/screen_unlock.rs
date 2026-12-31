//! 1:1 Rune implementation of Stitch `screens/unlock-login/UnlockLogin.html`.

use crate::components::{
    avatar_circle, brand_badge, divider_h, feedback_banner, primary_btn_opt, secondary_btn_opt,
    status_dot,
};
use crate::icons::{self, ic};
use crate::theme::{
    BODY_SM, GUTTER_LG, GUTTER_MD, GUTTER_SM, GUTTER_XL, GUTTER_XS, HEADLINE_LG, LABEL_LG,
    LABEL_SM, MONO_MD, MONO_SM, Palette, R_DEFAULT, R_FULL, R_LG, R_MD,
};
use crate::{AsyncRpcKind, UiState};
use rune::tok::motion;
use rune::{El, ScrollSpec, Tx, col, el, row, text, text_input};

fn server_host_display(url: &str) -> String {
    url.trim()
        .trim_start_matches("https://")
        .trim_start_matches("http://")
        .trim_start_matches("HTTPS://")
        .trim_start_matches("HTTP://")
        .trim_end_matches('/')
        .to_string()
}

fn account_initials(email: &str) -> String {
    let local = email.split('@').next().unwrap_or("").trim();
    let mut chars = local.chars().filter(|c| c.is_alphanumeric());
    let first = chars.next().unwrap_or('V');
    let second = chars.next();
    match second {
        Some(s) if first.is_ascii() && s.is_ascii() => {
            format!("{}{}", first.to_ascii_uppercase(), s.to_ascii_uppercase())
        }
        _ => first.to_uppercase().to_string(),
    }
}

pub fn view_unlock(s: &UiState, p: &Palette) -> El {
    let any_busy = s.busy_label.is_some();
    let login_busy = s.is_busy_with(AsyncRpcKind::Login);
    let hello_busy = s.is_busy_with(AsyncRpcKind::HelloUnlock);

    let server_label = server_host_display(&s.server_url);
    let server_display = if server_label.is_empty() {
        "vault.bitwarden.com".to_string()
    } else {
        server_label
    };
    let daemon_connected = s.status.is_some();

    // Card Header: Brand + Server Pill
    let brand = row()
        .gap(GUTTER_SM)
        .center_y()
        .child(brand_badge(p, 36.0))
        .child(text("VKey").font(HEADLINE_LG).color(p.on_surface));

    let mut server_btn = row()
        .key("server-toggle-btn")
        .max_w(230.0)
        .px(GUTTER_SM)
        .py(GUTTER_XS)
        .gap(GUTTER_XS)
        .center_y()
        .radius(R_FULL)
        .fill(p.surface_container_low)
        .border(1.0, p.outline_variant)
        .motion(motion::SNAPPY)
        .child(status_dot(if daemon_connected {
            p.secondary
        } else {
            p.warning
        }))
        .child(
            text(server_display)
                .min_w(0.0)
                .truncate()
                .font(MONO_SM)
                .color(p.on_surface_variant),
        )
        .child(ic(&icons::CHEVRON_DOWN, 14.0, p.on_surface_variant));
    if any_busy {
        server_btn = server_btn.opacity(0.6);
    } else {
        server_btn = server_btn
            .hover_fill(p.hover_surface)
            .press_scale(0.98)
            .focusable(true)
            .on_press(|st: &mut UiState| st.server_dropdown_open = !st.server_dropdown_open);
    }

    let header = row()
        .key("unlock-header")
        .w_full()
        .justify_between()
        .center_y()
        .gap(GUTTER_MD)
        .child(brand)
        .child(server_btn);

    let mut card_col = col()
        .key("unlock-card")
        .w(448.0)
        .padding(GUTTER_XL)
        .gap(GUTTER_LG)
        .radius(R_LG)
        .fill(p.surface_container_lowest)
        .border(1.0, p.outline_variant)
        .child(header);

    // Server Dropdown (inline panel right below header)
    if s.server_dropdown_open && !any_busy {
        let cur = s.server_url.trim().trim_end_matches('/');
        let opt = |key: &'static str, label: &'static str, url: &'static str, is_custom: bool| {
            let selected = if is_custom {
                s.custom_server_open
                    || (!cur.eq_ignore_ascii_case("https://vault.bitwarden.com")
                        && !cur.eq_ignore_ascii_case("https://vault.bitwarden.eu"))
            } else {
                cur.eq_ignore_ascii_case(url)
            };
            let mut r = row()
                .key(key)
                .w_full()
                .px(GUTTER_SM)
                .py(6.0)
                .justify_between()
                .center_y()
                .radius(R_DEFAULT)
                .fill(if selected {
                    p.primary_10
                } else {
                    p.surface_container_lowest
                })
                .hover_fill(if selected {
                    p.primary_10
                } else {
                    p.hover_surface
                })
                .focusable(true)
                .on_press(move |st: &mut UiState, tx: &mut Tx| {
                    if is_custom {
                        st.open_custom_server_editor();
                        tx.focus_when_shown("custom-server-input", true);
                    } else {
                        st.server_dropdown_open = false;
                        st.cancel_custom_server_editor();
                        st.set_server_url(url);
                    }
                })
                .child(
                    text(label)
                        .font(if is_custom { LABEL_SM } else { MONO_SM })
                        .color(if selected { p.primary } else { p.on_surface }),
                );
            if selected {
                r = r.child(ic(&icons::CHECK, 14.0, p.primary).key(format!("{key}-check")));
            }
            r
        };

        let dropdown = col()
            .key("server-dropdown")
            .w_full()
            .padding(GUTTER_XS)
            .gap(GUTTER_XS)
            .radius(R_MD)
            .fill(p.surface_container_lowest)
            .border(1.0, p.outline_variant)
            .child(opt(
                "srv-us",
                "vault.bitwarden.com",
                "https://vault.bitwarden.com",
                false,
            ))
            .child(opt(
                "srv-eu",
                "vault.bitwarden.eu",
                "https://vault.bitwarden.eu",
                false,
            ))
            .child(divider_h(p).key("srv-div"))
            .child(opt("srv-custom", "自托管服务器...", "", true));
        card_col = card_col.child(dropdown);
    }

    // Custom Self-Hosted Server Row (isolated draft; cancel leaves confirmed `server_url` intact)
    if s.custom_server_open && !any_busy {
        let custom_row = row()
            .key("custom-server-row")
            .w_full()
            .gap(GUTTER_XS)
            .center_y()
            .child(
                el().min_w(0.0)
                    .grow(1.0)
                    .px(12.0)
                    .py(8.0)
                    .radius(R_DEFAULT)
                    .fill(p.surface_container_lowest)
                    .border(1.0, p.outline_variant)
                    .child(
                        text_input(&s.custom_server_draft, MONO_SM)
                            .key("custom-server-input")
                            .label("自托管服务器地址")
                            .placeholder("https://vault.example.com", p.on_surface_variant)
                            .single_line()
                            .w_full()
                            .color(p.on_surface)
                            .on_edit(|st: &mut UiState| &mut st.custom_server_draft)
                            .on_submit(|st: &mut UiState, _tx| st.apply_custom_server_draft()),
                    ),
            )
            .child(secondary_btn_opt(
                "cancel-custom-server-btn",
                "取消",
                None,
                any_busy,
                p,
                UiState::cancel_custom_server_editor,
            ))
            .child(primary_btn_opt(
                "apply-custom-server-btn",
                "应用",
                None,
                false,
                any_busy,
                p,
                UiState::apply_custom_server_draft,
            ));
        card_col = card_col.child(custom_row);
    }

    // Active Account Pill (or Email Input when switching / onboarding)
    let email_text = s.email_input.text.trim();
    if !email_text.is_empty() && !s.editing_account {
        let display_name = email_text.split('@').next().unwrap_or(email_text).to_string();
        let account_pill = row()
            .key("active-account-pill")
            .w_full()
            .padding(GUTTER_MD)
            .justify_between()
            .center_y()
            .gap(GUTTER_SM)
            .radius(R_MD)
            .fill(p.surface_container_low)
            .border(1.0, p.outline_variant)
            .child(
                row()
                    .min_w(0.0)
                    .gap(12.0)
                    .center_y()
                    .grow(1.0)
                    .child(avatar_circle(p, account_initials(email_text), 36.0, false))
                    .child(
                        col()
                            .min_w(0.0)
                            .grow(1.0)
                            .gap(2.0)
                            .child(
                                text(display_name)
                                    .truncate()
                                    .font(LABEL_LG)
                                    .color(p.on_surface),
                            )
                            .child(
                                text(email_text.to_string())
                                    .truncate()
                                    .font(MONO_SM)
                                    .color(p.on_surface_variant),
                            ),
                    ),
            )
            .child(secondary_btn_opt(
                "switch-account-btn",
                "切换账号",
                None,
                any_busy,
                p,
                |st: &mut UiState| {
                    st.clear_sensitive_inputs();
                    st.editing_account = true;
                },
            ));
        card_col = card_col.child(account_pill);
    } else {
        let has_saved_email = !s.config.email.trim().is_empty();
        let mut email_header = row()
            .w_full()
            .justify_between()
            .center_y()
            .child(text("邮箱账号").font(LABEL_SM).color(p.on_surface));
        if has_saved_email && !any_busy {
            email_header = email_header.child(
                el().key("cancel-switch-account-btn")
                    .px(6.0)
                    .py(2.0)
                    .radius(R_DEFAULT)
                    .hover_fill(p.hover_surface)
                    .focusable(true)
                    .on_press(|st: &mut UiState| {
                        let saved = st.config.email.clone();
                        st.email_input = crate::single_line_edit(&saved, false);
                        st.editing_account = false;
                        st.clear_sensitive_inputs();
                    })
                    .child(text("取消切换").font(LABEL_SM).color(p.primary)),
            );
        }

        let mut email_box = el()
            .w_full()
            .px(12.0)
            .py(8.0)
            .radius(R_DEFAULT)
            .fill(p.surface_container_lowest)
            .border(1.0, p.outline_variant)
            .child(
                text_input(&s.email_input, MONO_MD)
                    .key("input-email")
                    .label("邮箱账号")
                    .placeholder("name@example.com", p.on_surface_variant)
                    .single_line()
                    .w_full()
                    .color(p.on_surface)
                    .on_edit(|st: &mut UiState| &mut st.email_input)
                    .on_submit(|_st: &mut UiState, tx| {
                        tx.focus("input-password", true);
                    }),
            );
        if any_busy {
            email_box = email_box.inert().opacity(0.65);
        }

        let email_field = col()
            .key("email-field-box")
            .w_full()
            .gap(GUTTER_XS)
            .child(email_header)
            .child(email_box);
        card_col = card_col.child(email_field);
    }

    // Master Password Field with trailing eye toggle
    let eye_icon = if s.show_password {
        &icons::EYE_OFF
    } else {
        &icons::EYE
    };
    let mut password_box = row()
        .w_full()
        .px(12.0)
        .py(6.0)
        .gap(GUTTER_XS)
        .center_y()
        .radius(R_DEFAULT)
        .fill(p.surface_container_lowest)
        .border(1.0, p.outline_variant)
        .child(
            text_input(&s.password_input, MONO_MD)
                .key("input-password")
                .label("主密码")
                .placeholder("输入主密码", p.on_surface_variant)
                .single_line()
                .secure()
                .revealed(s.show_password)
                .min_w(0.0)
                .grow(1.0)
                .color(p.on_surface)
                .on_edit(|st: &mut UiState| &mut st.password_input)
                .on_submit(|st: &mut UiState, _tx| st.do_login()),
        )
        .child(
            el().key("toggle-password-btn")
                .label(if s.show_password { "隐藏主密码" } else { "显示主密码" })
                .size(30.0, 30.0)
                .radius(R_DEFAULT)
                .center()
                .hover_fill(p.hover_surface)
                .focusable(true)
                .on_press(|st: &mut UiState| {
                    st.show_password = !st.show_password;
                    st.password_input.set_revealed(st.show_password);
                })
                .child(ic(eye_icon, 18.0, p.on_surface_variant)),
        );
    if any_busy {
        password_box = password_box.inert().opacity(0.65);
    }

    let mut form = col()
        .key("unlock-form")
        .w_full()
        .gap(GUTTER_MD)
        .child(
            col()
                .key("password-field-box")
                .w_full()
                .gap(GUTTER_XS)
                .child(text("主密码").font(LABEL_SM).color(p.on_surface))
                .child(password_box),
        );

    if s.need_totp {
        let mut totp_box = el()
            .w_full()
            .px(12.0)
            .py(8.0)
            .radius(R_DEFAULT)
            .fill(p.surface_container_lowest)
            .border(1.0, p.outline_variant)
            .child(
                text_input(&s.totp_input, MONO_MD)
                    .key("input-totp")
                    .label("两步验证 TOTP")
                    .placeholder("输入 6 位验证码", p.on_surface_variant)
                    .single_line()
                    .w_full()
                    .color(p.on_surface)
                    .on_edit(|st: &mut UiState| &mut st.totp_input)
                    .on_submit(|st: &mut UiState, _tx| st.do_login()),
            );
        if any_busy {
            totp_box = totp_box.inert().opacity(0.65);
        }
        form = form.child(
            col()
                .key("totp-field-box")
                .w_full()
                .gap(GUTTER_XS)
                .child(text("两步验证 (TOTP 6 位)").font(LABEL_SM).color(p.on_surface))
                .child(totp_box),
        );
    }

    let submit_label = if login_busy {
        s.busy_label.unwrap_or("正在登录…")
    } else {
        "解锁保险库"
    };
    form = form.child(primary_btn_opt(
        "unlock-submit-btn",
        submit_label,
        Some(&icons::LOCK_OPEN),
        true,
        any_busy,
        p,
        UiState::do_login,
    ));

    if let Some(daemon_ver) = &s.daemon_version_mismatch {
        form = form.child(feedback_banner(
            "unlock-version-mismatch",
            true,
            crate::format_version_mismatch_banner(daemon_ver),
            p,
            |st: &mut UiState| st.dismiss_version_mismatch(),
        ));
    }

    if let Some((is_err, msg)) = &s.banner {
        form = form.child(feedback_banner(
            "unlock-feedback",
            *is_err,
            msg.clone(),
            p,
            |st: &mut UiState| st.banner = None,
        ));
    }

    card_col = card_col.child(form);

    // Quick Biometric Unlock Row
    let hello_ready = s.status.as_ref().is_some_and(|st| {
        st.windows_hello_available && st.windows_hello_enabled && st.has_dpapi_wrapped_key
    });
    let hello_label = if hello_busy {
        "等待验证…"
    } else if s.status.is_some() && !hello_ready {
        "Windows Hello (未启用)"
    } else {
        "使用 Windows Hello 解锁"
    };
    let hello_disabled = any_busy || (s.status.is_some() && !hello_ready);
    let mut hello_btn = row()
        .key("btn-hello")
        .w_full()
        .px(GUTTER_MD)
        .py(10.0)
        .gap(GUTTER_SM)
        .center()
        .radius(R_DEFAULT)
        .fill(p.surface_container_low)
        .border(1.0, p.outline_variant)
        .motion(motion::SNAPPY)
        .child(ic(&icons::FINGERPRINT, 18.0, p.primary))
        .child(text(hello_label).truncate().font(LABEL_SM).color(p.on_surface));
    if hello_disabled {
        hello_btn = hello_btn.opacity(0.5);
    } else {
        hello_btn = hello_btn
            .hover_fill(p.hover_surface)
            .press_scale(0.98)
            .focusable(true)
            .on_press(UiState::do_hello_unlock);
    }

    let quick_row = col()
        .key("unlock-quick-row")
        .w_full()
        .gap(GUTTER_MD)
        .child(divider_h(p))
        .child(hello_btn)
        .child(
            text("安全提示：DPAPI 仅对同机同账户可解，管理员强制重置账户密码可能导致密文不可恢复，请妥善保管主密码。")
                .wrap()
                .w_full()
                .font(BODY_SM)
                .color(p.on_surface_variant),
        );

    card_col = card_col.child(quick_row);

    col()
        .key("screen-unlock")
        .w_full()
        .h_full()
        .min_h(0.0)
        .scroll(ScrollSpec::default())
        .fill(p.surface)
        .child(
            col()
                .key("unlock-scroll-body")
                .w_full()
                .min_h_frac(1.0)
                .center()
                .padding(GUTTER_LG)
                .child(card_col),
        )
}
