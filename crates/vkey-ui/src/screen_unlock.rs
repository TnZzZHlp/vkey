//! 1:1 Rune implementation of Stitch `screens/unlock-login/UnlockLogin.html`.

use crate::UiState;
use crate::components::{avatar_circle, brand_badge, divider_h, primary_btn, secondary_btn, status_dot};
use crate::icons::{self, ic};
use crate::theme::{
    BODY_SM, GUTTER_LG, GUTTER_MD, GUTTER_SM, GUTTER_XL, GUTTER_XS, HEADLINE_LG, LABEL_LG,
    LABEL_SM, MONO_MD, MONO_SM, Palette, R_DEFAULT, R_FULL, R_LG, R_MD,
};
use rune::tok::motion;
use rune::{El, col, el, row, text, text_input};

fn server_host_display(url: &str) -> String {
    url.trim()
        .trim_start_matches("https://")
        .trim_start_matches("http://")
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
    let server_label = server_host_display(&s.server_url_input.text);
    let server_display = if server_label.is_empty() {
        "vault.bitwarden.com".to_string()
    } else {
        server_label
    };

    // Card Header: Brand + Server Pill
    let brand = row()
        .gap(GUTTER_SM)
        .center_y()
        .child(brand_badge(p, 36.0))
        .child(text("VKey").font(HEADLINE_LG).color(p.on_surface));

    let server_btn = row()
        .key("server-toggle-btn")
        .px(GUTTER_SM)
        .py(GUTTER_XS)
        .gap(GUTTER_XS)
        .center_y()
        .radius(R_FULL)
        .fill(p.surface_container_low)
        .border(1.0, p.outline_variant)
        .focusable(true)
        .motion(motion::SNAPPY)
        .on_press(|st: &mut UiState| st.server_dropdown_open = !st.server_dropdown_open)
        .child(status_dot(p.secondary))
        .child(text(server_display).font(MONO_SM).color(p.on_surface_variant))
        .child(ic(&icons::CHEVRON_DOWN, 14.0, p.on_surface_variant));

    let header = row()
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
    if s.server_dropdown_open {
        let cur = s.server_url_input.text.trim();
        let opt = |key: &'static str, label: &'static str, url: &'static str, is_custom: bool| {
            let selected = if is_custom {
                s.custom_server_open
                    || (cur != "https://vault.bitwarden.com" && cur != "https://vault.bitwarden.eu")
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
                .focusable(true)
                .on_press(move |st: &mut UiState| {
                    st.server_dropdown_open = false;
                    if is_custom {
                        st.custom_server_open = true;
                    } else {
                        st.custom_server_open = false;
                        st.set_server_url(url);
                    }
                })
                .child(
                    text(label)
                        .font(if is_custom { LABEL_SM } else { MONO_SM })
                        .color(if selected { p.primary } else { p.on_surface }),
                );
            if selected {
                r = r.child(ic(&icons::CHECK, 14.0, p.primary));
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
            .child(divider_h(p))
            .child(opt("srv-custom", "自托管服务器...", "", true));
        card_col = card_col.child(dropdown);
    }

    // Custom Self-Hosted Server Row
    if s.custom_server_open {
        let custom_row = row()
            .key("custom-server-row")
            .w_full()
            .gap(GUTTER_XS)
            .center_y()
            .child(
                el().grow(1.0)
                    .px(12.0)
                    .py(8.0)
                    .radius(R_DEFAULT)
                    .fill(p.surface_container_lowest)
                    .border(1.0, p.outline_variant)
                    .child(
                        text_input(&s.server_url_input, MONO_SM)
                            .key("custom-server-input")
                            .label("自托管服务器地址")
                            .w_full()
                            .color(p.on_surface)
                            .on_edit(|st: &mut UiState| &mut st.server_url_input),
                    ),
            )
            .child(primary_btn(
                "apply-custom-server-btn",
                "应用",
                None,
                false,
                p,
                |st: &mut UiState| st.custom_server_open = false,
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
                    .gap(12.0)
                    .center_y()
                    .grow(1.0)
                    .child(avatar_circle(p, account_initials(email_text), 36.0, false))
                    .child(
                        col()
                            .gap(2.0)
                            .child(text(display_name).font(LABEL_LG).color(p.on_surface))
                            .child(
                                text(email_text.to_string())
                                    .font(MONO_SM)
                                    .color(p.on_surface_variant),
                            ),
                    ),
            )
            .child(secondary_btn(
                "switch-account-btn",
                "切换账号",
                None,
                p,
                |st: &mut UiState| st.editing_account = true,
            ));
        card_col = card_col.child(account_pill);
    } else {
        let email_field = col()
            .key("email-field-box")
            .w_full()
            .gap(GUTTER_XS)
            .child(text("邮箱账号").font(LABEL_SM).color(p.on_surface))
            .child(
                el().w_full()
                    .px(12.0)
                    .py(8.0)
                    .radius(R_DEFAULT)
                    .fill(p.surface_container_lowest)
                    .border(1.0, p.outline_variant)
                    .child(
                        text_input(&s.email_input, MONO_MD)
                            .key("input-email")
                            .label("邮箱账号")
                            .w_full()
                            .color(p.on_surface)
                            .on_edit(|st: &mut UiState| &mut st.email_input),
                    ),
            );
        card_col = card_col.child(email_field);
    }

    // Master Password Field with trailing eye toggle
    let eye_icon = if s.show_password {
        &icons::EYE_OFF
    } else {
        &icons::EYE
    };
    let password_box = row()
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
                .secure()
                .revealed(s.show_password)
                .grow(1.0)
                .color(p.on_surface)
                .on_edit(|st: &mut UiState| &mut st.password_input),
        )
        .child(
            el().key("toggle-password-btn")
                .label(if s.show_password { "隐藏主密码" } else { "显示主密码" })
                .size(30.0, 30.0)
                .radius(R_DEFAULT)
                .center()
                .focusable(true)
                .on_press(|st: &mut UiState| {
                    st.show_password = !st.show_password;
                    st.password_input.set_revealed(st.show_password);
                })
                .child(ic(eye_icon, 18.0, p.on_surface_variant)),
        );

    let mut form = col()
        .w_full()
        .gap(GUTTER_MD)
        .child(
            col()
                .w_full()
                .gap(GUTTER_XS)
                .child(text("主密码").font(LABEL_SM).color(p.on_surface))
                .child(password_box),
        );

    if s.need_totp {
        form = form.child(
            col()
                .key("totp-field-box")
                .w_full()
                .gap(GUTTER_XS)
                .child(text("两步验证 (TOTP 6 位)").font(LABEL_SM).color(p.on_surface))
                .child(
                    el().w_full()
                        .px(12.0)
                        .py(8.0)
                        .radius(R_DEFAULT)
                        .fill(p.surface_container_lowest)
                        .border(1.0, p.outline_variant)
                        .child(
                            text_input(&s.totp_input, MONO_MD)
                                .key("input-totp")
                                .label("两步验证 TOTP")
                                .w_full()
                                .color(p.on_surface)
                                .on_edit(|st: &mut UiState| &mut st.totp_input),
                        ),
                ),
        );
    }

    let submit_label = s.busy_label.unwrap_or("解锁保险库");
    form = form.child(primary_btn(
        "unlock-submit-btn",
        submit_label,
        Some(&icons::LOCK_OPEN),
        true,
        p,
        UiState::do_login,
    ));

    if let Some((is_err, msg)) = &s.banner {
        let (bg, fg) = if *is_err {
            (p.error_container, p.on_error_container)
        } else {
            (p.secondary_container, p.on_secondary_container)
        };
        form = form.child(
            row()
                .key("unlock-feedback")
                .w_full()
                .padding(GUTTER_SM)
                .gap(GUTTER_SM)
                .center_y()
                .radius(R_DEFAULT)
                .fill(bg)
                .child(ic(&icons::CHECK_CIRCLE, 16.0, fg))
                .child(text(msg.clone()).wrap().grow(1.0).font(LABEL_SM).color(fg)),
        );
    }

    card_col = card_col.child(form);

    // Quick Biometric / Hardware Key Unlock Row (2 equal columns)
    let hello_btn = row()
        .key("btn-hello")
        .grow(1.0)
        .px(GUTTER_MD)
        .py(10.0)
        .gap(GUTTER_SM)
        .center()
        .radius(R_DEFAULT)
        .fill(p.surface_container_low)
        .border(1.0, p.outline_variant)
        .focusable(true)
        .motion(motion::SNAPPY)
        .on_press(UiState::do_hello_unlock)
        .child(ic(&icons::FINGERPRINT, 18.0, p.primary))
        .child(text("Windows Hello").font(LABEL_SM).color(p.on_surface));

    let hw_btn = row()
        .key("btn-hw-key")
        .grow(1.0)
        .px(GUTTER_MD)
        .py(10.0)
        .gap(GUTTER_SM)
        .center()
        .radius(R_DEFAULT)
        .fill(p.surface_container_low)
        .border(1.0, p.outline_variant)
        .focusable(true)
        .on_press(|st: &mut UiState| {
            st.banner = Some((false, "硬件密钥 (FIDO2 / YubiKey) 将在后续版本支持".into()));
        })
        .child(ic(&icons::USB, 18.0, p.secondary))
        .child(text("硬件密钥").font(LABEL_SM).color(p.on_surface));

    let quick_row = col()
        .w_full()
        .gap(GUTTER_MD)
        .child(divider_h(p))
        .child(row().w_full().gap(GUTTER_SM).child(hello_btn).child(hw_btn))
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
        .center()
        .padding(GUTTER_LG)
        .fill(p.surface)
        .child(card_col)
}
