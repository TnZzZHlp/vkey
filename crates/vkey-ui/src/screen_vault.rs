//! 1:1 Rune implementation of Stitch `screens/vault-main/VaultMain.html`.
//! Supports all 5 Bitwarden cipher types (Login + live TOTP, Card, SecureNote, Identity, SSH Key),
//! Favorites, Folders, real-time search, clipboard copy with toast, and SSH Agent status.

use crate::components::{
    brand_badge, card, divider_h, divider_v, icon_btn, status_dot, sync_status_pill,
};
use crate::icons::{self, ic};
use crate::theme::{
    BODY_MD, BODY_SM, GUTTER_LG, GUTTER_MD, GUTTER_SM, GUTTER_XS, HEADLINE_LG, LABEL_LG, LABEL_SM,
    MONO_LG, MONO_MD, MONO_SM, Palette, R_DEFAULT, R_FULL, R_LG, R_MD, R_SM, TITLE_MD,
};
use crate::{Screen, UiState, VaultFilter};
use rune::tok::motion;
use rune::{El, Icon, Tx, col, el, row, text, text_input};
use vkey_core::{VaultItem, VaultItemKind, compute_totp_now};
use vkey_ipc::AgentPipeStatus;

fn truncate_chars(s: &str, max_chars: usize) -> String {
    let mut chars = s.chars();
    let head: String = chars.by_ref().take(max_chars).collect();
    if chars.next().is_some() {
        format!("{head}…")
    } else {
        head
    }
}

fn copy_button(
    key: String,
    label: &'static str,
    value: String,
    toast_label: &'static str,
    primary: bool,
    p: &Palette,
) -> El {
    let (bg, fg) = if primary {
        (p.primary, p.on_primary)
    } else {
        (p.surface_container_low, p.on_surface)
    };
    let mut r = row()
        .key(key)
        .px(10.0)
        .py(6.0)
        .gap(GUTTER_XS)
        .center_y()
        .radius(R_DEFAULT)
        .fill(bg)
        .focusable(true)
        .motion(motion::SNAPPY)
        .on_press(move |st: &mut UiState, tx: &mut Tx| {
            if !st.verify_active_session() {
                return;
            }
            tx.copy(value.clone());
            st.copy_toast = Some(format!("已复制{toast_label}到剪贴板"));
        })
        .child(ic(&icons::COPY, 15.0, fg))
        .child(text(label).font(LABEL_SM).color(fg));
    if !primary {
        r = r.border(1.0, p.outline_variant);
    }
    r
}

fn sidebar_item(
    key: String,
    icon_ref: &'static Icon,
    label: String,
    count: usize,
    active: bool,
    filter: VaultFilter,
    p: &Palette,
) -> El {
    let (bg, fg) = if active {
        (p.primary_10, p.primary)
    } else {
        (p.surface_container_low, p.on_surface_variant)
    };
    row()
        .key(key)
        .w_full()
        .px(GUTTER_SM)
        .py(7.0)
        .justify_between()
        .center_y()
        .radius(R_DEFAULT)
        .fill(bg)
        .focusable(true)
        .motion(motion::SNAPPY)
        .on_press(move |st: &mut UiState| {
            st.filter = filter.clone();
            st.ensure_valid_selection();
        })
        .child(
            row()
                .gap(GUTTER_SM)
                .center_y()
                .child(ic(icon_ref, 16.0, fg))
                .child(text(label).font(if active { LABEL_LG } else { BODY_MD }).color(fg)),
        )
        .child(text(count.to_string()).font(LABEL_SM).color(fg))
}

fn detail_row(
    label: &'static str,
    value: String,
    mono: bool,
    action: Option<El>,
    p: &Palette,
) -> El {
    let mut top = row()
        .w_full()
        .justify_between()
        .center_y()
        .gap(GUTTER_SM)
        .child(text(label).font(LABEL_SM).color(p.on_surface_variant));
    if let Some(btn) = action {
        top = top.child(btn);
    }
    col()
        .w_full()
        .padding(GUTTER_MD)
        .gap(GUTTER_XS)
        .child(top)
        .child(
            text(value)
                .wrap()
                .w_full()
                .font(if mono { MONO_MD } else { BODY_MD })
                .color(p.on_surface),
        )
}

fn view_inspector(s: &UiState, item: &VaultItem, p: &Palette) -> El {
    let folder_name = item
        .folder_id
        .as_deref()
        .and_then(|fid| s.folders.iter().find(|f| f.id == fid))
        .map(|f| f.name.clone())
        .unwrap_or_else(|| item.kind.label().to_string());

    // Inspector Header
    let avatar = el()
        .size(48.0, 48.0)
        .radius(R_LG)
        .fill(p.primary)
        .center()
        .child(text(item.avatar_initials()).font(TITLE_MD).color(p.on_primary));

    let badge = el()
        .px(GUTTER_SM)
        .py(2.0)
        .radius(R_FULL)
        .fill(p.surface_container)
        .border(1.0, p.outline_variant)
        .child(text(folder_name).font(LABEL_SM).color(p.on_surface_variant));

    let header = row()
        .w_full()
        .justify_between()
        .center_y()
        .gap(GUTTER_MD)
        .child(
            row()
                .gap(GUTTER_MD)
                .center_y()
                .child(avatar)
                .child(
                    col()
                        .gap(GUTTER_XS)
                        .child(
                            row()
                                .gap(GUTTER_SM)
                                .center_y()
                                .child(text(item.name.clone()).font(HEADLINE_LG).color(p.on_surface))
                                .child(badge),
                        ),
                ),
        );

    let mut body = col()
        .key(format!("inspector-{}", item.id))
        .grow(1.0)
        .h_full()
        .padding(GUTTER_LG)
        .gap(GUTTER_LG)
        .fill(p.surface)
        .child(header);

    // Copy Toast Banner
    if let Some(toast) = &s.copy_toast {
        body = body.child(
            row()
                .key("copy-toast")
                .w_full()
                .px(GUTTER_MD)
                .py(GUTTER_SM)
                .justify_between()
                .center_y()
                .radius(R_MD)
                .fill(p.secondary_container)
                .child(
                    row()
                        .gap(GUTTER_SM)
                        .center_y()
                        .child(ic(&icons::CHECK_CIRCLE, 16.0, p.on_secondary_container))
                        .child(
                            text(toast.clone())
                                .font(LABEL_SM)
                                .color(p.on_secondary_container),
                        ),
                ),
        );
    }

    match item.kind {
        VaultItemKind::Login => {
            let mut cred_card = card(p);
            let mut has_row = false;
            if let Some(u) = &item.username {
                cred_card = cred_card.child(detail_row(
                    "用户名 / 邮箱",
                    u.clone(),
                    true,
                    Some(copy_button(
                        format!("copy-user-{}", item.id),
                        "复制",
                        u.clone(),
                        "用户名",
                        false,
                        p,
                    )),
                    p,
                ));
                has_row = true;
            }
            if let Some(pw) = &item.password {
                if has_row {
                    cred_card = cred_card.child(divider_h(p));
                }
                let shown = s.detail_password_revealed;
                let pw_display = if shown {
                    pw.clone()
                } else {
                    "•".repeat(pw.chars().count().clamp(8, 24))
                };
                let pw_actions = row()
                    .gap(GUTTER_XS)
                    .center_y()
                    .child(
                        el().key("toggle-detail-pw")
                            .size(32.0, 32.0)
                            .radius(R_DEFAULT)
                            .center()
                            .focusable(true)
                            .on_press(|st: &mut UiState| {
                                if !st.verify_active_session() {
                                    return;
                                }
                                st.detail_password_revealed = !st.detail_password_revealed;
                            })
                            .child(ic(
                                if shown { &icons::EYE_OFF } else { &icons::EYE },
                                18.0,
                                p.on_surface_variant,
                            )),
                    )
                    .child(copy_button(
                        format!("copy-pw-{}", item.id),
                        "复制密码",
                        pw.clone(),
                        "密码",
                        true,
                        p,
                    ));
                cred_card = cred_card.child(detail_row("密码", pw_display, true, Some(pw_actions), p));
                has_row = true;
            }
            if has_row {
                body = body.child(cred_card);
            }

            // Live TOTP Card (recomputes code fresh on click so copied code is never stale)
            if let Some(secret) = &item.totp_secret {
                if let Some((code, rem)) = compute_totp_now(secret) {
                    let secret_for_copy = secret.clone();
                    let copy_totp_btn = row()
                        .key(format!("copy-totp-{}", item.id))
                        .px(10.0)
                        .py(6.0)
                        .gap(GUTTER_XS)
                        .center_y()
                        .radius(R_DEFAULT)
                        .fill(p.surface_container_low)
                        .border(1.0, p.outline_variant)
                        .focusable(true)
                        .motion(motion::SNAPPY)
                        .on_press(move |st: &mut UiState, tx: &mut Tx| {
                            if !st.verify_active_session() {
                                return;
                            }
                            if let Some((fresh, _)) = compute_totp_now(&secret_for_copy) {
                                tx.copy(fresh.replace(' ', ""));
                                st.copy_toast = Some("已复制验证码到剪贴板".into());
                            }
                        })
                        .child(ic(&icons::COPY, 15.0, p.on_surface))
                        .child(text("复制验证码").font(LABEL_SM).color(p.on_surface));
                    let totp_card = row()
                        .w_full()
                        .padding(GUTTER_MD)
                        .justify_between()
                        .center_y()
                        .radius(R_LG)
                        .fill(p.surface_container_lowest)
                        .border(1.0, p.outline_variant)
                        .child(
                            col()
                                .gap(GUTTER_XS)
                                .child(
                                    row()
                                        .gap(GUTTER_SM)
                                        .center_y()
                                        .child(
                                            text("动态口令 (TOTP)")
                                                .font(LABEL_SM)
                                                .color(p.on_surface_variant),
                                        )
                                        .child(status_dot(p.secondary))
                                        .child(
                                            text(format!("{rem}s 后刷新"))
                                                .font(MONO_SM)
                                                .color(p.secondary),
                                        ),
                                )
                                .child(text(code).font(MONO_LG).color(p.primary)),
                        )
                        .child(copy_totp_btn);
                    body = body.child(totp_card);
                }
            }

            if !item.uris.is_empty() || item.notes.is_some() {
                let mut extra = card(p);
                let mut first = true;
                for (idx, uri) in item.uris.iter().enumerate() {
                    if !first {
                        extra = extra.child(divider_h(p));
                    }
                    first = false;
                    extra = extra.child(detail_row(
                        "关联网址 (URI)",
                        uri.clone(),
                        true,
                        Some(copy_button(
                            format!("copy-uri-{}-{idx}", item.id),
                            "复制",
                            uri.clone(),
                            "网址",
                            false,
                            p,
                        )),
                        p,
                    ));
                }
                if let Some(notes) = &item.notes {
                    if !first {
                        extra = extra.child(divider_h(p));
                    }
                    extra = extra.child(detail_row("安全备注", notes.clone(), false, None, p));
                }
                body = body.child(extra);
            }
        }
        VaultItemKind::SshKey => {
            let mut ssh_card = card(p);
            if let Some(alg) = &item.ssh_algorithm {
                ssh_card = ssh_card.child(detail_row("密钥算法", alg.clone(), true, None, p));
            }
            if let Some(fp) = &item.ssh_fingerprint {
                ssh_card = ssh_card.child(divider_h(p)).child(detail_row(
                    "SHA-256 指纹",
                    truncate_chars(fp, 44),
                    true,
                    Some(copy_button(
                        format!("copy-fp-{}", item.id),
                        "复制指纹",
                        fp.clone(),
                        "指纹",
                        false,
                        p,
                    )),
                    p,
                ));
            }
            if let Some(pubk) = &item.ssh_public_key {
                ssh_card = ssh_card.child(divider_h(p)).child(detail_row(
                    "OpenSSH 公钥",
                    truncate_chars(pubk, 44),
                    true,
                    Some(copy_button(
                        format!("copy-pub-{}", item.id),
                        "复制公钥",
                        pubk.clone(),
                        "公钥",
                        true,
                        p,
                    )),
                    p,
                ));
            }
            body = body.child(ssh_card);

            // SSH Agent Pipe Status Card
            if let Some(st) = &s.status {
                let (pipe_text, pipe_ok) = match &st.agent_pipe {
                    AgentPipeStatus::Listening { pipe_name } => {
                        (format!("已就绪 · {pipe_name}"), true)
                    }
                    AgentPipeStatus::Conflict { message, .. } => (message.clone(), false),
                    AgentPipeStatus::Error { message } => (message.clone(), false),
                };
                let agent_card = row()
                    .w_full()
                    .padding(GUTTER_MD)
                    .gap(GUTTER_SM)
                    .center_y()
                    .radius(R_LG)
                    .fill(if pipe_ok {
                        p.surface_container_lowest
                    } else {
                        p.error_container
                    })
                    .border(1.0, p.outline_variant)
                    .child(status_dot(if pipe_ok { p.secondary } else { p.error }))
                    .child(
                        text(format!("SSH Agent 管道：{pipe_text}"))
                            .wrap()
                            .grow(1.0)
                            .font(MONO_SM)
                            .color(if pipe_ok {
                                p.on_surface
                            } else {
                                p.on_error_container
                            }),
                    );
                body = body.child(agent_card);
            }
        }
        VaultItemKind::Card => {
            let mut c = card(p);
            let mut first = true;
            if let Some(holder) = &item.cardholder_name {
                c = c.child(detail_row("持卡人", holder.clone(), false, None, p));
                first = false;
            }
            if let Some(num) = &item.card_number {
                if !first {
                    c = c.child(divider_h(p));
                }
                first = false;
                c = c.child(detail_row(
                    "卡号",
                    num.clone(),
                    true,
                    Some(copy_button(
                        format!("copy-card-{}", item.id),
                        "复制卡号",
                        num.clone(),
                        "卡号",
                        true,
                        p,
                    )),
                    p,
                ));
            }
            if item.card_exp_month.is_some() || item.card_exp_year.is_some() {
                if !first {
                    c = c.child(divider_h(p));
                }
                let exp = format!(
                    "{}/{}",
                    item.card_exp_month.as_deref().unwrap_or("--"),
                    item.card_exp_year.as_deref().unwrap_or("----")
                );
                c = c.child(detail_row("有效期", exp, true, None, p));
            }
            if let Some(code) = &item.card_code {
                c = c.child(divider_h(p)).child(detail_row(
                    "安全码 (CVV)",
                    if s.detail_password_revealed {
                        code.clone()
                    } else {
                        "•••".into()
                    },
                    true,
                    Some(copy_button(
                        format!("copy-cvv-{}", item.id),
                        "复制",
                        code.clone(),
                        "安全码",
                        false,
                        p,
                    )),
                    p,
                ));
            }
            body = body.child(c);
        }
        VaultItemKind::Identity => {
            let mut c = card(p);
            let mut first = true;
            for (lbl, val) in [
                ("姓名", item.identity_full_name.as_deref()),
                ("邮箱", item.identity_email.as_deref()),
                ("电话", item.identity_phone.as_deref()),
                ("公司", item.identity_company.as_deref()),
            ] {
                if let Some(v) = val {
                    if !first {
                        c = c.child(divider_h(p));
                    }
                    first = false;
                    c = c.child(detail_row(
                        lbl,
                        v.to_string(),
                        false,
                        Some(copy_button(
                            format!("copy-id-{}-{lbl}", item.id),
                            "复制",
                            v.to_string(),
                            lbl,
                            false,
                            p,
                        )),
                        p,
                    ));
                }
            }
            body = body.child(c);
        }
        VaultItemKind::SecureNote => {
            let note_text = item
                .notes
                .clone()
                .unwrap_or_else(|| "(无内容)".to_string());
            let c = card(p).child(detail_row(
                "安全笔记内容",
                note_text.clone(),
                false,
                Some(copy_button(
                    format!("copy-note-{}", item.id),
                    "复制内容",
                    note_text,
                    "笔记内容",
                    false,
                    p,
                )),
                p,
            ));
            body = body.child(c);
        }
    }

    if let Some(rev) = &item.revision_date {
        body = body.child(
            text(format!("上次修改：{rev}"))
                .font(BODY_SM)
                .color(p.on_surface_variant),
        );
    }

    body
}

pub fn view_vault(s: &UiState, p: &Palette) -> El {
    // 1. Global Desktop Toolbar
    let brand = row()
        .gap(GUTTER_SM)
        .center_y()
        .child(brand_badge(p, 32.0))
        .child(text("VKey").font(TITLE_MD).color(p.on_surface));

    let searchbar = row()
        .grow(1.0)
        .px(12.0)
        .py(6.0)
        .gap(GUTTER_SM)
        .center_y()
        .radius(R_DEFAULT)
        .fill(p.surface_container_low)
        .border(1.0, p.outline_variant)
        .child(ic(&icons::SEARCH, 16.0, p.on_surface_variant))
        .child(
            text_input(&s.search_input, BODY_MD)
                .key("vault-search-input")
                .label("搜索密码库凭据")
                .grow(1.0)
                .color(p.on_surface)
                .on_edit(|st: &mut UiState| &mut st.search_input),
        )
        .child(
            el().px(6.0)
                .py(2.0)
                .radius(R_SM)
                .fill(p.surface_container_lowest)
                .border(1.0, p.outline_variant)
                .child(text("Ctrl K").font(MONO_SM).color(p.on_surface_variant)),
        );

    let ssh_count = s
        .items
        .iter()
        .filter(|i| i.kind == VaultItemKind::SshKey)
        .count();
    let actions = row()
        .gap(GUTTER_SM)
        .center_y()
        .child(sync_status_pill(
            p,
            format!("已同步 · {ssh_count} SSH"),
            p.secondary,
        ))
        .child(icon_btn("hdr-sync", "立即同步", &icons::SYNC, p, UiState::do_sync))
        .child(icon_btn("hdr-lock", "锁定保险库", &icons::LOCK, p, UiState::do_lock))
        .child(icon_btn(
            "hdr-settings",
            "设置",
            &icons::SETTINGS,
            p,
            |st: &mut UiState| st.screen = Screen::Settings,
        ));

    let toolbar = row()
        .w_full()
        .px(GUTTER_LG)
        .py(10.0)
        .justify_between()
        .center_y()
        .gap(GUTTER_LG)
        .fill(p.surface_container_lowest)
        .child(brand)
        .child(searchbar)
        .child(actions);

    // 2. Left Sidebar
    let total = s.items.len();
    let fav_count = s.items.iter().filter(|i| i.favorite).count();
    let cnt = |k: VaultItemKind| s.items.iter().filter(|i| i.kind == k).count();

    let mut sidebar = col()
        .w(210.0)
        .h_full()
        .padding(GUTTER_MD)
        .gap(GUTTER_LG)
        .fill(p.surface_container_low)
        .child(
            col()
                .w_full()
                .gap(GUTTER_XS)
                .child(text("视图").font(LABEL_SM).color(p.on_surface_variant))
                .child(sidebar_item(
                    "nav-all".into(),
                    &icons::INVENTORY,
                    "全部项目".into(),
                    total,
                    s.filter == VaultFilter::All,
                    VaultFilter::All,
                    p,
                ))
                .child(sidebar_item(
                    "nav-fav".into(),
                    &icons::STAR,
                    "收藏夹".into(),
                    fav_count,
                    s.filter == VaultFilter::Favorites,
                    VaultFilter::Favorites,
                    p,
                )),
        )
        .child(
            col()
                .w_full()
                .gap(GUTTER_XS)
                .child(text("凭据类型").font(LABEL_SM).color(p.on_surface_variant))
                .child(sidebar_item(
                    "nav-ssh".into(),
                    &icons::TERMINAL,
                    "SSH 密钥".into(),
                    cnt(VaultItemKind::SshKey),
                    s.filter == VaultFilter::Kind(VaultItemKind::SshKey),
                    VaultFilter::Kind(VaultItemKind::SshKey),
                    p,
                ))
                .child(sidebar_item(
                    "nav-login".into(),
                    &icons::KEY,
                    "登录凭据".into(),
                    cnt(VaultItemKind::Login),
                    s.filter == VaultFilter::Kind(VaultItemKind::Login),
                    VaultFilter::Kind(VaultItemKind::Login),
                    p,
                ))
                .child(sidebar_item(
                    "nav-card".into(),
                    &icons::CARD,
                    "银行卡".into(),
                    cnt(VaultItemKind::Card),
                    s.filter == VaultFilter::Kind(VaultItemKind::Card),
                    VaultFilter::Kind(VaultItemKind::Card),
                    p,
                ))
                .child(sidebar_item(
                    "nav-note".into(),
                    &icons::NOTE,
                    "安全笔记".into(),
                    cnt(VaultItemKind::SecureNote),
                    s.filter == VaultFilter::Kind(VaultItemKind::SecureNote),
                    VaultFilter::Kind(VaultItemKind::SecureNote),
                    p,
                ))
                .child(sidebar_item(
                    "nav-identity".into(),
                    &icons::BADGE,
                    "身份信息".into(),
                    cnt(VaultItemKind::Identity),
                    s.filter == VaultFilter::Kind(VaultItemKind::Identity),
                    VaultFilter::Kind(VaultItemKind::Identity),
                    p,
                )),
        );

    if !s.folders.is_empty() {
        let mut fcol = col()
            .w_full()
            .gap(GUTTER_XS)
            .child(text("文件夹").font(LABEL_SM).color(p.on_surface_variant));
        for folder in &s.folders {
            let fcount = s
                .items
                .iter()
                .filter(|i| i.folder_id.as_deref() == Some(folder.id.as_str()))
                .count();
            let active = matches!(&s.filter, VaultFilter::Folder(id) if id == &folder.id);
            fcol = fcol.child(sidebar_item(
                format!("nav-folder-{}", folder.id),
                &icons::FOLDER,
                folder.name.clone(),
                fcount,
                active,
                VaultFilter::Folder(folder.id.clone()),
                p,
            ));
        }
        sidebar = sidebar.child(fcol);
    }

    // 3. Middle Column: Filtered Credential List
    let filtered = s.filtered_items();
    let list_header = row()
        .w_full()
        .px(GUTTER_MD)
        .py(10.0)
        .justify_between()
        .center_y()
        .child(
            row()
                .gap(GUTTER_SM)
                .center_y()
                .child(text(s.filter_title()).font(TITLE_MD).color(p.on_surface))
                .child(
                    text(format!("{} 条", filtered.len()))
                        .font(LABEL_SM)
                        .color(p.on_surface_variant),
                ),
        );

    let mut list_items = col().w_full().grow(1.0);
    if filtered.is_empty() {
        list_items = list_items.child(
            el().w_full()
                .padding(GUTTER_LG)
                .child(
                    text("暂无匹配的凭据条目")
                        .font(BODY_MD)
                        .color(p.on_surface_variant),
                ),
        );
    } else {
        for (idx, item) in filtered.iter().enumerate() {
            if idx > 0 {
                list_items = list_items.child(divider_h(p));
            }
            let selected = s.selected_item_id.as_deref() == Some(item.id.as_str());
            let item_id = item.id.clone();

            let av = el()
                .size(36.0, 36.0)
                .radius(R_MD)
                .fill(if selected {
                    p.primary
                } else {
                    p.surface_container
                })
                .border(1.0, if selected { p.primary } else { p.outline_variant })
                .center()
                .child(
                    text(item.avatar_initials.clone())
                        .font(TITLE_MD)
                        .color(if selected { p.on_primary } else { p.on_surface }),
                );

            let mut row_el = row()
                .key(format!("item-{}", item.id))
                .w_full()
                .px(GUTTER_MD)
                .py(12.0)
                .justify_between()
                .center_y()
                .gap(GUTTER_SM)
                .fill(if selected {
                    p.primary_5
                } else {
                    p.surface_container_lowest
                })
                .focusable(true)
                .on_press(move |st: &mut UiState| {
                    st.select_item(item_id.clone());
                })
                .child(
                    row()
                        .gap(12.0)
                        .center_y()
                        .grow(1.0)
                        .child(av)
                        .child(
                            col()
                                .gap(2.0)
                                .grow(1.0)
                                .child(
                                    text(truncate_chars(&item.name, 22))
                                        .font(LABEL_LG)
                                        .color(p.on_surface),
                                )
                                .child(
                                    text(truncate_chars(&item.subtitle, 24))
                                        .font(BODY_SM)
                                        .color(p.on_surface_variant),
                                ),
                        ),
                );

            let badge_txt = if item.kind == VaultItemKind::SshKey {
                Some("SSH")
            } else if item.has_totp {
                Some("TOTP")
            } else {
                None
            };
            if let Some(bt) = badge_txt {
                row_el = row_el.child(
                    el().px(GUTTER_SM)
                        .py(2.0)
                        .radius(R_FULL)
                        .fill(p.secondary_container)
                        .child(text(bt).font(MONO_SM).color(p.on_secondary_container)),
                );
            }
            list_items = list_items.child(row_el);
        }
    }

    let mid_col = col()
        .w(300.0)
        .h_full()
        .fill(p.surface_container_lowest)
        .child(list_header)
        .child(divider_h(p))
        .child(list_items);

    // 4. Right Column: Instant Inspector
    let right_col = match s.selected_item() {
        Some(item) => view_inspector(s, item, p),
        None => col()
            .grow(1.0)
            .h_full()
            .center()
            .fill(p.surface)
            .child(
                text("从左侧列表选择一条凭据以查看详情")
                    .font(BODY_MD)
                    .color(p.on_surface_variant),
            ),
    };

    let workbench = row()
        .w_full()
        .grow(1.0)
        .child(sidebar)
        .child(divider_v(p, 600.0))
        .child(mid_col)
        .child(divider_v(p, 600.0))
        .child(right_col);

    col()
        .key("screen-vault")
        .w_full()
        .h_full()
        .fill(p.surface)
        .child(toolbar)
        .child(divider_h(p))
        .child(workbench)
}
