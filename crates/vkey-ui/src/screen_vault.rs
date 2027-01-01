//! 1:1 Rune implementation of Stitch `screens/vault-main/VaultMain.html` and
//! `screens/vault-main-editing/VaultMainEditing.html`.
//! Supports all 5 Bitwarden cipher types (Login + live TOTP, Card, SecureNote, Identity, SSH Key),
//! Favorites, Folders, real-time search, sorting, clipboard copy with 30s countdown toast,
//! in-place editing with strong password generator, soft delete, password history, and SSH Agent status.

use crate::components::{
    brand_badge, card, destructive_btn_opt, divider_h, divider_v_full, feedback_banner,
    icon_btn_opt, status_dot, sync_status_pill,
};
use crate::icons::{self, ic};
use crate::theme::{
    BODY_MD, BODY_SM, GUTTER_LG, GUTTER_MD, GUTTER_SM, GUTTER_XS, HEADLINE_LG, HEADLINE_MD,
    LABEL_LG, LABEL_SM, MONO_LG, MONO_MD, MONO_SM, Palette, R_DEFAULT, R_FULL, R_LG, R_MD, R_SM,
    TITLE_MD,
};
use crate::{
    Screen, UiState, VAULT_DIVIDER_WIDTH, VAULT_SPLITTER_HIT_WIDTH, VaultEditDraft, VaultFilter,
    VaultSort, VaultSplitter,
};
use rune::tok::motion;
use rune::{Color, Cursor, Drag, El, Icon, ScrollSpec, Tx, col, el, row, text, text_input};
use vkey_core::{
    PasswordStrength, VaultItem, VaultItemKind, compute_totp_now, evaluate_password_strength,
    format_revision_date,
};
use vkey_ipc::AgentPipeStatus;
use zeroize::Zeroizing;

#[derive(Clone, Copy)]
enum CopyField {
    Username,
    Password,
    Totp,
    Uri(usize),
    PasswordHistory(usize),
    SshFingerprint,
    SshPublicKey,
    CardNumber,
    CardCode,
    IdentityName,
    IdentityEmail,
    IdentityPhone,
    IdentityCompany,
    Notes,
}

fn read_copy_field(item: &VaultItem, field: CopyField) -> Option<Zeroizing<String>> {
    match field {
        CopyField::Username => item.username.clone().map(Zeroizing::new),
        CopyField::Password => item.password.clone().map(Zeroizing::new),
        CopyField::Totp => item
            .totp_secret
            .as_deref()
            .and_then(compute_totp_now)
            .map(|(code, _)| {
                let code = Zeroizing::new(code);
                Zeroizing::new(code.replace(' ', ""))
            }),
        CopyField::Uri(idx) => item.uris.get(idx).cloned().map(Zeroizing::new),
        CopyField::PasswordHistory(idx) => item
            .password_history
            .get(idx)
            .map(|h| Zeroizing::new(h.password.clone())),
        CopyField::SshFingerprint => item.ssh_fingerprint.clone().map(Zeroizing::new),
        CopyField::SshPublicKey => item.ssh_public_key.clone().map(Zeroizing::new),
        CopyField::CardNumber => item.card_number.clone().map(Zeroizing::new),
        CopyField::CardCode => item.card_code.clone().map(Zeroizing::new),
        CopyField::IdentityName => item.identity_full_name.clone().map(Zeroizing::new),
        CopyField::IdentityEmail => item.identity_email.clone().map(Zeroizing::new),
        CopyField::IdentityPhone => item.identity_phone.clone().map(Zeroizing::new),
        CopyField::IdentityCompany => item.identity_company.clone().map(Zeroizing::new),
        CopyField::Notes => item.notes.clone().map(Zeroizing::new),
    }
}

#[derive(Clone, Copy)]
enum CopyBtnStyle {
    Primary,
    Secondary,
    SecondaryGreenIcon,
    Ghost,
}

/// Copy button that reads the target value on demand from `UiState::selected_detail`
/// instead of capturing plaintext secret clones inside UI closures.
fn copy_button(
    key: String,
    label: &'static str,
    field: CopyField,
    toast_label: &'static str,
    style: CopyBtnStyle,
    p: &Palette,
) -> El {
    let (bg, hover_bg, fg, icon_fg, bordered) = match style {
        CopyBtnStyle::Primary => (p.primary, p.primary_hover, p.on_primary, p.on_primary, false),
        CopyBtnStyle::Secondary => (
            p.surface_container_low,
            p.hover_surface,
            p.on_surface,
            p.on_surface_variant,
            true,
        ),
        CopyBtnStyle::SecondaryGreenIcon => (
            p.surface_container_low,
            p.hover_surface,
            p.on_surface,
            p.secondary,
            true,
        ),
        CopyBtnStyle::Ghost => (
            Color::TRANSPARENT,
            p.surface_container,
            p.on_surface_variant,
            p.on_surface_variant,
            false,
        ),
    };
    let mut r = row()
        .key(key)
        .px(10.0)
        .py(6.0)
        .gap(GUTTER_XS)
        .center_y()
        .radius(R_DEFAULT)
        .fill(bg)
        .hover_fill(hover_bg)
        .press_scale(0.97)
        .focusable(true)
        .motion(motion::SNAPPY)
        .on_press(move |st: &mut UiState, tx: &mut Tx| {
            let Some((expected_id, expected_rev)) = st
                .selected_detail
                .as_ref()
                .map(|d| (d.id.clone(), d.revision_date.clone()))
            else {
                return;
            };
            if !st.verify_active_session_for_item(&expected_id, expected_rev.as_deref()) {
                return;
            }
            if let Some(val) = st
                .selected_detail
                .as_ref()
                .filter(|item| item.id == expected_id)
                .and_then(|item| read_copy_field(item, field))
            {
                tx.copy((*val).clone());
                st.set_copy_toast(format!("已复制{toast_label}到剪贴板"));
            }
        })
        .child(ic(&icons::COPY, 15.0, icon_fg))
        .child(text(label).font(LABEL_SM).color(fg));
    if bordered {
        r = r.border(1.0, p.outline_variant);
    }
    r
}

fn copy_icon_button(
    key: String,
    a11y_label: &'static str,
    field: CopyField,
    toast_label: &'static str,
    p: &Palette,
) -> El {
    el().key(key)
        .label(a11y_label)
        .size(32.0, 32.0)
        .radius(R_DEFAULT)
        .center()
        .hover_fill(p.surface_container)
        .press_scale(0.95)
        .focusable(true)
        .motion(motion::SNAPPY)
        .on_press(move |st: &mut UiState, tx: &mut Tx| {
            let Some((expected_id, expected_rev)) = st
                .selected_detail
                .as_ref()
                .map(|d| (d.id.clone(), d.revision_date.clone()))
            else {
                return;
            };
            if !st.verify_active_session_for_item(&expected_id, expected_rev.as_deref()) {
                return;
            }
            if let Some(val) = st
                .selected_detail
                .as_ref()
                .filter(|item| item.id == expected_id)
                .and_then(|item| read_copy_field(item, field))
            {
                tx.copy((*val).clone());
                st.set_copy_toast(format!("已复制{toast_label}到剪贴板"));
            }
        })
        .child(ic(&icons::COPY, 16.0, p.on_surface_variant))
}

fn open_uri_icon_button(key: String, uri: String, p: &Palette) -> El {
    el().key(key)
        .label("打开网址")
        .size(32.0, 32.0)
        .radius(R_DEFAULT)
        .center()
        .hover_fill(p.surface_container)
        .press_scale(0.95)
        .focusable(true)
        .motion(motion::SNAPPY)
        .on_press(move |st: &mut UiState| {
            st.open_external_uri(&uri);
        })
        .child(ic(&icons::OPEN_IN_NEW, 16.0, p.on_surface_variant))
}

fn password_strength_badge(pw: &str, p: &Palette) -> El {
    let strength = evaluate_password_strength(pw);
    let len = pw.chars().count();
    let (bg, fg) = match strength {
        PasswordStrength::VeryStrong | PasswordStrength::Strong => {
            (p.secondary_container, p.on_secondary_container)
        }
        PasswordStrength::Fair => (p.warning.alpha(0.16), p.warning),
        PasswordStrength::Weak => (p.error_container, p.on_error_container),
    };
    el().px(GUTTER_SM)
        .py(2.0)
        .radius(R_FULL)
        .fill(bg)
        .child(text(strength.badge_text(len)).font(LABEL_SM).color(fg))
}

#[allow(clippy::too_many_arguments)]
fn sidebar_item(
    key: String,
    icon_ref: &'static Icon,
    label: String,
    count: usize,
    active: bool,
    py_val: f32,
    filter: VaultFilter,
    p: &Palette,
) -> El {
    let (bg, hover_bg, fg) = if active {
        (p.primary_10, p.primary_10, p.primary)
    } else {
        (
            p.surface_container_low,
            p.hover_surface,
            p.on_surface_variant,
        )
    };
    row()
        .key(key)
        .w_full()
        .px(GUTTER_SM)
        .py(py_val)
        .justify_between()
        .center_y()
        .gap(GUTTER_SM)
        .radius(R_DEFAULT)
        .fill(bg)
        .hover_fill(hover_bg)
        .focusable(true)
        .motion(motion::SNAPPY)
        .on_press(move |st: &mut UiState| {
            st.filter = filter.clone();
            st.ensure_valid_selection();
        })
        .child(
            row()
                .min_w(0.0)
                .grow(1.0)
                .gap(GUTTER_SM)
                .center_y()
                .child(ic(icon_ref, 16.0, fg))
                .child(
                    text(label)
                        .min_w(0.0)
                        .truncate()
                        .font(if active { LABEL_LG } else { BODY_MD })
                        .color(fg),
                ),
        )
        .child(text(count.to_string()).font(LABEL_SM).color(fg))
}

/// Stitch-aligned horizontal credential row: left column has label (+ optional badge) & value,
/// right side has vertically centered action control(s).
fn detail_row_custom(
    label_el: El,
    value_el: El,
    action: Option<El>,
    p: &Palette,
) -> El {
    let _ = p;
    let left = col()
        .min_w(0.0)
        .grow(1.0)
        .gap(GUTTER_XS)
        .child(label_el)
        .child(value_el);
    let mut r = row()
        .w_full()
        .padding(GUTTER_MD)
        .justify_between()
        .center_y()
        .gap(GUTTER_MD)
        .child(left);
    if let Some(btn) = action {
        r = r.child(btn);
    }
    r
}

fn detail_row(
    label: &'static str,
    value: String,
    mono: bool,
    action: Option<El>,
    p: &Palette,
) -> El {
    detail_row_custom(
        text(label).font(LABEL_SM).color(p.on_surface_variant),
        text(value)
            .wrap_anywhere()
            .w_full()
            .font(if mono { MONO_MD } else { BODY_MD })
            .color(p.on_surface),
        action,
        p,
    )
}

fn edit_field_box(input_el: El, p: &Palette) -> El {
    el().w_full()
        .px(12.0)
        .py(6.0)
        .radius(R_MD)
        .fill(p.surface)
        .border(1.0, p.outline_variant)
        .child(input_el)
}

fn reveal_secret_btn(key: &'static str, shown: bool, p: &Palette) -> El {
    el().key(key)
        .label(if shown { "隐藏密文" } else { "显示密文" })
        .size(32.0, 32.0)
        .radius(R_DEFAULT)
        .center()
        .hover_fill(p.surface_container)
        .press_scale(0.95)
        .focusable(true)
        .on_press(move |st: &mut UiState| {
            if shown {
                // Explicit hide intent must always hide, never invert a sync-reset flag back to true.
                st.detail_password_revealed = false;
                return;
            }
            let Some((expected_id, expected_rev)) = st
                .selected_detail
                .as_ref()
                .map(|d| (d.id.clone(), d.revision_date.clone()))
            else {
                return;
            };
            if !st.verify_active_session_for_item(&expected_id, expected_rev.as_deref()) {
                return;
            }
            st.detail_password_revealed = true;
        })
        .child(ic(
            if shown { &icons::EYE_OFF } else { &icons::EYE },
            18.0,
            p.on_surface_variant,
        ))
}

fn view_metadata_footer_and_history(s: &UiState, item: &VaultItem, compact: bool, p: &Palette) -> Vec<El> {
    let mut out = Vec::new();
    let has_history = !item.password_history.is_empty();
    if item.revision_date.is_some() || has_history {
        let rev_el = item.revision_date.as_ref().map(|rev| {
            text(format!("上次修改：{}", format_revision_date(rev)))
                .key("inspector-revision")
                .font(BODY_SM)
                .color(p.on_surface_variant)
        });
        let hist_btn = has_history.then(|| {
            let count = item.password_history.len();
            el().key("toggle-pw-history-btn")
                .px(6.0)
                .py(2.0)
                .radius(R_SM)
                .hover_fill(p.primary_10)
                .focusable(true)
                .on_press(|st: &mut UiState| {
                    st.password_history_open = !st.password_history_open;
                    if !st.password_history_open {
                        st.revealed_history_indices.clear();
                    }
                })
                .child(
                    text(if s.password_history_open {
                        format!("收起密码历史记录 ({count})")
                    } else {
                        format!("查看密码历史记录 ({count})")
                    })
                    .font(LABEL_SM)
                    .color(p.primary),
                )
        });

        let footer = if compact {
            let mut c = col()
                .key("inspector-meta-footer")
                .w_full()
                .px(GUTTER_XS)
                .gap(GUTTER_XS);
            if let Some(r) = rev_el {
                c = c.child(r);
            }
            if let Some(h) = hist_btn {
                c = c.child(h);
            }
            c
        } else {
            let mut r = row()
                .key("inspector-meta-footer")
                .w_full()
                .px(GUTTER_XS)
                .justify_between()
                .center_y()
                .gap(GUTTER_SM);
            r = r.child(rev_el.unwrap_or_else(el));
            if let Some(h) = hist_btn {
                r = r.child(h);
            }
            r
        };
        out.push(footer);
    }

    if s.password_history_open && has_history {
        let mut hist_card = card(p).key("inspector-pw-history-card");
        for (idx, h) in item.password_history.iter().enumerate() {
            if idx > 0 {
                hist_card = hist_card.child(divider_h(p).key(format!("pw-hist-div-{idx}")));
            }
            let date_lbl = h
                .last_used_date
                .as_deref()
                .map(format_revision_date)
                .unwrap_or_else(|| "历史密码".to_string());
            let shown = s.revealed_history_indices.contains(&idx);
            let display_pw = if shown {
                h.password.clone()
            } else {
                "•".repeat(h.password.chars().count().clamp(8, 24))
            };
            let reveal_btn = el()
                .key(format!("toggle-pw-hist-{idx}"))
                .label(if shown { "隐藏历史密码" } else { "显示历史密码" })
                .size(30.0, 30.0)
                .radius(R_DEFAULT)
                .center()
                .hover_fill(p.surface_container)
                .focusable(true)
                .on_press(move |st: &mut UiState| {
                    if shown {
                        // Explicit hide intent must always hide, never re-reveal after a sync reset.
                        st.revealed_history_indices.remove(&idx);
                        return;
                    }
                    let Some((expected_id, expected_rev)) = st
                        .selected_detail
                        .as_ref()
                        .map(|d| (d.id.clone(), d.revision_date.clone()))
                    else {
                        return;
                    };
                    if !st.verify_active_session_for_item(&expected_id, expected_rev.as_deref()) {
                        return;
                    }
                    st.revealed_history_indices.insert(idx);
                })
                .child(ic(
                    if shown { &icons::EYE_OFF } else { &icons::EYE },
                    16.0,
                    p.on_surface_variant,
                ));
            let row_actions = row()
                .gap(GUTTER_XS)
                .center_y()
                .child(reveal_btn)
                .child(copy_button(
                    format!("copy-pw-hist-{idx}"),
                    "复制",
                    CopyField::PasswordHistory(idx),
                    "历史密码",
                    CopyBtnStyle::Ghost,
                    p,
                ));
            hist_card = hist_card.child(
                detail_row_custom(
                    text(date_lbl).font(LABEL_SM).color(p.on_surface_variant),
                    text(display_pw)
                        .wrap_anywhere()
                        .w_full()
                        .font(MONO_MD)
                        .color(p.on_surface),
                    Some(row_actions),
                    p,
                )
                .key(format!("pw-hist-row-{idx}")),
            );
        }
        out.push(hist_card);
    }

    out
}

fn view_inspector_editing(
    s: &UiState,
    item: &VaultItem,
    draft: &VaultEditDraft,
    inspector_w: f32,
    p: &Palette,
) -> El {
    let compact = inspector_w < 460.0;
    let busy = s.busy_label.is_some() || s.is_update_handoff_active();
    let folder_label = draft
        .folder_id
        .as_deref()
        .and_then(|fid| s.folders.iter().find(|f| f.id == fid))
        .map(|f| f.name.clone())
        .unwrap_or_else(|| "无文件夹".to_string());

    // Edit Mode Header (matches VaultMainEditing.html; stacks cleanly when inspector_w < 460px)
    let avatar = el()
        .size(48.0, 48.0)
        .radius(R_LG)
        .fill(p.primary)
        .center()
        .child(
            text(item.avatar_initials())
                .font(HEADLINE_MD)
                .color(p.on_primary),
        );

    let title_input_box = el()
        .min_w(0.0)
        .grow(1.0)
        .px(12.0)
        .py(6.0)
        .radius(R_MD)
        .fill(p.surface_container_lowest)
        .border(1.0, p.outline_variant)
        .child(
            text_input(&draft.name, TITLE_MD)
                .key("edit-title-input")
                .label("凭据名称")
                .placeholder("输入凭据名称", p.on_surface_variant)
                .single_line()
                .min_w(0.0)
                .w_full()
                .color(p.on_surface)
                .on_edit(|st: &mut UiState| st.edit_draft_field_mut(|d| &mut d.name)),
        );

    let mut folder_btn = row()
        .key("edit-folder-btn")
        .label("选择所属文件夹")
        .px(12.0)
        .py(7.0)
        .gap(GUTTER_XS)
        .center_y()
        .radius(R_MD)
        .fill(p.surface_container_lowest)
        .border(1.0, p.outline_variant)
        .motion(motion::SNAPPY)
        .child(
            text(folder_label)
                .max_w(120.0)
                .truncate()
                .font(LABEL_SM)
                .color(p.on_surface),
        )
        .child(ic(&icons::CHEVRON_DOWN, 14.0, p.on_surface_variant));
    if !busy {
        folder_btn = folder_btn
            .hover_fill(p.hover_surface)
            .focusable(true)
            .on_press(|st: &mut UiState| {
                if let Some(d) = st.edit_draft.as_mut() {
                    d.folder_dropdown_open = !d.folder_dropdown_open;
                }
            });
    }

    let mut cancel_btn = row()
        .key("edit-cancel-btn")
        .px(GUTTER_MD)
        .py(8.0)
        .center()
        .radius(R_DEFAULT)
        .fill(p.surface_container_lowest)
        .border(1.0, p.outline_variant)
        .motion(motion::SNAPPY)
        .child(text("取消").font(LABEL_LG).color(p.on_surface));
    if busy {
        cancel_btn = cancel_btn.opacity(0.5);
    } else {
        cancel_btn = cancel_btn
            .hover_fill(p.hover_surface)
            .press_scale(0.97)
            .focusable(true)
            .on_press(|st: &mut UiState| st.dismiss_edit());
    }

    let mut save_btn = row()
        .key("edit-save-btn")
        .px(GUTTER_MD)
        .py(8.0)
        .gap(GUTTER_XS)
        .center()
        .radius(R_DEFAULT)
        .fill(p.primary)
        .motion(motion::SNAPPY)
        .child(ic(&icons::SAVE, 16.0, p.on_primary))
        .child(
            text(if busy { "保存中…" } else { "保存" })
                .font(LABEL_LG)
                .color(p.on_primary),
        );
    if busy {
        save_btn = save_btn.opacity(0.6);
    } else {
        save_btn = save_btn
            .hover_fill(p.primary_hover)
            .press_scale(0.97)
            .focusable(true)
            .on_press(|st: &mut UiState| st.save_edit());
    }

    let action_group = row()
        .gap(GUTTER_SM)
        .center_y()
        .child(cancel_btn)
        .child(save_btn);

    let header = if compact {
        col()
            .key("inspector-edit-header")
            .w_full()
            .gap(GUTTER_SM)
            .child(
                row()
                    .w_full()
                    .center_y()
                    .gap(GUTTER_SM)
                    .child(avatar)
                    .child(title_input_box),
            )
            .child(
                row()
                    .w_full()
                    .justify_between()
                    .center_y()
                    .gap(GUTTER_SM)
                    .child(folder_btn)
                    .child(action_group),
            )
    } else {
        row()
            .key("inspector-edit-header")
            .w_full()
            .justify_between()
            .center_y()
            .gap(GUTTER_MD)
            .child(
                row()
                    .min_w(0.0)
                    .grow(1.0)
                    .center_y()
                    .gap(GUTTER_MD)
                    .child(avatar)
                    .child(
                        row()
                            .min_w(0.0)
                            .grow(1.0)
                            .center_y()
                            .gap(GUTTER_SM)
                            .child(title_input_box)
                            .child(folder_btn),
                    ),
            )
            .child(action_group)
    };

    let mut body = col()
        .key(format!("inspector-edit-{}", item.id))
        .min_w(0.0)
        .min_h(0.0)
        .grow(1.0)
        .h_full()
        .scroll(ScrollSpec::default())
        .padding(GUTTER_LG)
        .gap(GUTTER_LG)
        .fill(p.surface)
        .child(header);

    // Inline Folder Dropdown
    if draft.folder_dropdown_open {
        let mut fmenu = card(p).key("edit-folder-dropdown").padding(GUTTER_XS).gap(2.0);
        let none_active = draft.folder_id.is_none();
        fmenu = fmenu.child(
            row()
                .key("edit-folder-opt-none")
                .w_full()
                .px(GUTTER_SM)
                .py(6.0)
                .justify_between()
                .center_y()
                .radius(R_DEFAULT)
                .fill(if none_active {
                    p.primary_10
                } else {
                    p.surface_container_lowest
                })
                .hover_fill(p.hover_surface)
                .focusable(true)
                .on_press(|st: &mut UiState| {
                    if let Some(d) = st.edit_draft.as_mut() {
                        d.folder_id = None;
                        d.folder_dropdown_open = false;
                    }
                })
                .child(
                    text("无文件夹")
                        .font(LABEL_SM)
                        .color(if none_active { p.primary } else { p.on_surface }),
                ),
        );
        for folder in &s.folders {
            let active = draft.folder_id.as_deref() == Some(folder.id.as_str());
            let fid = folder.id.clone();
            fmenu = fmenu.child(
                row()
                    .key(format!("edit-folder-opt-{}", folder.id))
                    .w_full()
                    .px(GUTTER_SM)
                    .py(6.0)
                    .justify_between()
                    .center_y()
                    .radius(R_DEFAULT)
                    .fill(if active {
                        p.primary_10
                    } else {
                        p.surface_container_lowest
                    })
                    .hover_fill(p.hover_surface)
                    .focusable(true)
                    .on_press(move |st: &mut UiState| {
                        if let Some(d) = st.edit_draft.as_mut() {
                            d.folder_id = Some(fid.clone());
                            d.folder_dropdown_open = false;
                        }
                    })
                    .child(
                        text(folder.name.clone())
                            .font(LABEL_SM)
                            .color(if active { p.primary } else { p.on_surface }),
                    ),
            );
        }
        body = body.child(fmenu);
    }

    match item.kind {
        VaultItemKind::Login => {
            // Primary Credentials Card
            let username_row = col()
                .w_full()
                .padding(GUTTER_MD)
                .gap(GUTTER_XS)
                .child(
                    text("用户名 / 邮箱")
                        .font(LABEL_SM)
                        .color(p.on_surface_variant),
                )
                .child(edit_field_box(
                    text_input(&draft.username, MONO_MD)
                        .key("edit-username-input")
                        .label("用户名或邮箱")
                        .placeholder("输入用户名或邮箱", p.on_surface_variant)
                        .single_line()
                        .min_w(0.0)
                        .w_full()
                        .color(p.on_surface)
                        .on_edit(|st: &mut UiState| st.edit_draft_field_mut(|d| &mut d.username)),
                    p,
                ));

            let mut pw_label_left = row()
                .gap(GUTTER_SM)
                .center_y()
                .child(text("密码").font(LABEL_SM).color(p.on_surface_variant));
            if !draft.password.text.is_empty() {
                pw_label_left =
                    pw_label_left.child(password_strength_badge(&draft.password.text, p));
            }

            let regen_btn = row()
                .key("edit-pw-regen-btn")
                .gap(GUTTER_XS)
                .center_y()
                .px(6.0)
                .py(2.0)
                .radius(R_SM)
                .hover_fill(p.primary_10)
                .focusable(true)
                .on_press(|st: &mut UiState| st.regenerate_draft_password())
                .child(ic(&icons::AUTORENEW, 14.0, p.primary))
                .child(text("重新生成").font(LABEL_SM).color(p.primary));

            let pw_input_row = row()
                .w_full()
                .px(12.0)
                .py(4.0)
                .gap(GUTTER_SM)
                .center_y()
                .radius(R_MD)
                .fill(p.surface)
                .border(1.0, p.outline_variant)
                .child(
                    text_input(&draft.password, MONO_MD)
                        .key("edit-password-input")
                        .label("密码")
                        .placeholder("输入密码", p.on_surface_variant)
                        .single_line()
                        .min_w(0.0)
                        .grow(1.0)
                        .color(p.on_surface)
                        .on_edit(|st: &mut UiState| st.edit_draft_field_mut(|d| &mut d.password)),
                )
                .child(
                    el().key("edit-pw-toggle-btn")
                        .label(if draft.password_revealed {
                            "隐藏密码"
                        } else {
                            "显示密码"
                        })
                        .size(28.0, 28.0)
                        .radius(R_DEFAULT)
                        .center()
                        .hover_fill(p.surface_container)
                        .focusable(true)
                        .on_press(|st: &mut UiState| {
                            if let Some(d) = st.edit_draft.as_mut() {
                                d.password_revealed = !d.password_revealed;
                                d.password.set_revealed(d.password_revealed);
                            }
                        })
                        .child(ic(
                            if draft.password_revealed {
                                &icons::EYE_OFF
                            } else {
                                &icons::EYE
                            },
                            16.0,
                            p.on_surface_variant,
                        )),
                );

            let password_row = col()
                .w_full()
                .padding(GUTTER_MD)
                .gap(GUTTER_XS)
                .child(
                    row()
                        .w_full()
                        .justify_between()
                        .center_y()
                        .gap(GUTTER_SM)
                        .child(pw_label_left)
                        .child(regen_btn),
                )
                .child(pw_input_row);

            let cred_card = card(p)
                .key("inspector-edit-login-card")
                .child(username_row)
                .child(divider_h(p))
                .child(password_row);
            body = body.child(cred_card);

            // TOTP Edit Card (always expanded in edit mode, matching VaultMainEditing.html)
            let totp_enabled = !draft.totp_secret.text.trim().is_empty();
            let totp_card = card(p)
                .key("inspector-edit-totp-card")
                .padding(GUTTER_MD)
                .gap(GUTTER_XS)
                .child(
                    row()
                        .w_full()
                        .justify_between()
                        .center_y()
                        .child(
                            text("动态口令密钥 (TOTP)")
                                .font(LABEL_SM)
                                .color(p.on_surface_variant),
                        )
                        .child(
                            text(if totp_enabled { "已启用" } else { "未启用" })
                                .font(LABEL_SM)
                                .color(if totp_enabled {
                                    p.secondary
                                } else {
                                    p.on_surface_variant
                                }),
                        ),
                )
                .child(edit_field_box(
                    text_input(&draft.totp_secret, MONO_MD)
                        .key("edit-totp-input")
                        .label("动态口令密钥")
                        .placeholder("输入 Base32 密钥以启用动态口令", p.on_surface_variant)
                        .single_line()
                        .min_w(0.0)
                        .w_full()
                        .color(p.on_surface)
                        .on_edit(|st: &mut UiState| st.edit_draft_field_mut(|d| &mut d.totp_secret)),
                    p,
                ));
            body = body.child(totp_card);

            // URI & Security Notes Card
            let uri_row = col()
                .w_full()
                .padding(GUTTER_MD)
                .gap(GUTTER_XS)
                .child(
                    text("关联网址 (URI)")
                        .font(LABEL_SM)
                        .color(p.on_surface_variant),
                )
                .child(edit_field_box(
                    text_input(&draft.uri, MONO_SM)
                        .key("edit-uri-input")
                        .label("关联网址")
                        .placeholder("https://example.com/login", p.on_surface_variant)
                        .single_line()
                        .min_w(0.0)
                        .w_full()
                        .color(p.on_surface)
                        .on_edit(|st: &mut UiState| st.edit_draft_field_mut(|d| &mut d.uri)),
                    p,
                ));

            let notes_row = col()
                .w_full()
                .padding(GUTTER_MD)
                .gap(GUTTER_XS)
                .child(text("安全备注").font(LABEL_SM).color(p.on_surface_variant))
                .child(
                    el().w_full()
                        .min_h(76.0)
                        .px(12.0)
                        .py(8.0)
                        .radius(R_MD)
                        .fill(p.surface)
                        .border(1.0, p.outline_variant)
                        .child(
                            text_input(&draft.notes, BODY_MD)
                                .key("edit-notes-input")
                                .label("安全备注")
                                .placeholder("添加安全备注或恢复提示...", p.on_surface_variant)
                                .min_w(0.0)
                                .w_full()
                                .color(p.on_surface)
                                .on_edit(|st: &mut UiState| st.edit_draft_field_mut(|d| &mut d.notes)),
                        ),
                );

            let extra_card = card(p)
                .key("inspector-edit-extra-card")
                .child(uri_row)
                .child(divider_h(p))
                .child(notes_row);
            body = body.child(extra_card);
        }
        VaultItemKind::Card => {
            let c = card(p)
                .key("inspector-edit-card-card")
                .child(
                    col()
                        .w_full()
                        .padding(GUTTER_MD)
                        .gap(GUTTER_XS)
                        .child(text("发卡组织").font(LABEL_SM).color(p.on_surface_variant))
                        .child(edit_field_box(
                            text_input(&draft.card_brand, BODY_MD)
                                .key("edit-card-brand")
                                .single_line()
                                .w_full()
                                .color(p.on_surface)
                                .on_edit(|st: &mut UiState| st.edit_draft_field_mut(|d| &mut d.card_brand)),
                            p,
                        )),
                )
                .child(divider_h(p))
                .child(
                    col()
                        .w_full()
                        .padding(GUTTER_MD)
                        .gap(GUTTER_XS)
                        .child(text("持卡人").font(LABEL_SM).color(p.on_surface_variant))
                        .child(edit_field_box(
                            text_input(&draft.cardholder_name, BODY_MD)
                                .key("edit-card-holder")
                                .single_line()
                                .w_full()
                                .color(p.on_surface)
                                .on_edit(|st: &mut UiState| st.edit_draft_field_mut(|d| &mut d.cardholder_name)),
                            p,
                        )),
                )
                .child(divider_h(p))
                .child(
                    col()
                        .w_full()
                        .padding(GUTTER_MD)
                        .gap(GUTTER_XS)
                        .child(text("卡号").font(LABEL_SM).color(p.on_surface_variant))
                        .child(edit_field_box(
                            text_input(&draft.card_number, MONO_MD)
                                .key("edit-card-number")
                                .single_line()
                                .w_full()
                                .color(p.on_surface)
                                .on_edit(|st: &mut UiState| st.edit_draft_field_mut(|d| &mut d.card_number)),
                            p,
                        )),
                )
                .child(divider_h(p))
                .child(
                    row()
                        .w_full()
                        .padding(GUTTER_MD)
                        .gap(GUTTER_MD)
                        .child(
                            col()
                                .min_w(0.0)
                                .grow(1.0)
                                .gap(GUTTER_XS)
                                .child(text("有效期 (月)").font(LABEL_SM).color(p.on_surface_variant))
                                .child(edit_field_box(
                                    text_input(&draft.card_exp_month, MONO_MD)
                                        .key("edit-card-exp-month")
                                        .single_line()
                                        .w_full()
                                        .color(p.on_surface)
                                        .on_edit(|st: &mut UiState| st.edit_draft_field_mut(|d| &mut d.card_exp_month)),
                                    p,
                                )),
                        )
                        .child(
                            col()
                                .min_w(0.0)
                                .grow(1.0)
                                .gap(GUTTER_XS)
                                .child(text("有效期 (年)").font(LABEL_SM).color(p.on_surface_variant))
                                .child(edit_field_box(
                                    text_input(&draft.card_exp_year, MONO_MD)
                                        .key("edit-card-exp-year")
                                        .single_line()
                                        .w_full()
                                        .color(p.on_surface)
                                        .on_edit(|st: &mut UiState| st.edit_draft_field_mut(|d| &mut d.card_exp_year)),
                                    p,
                                )),
                        )
                        .child(
                            col()
                                .min_w(0.0)
                                .grow(1.0)
                                .gap(GUTTER_XS)
                                .child(text("安全码").font(LABEL_SM).color(p.on_surface_variant))
                                .child(edit_field_box(
                                    text_input(&draft.card_code, MONO_MD)
                                        .key("edit-card-code")
                                        .single_line()
                                        .w_full()
                                        .color(p.on_surface)
                                        .on_edit(|st: &mut UiState| st.edit_draft_field_mut(|d| &mut d.card_code)),
                                    p,
                                )),
                        ),
                )
                .child(divider_h(p))
                .child(
                    col()
                        .w_full()
                        .padding(GUTTER_MD)
                        .gap(GUTTER_XS)
                        .child(text("安全备注").font(LABEL_SM).color(p.on_surface_variant))
                        .child(edit_field_box(
                            text_input(&draft.notes, BODY_MD)
                                .key("edit-notes-input")
                                .w_full()
                                .color(p.on_surface)
                                .on_edit(|st: &mut UiState| st.edit_draft_field_mut(|d| &mut d.notes)),
                            p,
                        )),
                );
            body = body.child(c);
        }
        VaultItemKind::Identity => {
            let c = card(p)
                .key("inspector-edit-identity-card")
                .child(
                    col()
                        .w_full()
                        .padding(GUTTER_MD)
                        .gap(GUTTER_XS)
                        .child(text("姓名").font(LABEL_SM).color(p.on_surface_variant))
                        .child(edit_field_box(
                            text_input(&draft.identity_full_name, BODY_MD)
                                .key("edit-id-name")
                                .single_line()
                                .w_full()
                                .color(p.on_surface)
                                .on_edit(|st: &mut UiState| st.edit_draft_field_mut(|d| &mut d.identity_full_name)),
                            p,
                        )),
                )
                .child(divider_h(p))
                .child(
                    col()
                        .w_full()
                        .padding(GUTTER_MD)
                        .gap(GUTTER_XS)
                        .child(text("邮箱").font(LABEL_SM).color(p.on_surface_variant))
                        .child(edit_field_box(
                            text_input(&draft.identity_email, BODY_MD)
                                .key("edit-id-email")
                                .single_line()
                                .w_full()
                                .color(p.on_surface)
                                .on_edit(|st: &mut UiState| st.edit_draft_field_mut(|d| &mut d.identity_email)),
                            p,
                        )),
                )
                .child(divider_h(p))
                .child(
                    col()
                        .w_full()
                        .padding(GUTTER_MD)
                        .gap(GUTTER_XS)
                        .child(text("电话").font(LABEL_SM).color(p.on_surface_variant))
                        .child(edit_field_box(
                            text_input(&draft.identity_phone, BODY_MD)
                                .key("edit-id-phone")
                                .single_line()
                                .w_full()
                                .color(p.on_surface)
                                .on_edit(|st: &mut UiState| st.edit_draft_field_mut(|d| &mut d.identity_phone)),
                            p,
                        )),
                )
                .child(divider_h(p))
                .child(
                    col()
                        .w_full()
                        .padding(GUTTER_MD)
                        .gap(GUTTER_XS)
                        .child(text("公司").font(LABEL_SM).color(p.on_surface_variant))
                        .child(edit_field_box(
                            text_input(&draft.identity_company, BODY_MD)
                                .key("edit-id-company")
                                .single_line()
                                .w_full()
                                .color(p.on_surface)
                                .on_edit(|st: &mut UiState| st.edit_draft_field_mut(|d| &mut d.identity_company)),
                            p,
                        )),
                )
                .child(divider_h(p))
                .child(
                    col()
                        .w_full()
                        .padding(GUTTER_MD)
                        .gap(GUTTER_XS)
                        .child(text("安全备注").font(LABEL_SM).color(p.on_surface_variant))
                        .child(edit_field_box(
                            text_input(&draft.notes, BODY_MD)
                                .key("edit-notes-input")
                                .w_full()
                                .color(p.on_surface)
                                .on_edit(|st: &mut UiState| st.edit_draft_field_mut(|d| &mut d.notes)),
                            p,
                        )),
                );
            body = body.child(c);
        }
        VaultItemKind::SecureNote | VaultItemKind::SshKey => {
            let c = card(p)
                .key("inspector-edit-note-card")
                .padding(GUTTER_MD)
                .gap(GUTTER_XS)
                .child(
                    text("安全笔记内容")
                        .font(LABEL_SM)
                        .color(p.on_surface_variant),
                )
                .child(
                    el().w_full()
                        .min_h(120.0)
                        .px(12.0)
                        .py(8.0)
                        .radius(R_MD)
                        .fill(p.surface)
                        .border(1.0, p.outline_variant)
                        .child(
                            text_input(&draft.notes, BODY_MD)
                                .key("edit-notes-input")
                                .placeholder("输入安全笔记内容...", p.on_surface_variant)
                                .min_w(0.0)
                                .w_full()
                                .color(p.on_surface)
                                .on_edit(|st: &mut UiState| st.edit_draft_field_mut(|d| &mut d.notes)),
                        ),
                );
            body = body.child(c);
        }
    }

    for meta_el in view_metadata_footer_and_history(s, item, compact, p) {
        body = body.child(meta_el);
    }

    body
}

fn view_inspector(s: &UiState, item: &VaultItem, inspector_w: f32, p: &Palette) -> El {
    if let Some(draft) = s.edit_draft.as_ref()
        && draft.item_id == item.id
    {
        return view_inspector_editing(s, item, draft, inspector_w, p);
    }

    let compact = inspector_w < 460.0;
    let busy = s.busy_label.is_some() || s.is_update_handoff_active();
    let folder_name = item
        .folder_id
        .as_deref()
        .and_then(|fid| s.folders.iter().find(|f| f.id == fid))
        .map(|f| f.name.clone())
        .unwrap_or_else(|| item.kind.label().to_string());

    // Inspector Header (Stitch VaultMain.html: 48x48 HEADLINE_MD avatar + inline title & folder pill + Edit/Delete actions)
    let avatar = el()
        .size(48.0, 48.0)
        .radius(R_LG)
        .fill(p.primary)
        .center()
        .child(
            text(item.avatar_initials())
                .font(HEADLINE_MD)
                .color(p.on_primary),
        );

    let badge = el()
        .max_w(160.0)
        .px(GUTTER_SM)
        .py(2.0)
        .radius(R_FULL)
        .fill(p.surface_container)
        .border(1.0, p.outline_variant)
        .child(
            text(folder_name)
                .truncate()
                .font(LABEL_SM)
                .color(p.on_surface_variant),
        );

    let mut title_line = row()
        .min_w(0.0)
        .gap(GUTTER_SM)
        .center_y()
        .child(
            text(item.name.clone())
                .min_w(0.0)
                .truncate()
                .font(HEADLINE_LG)
                .color(p.on_surface),
        )
        .child(badge);
    if item.favorite {
        title_line = title_line.child(
            ic(&icons::STAR_FILLED, 14.0, p.warning).key("inspector-fav-badge"),
        );
    }

    let mut actions = row().gap(GUTTER_SM).center_y();
    if item.kind != VaultItemKind::SshKey {
        let mut edit_btn = row()
            .key("inspector-edit-btn")
            .px(GUTTER_MD)
            .py(8.0)
            .gap(GUTTER_XS)
            .center_y()
            .radius(R_DEFAULT)
            .fill(p.surface_container_lowest)
            .border(1.0, p.outline_variant)
            .motion(motion::SNAPPY)
            .child(ic(&icons::EDIT, 16.0, p.on_surface))
            .child(text("编辑凭据").font(LABEL_LG).color(p.on_surface));
        if busy {
            edit_btn = edit_btn.opacity(0.5);
        } else {
            edit_btn = edit_btn
                .hover_fill(p.surface_container_low)
                .press_scale(0.97)
                .focusable(true)
                .on_press(|st: &mut UiState| st.start_edit_selected());
        }
        actions = actions.child(edit_btn);
    }

    let mut delete_btn = el()
        .key("inspector-delete-btn")
        .label("移至回收站")
        .size(36.0, 36.0)
        .radius(R_DEFAULT)
        .fill(p.surface_container_lowest)
        .border(1.0, p.outline_variant)
        .center()
        .motion(motion::SNAPPY)
        .child(ic(&icons::DELETE, 17.0, p.on_surface_variant));
    if busy {
        delete_btn = delete_btn.opacity(0.5);
    } else {
        delete_btn = delete_btn
            .hover_fill(p.error_container)
            .press_scale(0.95)
            .focusable(true)
            .on_press(|st: &mut UiState| {
                st.confirm_delete_item = !st.confirm_delete_item;
            });
    }
    actions = actions.child(delete_btn);

    let header = if compact {
        col()
            .key("inspector-header")
            .w_full()
            .gap(GUTTER_SM)
            .child(
                row()
                    .w_full()
                    .center_y()
                    .gap(GUTTER_MD)
                    .child(avatar)
                    .child(col().min_w(0.0).grow(1.0).child(title_line)),
            )
            .child(actions)
    } else {
        row()
            .key("inspector-header")
            .w_full()
            .justify_between()
            .center_y()
            .gap(GUTTER_MD)
            .child(
                row()
                    .min_w(0.0)
                    .grow(1.0)
                    .center_y()
                    .gap(GUTTER_MD)
                    .child(avatar)
                    .child(col().min_w(0.0).grow(1.0).child(title_line)),
            )
            .child(actions)
    };

    let mut body = col()
        .key(format!("inspector-{}", item.id))
        .min_w(0.0)
        .min_h(0.0)
        .grow(1.0)
        .h_full()
        .scroll(ScrollSpec::default())
        .padding(GUTTER_LG)
        .gap(GUTTER_LG)
        .fill(p.surface)
        .child(header);

    // Inline delete confirmation banner
    if s.confirm_delete_item {
        let cancel_del = row()
            .key("confirm-delete-cancel")
            .px(12.0)
            .py(6.0)
            .center()
            .radius(R_DEFAULT)
            .fill(p.surface_container_lowest)
            .border(1.0, p.outline_variant)
            .hover_fill(p.hover_surface)
            .focusable(true)
            .on_press(|st: &mut UiState| st.confirm_delete_item = false)
            .child(text("取消").font(LABEL_SM).color(p.on_surface));
        let del_actions = row()
            .gap(GUTTER_SM)
            .center_y()
            .child(cancel_del)
            .child(destructive_btn_opt(
                "confirm-delete-ok",
                "确认移至回收站",
                busy,
                p,
                UiState::do_delete_selected,
            ));
        let del_msg = text(format!("确认将「{}」移至回收站？", item.name))
            .min_w(0.0)
            .grow(1.0)
            .wrap()
            .font(LABEL_SM)
            .color(p.on_error_container);
        let del_banner = if compact {
            col()
                .key("confirm-delete-banner")
                .w_full()
                .px(GUTTER_MD)
                .py(GUTTER_SM)
                .gap(GUTTER_SM)
                .radius(R_MD)
                .fill(p.error_container)
                .child(del_msg)
                .child(del_actions)
        } else {
            row()
                .key("confirm-delete-banner")
                .w_full()
                .px(GUTTER_MD)
                .py(GUTTER_SM)
                .justify_between()
                .center_y()
                .gap(GUTTER_SM)
                .radius(R_MD)
                .fill(p.error_container)
                .child(del_msg)
                .child(del_actions)
        };
        body = body.child(del_banner);
    }

    // Copy / Save Toast Banner (honest transient feedback without unimplemented clipboard auto-clear)
    if let Some(toast) = s.copy_toast_text() {
        body = body.child(
            row()
                .key("copy-toast")
                .w_full()
                .px(GUTTER_MD)
                .py(GUTTER_SM)
                .justify_between()
                .center_y()
                .gap(GUTTER_SM)
                .radius(R_MD)
                .fill(p.secondary_container)
                .child(
                    row()
                        .min_w(0.0)
                        .grow(1.0)
                        .gap(GUTTER_SM)
                        .center_y()
                        .child(ic(&icons::CHECK_CIRCLE, 16.0, p.on_secondary_container))
                        .child(
                            text(toast.to_string())
                                .wrap()
                                .min_w(0.0)
                                .grow(1.0)
                                .font(LABEL_SM)
                                .color(p.on_secondary_container),
                        ),
                )
                .child(
                    el().key("copy-toast-dismiss")
                        .label("关闭提示")
                        .size(22.0, 22.0)
                        .radius(R_DEFAULT)
                        .center()
                        .hover_fill(p.on_secondary_container.alpha(0.12))
                        .focusable(true)
                        .on_press(|st: &mut UiState| st.copy_toast = None)
                        .child(ic(&icons::CLOSE, 13.0, p.on_secondary_container)),
                ),
        );
    }

    match item.kind {
        VaultItemKind::Login => {
            let mut cred_card = card(p).key("inspector-login-card");
            let mut has_row = false;
            if let Some(u) = &item.username {
                cred_card = cred_card.child(
                    detail_row(
                        "用户名 / 邮箱",
                        u.clone(),
                        true,
                        Some(copy_button(
                            format!("copy-user-{}", item.id),
                            "复制",
                            CopyField::Username,
                            "用户名",
                            CopyBtnStyle::Ghost,
                            p,
                        )),
                        p,
                    )
                    .key(format!("login-user-row-{}", item.id)),
                );
                has_row = true;
            }
            if let Some(pw) = &item.password {
                if has_row {
                    cred_card =
                        cred_card.child(divider_h(p).key(format!("login-pw-div-{}", item.id)));
                }
                let shown = s.detail_password_revealed;
                let pw_display = if shown {
                    pw.clone()
                } else {
                    "•".repeat(pw.chars().count().clamp(8, 24))
                };
                let pw_label = row()
                    .gap(GUTTER_SM)
                    .center_y()
                    .child(text("密码").font(LABEL_SM).color(p.on_surface_variant))
                    .child(password_strength_badge(pw, p));
                let pw_actions = row()
                    .gap(GUTTER_XS)
                    .center_y()
                    .child(reveal_secret_btn("toggle-detail-pw", shown, p))
                    .child(copy_button(
                        format!("copy-pw-{}", item.id),
                        "复制密码",
                        CopyField::Password,
                        "密码",
                        CopyBtnStyle::Primary,
                        p,
                    ));
                let pw_value = text(pw_display)
                    .wrap_anywhere()
                    .min_w(0.0)
                    .grow(1.0)
                    .font(MONO_MD)
                    .color(p.on_surface);
                let pw_row = if compact {
                    col()
                        .key(format!("login-pw-row-{}", item.id))
                        .w_full()
                        .padding(GUTTER_MD)
                        .gap(GUTTER_XS)
                        .child(pw_label)
                        .child(
                            row()
                                .w_full()
                                .justify_between()
                                .center_y()
                                .gap(GUTTER_SM)
                                .child(pw_value)
                                .child(pw_actions),
                        )
                } else {
                    detail_row_custom(
                        pw_label,
                        pw_value.w_full(),
                        Some(pw_actions),
                        p,
                    )
                    .key(format!("login-pw-row-{}", item.id))
                };
                cred_card = cred_card.child(pw_row);
                has_row = true;
            }
            if has_row {
                body = body.child(cred_card);
            }

            // Live TOTP Card (horizontal on wide inspector; two-row on compact inspector so copy button never overflows)
            if let Some(secret) = &item.totp_secret
                && let Some((code, rem)) = compute_totp_now(secret)
            {
                let copy_totp_btn = copy_button(
                    format!("copy-totp-{}", item.id),
                    "复制验证码",
                    CopyField::Totp,
                    "验证码",
                    CopyBtnStyle::SecondaryGreenIcon,
                    p,
                );
                let totp_countdown = row()
                    .gap(GUTTER_XS)
                    .center_y()
                    .child(status_dot(if rem <= 5 {
                        p.warning
                    } else {
                        p.secondary
                    }))
                    .child(
                        text(format!("{rem}s 后刷新"))
                            .font(MONO_SM)
                            .color(if rem <= 5 {
                                p.warning
                            } else {
                                p.secondary
                            }),
                    );
                let totp_card = if compact {
                    col()
                        .key("inspector-totp-card")
                        .w_full()
                        .padding(GUTTER_MD)
                        .gap(GUTTER_SM)
                        .radius(R_LG)
                        .fill(p.surface_container_lowest)
                        .border(1.0, p.outline_variant)
                        .child(
                            row()
                                .w_full()
                                .justify_between()
                                .center_y()
                                .gap(GUTTER_SM)
                                .child(
                                    text("动态口令 (TOTP)")
                                        .min_w(0.0)
                                        .truncate()
                                        .font(LABEL_SM)
                                        .color(p.on_surface_variant),
                                )
                                .child(totp_countdown),
                        )
                        .child(
                            row()
                                .w_full()
                                .justify_between()
                                .center_y()
                                .gap(GUTTER_SM)
                                .child(
                                    text(code)
                                        .min_w(0.0)
                                        .grow(1.0)
                                        .font(MONO_LG)
                                        .color(p.primary),
                                )
                                .child(copy_totp_btn),
                        )
                } else {
                    row()
                        .key("inspector-totp-card")
                        .w_full()
                        .padding(GUTTER_MD)
                        .justify_between()
                        .center_y()
                        .gap(GUTTER_MD)
                        .radius(R_LG)
                        .fill(p.surface_container_lowest)
                        .border(1.0, p.outline_variant)
                        .child(
                            col()
                                .min_w(0.0)
                                .grow(1.0)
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
                                        .child(totp_countdown),
                                )
                                .child(text(code).font(MONO_LG).color(p.primary)),
                        )
                        .child(copy_totp_btn)
                };
                body = body.child(totp_card);
            }

            if !item.uris.is_empty() || item.notes.is_some() {
                let mut extra = card(p).key("inspector-login-extra");
                let mut first = true;
                for (idx, uri) in item.uris.iter().enumerate() {
                    if !first {
                        extra = extra.child(divider_h(p).key(format!("uri-div-{}-{idx}", item.id)));
                    }
                    first = false;
                    let uri_actions = row()
                        .gap(GUTTER_XS)
                        .center_y()
                        .child(open_uri_icon_button(
                            format!("open-uri-{}-{idx}", item.id),
                            uri.clone(),
                            p,
                        ))
                        .child(copy_icon_button(
                            format!("copy-uri-{}-{idx}", item.id),
                            "复制网址",
                            CopyField::Uri(idx),
                            "网址",
                            p,
                        ));
                    extra = extra.child(
                        detail_row_custom(
                            text("关联网址 (URI)")
                                .font(LABEL_SM)
                                .color(p.on_surface_variant),
                            text(uri.clone())
                                .wrap_anywhere()
                                .w_full()
                                .font(MONO_SM)
                                .color(p.primary),
                            Some(uri_actions),
                            p,
                        )
                        .key(format!("uri-row-{}-{idx}", item.id)),
                    );
                }
                if let Some(notes) = &item.notes {
                    if !first {
                        extra = extra.child(divider_h(p).key(format!("login-notes-div-{}", item.id)));
                    }
                    extra = extra.child(
                        detail_row("安全备注", notes.clone(), false, None, p)
                            .key(format!("login-notes-row-{}", item.id)),
                    );
                }
                body = body.child(extra);
            }
        }
        VaultItemKind::SshKey => {
            let mut ssh_card = card(p).key("inspector-ssh-card");
            let mut first = true;
            if let Some(alg) = &item.ssh_algorithm {
                ssh_card = ssh_card.child(
                    detail_row("密钥算法", alg.clone(), true, None, p)
                        .key(format!("ssh-alg-row-{}", item.id)),
                );
                first = false;
            }
            if let Some(fp) = &item.ssh_fingerprint {
                if !first {
                    ssh_card = ssh_card.child(divider_h(p).key(format!("ssh-fp-div-{}", item.id)));
                }
                first = false;
                ssh_card = ssh_card.child(
                    detail_row(
                        "SHA-256 指纹",
                        fp.clone(),
                        true,
                        Some(copy_button(
                            format!("copy-fp-{}", item.id),
                            "复制指纹",
                            CopyField::SshFingerprint,
                            "指纹",
                            CopyBtnStyle::Ghost,
                            p,
                        )),
                        p,
                    )
                    .key(format!("ssh-fp-row-{}", item.id)),
                );
            }
            if let Some(pubk) = &item.ssh_public_key {
                if !first {
                    ssh_card = ssh_card.child(divider_h(p).key(format!("ssh-pub-div-{}", item.id)));
                }
                first = false;
                ssh_card = ssh_card.child(
                    detail_row(
                        "OpenSSH 公钥",
                        pubk.clone(),
                        true,
                        Some(copy_button(
                            format!("copy-pub-{}", item.id),
                            "复制公钥",
                            CopyField::SshPublicKey,
                            "公钥",
                            CopyBtnStyle::Primary,
                            p,
                        )),
                        p,
                    )
                    .key(format!("ssh-pub-row-{}", item.id)),
                );
            }
            if let Some(notes) = &item.notes {
                if !first {
                    ssh_card =
                        ssh_card.child(divider_h(p).key(format!("ssh-notes-div-{}", item.id)));
                }
                ssh_card = ssh_card.child(
                    detail_row("安全备注", notes.clone(), false, None, p)
                        .key(format!("ssh-notes-row-{}", item.id)),
                );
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
                    .key("inspector-agent-card")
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
                            .wrap_anywhere()
                            .min_w(0.0)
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
            let mut c = card(p).key("inspector-card-card");
            let mut first = true;
            if let Some(brand) = &item.card_brand {
                c = c.child(
                    detail_row("发卡组织", brand.clone(), false, None, p)
                        .key(format!("card-brand-row-{}", item.id)),
                );
                first = false;
            }
            if let Some(holder) = &item.cardholder_name {
                if !first {
                    c = c.child(divider_h(p).key(format!("card-holder-div-{}", item.id)));
                }
                c = c.child(
                    detail_row("持卡人", holder.clone(), false, None, p)
                        .key(format!("card-holder-row-{}", item.id)),
                );
                first = false;
            }
            if let Some(num) = &item.card_number {
                if !first {
                    c = c.child(divider_h(p).key(format!("card-num-div-{}", item.id)));
                }
                first = false;
                c = c.child(
                    detail_row(
                        "卡号",
                        num.clone(),
                        true,
                        Some(copy_button(
                            format!("copy-card-{}", item.id),
                            "复制卡号",
                            CopyField::CardNumber,
                            "卡号",
                            CopyBtnStyle::Primary,
                            p,
                        )),
                        p,
                    )
                    .key(format!("card-num-row-{}", item.id)),
                );
            }
            if item.card_exp_month.is_some() || item.card_exp_year.is_some() {
                if !first {
                    c = c.child(divider_h(p).key(format!("card-exp-div-{}", item.id)));
                }
                first = false;
                let exp = format!(
                    "{}/{}",
                    item.card_exp_month.as_deref().unwrap_or("--"),
                    item.card_exp_year.as_deref().unwrap_or("----")
                );
                c = c.child(
                    detail_row("有效期", exp, true, None, p)
                        .key(format!("card-exp-row-{}", item.id)),
                );
            }
            if let Some(code) = &item.card_code {
                if !first {
                    c = c.child(divider_h(p).key(format!("card-cvv-div-{}", item.id)));
                }
                first = false;
                let shown = s.detail_password_revealed;
                let cvv_actions = row()
                    .gap(GUTTER_XS)
                    .center_y()
                    .child(reveal_secret_btn("toggle-card-cvv", shown, p))
                    .child(copy_button(
                        format!("copy-cvv-{}", item.id),
                        "复制",
                        CopyField::CardCode,
                        "安全码",
                        CopyBtnStyle::Ghost,
                        p,
                    ));
                c = c.child(
                    detail_row(
                        "安全码 (CVV)",
                        if shown {
                            code.clone()
                        } else {
                            "•".repeat(code.chars().count().clamp(3, 4))
                        },
                        true,
                        Some(cvv_actions),
                        p,
                    )
                    .key(format!("card-cvv-row-{}", item.id)),
                );
            }
            if let Some(notes) = &item.notes {
                if !first {
                    c = c.child(divider_h(p).key(format!("card-notes-div-{}", item.id)));
                }
                c = c.child(
                    detail_row("安全备注", notes.clone(), false, None, p)
                        .key(format!("card-notes-row-{}", item.id)),
                );
            }
            body = body.child(c);
        }
        VaultItemKind::Identity => {
            let mut c = card(p).key("inspector-identity-card");
            let mut first = true;
            for (field_key, lbl, field, val) in [
                (
                    "name",
                    "姓名",
                    CopyField::IdentityName,
                    item.identity_full_name.as_deref(),
                ),
                (
                    "email",
                    "邮箱",
                    CopyField::IdentityEmail,
                    item.identity_email.as_deref(),
                ),
                (
                    "phone",
                    "电话",
                    CopyField::IdentityPhone,
                    item.identity_phone.as_deref(),
                ),
                (
                    "company",
                    "公司",
                    CopyField::IdentityCompany,
                    item.identity_company.as_deref(),
                ),
                ("notes", "安全备注", CopyField::Notes, item.notes.as_deref()),
            ] {
                if let Some(v) = val {
                    if !first {
                        c = c.child(divider_h(p).key(format!("id-div-{}-{field_key}", item.id)));
                    }
                    first = false;
                    c = c.child(
                        detail_row(
                            lbl,
                            v.to_string(),
                            false,
                            Some(copy_button(
                                format!("copy-id-{}-{field_key}", item.id),
                                "复制",
                                field,
                                lbl,
                                CopyBtnStyle::Ghost,
                                p,
                            )),
                            p,
                        )
                        .key(format!("id-row-{}-{field_key}", item.id)),
                    );
                }
            }
            body = body.child(c);
        }
        VaultItemKind::SecureNote => {
            let note_text = item
                .notes
                .clone()
                .unwrap_or_else(|| "(无内容)".to_string());
            let c = card(p)
                .key("inspector-note-card")
                .child(
                    detail_row(
                        "安全笔记内容",
                        note_text,
                        false,
                        item.notes.as_ref().map(|_| {
                            copy_button(
                                format!("copy-note-{}", item.id),
                                "复制内容",
                                CopyField::Notes,
                                "笔记内容",
                                CopyBtnStyle::Secondary,
                                p,
                            )
                        }),
                        p,
                    )
                    .key(format!("note-row-{}", item.id)),
                );
            body = body.child(c);
        }
    }

    for meta_el in view_metadata_footer_and_history(s, item, compact, p) {
        body = body.child(meta_el);
    }

    body
}

fn vault_splitter_handle(
    splitter: VaultSplitter,
    x: f32,
    window_width: f32,
    active: bool,
    disabled: bool,
    p: &Palette,
) -> El {
    let (key, label) = match splitter {
        VaultSplitter::Left => ("vault-splitter-left", "调整左侧导航栏宽度"),
        VaultSplitter::Right => ("vault-splitter-right", "调整凭据列表与详情栏宽度"),
    };
    let mut bar = el().w(2.0).h_full().radius(1.0);
    if !disabled {
        if active {
            bar = bar.fill(p.primary);
        } else {
            bar = bar.hover_fill(p.primary.alpha(0.65));
        }
    }

    let mut handle = el()
        .key(key)
        .label(label)
        .absolute(x, 0.0)
        .w(VAULT_SPLITTER_HIT_WIDTH)
        .h_full()
        .center()
        .child(bar);

    if disabled {
        handle = handle.inert();
    } else {
        handle = handle
            .hit()
            .hover_group()
            .cursor(Cursor::ResizeColumn)
            .on_drag(move |st: &mut UiState, d: &mut Drag, tx: &mut Tx| {
                st.handle_vault_splitter_drag(splitter, window_width, d, tx);
            });
    }
    handle
}

pub fn view_vault(s: &UiState, p: &Palette, window_width: f32) -> El {
    let update_handoff = s.is_update_handoff_active();
    let any_busy = s.busy_label.is_some() || update_handoff;
    let daemon_disconnected = s.status.is_none();
    let rpc_disabled = any_busy || daemon_disconnected;
    let (sidebar_w, list_w) = s.effective_vault_column_widths(window_width);

    // 1. Global Desktop Toolbar
    let brand = row()
        .gap(GUTTER_SM)
        .center_y()
        .child(brand_badge(p, 32.0))
        .child(text("VKey").font(TITLE_MD).color(p.on_surface));

    let search_trailing = if s.search_input.text.is_empty() {
        el().key("vault-search-shortcut")
            .px(6.0)
            .py(2.0)
            .radius(R_SM)
            .fill(p.surface_container_lowest)
            .border(1.0, p.outline_variant)
            .child(text("Ctrl K").font(MONO_SM).color(p.on_surface_variant))
    } else {
        let mut clear_btn = el()
            .key("vault-search-clear")
            .label("清空搜索")
            .size(22.0, 22.0)
            .radius(R_DEFAULT)
            .center()
            .child(ic(&icons::CLOSE, 14.0, p.on_surface_variant));
        if update_handoff {
            clear_btn = clear_btn.opacity(0.45);
        } else {
            clear_btn = clear_btn
                .hover_fill(p.hover_surface)
                .focusable(true)
                .on_press(|st: &mut UiState| st.clear_search());
        }
        clear_btn
    };

    let mut searchbar = row()
        .min_w(0.0)
        .grow(1.0)
        .max_w(672.0)
        .px(12.0)
        .py(GUTTER_SM)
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
                .placeholder("搜索凭据名称或副标题...", p.on_surface_variant)
                .single_line()
                .min_w(0.0)
                .grow(1.0)
                .color(p.on_surface)
                .on_edit(|st: &mut UiState| &mut st.search_input),
        )
        .child(search_trailing);
    if update_handoff {
        searchbar = searchbar.inert().opacity(0.65);
    }

    let (pill_label, pill_dot) = s.sync_pill_content(p);

    let actions = row()
        .gap(GUTTER_SM)
        .center_y()
        .child(sync_status_pill(p, pill_label, pill_dot))
        .child(s.toolbar_update_button("hdr-update", p))
        .child(icon_btn_opt(
            "hdr-sync",
            "立即同步",
            &icons::SYNC,
            rpc_disabled,
            p,
            UiState::do_sync,
        ))
        .child(icon_btn_opt(
            "hdr-lock",
            "锁定保险库",
            &icons::LOCK,
            update_handoff,
            p,
            UiState::do_lock,
        ))
        .child(icon_btn_opt(
            "hdr-settings",
            "设置",
            &icons::SETTINGS,
            update_handoff,
            p,
            |st: &mut UiState| st.navigate_to(Screen::Settings),
        ));

    let toolbar = row()
        .key("vault-toolbar")
        .w_full()
        .px(GUTTER_LG)
        .py(GUTTER_SM)
        .justify_between()
        .center_y()
        .gap(GUTTER_LG)
        .fill(p.surface_container_lowest)
        .child(brand)
        .child(searchbar)
        .child(actions);

    // 2. Left Sidebar (independently scrollable; keeps current VKey category structure)
    let total = s.items.len();
    let fav_count = s.items.iter().filter(|i| i.favorite).count();
    let cnt = |k: VaultItemKind| s.items.iter().filter(|i| i.kind == k).count();

    let mut sidebar = col()
        .key("vault-sidebar")
        .w(sidebar_w)
        .h_full()
        .min_h(0.0)
        .scroll(ScrollSpec::default())
        .padding(GUTTER_MD)
        .gap(GUTTER_LG)
        .fill(p.surface_container_low)
        .child(
            col()
                .key("sidebar-views")
                .w_full()
                .gap(GUTTER_XS)
                .child(
                    el().px(GUTTER_SM)
                        .child(text("视图").font(LABEL_SM).color(p.on_surface_variant)),
                )
                .child(sidebar_item(
                    "nav-all".into(),
                    &icons::INVENTORY,
                    "全部项目".into(),
                    total,
                    s.filter == VaultFilter::All,
                    GUTTER_SM,
                    VaultFilter::All,
                    p,
                ))
                .child(sidebar_item(
                    "nav-fav".into(),
                    &icons::STAR,
                    "收藏夹".into(),
                    fav_count,
                    s.filter == VaultFilter::Favorites,
                    GUTTER_SM,
                    VaultFilter::Favorites,
                    p,
                )),
        )
        .child(
            col()
                .key("sidebar-kinds")
                .w_full()
                .gap(GUTTER_XS)
                .child(
                    el().px(GUTTER_SM)
                        .child(text("凭据类型").font(LABEL_SM).color(p.on_surface_variant)),
                )
                .child(sidebar_item(
                    "nav-ssh".into(),
                    &icons::TERMINAL,
                    "SSH 密钥".into(),
                    cnt(VaultItemKind::SshKey),
                    s.filter == VaultFilter::Kind(VaultItemKind::SshKey),
                    6.0,
                    VaultFilter::Kind(VaultItemKind::SshKey),
                    p,
                ))
                .child(sidebar_item(
                    "nav-login".into(),
                    &icons::KEY,
                    "登录凭据".into(),
                    cnt(VaultItemKind::Login),
                    s.filter == VaultFilter::Kind(VaultItemKind::Login),
                    6.0,
                    VaultFilter::Kind(VaultItemKind::Login),
                    p,
                ))
                .child(sidebar_item(
                    "nav-card".into(),
                    &icons::CARD,
                    "银行卡".into(),
                    cnt(VaultItemKind::Card),
                    s.filter == VaultFilter::Kind(VaultItemKind::Card),
                    6.0,
                    VaultFilter::Kind(VaultItemKind::Card),
                    p,
                ))
                .child(sidebar_item(
                    "nav-note".into(),
                    &icons::NOTE,
                    "安全笔记".into(),
                    cnt(VaultItemKind::SecureNote),
                    s.filter == VaultFilter::Kind(VaultItemKind::SecureNote),
                    6.0,
                    VaultFilter::Kind(VaultItemKind::SecureNote),
                    p,
                ))
                .child(sidebar_item(
                    "nav-identity".into(),
                    &icons::BADGE,
                    "身份信息".into(),
                    cnt(VaultItemKind::Identity),
                    s.filter == VaultFilter::Kind(VaultItemKind::Identity),
                    6.0,
                    VaultFilter::Kind(VaultItemKind::Identity),
                    p,
                )),
        );

    if !s.folders.is_empty() {
        let mut fcol = col()
            .key("sidebar-folders")
            .w_full()
            .gap(GUTTER_XS)
            .child(
                el().px(GUTTER_SM)
                    .child(text("文件夹").font(LABEL_SM).color(p.on_surface_variant)),
            );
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
                6.0,
                VaultFilter::Folder(folder.id.clone()),
                p,
            ));
        }
        sidebar = sidebar.child(fcol);
    }

    // 3. Middle Column: Filtered Credential List (independently scrollable)
    let filtered = s.filtered_items();
    let sort_btn = row()
        .key("vault-sort-btn")
        .label("排序方式")
        .px(GUTTER_SM)
        .py(GUTTER_XS)
        .gap(GUTTER_XS)
        .center_y()
        .radius(R_DEFAULT)
        .hover_fill(p.surface_container_low)
        .focusable(true)
        .motion(motion::SNAPPY)
        .on_press(|st: &mut UiState| {
            st.sort_dropdown_open = !st.sort_dropdown_open;
        })
        .child(
            text(s.vault_sort.label())
                .font(LABEL_SM)
                .color(p.on_surface_variant),
        )
        .child(ic(&icons::CHEVRON_DOWN, 14.0, p.on_surface_variant));

    let list_header = row()
        .w_full()
        .px(GUTTER_MD)
        .py(GUTTER_SM)
        .justify_between()
        .center_y()
        .gap(GUTTER_SM)
        .child(
            row()
                .min_w(0.0)
                .grow(1.0)
                .gap(GUTTER_SM)
                .center_y()
                .child(
                    text(s.filter_title())
                        .min_w(0.0)
                        .truncate()
                        .font(TITLE_MD)
                        .color(p.on_surface),
                )
                .child(
                    text(format!("{} 条", filtered.len()))
                        .font(LABEL_SM)
                        .color(p.on_surface_variant),
                ),
        )
        .child(sort_btn);

    let mut list_items = col()
        .key("vault-item-list")
        .w_full()
        .min_h(0.0)
        .grow(1.0)
        .scroll(ScrollSpec::default());

    if filtered.is_empty() {
        list_items = list_items.child(
            el().key("vault-list-empty")
                .w_full()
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
                list_items = list_items.child(divider_h(p).key(format!("item-div-{}", item.id)));
            }
            let selected = s.selected_item_id.as_deref() == Some(item.id.as_str());
            let item_id = item.id.clone();

            let av_fg = if selected { p.on_primary } else { p.on_surface };
            let av_icon_fg = if selected {
                p.on_primary
            } else {
                p.on_surface_variant
            };
            let av_child = match item.kind {
                VaultItemKind::Card => ic(&icons::CARD, 18.0, av_icon_fg),
                VaultItemKind::SshKey => ic(&icons::TERMINAL, 18.0, av_icon_fg),
                _ => text(item.avatar_initials.clone()).font(TITLE_MD).color(av_fg),
            };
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
                .child(av_child);

            let mut title_row = row()
                .min_w(0.0)
                .w_full()
                .gap(GUTTER_XS)
                .center_y()
                .child(
                    text(item.name.clone())
                        .min_w(0.0)
                        .truncate()
                        .font(LABEL_LG)
                        .color(p.on_surface),
                );
            if item.favorite {
                title_row = title_row.child(
                    ic(&icons::STAR_FILLED, 12.0, p.warning)
                        .key(format!("item-fav-{}", item.id)),
                );
            }

            let mut row_el = row()
                .key(format!("item-{}", item.id))
                .w_full()
                .px(GUTTER_MD)
                .py(GUTTER_MD)
                .justify_between()
                .center_y()
                .gap(GUTTER_SM)
                .fill(if selected {
                    p.primary_5
                } else {
                    p.surface_container_lowest
                })
                .hover_fill(if selected {
                    p.primary_10
                } else {
                    p.surface_container_low
                })
                .focusable(true)
                .on_press(move |st: &mut UiState| {
                    st.select_item(item_id.clone());
                })
                .child(
                    row()
                        .min_w(0.0)
                        .gap(GUTTER_MD)
                        .center_y()
                        .grow(1.0)
                        .child(av)
                        .child(
                            col()
                                .min_w(0.0)
                                .gap(2.0)
                                .grow(1.0)
                                .child(title_row)
                                .child(
                                    text(item.subtitle.clone())
                                        .min_w(0.0)
                                        .truncate()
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
                    el().key(format!("item-badge-{}", item.id))
                        .px(GUTTER_SM)
                        .py(2.0)
                        .radius(R_FULL)
                        .fill(p.secondary_container)
                        .child(text(bt).font(MONO_SM).color(p.on_secondary_container)),
                );
            }
            list_items = list_items.child(row_el);
        }
    }

    let mut mid_col = col()
        .key("vault-mid-col")
        .w(list_w)
        .h_full()
        .min_h(0.0)
        .fill(p.surface_container_lowest)
        .child(list_header)
        .child(divider_h(p));

    if s.sort_dropdown_open {
        let mut sort_menu = col()
            .key("vault-sort-menu")
            .w_full()
            .px(GUTTER_SM)
            .py(GUTTER_XS)
            .gap(2.0)
            .fill(p.surface_container_low);
        for opt in [VaultSort::Recent, VaultSort::NameAsc, VaultSort::NameDesc] {
            let active = s.vault_sort == opt;
            sort_menu = sort_menu.child(
                row()
                    .key(format!("vault-sort-opt-{opt:?}"))
                    .w_full()
                    .px(GUTTER_SM)
                    .py(6.0)
                    .justify_between()
                    .center_y()
                    .radius(R_DEFAULT)
                    .fill(if active {
                        p.primary_10
                    } else {
                        p.surface_container_low
                    })
                    .hover_fill(p.hover_surface)
                    .focusable(true)
                    .on_press(move |st: &mut UiState| {
                        st.vault_sort = opt;
                        st.sort_dropdown_open = false;
                    })
                    .child(
                        text(opt.label())
                            .font(LABEL_SM)
                            .color(if active { p.primary } else { p.on_surface }),
                    ),
            );
        }
        mid_col = mid_col.child(sort_menu).child(divider_h(p));
    }

    mid_col = mid_col.child(list_items);

    // 4. Right Column: Instant Inspector (wrapped in a stable key for layout assertions)
    let inspector_w = (window_width - sidebar_w - list_w - 2.0 * VAULT_DIVIDER_WIDTH).max(0.0);
    let right_content = match s.selected_item() {
        Some(item) => view_inspector(s, item, inspector_w, p),
        None => col()
            .key("inspector-empty")
            .min_w(0.0)
            .min_h(0.0)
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
    let right_col = col()
        .key("vault-right-col")
        .min_w(0.0)
        .min_h(0.0)
        .grow(1.0)
        .h_full()
        .child(right_content);

    let left_splitter_x =
        (sidebar_w + (VAULT_DIVIDER_WIDTH - VAULT_SPLITTER_HIT_WIDTH) * 0.5).max(0.0);
    let right_splitter_x = (sidebar_w
        + VAULT_DIVIDER_WIDTH
        + list_w
        + (VAULT_DIVIDER_WIDTH - VAULT_SPLITTER_HIT_WIDTH) * 0.5)
        .max(0.0);
    let left_dragging = s
        .active_splitter_drag
        .is_some_and(|d| d.splitter == VaultSplitter::Left);
    let right_dragging = s
        .active_splitter_drag
        .is_some_and(|d| d.splitter == VaultSplitter::Right);

    let workbench = row()
        .key("vault-workbench")
        .w_full()
        .min_h(0.0)
        .grow(1.0)
        .child(sidebar)
        .child(divider_v_full(p))
        .child(mid_col)
        .child(divider_v_full(p))
        .child(right_col)
        .child(vault_splitter_handle(
            VaultSplitter::Left,
            left_splitter_x,
            window_width,
            left_dragging,
            update_handoff,
            p,
        ))
        .child(vault_splitter_handle(
            VaultSplitter::Right,
            right_splitter_x,
            window_width,
            right_dragging,
            update_handoff,
            p,
        ));

    let mut root = col()
        .key("screen-vault")
        .w_full()
        .h_full()
        .fill(p.surface)
        .child(toolbar)
        .child(divider_h(p).key("vault-toolbar-div"));

    if let Some(daemon_ver) = &s.daemon_version_mismatch {
        root = root.child(
            el().key("vault-version-mismatch-wrap")
                .w_full()
                .px(GUTTER_LG)
                .py(GUTTER_SM)
                .fill(p.surface)
                .child(feedback_banner(
                    "vault-version-mismatch",
                    true,
                    crate::format_version_mismatch_banner(daemon_ver),
                    p,
                    |st: &mut UiState| st.dismiss_version_mismatch(),
                )),
        );
    }

    if let Some((is_err, msg)) = &s.banner {
        root = root.child(
            el().key("vault-banner-wrap")
                .w_full()
                .px(GUTTER_LG)
                .py(GUTTER_SM)
                .fill(p.surface)
                .child(feedback_banner(
                    "vault-banner",
                    *is_err,
                    msg.clone(),
                    p,
                    |st: &mut UiState| st.banner = None,
                )),
        );
    }

    root.child(workbench)
}
