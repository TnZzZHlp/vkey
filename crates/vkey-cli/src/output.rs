use serde::Serialize;
use std::collections::HashMap;
use std::fmt::Write as _;
use unicode_width::UnicodeWidthStr;
use vkey_core::{SshKeySummary, VaultFolder, VaultItem, VaultItemKind, VaultItemSummary};
use vkey_ipc::{AgentPipeStatus, DaemonStatus};
use zeroize::Zeroizing;

use crate::vault_ops::kind_cli_name;

const MASKED_SECRET: &str = "••••••••";

/// Appends sanitized text (escaping terminal control characters) directly into `out`,
/// avoiding intermediate unzeroized `String` copies when formatting secrets.
pub fn push_sanitized_terminal_text(out: &mut String, input: &str) {
    for ch in input.chars() {
        match ch {
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push(' '),
            c if c.is_control() => {
                let _ = write!(out, "\\u{{{:x}}}", c as u32);
            }
            c => out.push(c),
        }
    }
}

/// Escapes terminal control characters (including ANSI ESC, CR, LF, and C1 controls) from
/// untrusted vault metadata before rendering human-readable terminal output.
pub fn sanitize_terminal_text(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    push_sanitized_terminal_text(&mut out, input);
    out
}

/// Sanitizes multi-line error messages for terminal stderr output: preserves intentional `\n`
/// line breaks while escaping ESC, CR, and all other control characters on each line.
pub fn sanitize_terminal_multiline(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for (idx, line) in input.split('\n').enumerate() {
        if idx > 0 {
            out.push('\n');
        }
        push_sanitized_terminal_text(&mut out, line);
    }
    out
}

#[derive(Serialize)]
struct StatusJson<'a> {
    running: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    status: Option<&'a DaemonStatus>,
}

pub fn format_status(status: Option<&DaemonStatus>, json: bool) -> Zeroizing<String> {
    if json {
        let payload = StatusJson {
            running: status.is_some(),
            status,
        };
        return Zeroizing::new(
            serde_json::to_string_pretty(&payload).unwrap_or_else(|_| "{}".into()),
        );
    }

    let Some(s) = status else {
        return Zeroizing::new(
            "Daemon:      stopped\nHint:        运行 `vkey-cli start` 启动后台服务".to_string(),
        );
    };

    let state = if s.unlocked { "unlocked" } else { "locked" };
    let account = if s.email.trim().is_empty() {
        "(未登录)".to_string()
    } else {
        format!(
            "{} ({})",
            sanitize_terminal_text(&s.email),
            sanitize_terminal_text(&s.server_url)
        )
    };
    let pipe = match &s.agent_pipe {
        AgentPipeStatus::Listening { pipe_name } => {
            format!("listening ({})", sanitize_terminal_text(pipe_name))
        }
        AgentPipeStatus::Conflict {
            pipe_name,
            openssh_service_running,
            message,
        } => format!(
            "conflict ({}, openssh={openssh_service_running}): {}",
            sanitize_terminal_text(pipe_name),
            sanitize_terminal_text(message)
        ),
        AgentPipeStatus::Error { message } => {
            format!("error: {}", sanitize_terminal_text(message))
        }
    };
    let sync = match (s.last_sync_at, s.last_sync_failed) {
        (Some(ts), false) => format!("unix:{ts} (ok)"),
        (Some(ts), true) => format!("unix:{ts} (last attempt failed)"),
        (None, true) => "failed".to_string(),
        (None, false) => "never".to_string(),
    };
    let hello = if s.windows_hello_enabled {
        "enabled"
    } else if s.windows_hello_available {
        "available (disabled)"
    } else {
        "unavailable"
    };
    let cur_ver = vkey_core::format_display_version(&sanitize_terminal_text(
        &s.update.current_version,
    ));
    let cur_channel_tag = match s.update.current_channel {
        vkey_core::UpdateChannel::Stable => "",
        vkey_core::UpdateChannel::Snapshot => " [snapshot]",
    };
    let update = match &s.update.available_version {
        Some(ver) => {
            let avail_ver = vkey_core::format_display_version(&sanitize_terminal_text(ver));
            let avail_channel_tag = match s.update.available_channel {
                Some(ch) if ch != s.update.current_channel => format!(" [{}]", ch.as_str()),
                Some(vkey_core::UpdateChannel::Snapshot) => " [snapshot]".to_string(),
                _ => String::new(),
            };
            format!("{cur_ver}{cur_channel_tag} -> {avail_ver}{avail_channel_tag} available")
        }
        None => {
            if s.update.checked_channel.is_some() {
                format!("{cur_ver}{cur_channel_tag} (up to date)")
            } else {
                format!("{cur_ver}{cur_channel_tag}")
            }
        }
    };

    Zeroizing::new(format!(
        "Daemon:      running\n\
         Vault:       {state}\n\
         Account:     {account}\n\
         Items:       {} (SSH keys: {})\n\
         Last Sync:   {sync}\n\
         SSH Agent:   {pipe}\n\
         Win Hello:   {hello}\n\
         DPAPI Key:   {}\n\
         Version:     {update}",
        s.item_count,
        s.key_count,
        if s.has_dpapi_wrapped_key {
            "present"
        } else {
            "none"
        }
    ))
}

pub fn format_keys(
    keys: &[SshKeySummary],
    public_only: bool,
    json: bool,
    locked_hint: bool,
) -> Zeroizing<String> {
    if json {
        return Zeroizing::new(serde_json::to_string_pretty(keys).unwrap_or_else(|_| "[]".into()));
    }
    if public_only {
        return Zeroizing::new(
            keys.iter()
                .map(|k| k.public_key_openssh.as_str())
                .collect::<Vec<_>>()
                .join("\n"),
        );
    }
    if keys.is_empty() {
        if locked_hint {
            return Zeroizing::new(
                "未加载 SSH 密钥（保险库当前已锁定，请先运行 `vkey-cli unlock`）".to_string(),
            );
        }
        return Zeroizing::new("当前无已加载的 SSH 密钥".to_string());
    }

    let mut rows: Vec<[String; 4]> = Vec::with_capacity(keys.len() + 1);
    rows.push([
        "NAME".into(),
        "ALGORITHM".into(),
        "FINGERPRINT".into(),
        "ID".into(),
    ]);
    for k in keys {
        rows.push([
            sanitize_terminal_text(&k.name),
            sanitize_terminal_text(&k.algorithm),
            sanitize_terminal_text(&k.fingerprint),
            sanitize_terminal_text(&k.id),
        ]);
    }
    Zeroizing::new(render_table(&rows))
}

pub fn format_item_list(
    items: &[&VaultItemSummary],
    folders: &[VaultFolder],
    json: bool,
) -> Zeroizing<String> {
    if json {
        return Zeroizing::new(serde_json::to_string_pretty(items).unwrap_or_else(|_| "[]".into()));
    }
    if items.is_empty() {
        return Zeroizing::new("未找到匹配的保险库条目".to_string());
    }

    let folder_map: HashMap<&str, &str> = folders
        .iter()
        .map(|f| (f.id.as_str(), f.name.as_str()))
        .collect();

    let mut rows: Vec<[String; 5]> = Vec::with_capacity(items.len() + 1);
    rows.push([
        "ID".into(),
        "KIND".into(),
        "NAME".into(),
        "SUBTITLE".into(),
        "FOLDER".into(),
    ]);
    for item in items {
        let folder_name = item
            .folder_id
            .as_deref()
            .and_then(|fid| folder_map.get(fid).copied())
            .map(sanitize_terminal_text)
            .unwrap_or_else(|| "-".to_string());
        let safe_name = sanitize_terminal_text(&item.name);
        let name = if item.favorite {
            format!("* {safe_name}")
        } else {
            safe_name
        };
        rows.push([
            sanitize_terminal_text(&item.id),
            kind_cli_name(item.kind).to_string(),
            name,
            sanitize_terminal_text(&item.subtitle),
            folder_name,
        ]);
    }
    Zeroizing::new(render_table(&rows))
}

/// Dedicated JSON output DTO for `get --json` that masks sensitive fields unless `reveal` is true.
#[derive(Serialize)]
struct VaultItemJson<'a> {
    id: &'a str,
    kind: VaultItemKind,
    name: &'a str,
    folder_id: Option<&'a str>,
    favorite: bool,
    revision_date: Option<&'a str>,
    revealed: bool,
    notes: Option<&'a str>,
    username: Option<&'a str>,
    password: Option<&'a str>,
    totp_secret: Option<&'a str>,
    uris: &'a [String],
    cardholder_name: Option<&'a str>,
    card_brand: Option<&'a str>,
    card_number: Option<&'a str>,
    card_exp_month: Option<&'a str>,
    card_exp_year: Option<&'a str>,
    card_code: Option<&'a str>,
    identity_full_name: Option<&'a str>,
    identity_email: Option<&'a str>,
    identity_phone: Option<&'a str>,
    identity_company: Option<&'a str>,
    ssh_algorithm: Option<&'a str>,
    ssh_fingerprint: Option<&'a str>,
    ssh_public_key: Option<&'a str>,
}

fn mask_opt(val: Option<&str>, reveal: bool) -> Option<&str> {
    val.filter(|s| !s.is_empty())
        .map(|s| if reveal { s } else { MASKED_SECRET })
}

pub fn format_item_detail(item: &VaultItem, reveal: bool, json: bool) -> Zeroizing<String> {
    if json {
        let dto = VaultItemJson {
            id: &item.id,
            kind: item.kind,
            name: &item.name,
            folder_id: item.folder_id.as_deref(),
            favorite: item.favorite,
            revision_date: item.revision_date.as_deref(),
            revealed: reveal,
            notes: mask_opt(item.notes.as_deref(), reveal),
            username: item.username.as_deref(),
            password: mask_opt(item.password.as_deref(), reveal),
            totp_secret: mask_opt(item.totp_secret.as_deref(), reveal),
            uris: &item.uris,
            cardholder_name: item.cardholder_name.as_deref(),
            card_brand: item.card_brand.as_deref(),
            card_number: mask_opt(item.card_number.as_deref(), reveal),
            card_exp_month: item.card_exp_month.as_deref(),
            card_exp_year: item.card_exp_year.as_deref(),
            card_code: mask_opt(item.card_code.as_deref(), reveal),
            identity_full_name: item.identity_full_name.as_deref(),
            identity_email: item.identity_email.as_deref(),
            identity_phone: item.identity_phone.as_deref(),
            identity_company: item.identity_company.as_deref(),
            ssh_algorithm: item.ssh_algorithm.as_deref(),
            ssh_fingerprint: item.ssh_fingerprint.as_deref(),
            ssh_public_key: item.ssh_public_key.as_deref(),
        };
        return Zeroizing::new(serde_json::to_string_pretty(&dto).unwrap_or_else(|_| "{}".into()));
    }

    let mut out = Zeroizing::new(String::new());
    let push_prefix = |buf: &mut Zeroizing<String>, label: &str| {
        if !buf.is_empty() {
            buf.push('\n');
        }
        buf.push_str(label);
    };

    push_prefix(&mut out, "ID:          ");
    push_sanitized_terminal_text(&mut out, &item.id);
    push_prefix(&mut out, "Name:        ");
    push_sanitized_terminal_text(&mut out, &item.name);
    push_prefix(&mut out, "Kind:        ");
    let _ = write!(&mut *out, "{} ({})", kind_cli_name(item.kind), item.kind.label());
    if item.favorite {
        push_prefix(&mut out, "Favorite:    yes");
    }

    let mut has_masked_secret = false;

    match item.kind {
        VaultItemKind::Login => {
            if let Some(u) = &item.username
                && !u.is_empty()
            {
                push_prefix(&mut out, "Username:    ");
                push_sanitized_terminal_text(&mut out, u);
            }
            if let Some(p) = &item.password
                && !p.is_empty()
            {
                push_prefix(&mut out, "Password:    ");
                if reveal {
                    push_sanitized_terminal_text(&mut out, p);
                } else {
                    has_masked_secret = true;
                    out.push_str(MASKED_SECRET);
                }
            }
            if let Some(secret) = &item.totp_secret
                && !secret.trim().is_empty()
            {
                if reveal {
                    if let Some((code, rem)) = vkey_core::compute_totp_now(secret) {
                        let code = Zeroizing::new(code);
                        push_prefix(&mut out, "TOTP:        ");
                        let _ = write!(&mut *out, "{} ({rem}s remaining)", code.as_str());
                    } else {
                        push_prefix(&mut out, "TOTP Secret: ");
                        push_sanitized_terminal_text(&mut out, secret);
                    }
                } else {
                    has_masked_secret = true;
                    push_prefix(&mut out, "TOTP:        ");
                    out.push_str(MASKED_SECRET);
                    out.push_str(" (使用 `vkey-cli totp` 或 `--reveal` 查看)");
                }
            }
            for (idx, uri) in item.uris.iter().enumerate() {
                if idx == 0 {
                    push_prefix(&mut out, "URI:         ");
                } else {
                    push_prefix(&mut out, "             ");
                }
                push_sanitized_terminal_text(&mut out, uri);
            }
        }
        VaultItemKind::SecureNote => {}
        VaultItemKind::Card => {
            if let Some(v) = &item.cardholder_name {
                push_prefix(&mut out, "Cardholder:  ");
                push_sanitized_terminal_text(&mut out, v);
            }
            if let Some(v) = &item.card_brand {
                push_prefix(&mut out, "Brand:       ");
                push_sanitized_terminal_text(&mut out, v);
            }
            if let Some(v) = &item.card_number
                && !v.is_empty()
            {
                push_prefix(&mut out, "Number:      ");
                if reveal {
                    push_sanitized_terminal_text(&mut out, v);
                } else {
                    has_masked_secret = true;
                    out.push_str(MASKED_SECRET);
                }
            }
            if item.card_exp_month.is_some() || item.card_exp_year.is_some() {
                push_prefix(&mut out, "Expiry:      ");
                push_sanitized_terminal_text(
                    &mut out,
                    item.card_exp_month.as_deref().unwrap_or("--"),
                );
                out.push('/');
                push_sanitized_terminal_text(
                    &mut out,
                    item.card_exp_year.as_deref().unwrap_or("----"),
                );
            }
            if let Some(v) = &item.card_code
                && !v.is_empty()
            {
                push_prefix(&mut out, "Code:        ");
                if reveal {
                    push_sanitized_terminal_text(&mut out, v);
                } else {
                    has_masked_secret = true;
                    out.push_str(MASKED_SECRET);
                }
            }
        }
        VaultItemKind::Identity => {
            if let Some(v) = &item.identity_full_name {
                push_prefix(&mut out, "Full Name:   ");
                push_sanitized_terminal_text(&mut out, v);
            }
            if let Some(v) = &item.identity_email {
                push_prefix(&mut out, "Email:       ");
                push_sanitized_terminal_text(&mut out, v);
            }
            if let Some(v) = &item.identity_phone {
                push_prefix(&mut out, "Phone:       ");
                push_sanitized_terminal_text(&mut out, v);
            }
            if let Some(v) = &item.identity_company {
                push_prefix(&mut out, "Company:     ");
                push_sanitized_terminal_text(&mut out, v);
            }
        }
        VaultItemKind::SshKey => {
            if let Some(v) = &item.ssh_algorithm {
                push_prefix(&mut out, "Algorithm:   ");
                push_sanitized_terminal_text(&mut out, v);
            }
            if let Some(v) = &item.ssh_fingerprint {
                push_prefix(&mut out, "Fingerprint: ");
                push_sanitized_terminal_text(&mut out, v);
            }
            if let Some(v) = &item.ssh_public_key {
                push_prefix(&mut out, "Public Key:  ");
                push_sanitized_terminal_text(&mut out, v);
            }
        }
    }

    if let Some(notes) = &item.notes
        && !notes.is_empty()
    {
        push_prefix(&mut out, "Notes:       ");
        if reveal {
            push_sanitized_terminal_text(&mut out, notes);
        } else {
            has_masked_secret = true;
            out.push_str(MASKED_SECRET);
        }
    }

    if !reveal && has_masked_secret {
        push_prefix(
            &mut out,
            "Hint:        使用 `--reveal` 显示明文，或 `--field <字段>` 提取单个值",
        );
    }

    out
}

#[derive(Serialize)]
struct TotpJson<'a> {
    id: &'a str,
    name: &'a str,
    code: &'a str,
    remaining_seconds: u64,
}

pub fn format_totp(
    item: &VaultItem,
    mut code: Zeroizing<String>,
    remaining: u64,
    raw: bool,
    json: bool,
) -> Zeroizing<String> {
    if json {
        code.retain(|c| c != ' ');
        let payload = TotpJson {
            id: &item.id,
            name: &item.name,
            code: code.as_str(),
            remaining_seconds: remaining,
        };
        return Zeroizing::new(
            serde_json::to_string_pretty(&payload).unwrap_or_else(|_| "{}".into()),
        );
    }
    if raw {
        code.retain(|c| c != ' ');
        code
    } else {
        let mut out = Zeroizing::new(String::with_capacity(code.len() + 20));
        let _ = write!(&mut *out, "{} ({remaining}s remaining)", code.as_str());
        out
    }
}

pub fn format_ok_message(message: &str, json: bool) -> Zeroizing<String> {
    if json {
        Zeroizing::new(
            serde_json::to_string_pretty(&serde_json::json!({
                "ok": true,
                "message": message,
            }))
            .unwrap_or_else(|_| "{}".into()),
        )
    } else {
        Zeroizing::new(sanitize_terminal_text(message))
    }
}

fn render_table<const N: usize>(rows: &[[String; N]]) -> String {
    let mut widths = [0usize; N];
    for row in rows {
        for (i, cell) in row.iter().enumerate() {
            widths[i] = widths[i].max(UnicodeWidthStr::width(cell.as_str()));
        }
    }

    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        let mut line = String::new();
        for (i, cell) in row.iter().enumerate() {
            if i > 0 {
                line.push_str("  ");
            }
            line.push_str(cell);
            if i + 1 < N {
                let pad = widths[i].saturating_sub(UnicodeWidthStr::width(cell.as_str()));
                for _ in 0..pad {
                    line.push(' ');
                }
            }
        }
        out.push(line);
    }
    out.join("\n")
}
