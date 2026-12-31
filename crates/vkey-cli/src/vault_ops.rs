use std::collections::HashMap;
use vkey_core::{VaultFolder, VaultItem, VaultItemKind, VaultItemSummary, compute_totp_now};
use zeroize::Zeroizing;

use crate::client::{CliError, format_ambiguous_candidates};

pub const SUPPORTED_FIELDS: &str = "id, name, kind, username, password, totp, totp_secret, uri, uris, notes, cardholder, card_brand, card_number, card_exp, card_code, identity_full_name, identity_email, identity_phone, identity_company, ssh_algorithm, ssh_fingerprint, ssh_public_key";

#[derive(Debug, Default, Clone)]
pub struct ItemFilter<'a> {
    pub kind: Option<VaultItemKind>,
    pub folder: Option<&'a str>,
    pub favorites_only: bool,
    pub query: Option<&'a str>,
}

/// Filters vault summaries by kind, folder (ID or Unicode case-insensitive name), favorite flag, and query.
pub fn filter_items<'a>(
    items: &'a [VaultItemSummary],
    folders: &[VaultFolder],
    filter: &ItemFilter<'_>,
) -> Vec<&'a VaultItemSummary> {
    let folder_map: HashMap<&str, &str> = folders
        .iter()
        .map(|f| (f.id.as_str(), f.name.as_str()))
        .collect();

    let resolved_folder_ids: Option<Vec<&str>> = filter.folder.map(|target| {
        let target_trimmed = target.trim();
        let target_lower = target_trimmed.to_lowercase();
        let mut ids = Vec::new();
        for f in folders {
            if f.id == target_trimmed || f.name.to_lowercase() == target_lower {
                ids.push(f.id.as_str());
            }
        }
        ids
    });

    let query_lower = filter
        .query
        .map(|q| q.trim().to_lowercase())
        .filter(|q| !q.is_empty());

    items
        .iter()
        .filter(|item| {
            if let Some(kind) = filter.kind
                && item.kind != kind
            {
                return false;
            }
            if filter.favorites_only && !item.favorite {
                return false;
            }
            if let Some(ref folder_ids) = resolved_folder_ids {
                match item.folder_id.as_deref() {
                    Some(fid) if folder_ids.contains(&fid) => {}
                    _ => return false,
                }
            }
            if let Some(ref q) = query_lower {
                let folder_name = item
                    .folder_id
                    .as_deref()
                    .and_then(|fid| folder_map.get(fid).copied())
                    .unwrap_or("");
                let matched = item.name.to_lowercase().contains(q)
                    || item.subtitle.to_lowercase().contains(q)
                    || item.id.to_lowercase().contains(q)
                    || folder_name.to_lowercase().contains(q)
                    || item
                        .ssh_fingerprint
                        .as_deref()
                        .is_some_and(|fp| fp.to_lowercase().contains(q));
                if !matched {
                    return false;
                }
            }
            true
        })
        .collect()
}

/// Resolves a user-supplied `<target>` (exact ID or Unicode case-insensitive exact name) to a unique item ID.
pub fn resolve_item_id(items: &[VaultItemSummary], target: &str) -> Result<String, CliError> {
    let trimmed = target.trim();
    if trimmed.is_empty() {
        return Err(CliError::NotFound(target.to_string()));
    }

    if let Some(exact_id) = items.iter().find(|item| item.id == trimmed) {
        return Ok(exact_id.id.clone());
    }

    let lower = trimmed.to_lowercase();
    let name_matches: Vec<&VaultItemSummary> = items
        .iter()
        .filter(|item| item.name.to_lowercase() == lower)
        .collect();

    match name_matches.len() {
        0 => Err(CliError::NotFound(trimmed.to_string())),
        1 => Ok(name_matches[0].id.clone()),
        _ => Err(CliError::AmbiguousItem(format_ambiguous_candidates(
            &name_matches,
        ))),
    }
}

/// Extracts a single field from a `VaultItem` into a `Zeroizing<String>` for `--field` scripting output.
pub fn extract_field(item: &VaultItem, field: &str) -> Result<Zeroizing<String>, CliError> {
    let normalized = field.trim().to_ascii_lowercase();
    let opt = |val: Option<&str>| -> Result<Zeroizing<String>, CliError> {
        val.filter(|s| !s.is_empty())
            .map(|s| Zeroizing::new(s.to_owned()))
            .ok_or_else(|| CliError::MissingField {
                item: item.name.clone(),
                field: field.to_string(),
            })
    };

    match normalized.as_str() {
        "id" => Ok(Zeroizing::new(item.id.clone())),
        "name" => Ok(Zeroizing::new(item.name.clone())),
        "kind" => Ok(Zeroizing::new(kind_cli_name(item.kind).to_string())),
        "username" => opt(item.username.as_deref()),
        "password" => opt(item.password.as_deref()),
        "totp" => {
            let secret = item
                .totp_secret
                .as_deref()
                .filter(|s| !s.trim().is_empty())
                .ok_or_else(|| CliError::MissingField {
                    item: item.name.clone(),
                    field: field.to_string(),
                })?;
            let (code, _) = compute_totp_now(secret).ok_or_else(|| {
                CliError::Message(format!("条目 `{}` 的 TOTP 密钥无效", item.name))
            })?;
            let mut code = Zeroizing::new(code);
            code.retain(|c| c != ' ');
            Ok(code)
        }
        "totp_secret" => opt(item.totp_secret.as_deref()),
        "uri" => opt(item.uris.first().map(String::as_str)),
        "uris" => {
            if item.uris.is_empty() {
                Err(CliError::MissingField {
                    item: item.name.clone(),
                    field: field.to_string(),
                })
            } else {
                Ok(Zeroizing::new(item.uris.join("\n")))
            }
        }
        "notes" => opt(item.notes.as_deref()),
        "cardholder" | "cardholder_name" => opt(item.cardholder_name.as_deref()),
        "card_brand" => opt(item.card_brand.as_deref()),
        "card_number" => opt(item.card_number.as_deref()),
        "card_exp" => {
            let m = item.card_exp_month.as_deref().unwrap_or("");
            let y = item.card_exp_year.as_deref().unwrap_or("");
            if m.is_empty() && y.is_empty() {
                Err(CliError::MissingField {
                    item: item.name.clone(),
                    field: field.to_string(),
                })
            } else {
                Ok(Zeroizing::new(format!("{m}/{y}")))
            }
        }
        "card_code" | "cvv" => opt(item.card_code.as_deref()),
        "identity_full_name" | "full_name" => opt(item.identity_full_name.as_deref()),
        "identity_email" | "email" => opt(item.identity_email.as_deref()),
        "identity_phone" | "phone" => opt(item.identity_phone.as_deref()),
        "identity_company" | "company" => opt(item.identity_company.as_deref()),
        "ssh_algorithm" => opt(item.ssh_algorithm.as_deref()),
        "ssh_fingerprint" => opt(item.ssh_fingerprint.as_deref()),
        "ssh_public_key" | "public_key" => opt(item.ssh_public_key.as_deref()),
        _ => Err(CliError::InvalidField {
            field: field.to_string(),
            supported: SUPPORTED_FIELDS,
        }),
    }
}

pub fn kind_cli_name(kind: VaultItemKind) -> &'static str {
    match kind {
        VaultItemKind::Login => "login",
        VaultItemKind::SecureNote => "note",
        VaultItemKind::Card => "card",
        VaultItemKind::Identity => "identity",
        VaultItemKind::SshKey => "ssh",
    }
}
