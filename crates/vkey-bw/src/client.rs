use crate::crypto::{CryptoError, decrypt_enc_string, decrypt_string};
use crate::kdf::{
    KdfConfig, KdfError, derive_master_key, derive_master_password_hash, stretch_master_key,
};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD as B64_URL};
use reqwest::header::{HeaderMap, HeaderValue};
use reqwest::{Client, Url, redirect};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tracing::warn;
use vkey_core::{SshKeyEntry, UserSymmetricKey, VaultFolder, VaultItem, VaultItemKind};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// Bitwarden cipher item type for SSH Keys (`type == 5`).
pub const CIPHER_TYPE_SSH_KEY: u8 = 5;

#[derive(Debug, Error)]
pub enum BitwardenError {
    #[error("HTTP request failed: {0}")]
    Http(#[from] reqwest::Error),
    #[error("KDF error: {0}")]
    Kdf(#[from] KdfError),
    #[error("crypto error: {0}")]
    Crypto(#[from] CryptoError),
    #[error("server returned error ({status}): {message}")]
    Server { status: u16, message: String },
    #[error("refresh token rejected ({status}): {message}")]
    RefreshTokenRejected { status: u16, message: String },
    #[error("invalid decrypted user key length (expected 64 bytes)")]
    InvalidUserKeyLength,
    #[error("two-factor authentication required (providers: {providers:?})")]
    TwoFactorRequired { providers: Vec<String> },
    #[error("invalid server URL: {0}")]
    InvalidUrl(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerEndpoints {
    pub identity_base: String,
    pub api_base: String,
}

fn is_allowed_transport_url(url: &Url) -> bool {
    match url.scheme() {
        "https" => url.host_str().is_some(),
        "http" => match url.host_str() {
            Some(host) if host.eq_ignore_ascii_case("localhost") => true,
            Some(host) => {
                let unbracketed = host
                    .strip_prefix('[')
                    .and_then(|s| s.strip_suffix(']'))
                    .unwrap_or(host);
                unbracketed
                    .parse::<std::net::IpAddr>()
                    .is_ok_and(|ip| ip.is_loopback())
            }
            None => false,
        },
        _ => false,
    }
}

impl ServerEndpoints {
    /// Resolves official Bitwarden cloud endpoints or self-hosted Vaultwarden/Bitwarden URLs.
    /// Parses the URL and strictly rejects non-loopback plaintext `http://` or non-HTTP(S) schemes.
    pub fn from_server_url(raw: &str) -> Result<Self, BitwardenError> {
        let trimmed = raw.trim().trim_end_matches('/');
        if trimmed.is_empty() {
            return Err(BitwardenError::InvalidUrl(raw.to_string()));
        }
        let parsed = Url::parse(trimmed)
            .map_err(|e| BitwardenError::InvalidUrl(format!("服务器地址格式无效 ({e}): {raw}")))?;
        if !is_allowed_transport_url(&parsed) {
            return Err(BitwardenError::InvalidUrl(format!(
                "仅允许 https://（或本机 localhost/127.0.0.1/[::1]）服务器地址: {raw}"
            )));
        }
        let lower = trimmed.to_lowercase();
        if lower == "https://vault.bitwarden.com" || lower == "https://bitwarden.com" {
            return Ok(Self {
                identity_base: "https://identity.bitwarden.com".to_string(),
                api_base: "https://api.bitwarden.com".to_string(),
            });
        }
        if lower == "https://vault.bitwarden.eu" || lower == "https://bitwarden.eu" {
            return Ok(Self {
                identity_base: "https://identity.bitwarden.eu".to_string(),
                api_base: "https://api.bitwarden.eu".to_string(),
            });
        }
        Ok(Self {
            identity_base: format!("{trimmed}/identity"),
            api_base: format!("{trimmed}/api"),
        })
    }
}

#[derive(Deserialize, Zeroize, ZeroizeOnDrop)]
struct TokenSuccessResponse {
    access_token: String,
    #[serde(default)]
    refresh_token: Option<String>,
    #[serde(rename = "Key")]
    key: String,
}

#[derive(Deserialize, Zeroize, ZeroizeOnDrop)]
struct RefreshTokenResponse {
    access_token: String,
    #[serde(default)]
    refresh_token: Option<String>,
}

#[derive(Deserialize, Zeroize, ZeroizeOnDrop)]
struct RefreshErrorResponse {
    error: Option<String>,
}

#[derive(Debug, Deserialize)]
struct TokenErrorModel {
    message: Option<String>,
}

#[derive(Debug, Deserialize)]
struct TokenErrorResponse {
    error: Option<String>,
    error_description: Option<String>,
    message: Option<String>,
    #[serde(rename = "errorModel")]
    error_model: Option<TokenErrorModel>,
    #[serde(rename = "TwoFactorProviders")]
    two_factor_providers: Option<Vec<serde_json::Value>>,
}

impl TokenErrorResponse {
    fn best_message(&self) -> Option<String> {
        let candidates = [
            self.error_description.as_deref(),
            self.message.as_deref(),
            self.error_model
                .as_ref()
                .and_then(|m| m.message.as_deref()),
            self.error.as_deref(),
        ];
        candidates
            .into_iter()
            .flatten()
            .map(str::trim)
            .find(|s| !s.is_empty())
            .map(str::to_string)
    }
}

fn deserialize_null_default<'de, D, T>(deserializer: D) -> Result<T, D::Error>
where
    T: Default + Deserialize<'de>,
    D: serde::Deserializer<'de>,
{
    Ok(Option::deserialize(deserializer)?.unwrap_or_default())
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SyncResponse {
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub folders: Vec<RawFolder>,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub ciphers: Vec<RawCipher>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RawFolder {
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub id: String,
    pub name: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RawCipher {
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub id: String,
    #[serde(rename = "type")]
    pub cipher_type: u8,
    pub organization_id: Option<String>,
    pub folder_id: Option<String>,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub favorite: bool,
    pub revision_date: Option<String>,
    /// Optional per-item encrypted symmetric key (Bitwarden individual cipher key).
    pub key: Option<String>,
    pub name: Option<String>,
    pub notes: Option<String>,
    pub deleted_date: Option<String>,
    pub login: Option<RawLogin>,
    pub card: Option<RawCard>,
    pub identity: Option<RawIdentity>,
    pub ssh_key: Option<RawSshKey>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RawLogin {
    pub username: Option<String>,
    pub password: Option<String>,
    pub totp: Option<String>,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub uris: Vec<RawLoginUri>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RawLoginUri {
    pub uri: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RawCard {
    pub cardholder_name: Option<String>,
    pub brand: Option<String>,
    pub number: Option<String>,
    pub exp_month: Option<String>,
    pub exp_year: Option<String>,
    pub code: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RawIdentity {
    pub first_name: Option<String>,
    pub last_name: Option<String>,
    pub email: Option<String>,
    pub phone: Option<String>,
    pub company: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RawSshKey {
    pub private_key: Option<String>,
    pub public_key: Option<String>,
    pub key_fingerprint: Option<String>,
}

pub struct LoginOutcome {
    pub access_token: Zeroizing<String>,
    pub refresh_token: Option<Zeroizing<String>>,
    pub user_key: UserSymmetricKey,
}

pub struct RefreshTokenOutcome {
    pub access_token: Zeroizing<String>,
    pub refresh_token: Option<Zeroizing<String>>,
}

fn sanitize_error_message(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return "服务端未返回错误详情".to_string();
    }
    let lower = trimmed.to_ascii_lowercase();
    if lower.starts_with("<!doctype") || lower.starts_with("<html") || lower.contains("<body") {
        return "服务端返回非 JSON 错误页面".to_string();
    }
    const MAX_CHARS: usize = 200;
    let cleaned: String = trimmed
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .take(MAX_CHARS)
        .collect();
    if trimmed.chars().count() > MAX_CHARS {
        format!("{cleaned}…")
    } else {
        cleaned
    }
}

fn map_refresh_error(status: u16, error_code: Option<&str>) -> BitwardenError {
    if matches!(status, 400 | 401 | 403)
        && let Some(code) = error_code.map(|c| c.trim().to_ascii_lowercase())
    {
        match code.as_str() {
            "invalid_grant" => {
                return BitwardenError::RefreshTokenRejected {
                    status,
                    message: "刷新令牌已失效或已被撤销 (invalid_grant)".to_string(),
                };
            }
            "invalid_token" => {
                return BitwardenError::RefreshTokenRejected {
                    status,
                    message: "刷新令牌无效 (invalid_token)".to_string(),
                };
            }
            "invalid_client" | "unauthorized_client" => {
                return BitwardenError::Server {
                    status,
                    message: "客户端 OAuth2 配置被服务端拒绝，请检查服务器兼容性".to_string(),
                };
            }
            "access_denied" => {
                return BitwardenError::Server {
                    status,
                    message: "服务端拒绝刷新访问令牌请求 (access_denied)".to_string(),
                };
            }
            _ => {}
        }
    }
    if status == 401 {
        return BitwardenError::Server {
            status,
            message: "令牌刷新请求被认证网关拒绝（HTTP 401）".to_string(),
        };
    }
    BitwardenError::Server {
        status,
        message: format!("令牌刷新请求失败（HTTP {status}）"),
    }
}

pub struct BitwardenClient {
    http: Client,
    identity_http: Client,
    endpoints: ServerEndpoints,
}

impl BitwardenClient {
    pub fn new(server_url: &str) -> Result<Self, BitwardenError> {
        let endpoints = ServerEndpoints::from_server_url(server_url)?;
        // Bitwarden / Vaultwarden hides `type == 5` (SSH Key) ciphers from `/api/sync` unless
        // the client advertises a modern `Bitwarden-Client-Name` and `Bitwarden-Client-Version`.
        let mut headers = HeaderMap::new();
        headers.insert("Bitwarden-Client-Name", HeaderValue::from_static("desktop"));
        headers.insert(
            "Bitwarden-Client-Version",
            HeaderValue::from_static("2025.12.0"),
        );
        let http = Client::builder()
            .user_agent("Bitwarden_Desktop/2025.12.0 (Windows; vkey/0.1.0)")
            .default_headers(headers.clone())
            .redirect(redirect::Policy::custom(|attempt| {
                if attempt.previous().len() >= 5 {
                    attempt.error("too many redirects")
                } else if !is_allowed_transport_url(attempt.url()) {
                    attempt.error("redirect blocked: insecure non-HTTPS transport")
                } else if attempt
                    .previous()
                    .iter()
                    .any(|prev| prev.scheme() == "https")
                    && attempt.url().scheme() != "https"
                {
                    attempt.error("redirect blocked: HTTPS downgrade prohibited")
                } else if attempt
                    .previous()
                    .first()
                    .is_some_and(|orig| orig.origin() != attempt.url().origin())
                {
                    attempt.error("redirect blocked: cross-origin redirect prohibited")
                } else {
                    attempt.follow()
                }
            }))
            .build()?;
        // Never follow redirects on identity/token endpoints to prevent POSTing master password
        // hashes or long-lived refresh tokens to an untrusted redirect target.
        let identity_http = Client::builder()
            .user_agent("Bitwarden_Desktop/2025.12.0 (Windows; vkey/0.1.0)")
            .default_headers(headers)
            .redirect(redirect::Policy::none())
            .build()?;
        Ok(Self {
            http,
            identity_http,
            endpoints,
        })
    }

    pub async fn prelogin(&self, email: &str) -> Result<KdfConfig, BitwardenError> {
        let url = format!("{}/accounts/prelogin", self.endpoints.identity_base);
        let resp = self
            .identity_http
            .post(&url)
            .json(&serde_json::json!({ "email": email.trim() }))
            .send()
            .await?;

        let status = resp.status();
        if !status.is_success() {
            let message = resp.text().await.unwrap_or_default();
            return Err(BitwardenError::Server {
                status: status.as_u16(),
                message,
            });
        }
        let body = resp.text().await?;
        serde_json::from_str::<KdfConfig>(&body).map_err(|e| BitwardenError::Server {
            status: status.as_u16(),
            message: format!("解析 prelogin 响应失败: {e}"),
        })
    }

    /// Performs prelogin KDF derivation (offloaded to `spawn_blocking` to avoid stalling
    /// the daemon's single-threaded Tokio event loop), `/identity/connect/token` authentication,
    /// and decrypts the protected 64-byte user symmetric key.
    pub async fn login(
        &self,
        email: &str,
        master_password: &str,
        device_id: &str,
        totp_code: Option<&str>,
    ) -> Result<LoginOutcome, BitwardenError> {
        let kdf_cfg = self.prelogin(email).await?;
        let pw_owned = Zeroizing::new(master_password.to_string());
        let email_owned = email.to_string();

        let (password_hash, stretched_key) = tokio::task::spawn_blocking(move || {
            let master_key = derive_master_key(&pw_owned, &email_owned, &kdf_cfg)?;
            let password_hash = derive_master_password_hash(&master_key, &pw_owned);
            let stretched_key = stretch_master_key(&master_key)?;
            Ok::<_, KdfError>((password_hash, stretched_key))
        })
        .await
        .map_err(|e| BitwardenError::Kdf(KdfError::InvalidParameters(e.to_string())))??;

        let url = format!("{}/connect/token", self.endpoints.identity_base);
        let auth_email_hdr = B64_URL.encode(email.trim().to_lowercase().as_bytes());
        let device_type = if cfg!(windows) { "6" } else { "8" };
        let mut form: Vec<(&str, Zeroizing<String>)> = vec![
            ("grant_type", Zeroizing::new("password".to_string())),
            ("username", Zeroizing::new(email.trim().to_string())),
            ("password", password_hash),
            ("scope", Zeroizing::new("api offline_access".to_string())),
            ("client_id", Zeroizing::new("desktop".to_string())),
            ("deviceType", Zeroizing::new(device_type.to_string())),
            ("deviceIdentifier", Zeroizing::new(device_id.to_string())),
            ("deviceName", Zeroizing::new("vkey".to_string())),
        ];

        if let Some(code) = totp_code.map(str::trim).filter(|c| !c.is_empty()) {
            form.push(("twoFactorToken", Zeroizing::new(code.to_string())));
            form.push(("twoFactorProvider", Zeroizing::new("0".to_string())));
            form.push(("twoFactorRemember", Zeroizing::new("0".to_string())));
        }

        let form_refs: Vec<(&str, &str)> = form.iter().map(|(k, v)| (*k, v.as_str())).collect();
        let resp = self
            .identity_http
            .post(&url)
            .header("Auth-Email", auth_email_hdr)
            .form(&form_refs)
            .send()
            .await?;
        drop(form_refs);
        drop(form);

        let status = resp.status();
        let status_u16 = status.as_u16();
        if status.is_redirection() {
            return Err(BitwardenError::Server {
                status: status_u16,
                message: "登录请求被服务端重定向，已出于安全原因拒绝跟随".to_string(),
            });
        }
        let body = Zeroizing::new(resp.text().await?);

        if !status.is_success() {
            if let Ok(err_resp) = serde_json::from_str::<TokenErrorResponse>(&body) {
                if let Some(providers) = err_resp
                    .two_factor_providers
                    .as_ref()
                    .filter(|p| !p.is_empty())
                {
                    let list = providers
                        .iter()
                        .map(|v| match v {
                            serde_json::Value::String(s) => s.clone(),
                            other => other.to_string(),
                        })
                        .collect();
                    return Err(BitwardenError::TwoFactorRequired { providers: list });
                }
                let message = err_resp
                    .best_message()
                    .map(|m| sanitize_error_message(&m))
                    .unwrap_or_else(|| format!("登录失败（HTTP {status_u16}）"));
                return Err(BitwardenError::Server {
                    status: status_u16,
                    message,
                });
            }
            return Err(BitwardenError::Server {
                status: status_u16,
                message: format!("登录失败（HTTP {status_u16}）"),
            });
        }

        let mut token_resp: TokenSuccessResponse =
            serde_json::from_str(&body).map_err(|e| BitwardenError::Server {
                status: status_u16,
                message: format!(
                    "登录响应 JSON 格式无效 (line {}, col {})",
                    e.line(),
                    e.column()
                ),
            })?;

        let raw_user_key = decrypt_enc_string(&token_resp.key, &stretched_key)?;
        let user_key = UserSymmetricKey::from_bytes(&raw_user_key)
            .ok_or(BitwardenError::InvalidUserKeyLength)?;

        let access_token = Zeroizing::new(std::mem::take(&mut token_resp.access_token));
        let refresh_token = token_resp
            .refresh_token
            .take()
            .map(Zeroizing::new)
            .filter(|rt| !rt.trim().is_empty());

        Ok(LoginOutcome {
            access_token,
            refresh_token,
            user_key,
        })
    }

    /// Exchanges a long-lived `refresh_token` for a fresh short-lived `access_token`
    /// via `POST /identity/connect/token` (`grant_type=refresh_token`).
    pub async fn refresh_access_token(
        &self,
        refresh_token: &str,
    ) -> Result<RefreshTokenOutcome, BitwardenError> {
        if refresh_token.trim().is_empty() {
            return Err(BitwardenError::RefreshTokenRejected {
                status: 400,
                message: "缺少有效的 refresh_token".to_string(),
            });
        }

        let url = format!("{}/connect/token", self.endpoints.identity_base);
        let form: [(&str, Zeroizing<String>); 3] = [
            ("grant_type", Zeroizing::new("refresh_token".to_string())),
            ("client_id", Zeroizing::new("desktop".to_string())),
            ("refresh_token", Zeroizing::new(refresh_token.to_string())),
        ];
        let form_refs: Vec<(&str, &str)> = form.iter().map(|(k, v)| (*k, v.as_str())).collect();

        let resp = self
            .identity_http
            .post(&url)
            .form(&form_refs)
            .send()
            .await?;
        drop(form_refs);
        drop(form);

        let status = resp.status();
        let status_u16 = status.as_u16();
        if status.is_redirection() {
            return Err(BitwardenError::Server {
                status: status_u16,
                message: "令牌刷新请求被服务端重定向，已出于安全原因拒绝跟随".to_string(),
            });
        }

        let body = Zeroizing::new(resp.text().await?);

        if !status.is_success() {
            let err_code = serde_json::from_str::<RefreshErrorResponse>(&body)
                .ok()
                .and_then(|r| r.error.clone());
            return Err(map_refresh_error(status_u16, err_code.as_deref()));
        }

        let mut token_resp: RefreshTokenResponse =
            serde_json::from_str(&body).map_err(|e| BitwardenError::Server {
                status: status_u16,
                message: format!(
                    "刷新令牌响应 JSON 格式无效 (line {}, col {})",
                    e.line(),
                    e.column()
                ),
            })?;

        if token_resp.access_token.trim().is_empty() {
            return Err(BitwardenError::Server {
                status: status_u16,
                message: "refresh token response returned empty access_token".to_string(),
            });
        }

        let access_token = Zeroizing::new(std::mem::take(&mut token_resp.access_token));
        let next_refresh_token = token_resp
            .refresh_token
            .take()
            .map(Zeroizing::new)
            .filter(|rt| !rt.trim().is_empty());

        Ok(RefreshTokenOutcome {
            access_token,
            refresh_token: next_refresh_token,
        })
    }

    /// Calls `GET /api/sync` and returns non-deleted personal ciphers (all 5 types) and folders
    /// still in encrypted form for safe local ciphertext caching.
    pub async fn fetch_encrypted_vault(
        &self,
        access_token: &str,
    ) -> Result<SyncResponse, BitwardenError> {
        let url = format!("{}/sync", self.endpoints.api_base);
        let resp = self
            .http
            .get(&url)
            .bearer_auth(access_token)
            .send()
            .await?;

        let status = resp.status();
        if !status.is_success() {
            let message = resp.text().await.unwrap_or_default();
            return Err(BitwardenError::Server {
                status: status.as_u16(),
                message,
            });
        }

        let body = resp.text().await?;
        let mut sync_data: SyncResponse =
            serde_json::from_str(&body).map_err(|e| BitwardenError::Server {
                status: status.as_u16(),
                message: format!("解析 /api/sync 响应失败: {e}"),
            })?;
        sync_data
            .ciphers
            .retain(|c| c.deleted_date.is_none() && c.organization_id.is_none());
        Ok(sync_data)
    }

    /// Calls `GET /api/sync` and returns ONLY the encrypted `type == 5` non-deleted SSH Key ciphers.
    pub async fn fetch_encrypted_ssh_ciphers(
        &self,
        access_token: &str,
    ) -> Result<SyncResponse, BitwardenError> {
        let mut sync_data = self.fetch_encrypted_vault(access_token).await?;
        sync_data
            .ciphers
            .retain(|c| c.cipher_type == CIPHER_TYPE_SSH_KEY);
        Ok(sync_data)
    }

    /// Calls `GET /api/sync` and filters strictly for non-deleted `type == 5` (SSH Key) ciphers.
    pub async fn sync_ssh_keys(
        &self,
        access_token: &str,
        user_key: &UserSymmetricKey,
    ) -> Result<Vec<SshKeyEntry>, BitwardenError> {
        let sync_data = self.fetch_encrypted_ssh_ciphers(access_token).await?;
        Ok(extract_ssh_keys(sync_data, user_key))
    }
}

fn dec_opt(enc: Option<&str>, key: &UserSymmetricKey) -> Option<String> {
    enc.and_then(|s| decrypt_string(s, key).ok())
        .map(|z| z.to_string())
        .filter(|s| !s.is_empty())
}

/// Decrypts folders, all 5 Bitwarden cipher types (`Login`, `SecureNote`, `Card`, `Identity`, `SshKey`),
/// and builds `SshKeyEntry` instances for `type == 5` ciphers to serve via the SSH Agent.
pub fn extract_vault_data(
    sync_data: SyncResponse,
    user_key: &UserSymmetricKey,
) -> (Vec<VaultFolder>, Vec<VaultItem>, Vec<SshKeyEntry>) {
    let folders: Vec<VaultFolder> = sync_data
        .folders
        .into_iter()
        .filter_map(|f| {
            let name = dec_opt(f.name.as_deref(), user_key)?;
            Some(VaultFolder { id: f.id, name })
        })
        .collect();

    let mut items = Vec::new();
    let mut ssh_keys = Vec::new();

    for cipher in sync_data.ciphers {
        if cipher.deleted_date.is_some() || cipher.organization_id.is_some() {
            continue;
        }
        let Some(kind) = VaultItemKind::from_cipher_type(cipher.cipher_type) else {
            continue;
        };

        let item_key_owned = match cipher.key.as_deref() {
            Some(enc_item_key) if !enc_item_key.trim().is_empty() => {
                match decrypt_enc_string(enc_item_key, user_key)
                    .ok()
                    .and_then(|raw| UserSymmetricKey::from_bytes(&raw))
                {
                    Some(k) => Some(k),
                    None => {
                        warn!(cipher_id = %cipher.id, "failed to unwrap per-item cipher key");
                        continue;
                    }
                }
            }
            _ => None,
        };
        let eff_key = item_key_owned.as_ref().unwrap_or(user_key);

        let name = dec_opt(cipher.name.as_deref(), eff_key).unwrap_or_else(|| cipher.id.clone());
        let notes = dec_opt(cipher.notes.as_deref(), eff_key);

        let mut item = VaultItem {
            id: cipher.id.clone(),
            kind,
            name: name.clone(),
            folder_id: cipher.folder_id.clone(),
            favorite: cipher.favorite,
            revision_date: cipher.revision_date.clone(),
            notes,
            username: None,
            password: None,
            totp_secret: None,
            uris: Vec::new(),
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

        match kind {
            VaultItemKind::Login => {
                if let Some(login) = cipher.login {
                    item.username = dec_opt(login.username.as_deref(), eff_key);
                    item.password = dec_opt(login.password.as_deref(), eff_key);
                    item.totp_secret = dec_opt(login.totp.as_deref(), eff_key);
                    item.uris = login
                        .uris
                        .into_iter()
                        .filter_map(|u| dec_opt(u.uri.as_deref(), eff_key))
                        .collect();
                }
                items.push(item);
            }
            VaultItemKind::SecureNote => {
                items.push(item);
            }
            VaultItemKind::Card => {
                if let Some(card) = cipher.card {
                    item.cardholder_name = dec_opt(card.cardholder_name.as_deref(), eff_key);
                    item.card_brand = dec_opt(card.brand.as_deref(), eff_key);
                    item.card_number = dec_opt(card.number.as_deref(), eff_key);
                    item.card_exp_month = dec_opt(card.exp_month.as_deref(), eff_key);
                    item.card_exp_year = dec_opt(card.exp_year.as_deref(), eff_key);
                    item.card_code = dec_opt(card.code.as_deref(), eff_key);
                }
                items.push(item);
            }
            VaultItemKind::Identity => {
                if let Some(ident) = cipher.identity {
                    let first = dec_opt(ident.first_name.as_deref(), eff_key).unwrap_or_default();
                    let last = dec_opt(ident.last_name.as_deref(), eff_key).unwrap_or_default();
                    let full = format!("{first} {last}").trim().to_string();
                    item.identity_full_name = (!full.is_empty()).then_some(full);
                    item.identity_email = dec_opt(ident.email.as_deref(), eff_key);
                    item.identity_phone = dec_opt(ident.phone.as_deref(), eff_key);
                    item.identity_company = dec_opt(ident.company.as_deref(), eff_key);
                }
                items.push(item);
            }
            VaultItemKind::SshKey => {
                let Some(ssh_key) = cipher.ssh_key else {
                    continue;
                };
                let Some(enc_priv) = ssh_key.private_key else {
                    continue;
                };
                let private_pem = match decrypt_string(&enc_priv, eff_key) {
                    Ok(pem) => pem,
                    Err(err) => {
                        warn!(cipher_id = %cipher.id, %err, "failed to decrypt SSH private key");
                        continue;
                    }
                };
                let pub_key = dec_opt(ssh_key.public_key.as_deref(), eff_key);
                let fingerprint = dec_opt(ssh_key.key_fingerprint.as_deref(), eff_key);
                match SshKeyEntry::from_pem(
                    cipher.id.clone(),
                    name,
                    private_pem,
                    pub_key,
                    fingerprint,
                ) {
                    Ok(entry) => {
                        item.ssh_algorithm = Some(entry.algorithm.clone());
                        item.ssh_fingerprint = Some(entry.fingerprint.clone());
                        item.ssh_public_key = Some(entry.public_key_openssh.clone());
                        ssh_keys.push(entry);
                        items.push(item);
                    }
                    Err(err) => {
                        warn!(cipher_id = %cipher.id, %err, "failed to parse decrypted OpenSSH private key");
                    }
                }
            }
        }
    }

    (folders, items, ssh_keys)
}

/// Pure function that filters `type == 5` non-deleted ciphers and decrypts SSH key entries.
pub fn extract_ssh_keys(sync_data: SyncResponse, user_key: &UserSymmetricKey) -> Vec<SshKeyEntry> {
    extract_vault_data(sync_data, user_key).2
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::encrypt_for_test;

    #[test]
    fn resolves_official_and_self_hosted_urls() {
        let com = ServerEndpoints::from_server_url("https://vault.bitwarden.com/").unwrap();
        assert_eq!(com.identity_base, "https://identity.bitwarden.com");
        assert_eq!(com.api_base, "https://api.bitwarden.com");

        let vw = ServerEndpoints::from_server_url("https://bw.internal.local/").unwrap();
        assert_eq!(vw.identity_base, "https://bw.internal.local/identity");
        assert_eq!(vw.api_base, "https://bw.internal.local/api");
    }

    #[test]
    fn filters_only_type_5_non_deleted_ssh_keys() {
        let key = UserSymmetricKey::from_bytes(&[0x55u8; 64]).unwrap();
        let ed_priv = ssh_key::PrivateKey::random(
            &mut rand_core_compat::DeterministicRng(1),
            ssh_key::Algorithm::Ed25519,
        )
        .unwrap();
        let pem = ed_priv.to_openssh(ssh_key::LineEnding::LF).unwrap();

        let enc_name = encrypt_for_test(b"Work Ed25519", &key, [1u8; 16]);
        let enc_priv = encrypt_for_test(pem.as_bytes(), &key, [2u8; 16]);

        let sync = SyncResponse {
            folders: vec![],
            ciphers: vec![
                RawCipher {
                    id: "login-1".into(),
                    cipher_type: 1,
                    organization_id: None,
                    folder_id: None,
                    favorite: false,
                    revision_date: None,
                    key: None,
                    name: Some(encrypt_for_test(b"GitHub", &key, [9u8; 16])),
                    notes: None,
                    deleted_date: None,
                    login: Some(RawLogin {
                        username: Some(encrypt_for_test(b"alice@example.com", &key, [8u8; 16])),
                        password: Some(encrypt_for_test(b"s3cr3t", &key, [7u8; 16])),
                        totp: None,
                        uris: vec![],
                    }),
                    card: None,
                    identity: None,
                    ssh_key: None,
                },
                RawCipher {
                    id: "ssh-deleted".into(),
                    cipher_type: 5,
                    organization_id: None,
                    folder_id: None,
                    favorite: false,
                    revision_date: None,
                    key: None,
                    name: Some(enc_name.clone()),
                    notes: None,
                    deleted_date: Some("2026-01-01T00:00:00Z".into()),
                    login: None,
                    card: None,
                    identity: None,
                    ssh_key: Some(RawSshKey {
                        private_key: Some(enc_priv.clone()),
                        public_key: None,
                        key_fingerprint: None,
                    }),
                },
                RawCipher {
                    id: "ssh-live".into(),
                    cipher_type: 5,
                    organization_id: None,
                    folder_id: None,
                    favorite: true,
                    revision_date: None,
                    key: None,
                    name: Some(enc_name),
                    notes: None,
                    deleted_date: None,
                    login: None,
                    card: None,
                    identity: None,
                    ssh_key: Some(RawSshKey {
                        private_key: Some(enc_priv),
                        public_key: None,
                        key_fingerprint: None,
                    }),
                },
            ],
        };

        let (_folders, items, entries) = extract_vault_data(sync, &key);
        assert_eq!(items.len(), 2); // Login + Live SSH key (deleted excluded)
        assert_eq!(entries.len(), 1); // SSH Agent receives only type==5
        assert_eq!(entries[0].id, "ssh-live");
        assert_eq!(entries[0].name, "Work Ed25519");
        assert_eq!(entries[0].algorithm, "ssh-ed25519");

        // Verify per-item cipher.key unwrapping
        let item_key = UserSymmetricKey::from_bytes(&[0x77u8; 64]).unwrap();
        let enc_item_key = encrypt_for_test(&*item_key.to_bytes(), &key, [3u8; 16]);
        let item_enc_name = encrypt_for_test(b"Item-Keyed Ed25519", &item_key, [4u8; 16]);
        let item_enc_priv = encrypt_for_test(pem.as_bytes(), &item_key, [5u8; 16]);
        let item_sync = SyncResponse {
            folders: vec![],
            ciphers: vec![RawCipher {
                id: "ssh-item-keyed".into(),
                cipher_type: 5,
                organization_id: None,
                folder_id: None,
                favorite: false,
                revision_date: None,
                key: Some(enc_item_key),
                name: Some(item_enc_name),
                notes: None,
                deleted_date: None,
                login: None,
                card: None,
                identity: None,
                ssh_key: Some(RawSshKey {
                    private_key: Some(item_enc_priv),
                    public_key: None,
                    key_fingerprint: None,
                }),
            }],
        };
        let item_entries = extract_ssh_keys(item_sync, &key);
        assert_eq!(item_entries.len(), 1);
        assert_eq!(item_entries[0].name, "Item-Keyed Ed25519");
    }

    async fn read_http_request(stream: &mut tokio::net::TcpStream) -> String {
        use std::time::Duration;
        use tokio::io::AsyncReadExt;
        tokio::time::timeout(Duration::from_secs(5), async {
            let mut buf = Vec::new();
            let mut tmp = [0u8; 4096];
            let header_end = loop {
                let n = stream.read(&mut tmp).await.unwrap();
                assert!(n > 0, "unexpected EOF reading HTTP headers");
                buf.extend_from_slice(&tmp[..n]);
                if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                    break pos + 4;
                }
            };
            let header_str = String::from_utf8_lossy(&buf[..header_end]).to_string();
            let content_len = header_str
                .lines()
                .find_map(|line| {
                    let (k, v) = line.split_once(':')?;
                    if k.eq_ignore_ascii_case("content-length") {
                        v.trim().parse::<usize>().ok()
                    } else {
                        None
                    }
                })
                .unwrap_or(0);
            while buf.len() < header_end + content_len {
                let n = stream.read(&mut tmp).await.unwrap();
                assert!(n > 0, "unexpected EOF reading HTTP body");
                buf.extend_from_slice(&tmp[..n]);
            }
            String::from_utf8_lossy(&buf).to_string()
        })
        .await
        .expect("timed out reading mock HTTP request")
    }

    #[tokio::test]
    async fn refresh_access_token_exchanges_form_and_handles_rotation_and_errors() {
        use std::time::Duration;
        use tokio::io::AsyncWriteExt;

        tokio::time::timeout(Duration::from_secs(10), async {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();

            let server = tokio::spawn(async move {
                for _ in 0..7 {
                    let (mut stream, _) =
                        tokio::time::timeout(Duration::from_secs(5), listener.accept())
                            .await
                            .expect("timed out accepting mock connection")
                            .unwrap();
                    let req = read_http_request(&mut stream).await;
                    assert!(req.starts_with("POST /identity/connect/token HTTP/1.1"));
                    let body = req.split_once("\r\n\r\n").map(|(_, b)| b).unwrap_or("");
                    assert!(body.contains("grant_type=refresh_token"));
                    assert!(body.contains("client_id=desktop"));

                    let resp = if body.contains("refresh_token=rt-rotate") {
                        let resp_body =
                            r#"{"access_token":"at-new-1","refresh_token":"rt-new-2","token_type":"Bearer"}"#;
                        format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp_body}",
                            resp_body.len()
                        )
                    } else if body.contains("refresh_token=rt-keep") {
                        let resp_body = r#"{"access_token":"at-new-2","token_type":"Bearer"}"#;
                        format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp_body}",
                            resp_body.len()
                        )
                    } else if body.contains("refresh_token=rt-revoked") {
                        let resp_body =
                            r#"{"error":"invalid_grant","error_description":"Rejected refresh_token=SECRET_SHOULD_NOT_LEAK"}"#;
                        format!(
                            "HTTP/1.1 400 Bad Request\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp_body}",
                            resp_body.len()
                        )
                    } else if body.contains("refresh_token=rt-proxy-401") {
                        let resp_body = "<!DOCTYPE html><html><body>Proxy Auth Required</body></html>";
                        format!(
                            "HTTP/1.1 401 Unauthorized\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp_body}",
                            resp_body.len()
                        )
                    } else if body.contains("refresh_token=rt-503") {
                        let resp_body = "<!DOCTYPE html><html><body>503 Bad Gateway</body></html>";
                        format!(
                            "HTTP/1.1 503 Service Unavailable\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp_body}",
                            resp_body.len()
                        )
                    } else if body.contains("refresh_token=rt-bad-json") {
                        let resp_body = r#"{"access_token":["SECRET_ARRAY_VAL"],"refresh_token":"rt-secret"}"#;
                        format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp_body}",
                            resp_body.len()
                        )
                    } else {
                        "HTTP/1.1 307 Temporary Redirect\r\nLocation: https://evil.example/steal\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                            .to_string()
                    };
                    stream.write_all(resp.as_bytes()).await.unwrap();
                    let _ = stream.shutdown().await;
                }
            });

            let client = BitwardenClient::new(&format!("http://{addr}")).unwrap();

            // Empty refresh_token fails fast without network call.
            assert!(matches!(
                client.refresh_access_token("   ").await,
                Err(BitwardenError::RefreshTokenRejected { status: 400, .. })
            ));

            // 1. Rotated refresh_token returned
            let out1 = client.refresh_access_token("rt-rotate").await.unwrap();
            assert_eq!(out1.access_token.as_str(), "at-new-1");
            assert_eq!(
                out1.refresh_token.as_deref().map(String::as_str),
                Some("rt-new-2")
            );

            // 2. Server omits refresh_token -> None (caller preserves existing token)
            let out2 = client.refresh_access_token("rt-keep").await.unwrap();
            assert_eq!(out2.access_token.as_str(), "at-new-2");
            assert!(out2.refresh_token.is_none());

            // 3. Revoked token -> RefreshTokenRejected 400 with controlled message (never leaks raw body)
            let err = client.refresh_access_token("rt-revoked").await.err().unwrap();
            match err {
                BitwardenError::RefreshTokenRejected { status, message } => {
                    assert_eq!(status, 400);
                    assert!(message.contains("invalid_grant"));
                    assert!(!message.contains("SECRET_SHOULD_NOT_LEAK"));
                }
                other => panic!("unexpected error: {other:?}"),
            }

            // 4. Non-OAuth2 proxy 401 -> Server 401 (NOT RefreshTokenRejected)
            let err401 = client
                .refresh_access_token("rt-proxy-401")
                .await
                .err()
                .unwrap();
            match err401 {
                BitwardenError::Server { status, message } => {
                    assert_eq!(status, 401);
                    assert!(!message.contains("<html>"));
                }
                other => panic!("unexpected error: {other:?}"),
            }

            // 5. Transient 503 HTML page -> Server 503 (NOT RefreshTokenRejected) and no HTML leak
            let err503 = client.refresh_access_token("rt-503").await.err().unwrap();
            match err503 {
                BitwardenError::Server { status, message } => {
                    assert_eq!(status, 503);
                    assert!(!message.contains("<html>"));
                    assert!(message.contains("503"));
                }
                other => panic!("unexpected error: {other:?}"),
            }

            // 6. Malformed 200 JSON must return exact controlled format with no serde diagnostics
            let err_bad_json = client
                .refresh_access_token("rt-bad-json")
                .await
                .err()
                .unwrap();
            match err_bad_json {
                BitwardenError::Server { status, message } => {
                    assert_eq!(status, 200);
                    assert_eq!(
                        message,
                        "刷新令牌响应 JSON 格式无效 (line 1, col 16)"
                    );
                }
                other => panic!("unexpected error: {other:?}"),
            }

            // 7. 307 cross-origin redirect -> rejected without following
            let err307 = client
                .refresh_access_token("rt-redirect")
                .await
                .err()
                .unwrap();
            match err307 {
                BitwardenError::Server { status, message } => {
                    assert_eq!(status, 307);
                    assert!(message.contains("重定向"));
                }
                other => panic!("unexpected error: {other:?}"),
            }

            server.await.unwrap();
        })
        .await
        .expect("refresh_access_token test timed out");
    }

    mod rand_core_compat {
        use ssh_key::rand_core::{CryptoRng, Error, RngCore};
        pub struct DeterministicRng(pub u64);
        impl RngCore for DeterministicRng {
            fn next_u32(&mut self) -> u32 {
                self.next_u64() as u32
            }
            fn next_u64(&mut self) -> u64 {
                self.0 = self.0.wrapping_mul(6364136223846793005).wrapping_add(1);
                self.0
            }
            fn fill_bytes(&mut self, dest: &mut [u8]) {
                for chunk in dest.chunks_mut(8) {
                    let v = self.next_u64().to_le_bytes();
                    chunk.copy_from_slice(&v[..chunk.len()]);
                }
            }
            fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), Error> {
                self.fill_bytes(dest);
                Ok(())
            }
        }
        impl CryptoRng for DeterministicRng {}
    }
}
