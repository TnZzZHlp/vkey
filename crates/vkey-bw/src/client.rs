use crate::crypto::{CryptoError, decrypt_enc_string, decrypt_string, encrypt_string};
use crate::kdf::{
    KdfConfig, KdfError, derive_master_key, derive_master_password_hash, stretch_master_key,
};
use base64::{
    Engine as _,
    engine::general_purpose::{STANDARD as B64_STD, URL_SAFE_NO_PAD as B64_URL},
};
use reqwest::header::{HeaderMap, HeaderValue};
use reqwest::{Client, Url, redirect};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;
use tracing::warn;
use vkey_core::{
    PasswordHistoryEntry, SshKeyEntry, UserSymmetricKey, VaultFolder, VaultItem, VaultItemKind,
};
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
    #[error("凭据已被其他客户端修改（版本冲突），请先同步后再编辑")]
    RevisionConflict,
    #[error("拒绝执行不安全的凭据编辑：{0}")]
    UnsafeEdit(String),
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
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub password_history: Vec<RawPasswordHistory>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RawPasswordHistory {
    pub password: Option<String>,
    pub last_used_date: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RawLogin {
    pub username: Option<String>,
    pub password: Option<String>,
    pub totp: Option<String>,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub uris: Vec<Option<RawLoginUri>>,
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

    /// Fetches the raw encrypted cipher JSON object via `GET /api/ciphers/{id}` for lossless patching.
    pub async fn get_raw_cipher(
        &self,
        access_token: &str,
        cipher_id: &str,
    ) -> Result<serde_json::Value, BitwardenError> {
        validate_cipher_id(cipher_id)?;
        let url = format!("{}/ciphers/{cipher_id}", self.endpoints.api_base);
        let resp = self
            .http
            .get(&url)
            .bearer_auth(access_token)
            .send()
            .await?;

        let status = resp.status();
        if !status.is_success() {
            let raw = resp.text().await.unwrap_or_default();
            return Err(BitwardenError::Server {
                status: status.as_u16(),
                message: sanitize_error_message(&raw),
            });
        }
        let body = resp.text().await?;
        serde_json::from_str(&body).map_err(|e| BitwardenError::Server {
            status: status.as_u16(),
            message: format!("解析 /api/ciphers/{cipher_id} 响应失败: {e}"),
        })
    }

    /// Losslessly updates an existing personal Bitwarden cipher via `GET /api/ciphers/{id}` +
    /// differential patch + `PUT /api/ciphers/{id}` with optimistic concurrency verification.
    pub async fn update_cipher(
        &self,
        access_token: &str,
        original_item: &VaultItem,
        updated_item: &VaultItem,
        user_key: &UserSymmetricKey,
    ) -> Result<(), BitwardenError> {
        if original_item.id != updated_item.id || original_item.kind != updated_item.kind {
            return Err(BitwardenError::UnsafeEdit(
                "目标凭据 ID 或类型不匹配".into(),
            ));
        }
        validate_cipher_id(&updated_item.id)?;
        let raw_cipher = self.get_raw_cipher(access_token, &updated_item.id).await?;
        let now_iso = vkey_core::current_utc_iso8601();
        let payload = patch_encrypted_cipher_payload(
            &raw_cipher,
            original_item,
            updated_item,
            user_key,
            &now_iso,
        )?;
        let url = format!("{}/ciphers/{}", self.endpoints.api_base, updated_item.id);
        let resp = self
            .http
            .put(&url)
            .bearer_auth(access_token)
            .json(&payload)
            .send()
            .await?;

        let status = resp.status();
        if !status.is_success() {
            let raw = resp.text().await.unwrap_or_default();
            return Err(BitwardenError::Server {
                status: status.as_u16(),
                message: sanitize_error_message(&raw),
            });
        }
        Ok(())
    }

    /// Moves a cipher to the Bitwarden Trash via `PUT /api/ciphers/{id}/delete`.
    pub async fn soft_delete_cipher(
        &self,
        access_token: &str,
        cipher_id: &str,
    ) -> Result<(), BitwardenError> {
        validate_cipher_id(cipher_id)?;
        let url = format!("{}/ciphers/{cipher_id}/delete", self.endpoints.api_base);
        let resp = self
            .http
            .put(&url)
            .bearer_auth(access_token)
            .send()
            .await?;

        let status = resp.status();
        if !status.is_success() {
            let raw = resp.text().await.unwrap_or_default();
            return Err(BitwardenError::Server {
                status: status.as_u16(),
                message: sanitize_error_message(&raw),
            });
        }
        Ok(())
    }
}

fn validate_cipher_id(id: &str) -> Result<(), BitwardenError> {
    let trimmed = id.trim();
    if trimmed.is_empty()
        || !trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(BitwardenError::InvalidUrl(format!(
            "无效的凭据 ID: {id}"
        )));
    }
    Ok(())
}

fn enc_opt(plain: Option<&str>, key: &UserSymmetricKey) -> Option<String> {
    plain
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| encrypt_string(s, key))
}

fn enc_opt_preserve_ws(plain: Option<&str>, key: &UserSymmetricKey) -> Option<String> {
    plain
        .filter(|s| !s.is_empty())
        .map(|s| encrypt_string(s, key))
}

/// Losslessly patches a raw Bitwarden cipher JSON object with only the fields modified
/// between `original_item` and `updated_item`, preserving all unmodeled fields (`fields`,
/// `reprompt`, `key`, `attachments`, `login.fido2Credentials`, `login.uris[].match`, etc.),
/// honoring per-item cipher keys, enforcing optimistic revision concurrency, and maintaining
/// `passwordHistory` + `login.passwordRevisionDate` when the login password changes.
pub fn patch_encrypted_cipher_payload(
    raw_cipher: &serde_json::Value,
    original_item: &VaultItem,
    updated_item: &VaultItem,
    user_key: &UserSymmetricKey,
    now_iso: &str,
) -> Result<serde_json::Value, BitwardenError> {
    if original_item.id != updated_item.id || original_item.kind != updated_item.kind {
        return Err(BitwardenError::UnsafeEdit(
            "凭据 ID 或类型不匹配".into(),
        ));
    }
    if updated_item.kind == VaultItemKind::SshKey {
        return Err(BitwardenError::UnsafeEdit(
            "不支持通过此处修改 SSH 密钥条目".into(),
        ));
    }

    let mut obj = raw_cipher
        .as_object()
        .cloned()
        .ok_or_else(|| BitwardenError::UnsafeEdit("服务端返回的 Cipher 不是合法 JSON 对象".into()))?;

    // Verify cipher identity, type, ownership, and deletion state
    if obj.get("id").and_then(|v| v.as_str()) != Some(updated_item.id.as_str()) {
        return Err(BitwardenError::UnsafeEdit("服务端 Cipher ID 不一致".into()));
    }
    if obj.get("type").and_then(|v| v.as_u64()) != Some(u64::from(updated_item.kind.to_cipher_type())) {
        return Err(BitwardenError::UnsafeEdit("服务端 Cipher 类型不一致".into()));
    }
    if !obj.get("organizationId").is_none_or(serde_json::Value::is_null) {
        return Err(BitwardenError::UnsafeEdit(
            "暂不支持编辑组织共享凭据".into(),
        ));
    }
    if !obj.get("deletedDate").is_none_or(serde_json::Value::is_null) {
        return Err(BitwardenError::UnsafeEdit(
            "该凭据已被移至回收站，无法保存修改".into(),
        ));
    }

    // Optimistic concurrency check against revisionDate (refuse unguarded PUT without revisionDate)
    let Some(expected_rev) = original_item
        .revision_date
        .as_deref()
        .filter(|s| !s.trim().is_empty())
    else {
        return Err(BitwardenError::RevisionConflict);
    };
    let server_rev = obj.get("revisionDate").and_then(|v| v.as_str());
    if server_rev != Some(expected_rev) {
        return Err(BitwardenError::RevisionConflict);
    }
    obj.insert(
        "lastKnownRevisionDate".into(),
        serde_json::Value::from(expected_rev),
    );

    // Resolve effective encryption key: preserve per-item `cipher.key` if present
    let item_key_owned = match obj.get("key").and_then(|v| v.as_str()) {
        Some(enc_item_key) if !enc_item_key.trim().is_empty() => {
            let raw = decrypt_enc_string(enc_item_key, user_key).map_err(|_| {
                BitwardenError::UnsafeEdit("无法解包独立条目密钥，已拒绝写回".into())
            })?;
            let k = UserSymmetricKey::from_bytes(&raw).ok_or_else(|| {
                BitwardenError::UnsafeEdit("独立条目密钥长度无效，已拒绝写回".into())
            })?;
            Some(k)
        }
        _ => None,
    };
    let eff_key = item_key_owned.as_ref().unwrap_or(user_key);

    // Patch top-level fields only when changed
    if updated_item.name != original_item.name {
        obj.insert(
            "name".into(),
            serde_json::Value::from(encrypt_string(updated_item.name.trim(), eff_key)),
        );
    }
    if updated_item.folder_id != original_item.folder_id {
        obj.insert(
            "folderId".into(),
            match updated_item
                .folder_id
                .as_deref()
                .filter(|s| !s.trim().is_empty())
            {
                Some(fid) => serde_json::Value::from(fid),
                None => serde_json::Value::Null,
            },
        );
    }
    if updated_item.favorite != original_item.favorite {
        obj.insert(
            "favorite".into(),
            serde_json::Value::from(updated_item.favorite),
        );
    }
    if updated_item.notes != original_item.notes {
        obj.insert(
            "notes".into(),
            match enc_opt_preserve_ws(updated_item.notes.as_deref(), eff_key) {
                Some(n) => serde_json::Value::from(n),
                None => serde_json::Value::Null,
            },
        );
    }

    match updated_item.kind {
        VaultItemKind::Login => {
            let login_obj = obj
                .entry("login")
                .or_insert_with(|| serde_json::Value::Object(serde_json::Map::new()))
                .as_object_mut()
                .ok_or_else(|| BitwardenError::UnsafeEdit("login 字段格式异常".into()))?;

            if updated_item.username != original_item.username {
                login_obj.insert(
                    "username".into(),
                    enc_opt(updated_item.username.as_deref(), eff_key)
                        .map_or(serde_json::Value::Null, serde_json::Value::from),
                );
            }
            let password_changed = updated_item.password != original_item.password;
            if password_changed {
                login_obj.insert(
                    "password".into(),
                    enc_opt_preserve_ws(updated_item.password.as_deref(), eff_key)
                        .map_or(serde_json::Value::Null, serde_json::Value::from),
                );
                login_obj.insert(
                    "passwordRevisionDate".into(),
                    serde_json::Value::from(now_iso),
                );
            }
            if updated_item.totp_secret != original_item.totp_secret {
                login_obj.insert(
                    "totp".into(),
                    enc_opt(updated_item.totp_secret.as_deref(), eff_key)
                        .map_or(serde_json::Value::Null, serde_json::Value::from),
                );
            }
            if updated_item.uris != original_item.uris {
                if login_obj
                    .get("uris")
                    .is_none_or(serde_json::Value::is_null)
                {
                    login_obj.insert("uris".into(), serde_json::Value::Array(Vec::new()));
                }
                let uris_arr = login_obj
                    .get_mut("uris")
                    .and_then(|v| v.as_array_mut())
                    .ok_or_else(|| BitwardenError::UnsafeEdit("login.uris 字段格式异常".into()))?;

                let first_deleted = !original_item.uris.is_empty()
                    && updated_item.uris.len() + 1 == original_item.uris.len()
                    && updated_item.uris == original_item.uris[1..];
                let first_added = original_item.uris.is_empty() && updated_item.uris.len() == 1;
                let first_edited = !original_item.uris.is_empty()
                    && updated_item.uris.len() == original_item.uris.len()
                    && updated_item.uris[1..] == original_item.uris[1..];

                let compute_enc_uri_checksum = |plain_uri: &str| -> String {
                    let digest = Sha256::digest(plain_uri.as_bytes());
                    let b64_digest = B64_STD.encode(digest);
                    encrypt_string(&b64_digest, eff_key)
                };

                if first_deleted {
                    let target_idx = uris_arr
                        .iter()
                        .position(|entry| {
                            entry
                                .get("uri")
                                .and_then(|v| v.as_str())
                                .and_then(|enc| decrypt_string(enc, eff_key).ok())
                                .is_some_and(|plain| plain.as_str() == original_item.uris[0].as_str())
                        })
                        .ok_or_else(|| {
                            BitwardenError::UnsafeEdit("无法定位原始 URI 条目，已拒绝删除".into())
                        })?;
                    uris_arr.remove(target_idx);
                } else if first_added {
                    let new_uri = updated_item.uris[0].trim();
                    if !new_uri.is_empty() {
                        uris_arr.insert(
                            0,
                            serde_json::json!({
                                "uri": encrypt_string(new_uri, eff_key),
                                "uriChecksum": compute_enc_uri_checksum(new_uri),
                                "match": serde_json::Value::Null,
                            }),
                        );
                    }
                } else if first_edited {
                    let new_uri = updated_item.uris[0].trim();
                    if !new_uri.is_empty() {
                        let target_idx = uris_arr
                            .iter()
                            .position(|entry| {
                                entry
                                    .get("uri")
                                    .and_then(|v| v.as_str())
                                    .and_then(|enc| decrypt_string(enc, eff_key).ok())
                                    .is_some_and(|plain| {
                                        plain.as_str() == original_item.uris[0].as_str()
                                    })
                            })
                            .ok_or_else(|| {
                                BitwardenError::UnsafeEdit(
                                    "无法定位原始 URI 条目，已拒绝修改".into(),
                                )
                            })?;
                        let first_obj = uris_arr[target_idx].as_object_mut().ok_or_else(|| {
                            BitwardenError::UnsafeEdit("login.uris 元素格式异常".into())
                        })?;
                        first_obj.insert(
                            "uri".into(),
                            serde_json::Value::from(encrypt_string(new_uri, eff_key)),
                        );
                        first_obj.insert(
                            "uriChecksum".into(),
                            serde_json::Value::from(compute_enc_uri_checksum(new_uri)),
                        );
                    }
                } else {
                    return Err(BitwardenError::UnsafeEdit(
                        "不支持的 URI 列表变更模式，已拒绝写回".into(),
                    ));
                }
            }

            // Maintain passwordHistory when password actually changed and old password was non-empty
            if password_changed
                && let Some(old_pw) = original_item.password.as_deref().filter(|s| !s.is_empty())
            {
                let mut hist = obj
                    .get("passwordHistory")
                    .and_then(|v| v.as_array())
                    .cloned()
                    .unwrap_or_default();
                hist.insert(
                    0,
                    serde_json::json!({
                        "password": encrypt_string(old_pw, eff_key),
                        "lastUsedDate": now_iso,
                    }),
                );
                hist.truncate(5);
                obj.insert("passwordHistory".into(), serde_json::Value::Array(hist));
            }
        }
        VaultItemKind::Card => {
            let card_obj = obj
                .entry("card")
                .or_insert_with(|| serde_json::Value::Object(serde_json::Map::new()))
                .as_object_mut()
                .ok_or_else(|| BitwardenError::UnsafeEdit("card 字段格式异常".into()))?;
            if updated_item.cardholder_name != original_item.cardholder_name {
                card_obj.insert(
                    "cardholderName".into(),
                    enc_opt(updated_item.cardholder_name.as_deref(), eff_key)
                        .map_or(serde_json::Value::Null, serde_json::Value::from),
                );
            }
            if updated_item.card_brand != original_item.card_brand {
                card_obj.insert(
                    "brand".into(),
                    enc_opt(updated_item.card_brand.as_deref(), eff_key)
                        .map_or(serde_json::Value::Null, serde_json::Value::from),
                );
            }
            if updated_item.card_number != original_item.card_number {
                card_obj.insert(
                    "number".into(),
                    enc_opt(updated_item.card_number.as_deref(), eff_key)
                        .map_or(serde_json::Value::Null, serde_json::Value::from),
                );
            }
            if updated_item.card_exp_month != original_item.card_exp_month {
                card_obj.insert(
                    "expMonth".into(),
                    enc_opt(updated_item.card_exp_month.as_deref(), eff_key)
                        .map_or(serde_json::Value::Null, serde_json::Value::from),
                );
            }
            if updated_item.card_exp_year != original_item.card_exp_year {
                card_obj.insert(
                    "expYear".into(),
                    enc_opt(updated_item.card_exp_year.as_deref(), eff_key)
                        .map_or(serde_json::Value::Null, serde_json::Value::from),
                );
            }
            if updated_item.card_code != original_item.card_code {
                card_obj.insert(
                    "code".into(),
                    enc_opt(updated_item.card_code.as_deref(), eff_key)
                        .map_or(serde_json::Value::Null, serde_json::Value::from),
                );
            }
        }
        VaultItemKind::Identity => {
            let ident_obj = obj
                .entry("identity")
                .or_insert_with(|| serde_json::Value::Object(serde_json::Map::new()))
                .as_object_mut()
                .ok_or_else(|| BitwardenError::UnsafeEdit("identity 字段格式异常".into()))?;
            if updated_item.identity_full_name != original_item.identity_full_name {
                let (first, last) = match updated_item.identity_full_name.as_deref().map(str::trim) {
                    Some(full) if !full.is_empty() => match full.split_once(' ') {
                        Some((f, l)) => (Some(f), Some(l.trim())),
                        None => (Some(full), None),
                    },
                    _ => (None, None),
                };
                ident_obj.insert(
                    "firstName".into(),
                    enc_opt(first, eff_key)
                        .map_or(serde_json::Value::Null, serde_json::Value::from),
                );
                ident_obj.insert(
                    "lastName".into(),
                    enc_opt(last, eff_key)
                        .map_or(serde_json::Value::Null, serde_json::Value::from),
                );
            }
            if updated_item.identity_email != original_item.identity_email {
                ident_obj.insert(
                    "email".into(),
                    enc_opt(updated_item.identity_email.as_deref(), eff_key)
                        .map_or(serde_json::Value::Null, serde_json::Value::from),
                );
            }
            if updated_item.identity_phone != original_item.identity_phone {
                ident_obj.insert(
                    "phone".into(),
                    enc_opt(updated_item.identity_phone.as_deref(), eff_key)
                        .map_or(serde_json::Value::Null, serde_json::Value::from),
                );
            }
            if updated_item.identity_company != original_item.identity_company {
                ident_obj.insert(
                    "company".into(),
                    enc_opt(updated_item.identity_company.as_deref(), eff_key)
                        .map_or(serde_json::Value::Null, serde_json::Value::from),
                );
            }
        }
        VaultItemKind::SecureNote | VaultItemKind::SshKey => {}
    }

    Ok(serde_json::Value::Object(obj))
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

        let password_history: Vec<PasswordHistoryEntry> = cipher
            .password_history
            .into_iter()
            .filter_map(|h| {
                let password = dec_opt(h.password.as_deref(), eff_key)?;
                Some(PasswordHistoryEntry {
                    password,
                    last_used_date: h.last_used_date,
                })
            })
            .collect();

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
            password_history,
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
                        .flatten()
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
                    password_history: vec![],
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
                    password_history: vec![],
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
                    password_history: vec![],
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
                password_history: vec![],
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

    #[test]
    fn lossless_cipher_patch_preserves_unmodeled_fields_item_key_and_history() {
        let user_key = UserSymmetricKey::from_bytes(&[0x55u8; 64]).unwrap();
        let item_key = UserSymmetricKey::from_bytes(&[0x77u8; 64]).unwrap();
        let wrapped_item_key = encrypt_for_test(&*item_key.to_bytes(), &user_key, [0xAAu8; 16]);

        let raw_cipher = serde_json::json!({
            "id": "cipher-123",
            "type": 1,
            "organizationId": null,
            "folderId": "folder-1",
            "favorite": true,
            "revisionDate": "2026-12-18T14:32:00Z",
            "deletedDate": null,
            "reprompt": 1,
            "key": wrapped_item_key,
            "name": encrypt_for_test(b"GitHub Enterprise", &item_key, [1u8; 16]),
            "notes": encrypt_for_test(b"YubiKey 5C", &item_key, [2u8; 16]),
            "fields": [{"name": "enc-field", "value": "enc-val", "type": 0}],
            "attachments": [{"id": "att-1", "key": "enc-att-key"}],
            "login": {
                "username": encrypt_for_test(b"chen.lin@studio.dev", &item_key, [3u8; 16]),
                "password": encrypt_for_test(b"OldSecret#1234", &item_key, [4u8; 16]),
                "totp": encrypt_for_test(b"JBSWY3DPEHPK3PXP", &item_key, [5u8; 16]),
                "autofillOnPageLoad": true,
                "fido2Credentials": [{"credentialId": "passkey-1"}],
                "uris": [
                    {"uri": encrypt_for_test(b"https://github.com/login", &item_key, [6u8; 16]), "match": 3, "uriChecksum": "chk-1"}
                ]
            },
            "passwordHistory": []
        });

        let original = VaultItem {
            id: "cipher-123".into(),
            kind: VaultItemKind::Login,
            name: "GitHub Enterprise".into(),
            folder_id: Some("folder-1".into()),
            favorite: true,
            revision_date: Some("2026-12-18T14:32:00Z".into()),
            notes: Some("YubiKey 5C".into()),
            username: Some("chen.lin@studio.dev".into()),
            password: Some("OldSecret#1234".into()),
            totp_secret: Some("JBSWY3DPEHPK3PXP".into()),
            uris: vec!["https://github.com/login".into()],
            password_history: vec![],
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

        let mut updated = original.clone();
        updated.name = "GitHub Enterprise Prod".into();
        updated.password = Some("NewSecret#567890".into());

        let patched = patch_encrypted_cipher_payload(
            &raw_cipher,
            &original,
            &updated,
            &user_key,
            "2026-12-31T12:00:00Z",
        )
        .unwrap();

        // All unmodeled fields preserved verbatim
        assert_eq!(patched["reprompt"].as_u64(), Some(1));
        assert_eq!(patched["key"], raw_cipher["key"]);
        assert_eq!(patched["fields"], raw_cipher["fields"]);
        assert_eq!(patched["attachments"], raw_cipher["attachments"]);
        assert_eq!(
            patched["login"]["fido2Credentials"],
            raw_cipher["login"]["fido2Credentials"]
        );
        assert_eq!(patched["login"]["autofillOnPageLoad"].as_bool(), Some(true));
        assert_eq!(patched["login"]["uris"][0]["match"].as_u64(), Some(3));
        assert_eq!(
            patched["login"]["uris"][0]["uriChecksum"].as_str(),
            Some("chk-1")
        );
        // Untouched encrypted fields keep exact original ciphertext
        assert_eq!(patched["notes"], raw_cipher["notes"]);
        assert_eq!(patched["login"]["username"], raw_cipher["login"]["username"]);
        // Modified fields encrypted with per-item key (NOT user_key!)
        assert_eq!(
            decrypt_string(patched["name"].as_str().unwrap(), &item_key)
                .unwrap()
                .as_str(),
            "GitHub Enterprise Prod"
        );
        assert_eq!(
            decrypt_string(patched["login"]["password"].as_str().unwrap(), &item_key)
                .unwrap()
                .as_str(),
            "NewSecret#567890"
        );
        assert!(decrypt_string(patched["name"].as_str().unwrap(), &user_key).is_err());
        // Password history automatically appended & passwordRevisionDate updated
        assert_eq!(
            patched["login"]["passwordRevisionDate"].as_str(),
            Some("2026-12-31T12:00:00Z")
        );
        assert_eq!(
            decrypt_string(
                patched["passwordHistory"][0]["password"].as_str().unwrap(),
                &item_key
            )
            .unwrap()
            .as_str(),
            "OldSecret#1234"
        );

        // Revision conflict rejected (both mismatch and missing revisionDate)
        let mut stale_orig = original.clone();
        stale_orig.revision_date = Some("2026-01-01T00:00:00Z".into());
        assert!(matches!(
            patch_encrypted_cipher_payload(
                &raw_cipher,
                &stale_orig,
                &updated,
                &user_key,
                "2026-12-31T12:00:00Z",
            ),
            Err(BitwardenError::RevisionConflict)
        ));
        let mut missing_rev_orig = original.clone();
        missing_rev_orig.revision_date = None;
        assert!(matches!(
            patch_encrypted_cipher_payload(
                &raw_cipher,
                &missing_rev_orig,
                &updated,
                &user_key,
                "2026-12-31T12:00:00Z",
            ),
            Err(BitwardenError::RevisionConflict)
        ));

        // URI edit updates uriChecksum with Bitwarden Base64(SHA-256(uri));
        // multi-URI with leading null entry locates exact decrypted index instead of clobbering index 0.
        let mut multi_raw = raw_cipher.clone();
        multi_raw["login"]["uris"] = serde_json::json!([
            {"uri": null, "match": 0},
            {"uri": encrypt_for_test(b"https://a.example", &item_key, [6u8; 16]), "match": 1, "uriChecksum": encrypt_for_test(b"old-chk", &item_key, [7u8; 16])},
            {"uri": encrypt_for_test(b"https://b.example", &item_key, [8u8; 16]), "match": 2},
            {"uri": encrypt_for_test(b"https://c.example", &item_key, [9u8; 16]), "match": 3}
        ]);
        let mut multi_orig = original.clone();
        multi_orig.uris = vec![
            "https://a.example".into(),
            "https://b.example".into(),
            "https://c.example".into(),
        ];

        // Case A: delete first visible URI ("a") -> removes index 1, leaving [null(0), B(2), C(3)]
        let mut multi_del = multi_orig.clone();
        multi_del.uris = vec!["https://b.example".into(), "https://c.example".into()];
        let del_patched = patch_encrypted_cipher_payload(
            &multi_raw,
            &multi_orig,
            &multi_del,
            &user_key,
            "2026-12-31T12:00:00Z",
        )
        .unwrap();
        let del_uris = del_patched["login"]["uris"].as_array().unwrap();
        assert_eq!(del_uris.len(), 3);
        assert!(del_uris[0]["uri"].is_null());
        assert_eq!(del_uris[1]["match"].as_u64(), Some(2));
        assert_eq!(del_uris[2]["match"].as_u64(), Some(3));

        // Case B: edit first visible URI -> updates index 1 and computes exact Base64(SHA-256(uri)) checksum
        let mut multi_edit = multi_orig.clone();
        multi_edit.uris[0] = "https://a2.example".into();
        let edit_patched = patch_encrypted_cipher_payload(
            &multi_raw,
            &multi_orig,
            &multi_edit,
            &user_key,
            "2026-12-31T12:00:00Z",
        )
        .unwrap();
        let expected_chk = B64_STD.encode(Sha256::digest(b"https://a2.example"));
        let new_chk = decrypt_string(
            edit_patched["login"]["uris"][1]["uriChecksum"]
                .as_str()
                .unwrap(),
            &item_key,
        )
        .unwrap();
        assert_eq!(new_chk.as_str(), expected_chk);
        assert!(edit_patched["login"]["uris"][0]["uri"].is_null());

        // Case C: `login.uris: null` allows adding a new URI with valid Base64(SHA-256) checksum
        let mut null_uris_raw = raw_cipher.clone();
        null_uris_raw["login"]["uris"] = serde_json::Value::Null;
        let mut null_uris_orig = original.clone();
        null_uris_orig.uris = vec![];
        let mut null_uris_upd = null_uris_orig.clone();
        null_uris_upd.uris = vec!["https://added.example".into()];
        let null_patched = patch_encrypted_cipher_payload(
            &null_uris_raw,
            &null_uris_orig,
            &null_uris_upd,
            &user_key,
            "2026-12-31T12:00:00Z",
        )
        .unwrap();
        let added_arr = null_patched["login"]["uris"].as_array().unwrap();
        assert_eq!(added_arr.len(), 1);
        let added_chk = decrypt_string(
            added_arr[0]["uriChecksum"].as_str().unwrap(),
            &item_key,
        )
        .unwrap();
        assert_eq!(
            added_chk.as_str(),
            B64_STD.encode(Sha256::digest(b"https://added.example"))
        );
        // Case D: `SyncResponse` deserializes literal `null` elements inside `login.uris`
        let raw_sync_with_null_uri = serde_json::json!({
            "folders": [],
            "ciphers": [{
                "id": "null-uri-elem",
                "type": 1,
                "name": encrypt_for_test(b"NullUriTest", &user_key, [10u8; 16]),
                "login": {
                    "uris": [
                        null,
                        {"uri": null},
                        {"uri": encrypt_for_test(b"https://valid.example", &user_key, [11u8; 16])}
                    ]
                }
            }]
        });
        let parsed_sync: SyncResponse = serde_json::from_value(raw_sync_with_null_uri).unwrap();
        let (_f, parsed_items, _k) = extract_vault_data(parsed_sync, &user_key);
        assert_eq!(parsed_items.len(), 1);
        assert_eq!(parsed_items[0].uris, vec!["https://valid.example"]);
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
