use hmac::{Hmac, Mac};
use std::fmt;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use std::io::{Read, Write};
use subtle::ConstantTimeEq;
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use vkey_core::{SshKeySummary, UpdateChannel, VaultFolder, VaultItem, VaultItemSummary, VkeyConfig};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

type HmacSha256 = Hmac<Sha256>;

/// Maximum IPC message size (2 MiB).
pub const MAX_IPC_FRAME_LEN: usize = 2 * 1024 * 1024;

#[derive(Debug, Error)]
pub enum IpcError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("JSON serialization error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("IPC frame length {0} exceeds maximum {MAX_IPC_FRAME_LEN}")]
    FrameTooLarge(usize),
    #[error("unexpected empty IPC frame")]
    EmptyFrame,
    #[error("IPC mutual authentication failed (server/client proof mismatch)")]
    AuthenticationFailed,
}

/// Returns the per-user control pipe path: `\\.\pipe\vkey-ctl-<sid>` on Windows.
pub fn control_pipe_name(user_sid: &str) -> String {
    #[cfg(windows)]
    {
        format!(r"\\.\pipe\vkey-ctl-{user_sid}")
    }
    #[cfg(not(windows))]
    {
        format!("/tmp/vkey-ctl-{user_sid}.sock")
    }
}

/// Server proof: `HMAC-SHA256(key = ipc_token, msg = "vkey-ipc-server-v2:" || client_nonce || ":" || server_nonce)`.
pub fn compute_server_proof(
    ipc_token: &str,
    client_nonce_hex: &str,
    server_nonce_hex: &str,
) -> String {
    let mut mac =
        HmacSha256::new_from_slice(ipc_token.as_bytes()).expect("HMAC accepts any key length");
    mac.update(b"vkey-ipc-server-v2:");
    mac.update(client_nonce_hex.as_bytes());
    mac.update(b":");
    mac.update(server_nonce_hex.as_bytes());
    hex::encode(mac.finalize().into_bytes())
}

/// Client proof bound to BOTH nonces AND the exact serialized RPC payload bytes (never transmits raw `ipc_token`).
pub fn compute_client_proof(
    ipc_token: &str,
    client_nonce_hex: &str,
    server_nonce_hex: &str,
    request_json: &str,
) -> String {
    let mut mac =
        HmacSha256::new_from_slice(ipc_token.as_bytes()).expect("HMAC accepts any key length");
    mac.update(b"vkey-ipc-client-v2:");
    mac.update(client_nonce_hex.as_bytes());
    mac.update(b":");
    mac.update(server_nonce_hex.as_bytes());
    mac.update(b":");
    mac.update(request_json.as_bytes());
    hex::encode(mac.finalize().into_bytes())
}

pub fn verify_server_proof(
    ipc_token: &str,
    client_nonce_hex: &str,
    server_nonce_hex: &str,
    server_proof_hex: &str,
) -> bool {
    let expected = compute_server_proof(ipc_token, client_nonce_hex, server_nonce_hex);
    ct_str_eq(&expected, server_proof_hex)
}

pub fn verify_client_proof(
    ipc_token: &str,
    client_nonce_hex: &str,
    server_nonce_hex: &str,
    request_json: &str,
    client_proof_hex: &str,
) -> bool {
    let expected =
        compute_client_proof(ipc_token, client_nonce_hex, server_nonce_hex, request_json);
    ct_str_eq(&expected, client_proof_hex)
}

fn ct_str_eq(a: &str, b: &str) -> bool {
    a.len() == b.len() && a.as_bytes().ct_eq(b.as_bytes()).unwrap_u8() == 1
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum AgentPipeStatus {
    Listening { pipe_name: String },
    Conflict {
        pipe_name: String,
        openssh_service_running: bool,
        message: String,
    },
    Error { message: String },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateInfo {
    pub current_version: String,
    #[serde(default)]
    pub current_channel: UpdateChannel,
    #[serde(default)]
    pub checked_channel: Option<UpdateChannel>,
    pub available_version: Option<String>,
    #[serde(default)]
    pub available_channel: Option<UpdateChannel>,
    pub release_notes: Option<String>,
    pub ready_to_apply: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DaemonStatus {
    pub unlocked: bool,
    /// Monotonic daemon session identifier; changes on every unlock/lock so open UIs detect lock events.
    pub session_id: Option<u64>,
    pub email: String,
    pub server_url: String,
    pub key_count: usize,
    pub item_count: usize,
    pub cache_bytes: u64,
    /// Unix timestamp (seconds) of the most recent successful vault sync (or persisted cache metadata).
    #[serde(default)]
    pub last_sync_at: Option<u64>,
    /// Whether the most recent daemon sync attempt failed.
    #[serde(default)]
    pub last_sync_failed: bool,
    /// Monotonic revision bumped on every daemon sync state transition (login, sync ok/err, cache clear, logout).
    #[serde(default)]
    pub sync_revision: u64,
    /// Monotonic revision bumped ONLY when vault content actually commits (login, sync success,
    /// post-mutation sync), independent of subsequent failed sync attempts.
    #[serde(default)]
    pub vault_revision: u64,
    pub agent_pipe: AgentPipeStatus,
    pub windows_hello_available: bool,
    pub windows_hello_enabled: bool,
    pub has_dpapi_wrapped_key: bool,
    pub session_monitor_active: bool,
    pub update: UpdateInfo,
}

fn default_true() -> bool {
    true
}

/// Sensitive string wrapper that zeroizes on drop after deserialization.
#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct SecretString(pub String);

impl std::fmt::Debug for SecretString {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("[REDACTED]")
    }
}

/// Connection-bound, payload-authenticated mutual HMAC-SHA256 challenge-response wire envelope:
/// 1. Client sends `Challenge { client_nonce }` (zero secret material).
/// 2. Server generates fresh `server_nonce` and replies `ChallengeResponse { server_nonce, server_proof }`.
/// 3. Client verifies `server_proof`, serializes `RpcRequest` to `request_json`, computes `client_proof`
///    over `(client_nonce, server_nonce, request_json)`, and sends `Call { client_proof, request_json }`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum IpcRequestEnvelope {
    Challenge {
        client_nonce: String,
    },
    Call {
        client_proof: String,
        request_json: SecretString,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
#[allow(clippy::large_enum_variant)]
pub enum IpcResponseEnvelope {
    ChallengeResponse {
        server_nonce: String,
        server_proof: String,
    },
    Response {
        response: RpcResponse,
    },
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(tag = "method", content = "params", rename_all = "snake_case")]
pub enum RpcRequest {
    Status,
    Login {
        server_url: String,
        email: String,
        master_password: SecretString,
        totp_code: Option<SecretString>,
    },
    UnlockWithPassword {
        master_password: SecretString,
        totp_code: Option<SecretString>,
    },
    UnlockWithHello {
        hwnd: Option<isize>,
    },
    Lock,
    Sync,
    ListKeys,
    /// Returns non-secret folder & item metadata summaries (no bulk plaintext secret export).
    ListVault,
    /// Session-bound variant of `ListVault` that atomically verifies `expected_session_id`.
    ListVaultForSession {
        expected_session_id: u64,
    },
    /// Fetches the single selected item's detail on demand while the vault is unlocked.
    GetVaultItem {
        id: String,
    },
    /// Session-bound variant of `GetVaultItem` that atomically verifies `expected_session_id`.
    GetVaultItemForSession {
        id: String,
        expected_session_id: u64,
        /// Passive background UI refreshes set `touch_activity = false` so auto-sync reloads
        /// never reset daemon inactivity auto-lock timers.
        #[serde(default = "default_true")]
        touch_activity: bool,
    },
    /// Updates an existing vault item on the server and refreshes local vault state.
    UpdateVaultItem {
        expected_session_id: u64,
        expected_revision_date: Option<String>,
        item: Box<VaultItem>,
    },
    /// Moves a vault item to Trash on the server and refreshes local vault state.
    DeleteVaultItem {
        expected_session_id: u64,
        id: String,
    },
    ClearCache,
    Logout,
    GetSettings,
    UpdateSettings {
        config: VkeyConfig,
    },
    CheckUpdate,
    ApplyUpdate,
    Shutdown,
}

impl fmt::Debug for RpcRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Status => f.write_str("RpcRequest::Status"),
            Self::Login {
                server_url, email, ..
            } => f
                .debug_struct("RpcRequest::Login")
                .field("server_url", server_url)
                .field("email", email)
                .field("master_password", &"[REDACTED]")
                .finish(),
            Self::UnlockWithPassword { .. } => f.write_str("RpcRequest::UnlockWithPassword([REDACTED])"),
            Self::UnlockWithHello { hwnd } => f
                .debug_struct("RpcRequest::UnlockWithHello")
                .field("hwnd", hwnd)
                .finish(),
            Self::Lock => f.write_str("RpcRequest::Lock"),
            Self::Sync => f.write_str("RpcRequest::Sync"),
            Self::ListKeys => f.write_str("RpcRequest::ListKeys"),
            Self::ListVault => f.write_str("RpcRequest::ListVault"),
            Self::ListVaultForSession { expected_session_id } => f
                .debug_struct("RpcRequest::ListVaultForSession")
                .field("expected_session_id", expected_session_id)
                .finish(),
            Self::GetVaultItem { id } => f
                .debug_struct("RpcRequest::GetVaultItem")
                .field("id", id)
                .finish(),
            Self::GetVaultItemForSession {
                id,
                expected_session_id,
                touch_activity,
            } => f
                .debug_struct("RpcRequest::GetVaultItemForSession")
                .field("id", id)
                .field("expected_session_id", expected_session_id)
                .field("touch_activity", touch_activity)
                .finish(),
            Self::UpdateVaultItem {
                expected_session_id,
                expected_revision_date,
                item,
            } => f
                .debug_struct("RpcRequest::UpdateVaultItem")
                .field("expected_session_id", expected_session_id)
                .field("expected_revision_date", expected_revision_date)
                .field("item", item)
                .finish(),
            Self::DeleteVaultItem {
                expected_session_id,
                id,
            } => f
                .debug_struct("RpcRequest::DeleteVaultItem")
                .field("expected_session_id", expected_session_id)
                .field("id", id)
                .finish(),
            Self::ClearCache => f.write_str("RpcRequest::ClearCache"),
            Self::Logout => f.write_str("RpcRequest::Logout"),
            Self::GetSettings => f.write_str("RpcRequest::GetSettings"),
            Self::UpdateSettings { .. } => f.write_str("RpcRequest::UpdateSettings"),
            Self::CheckUpdate => f.write_str("RpcRequest::CheckUpdate"),
            Self::ApplyUpdate => f.write_str("RpcRequest::ApplyUpdate"),
            Self::Shutdown => f.write_str("RpcRequest::Shutdown"),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "status", content = "data", rename_all = "snake_case")]
#[allow(clippy::large_enum_variant)]
pub enum RpcResponse {
    Status(DaemonStatus),
    Keys(Vec<SshKeySummary>),
    Vault {
        folders: Vec<VaultFolder>,
        items: Vec<VaultItemSummary>,
    },
    VaultItem(VaultItem),
    Settings(VkeyConfig),
    Update(UpdateInfo),
    Ok { message: String },
    TwoFactorRequired { providers: Vec<String> },
    SyncError {
        message: String,
        sync_revision: u64,
        #[serde(default)]
        relogin_required: bool,
    },
    Error { message: String },
}

pub async fn write_ipc_async<W, T>(writer: &mut W, value: &T) -> Result<(), IpcError>
where
    W: AsyncWrite + Unpin,
    T: Serialize,
{
    let data = Zeroizing::new(serde_json::to_vec(value)?);
    if data.len() > MAX_IPC_FRAME_LEN {
        return Err(IpcError::FrameTooLarge(data.len()));
    }
    writer.write_all(&(data.len() as u32).to_be_bytes()).await?;
    writer.write_all(&data).await?;
    writer.flush().await?;
    Ok(())
}

pub async fn read_ipc_async<R, T>(reader: &mut R) -> Result<Option<T>, IpcError>
where
    R: AsyncRead + Unpin,
    T: for<'de> Deserialize<'de>,
{
    let mut len_buf = [0u8; 4];
    match reader.read_exact(&mut len_buf).await {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(IpcError::Io(e)),
    }
    let len = u32::from_be_bytes(len_buf) as usize;
    if len == 0 {
        return Err(IpcError::EmptyFrame);
    }
    if len > MAX_IPC_FRAME_LEN {
        return Err(IpcError::FrameTooLarge(len));
    }
    let mut buf = Zeroizing::new(vec![0u8; len]);
    reader.read_exact(&mut buf).await?;
    let val = serde_json::from_slice(&buf)?;
    Ok(Some(val))
}

fn exchange_sync<S>(
    stream: &mut S,
    req: &IpcRequestEnvelope,
) -> Result<IpcResponseEnvelope, IpcError>
where
    S: Read + Write,
{
    let data = Zeroizing::new(serde_json::to_vec(req)?);
    if data.len() > MAX_IPC_FRAME_LEN {
        return Err(IpcError::FrameTooLarge(data.len()));
    }
    stream.write_all(&(data.len() as u32).to_be_bytes())?;
    stream.write_all(&data)?;
    stream.flush()?;

    let mut len_buf = [0u8; 4];
    stream.read_exact(&mut len_buf)?;
    let len = u32::from_be_bytes(len_buf) as usize;
    if len == 0 {
        return Err(IpcError::EmptyFrame);
    }
    if len > MAX_IPC_FRAME_LEN {
        return Err(IpcError::FrameTooLarge(len));
    }
    let mut buf = Zeroizing::new(vec![0u8; len]);
    stream.read_exact(&mut buf)?;
    Ok(serde_json::from_slice(&buf)?)
}

/// Executes a true connection-bound mutual HMAC-SHA256 challenge-response RPC over `stream`.
pub fn authenticated_call_sync<S>(
    stream: &mut S,
    auth_token: &str,
    req: RpcRequest,
) -> Result<RpcResponse, IpcError>
where
    S: Read + Write,
{
    let mut nonce_bytes = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut nonce_bytes);
    let client_nonce = hex::encode(nonce_bytes);

    let challenge_resp = exchange_sync(
        stream,
        &IpcRequestEnvelope::Challenge {
            client_nonce: client_nonce.clone(),
        },
    )?;
    let server_nonce = match challenge_resp {
        IpcResponseEnvelope::ChallengeResponse {
            server_nonce,
            server_proof,
        } if !server_nonce.is_empty()
            && verify_server_proof(auth_token, &client_nonce, &server_nonce, &server_proof) =>
        {
            server_nonce
        }
        _ => return Err(IpcError::AuthenticationFailed),
    };

    let request_json = SecretString(serde_json::to_string(&req)?);
    let client_proof =
        compute_client_proof(auth_token, &client_nonce, &server_nonce, &request_json.0);
    let call_resp = exchange_sync(
        stream,
        &IpcRequestEnvelope::Call {
            client_proof,
            request_json,
        },
    )?;
    match call_resp {
        IpcResponseEnvelope::Response { response } => Ok(response),
        _ => Err(IpcError::AuthenticationFailed),
    }
}

pub fn send_ctl_request(
    pipe_path: &str,
    auth_token: &str,
    req: RpcRequest,
) -> Result<RpcResponse, IpcError> {
    #[cfg(windows)]
    {
        use std::fs::OpenOptions;
        let mut stream = OpenOptions::new().read(true).write(true).open(pipe_path)?;
        authenticated_call_sync(&mut stream, auth_token, req)
    }
    #[cfg(unix)]
    {
        use std::os::unix::net::UnixStream;
        let mut stream = UnixStream::connect(pipe_path)?;
        authenticated_call_sync(&mut stream, auth_token, req)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn challenge_response_mutual_auth_and_keys_serialization() {
        let (mut client, mut server) = tokio::io::duplex(4096);
        let token = "test-session-token-32bytes-hex";

        let srv = tokio::spawn(async move {
            let env1: IpcRequestEnvelope = read_ipc_async(&mut server).await.unwrap().unwrap();
            let nonce = match env1 {
                IpcRequestEnvelope::Challenge { client_nonce } => client_nonce,
                _ => panic!("expected challenge"),
            };
            let server_nonce = "cafebabe01234567".to_string();
            let proof = compute_server_proof(token, &nonce, &server_nonce);
            write_ipc_async(
                &mut server,
                &IpcResponseEnvelope::ChallengeResponse {
                    server_nonce: server_nonce.clone(),
                    server_proof: proof,
                },
            )
            .await
            .unwrap();

            let env2: IpcRequestEnvelope = read_ipc_async(&mut server).await.unwrap().unwrap();
            match env2 {
                IpcRequestEnvelope::Call {
                    client_proof,
                    request_json,
                } => {
                    assert!(verify_client_proof(
                        token,
                        &nonce,
                        &server_nonce,
                        &request_json.0,
                        &client_proof
                    ));
                    let req: RpcRequest = serde_json::from_str(&request_json.0).unwrap();
                    assert!(matches!(req, RpcRequest::ListKeys));
                }
                _ => panic!("expected authenticated ListKeys"),
            }
            write_ipc_async(
                &mut server,
                &IpcResponseEnvelope::Response {
                    response: RpcResponse::Keys(vec![SshKeySummary {
                        id: "k1".into(),
                        name: "Work".into(),
                        algorithm: "ssh-ed25519".into(),
                        fingerprint: "SHA256:abc".into(),
                        public_key_openssh: "ssh-ed25519 AAAA".into(),
                    }]),
                },
            )
            .await
            .unwrap();
        });

        let nonce = "deadbeef";
        write_ipc_async(
            &mut client,
            &IpcRequestEnvelope::Challenge {
                client_nonce: nonce.into(),
            },
        )
        .await
        .unwrap();
        let ch_resp: IpcResponseEnvelope = read_ipc_async(&mut client).await.unwrap().unwrap();
        let server_nonce = match ch_resp {
            IpcResponseEnvelope::ChallengeResponse {
                server_nonce,
                server_proof,
            } => {
                assert!(verify_server_proof(token, nonce, &server_nonce, &server_proof));
                assert!(!verify_server_proof("wrong-token", nonce, &server_nonce, &server_proof));
                server_nonce
            }
            _ => panic!("expected ChallengeResponse"),
        };

        let request_json = SecretString(serde_json::to_string(&RpcRequest::ListKeys).unwrap());
        let client_proof = compute_client_proof(token, nonce, &server_nonce, &request_json.0);
        assert!(!verify_client_proof(
            token,
            nonce,
            &server_nonce,
            "{\"method\":\"lock\"}",
            &client_proof
        ));
        write_ipc_async(
            &mut client,
            &IpcRequestEnvelope::Call {
                client_proof,
                request_json,
            },
        )
        .await
        .unwrap();
        let call_resp: IpcResponseEnvelope = read_ipc_async(&mut client).await.unwrap().unwrap();
        assert!(matches!(
            call_resp,
            IpcResponseEnvelope::Response {
                response: RpcResponse::Keys(ref k)
            } if k.len() == 1 && k[0].id == "k1"
        ));
        srv.await.unwrap();
    }

    #[test]
    fn daemon_status_deserializes_legacy_json_without_sync_fields() {
        let legacy = serde_json::json!({
            "unlocked": true,
            "session_id": 9,
            "email": "alice@example.com",
            "server_url": "https://vault.bitwarden.com",
            "key_count": 1,
            "item_count": 2,
            "cache_bytes": 512,
            "agent_pipe": { "state": "listening", "pipe_name": "\\\\.\\pipe\\openssh-ssh-agent" },
            "windows_hello_available": false,
            "windows_hello_enabled": false,
            "has_dpapi_wrapped_key": false,
            "session_monitor_active": true,
            "update": {
                "current_version": "0.2.0",
                "available_version": null,
                "release_notes": null,
                "ready_to_apply": false
            }
        });
        let status: DaemonStatus = serde_json::from_value(legacy).unwrap();
        assert_eq!(status.last_sync_at, None);
        assert!(!status.last_sync_failed);
        assert_eq!(status.sync_revision, 0);
        assert_eq!(status.vault_revision, 0);
        assert_eq!(status.update.current_channel, UpdateChannel::Stable);
        assert_eq!(status.update.checked_channel, None);
        assert_eq!(status.update.available_channel, None);
    }

    #[test]
    fn rpc_request_vault_variants_preserve_legacy_wire_format_and_support_session_bound() {
        let legacy_list: RpcRequest = serde_json::from_str(r#"{"method":"list_vault"}"#).unwrap();
        assert!(matches!(legacy_list, RpcRequest::ListVault));
        assert_eq!(
            serde_json::to_string(&RpcRequest::ListVault).unwrap(),
            r#"{"method":"list_vault"}"#
        );

        let legacy_get: RpcRequest =
            serde_json::from_str(r#"{"method":"get_vault_item","params":{"id":"item-1"}}"#)
                .unwrap();
        assert!(matches!(legacy_get, RpcRequest::GetVaultItem { ref id } if id == "item-1"));

        let session_list_json = serde_json::to_string(&RpcRequest::ListVaultForSession {
            expected_session_id: 42,
        })
        .unwrap();
        let session_list: RpcRequest = serde_json::from_str(&session_list_json).unwrap();
        assert!(matches!(
            session_list,
            RpcRequest::ListVaultForSession {
                expected_session_id: 42
            }
        ));

        let session_get_json = serde_json::to_string(&RpcRequest::GetVaultItemForSession {
            id: "item-1".into(),
            expected_session_id: 42,
            touch_activity: false,
        })
        .unwrap();
        let session_get: RpcRequest = serde_json::from_str(&session_get_json).unwrap();
        assert!(matches!(
            session_get,
            RpcRequest::GetVaultItemForSession {
                ref id,
                expected_session_id: 42,
                touch_activity: false,
            } if id == "item-1"
        ));

        // Legacy GetVaultItemForSession payload without `touch_activity` defaults to `true`.
        let legacy_session_get: RpcRequest = serde_json::from_str(
            r#"{"method":"get_vault_item_for_session","params":{"id":"item-1","expected_session_id":42}}"#,
        )
        .unwrap();
        assert!(matches!(
            legacy_session_get,
            RpcRequest::GetVaultItemForSession {
                ref id,
                expected_session_id: 42,
                touch_activity: true,
            } if id == "item-1"
        ));
    }
}
