use hmac::{Hmac, Mac};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use std::io::{Read, Write};
use subtle::ConstantTimeEq;
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use vkey_core::{SshKeySummary, VaultFolder, VaultItem, VkeyConfig};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

type HmacSha256 = Hmac<Sha256>;

/// Maximum IPC message size (1 MiB).
pub const MAX_IPC_FRAME_LEN: usize = 1024 * 1024;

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

/// Computes `HMAC-SHA256(key = ipc_token, msg = "vkey-ipc-server-v1" || client_nonce)` so the
/// server proves possession of `ipc_token` WITHOUT the client ever transmitting `ipc_token` first.
pub fn compute_server_proof(ipc_token: &str, client_nonce_hex: &str) -> String {
    let mut mac =
        HmacSha256::new_from_slice(ipc_token.as_bytes()).expect("HMAC accepts any key length");
    mac.update(b"vkey-ipc-server-v1:");
    mac.update(client_nonce_hex.as_bytes());
    hex::encode(mac.finalize().into_bytes())
}

/// Verifies the server's HMAC proof in constant time.
pub fn verify_server_proof(ipc_token: &str, client_nonce_hex: &str, server_proof_hex: &str) -> bool {
    let expected = compute_server_proof(ipc_token, client_nonce_hex);
    expected.len() == server_proof_hex.len()
        && expected
            .as_bytes()
            .ct_eq(server_proof_hex.as_bytes())
            .unwrap_u8()
            == 1
}

/// Constant-time comparison for the per-session IPC authentication token.
pub fn verify_ipc_token(expected: &str, provided: &str) -> bool {
    expected.len() == provided.len() && expected.as_bytes().ct_eq(provided.as_bytes()).unwrap_u8() == 1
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
    pub available_version: Option<String>,
    pub release_notes: Option<String>,
    pub ready_to_apply: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DaemonStatus {
    pub unlocked: bool,
    pub email: String,
    pub server_url: String,
    pub key_count: usize,
    pub item_count: usize,
    pub cache_bytes: u64,
    pub agent_pipe: AgentPipeStatus,
    pub windows_hello_available: bool,
    pub windows_hello_enabled: bool,
    pub has_dpapi_wrapped_key: bool,
    pub session_monitor_active: bool,
    pub update: UpdateInfo,
}

/// Sensitive string wrapper that zeroizes on drop after deserialization.
#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct SecretString(pub String);

impl std::fmt::Debug for SecretString {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("[REDACTED]")
    }
}

/// Wire envelope for control IPC requests:
/// - `Challenge` carries ONLY a random client nonce (no secret token!) so the client can verify
///   the server's identity BEFORE transmitting `auth_token` or credentials.
/// - `Call` carries the client's `auth_token` and the actual RPC request after server verification.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum IpcRequestEnvelope {
    Challenge {
        client_nonce: String,
    },
    Call {
        auth_token: SecretString,
        request: RpcRequest,
    },
}

/// Wire envelope for control IPC responses.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum IpcResponseEnvelope {
    ChallengeResponse { server_proof: String },
    Response { response: RpcResponse },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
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
    ListVault,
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

/// Adjacently tagged RPC response so sequence variants (`Keys(Vec<...>)`) serialize cleanly.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "status", content = "data", rename_all = "snake_case")]
pub enum RpcResponse {
    Status(DaemonStatus),
    Keys(Vec<SshKeySummary>),
    Vault {
        folders: Vec<VaultFolder>,
        items: Vec<VaultItem>,
    },
    Settings(VkeyConfig),
    Update(UpdateInfo),
    Ok { message: String },
    TwoFactorRequired { providers: Vec<String> },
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

/// Executes a mutually-authenticated RPC over `stream`:
/// 1. Sends a random 32-byte `Challenge` nonce (NO secret transmitted).
/// 2. Verifies the server's `HMAC-SHA256(ipc_token, nonce)` proof in constant time.
/// 3. Only AFTER server identity is cryptographically proven, transmits `auth_token` and `req`.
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
    match challenge_resp {
        IpcResponseEnvelope::ChallengeResponse { server_proof }
            if verify_server_proof(auth_token, &client_nonce, &server_proof) => {}
        _ => return Err(IpcError::AuthenticationFailed),
    }

    let call_resp = exchange_sync(
        stream,
        &IpcRequestEnvelope::Call {
            auth_token: SecretString(auth_token.to_string()),
            request: req,
        },
    )?;
    match call_resp {
        IpcResponseEnvelope::Response { response } => Ok(response),
        _ => Err(IpcError::AuthenticationFailed),
    }
}

/// Connects to the local `vkey-daemon` control pipe synchronously and runs challenge-response
/// mutual authentication before sending the RPC request.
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
            // 1. Challenge (no token sent by client)
            let env1: IpcRequestEnvelope = read_ipc_async(&mut server).await.unwrap().unwrap();
            let nonce = match env1 {
                IpcRequestEnvelope::Challenge { client_nonce } => client_nonce,
                _ => panic!("expected challenge"),
            };
            let proof = compute_server_proof(token, &nonce);
            write_ipc_async(
                &mut server,
                &IpcResponseEnvelope::ChallengeResponse {
                    server_proof: proof,
                },
            )
            .await
            .unwrap();

            // 2. Authenticated Call
            let env2: IpcRequestEnvelope = read_ipc_async(&mut server).await.unwrap().unwrap();
            match env2 {
                IpcRequestEnvelope::Call {
                    auth_token,
                    request: RpcRequest::ListKeys,
                } => assert!(verify_ipc_token(token, &auth_token.0)),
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
        match ch_resp {
            IpcResponseEnvelope::ChallengeResponse { server_proof } => {
                assert!(verify_server_proof(token, nonce, &server_proof));
                assert!(!verify_server_proof("wrong-token", nonce, &server_proof));
            }
            _ => panic!("expected ChallengeResponse"),
        }

        write_ipc_async(
            &mut client,
            &IpcRequestEnvelope::Call {
                auth_token: SecretString(token.into()),
                request: RpcRequest::ListKeys,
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
}
