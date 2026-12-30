use crate::signer::sign_with_entry;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tracing::{debug, warn};
use vkey_core::VaultState;

/// Per-frame read timeout to prevent stalled SSH clients from holding resources indefinitely.
const CLIENT_READ_TIMEOUT: Duration = Duration::from_secs(30);

/// RFC 9987 SSH Agent message type constants.
pub const SSH_AGENT_FAILURE: u8 = 5;
pub const SSH_AGENT_SUCCESS: u8 = 6;
pub const SSH_AGENTC_REQUEST_IDENTITIES: u8 = 11;
pub const SSH_AGENT_IDENTITIES_ANSWER: u8 = 12;
pub const SSH_AGENTC_SIGN_REQUEST: u8 = 13;
pub const SSH_AGENT_SIGN_RESPONSE: u8 = 14;

/// Maximum SSH Agent frame size (256 KiB) to prevent memory exhaustion from malformed clients.
pub const MAX_AGENT_MESSAGE_LEN: usize = 256 * 1024;

#[derive(Debug, Error)]
pub enum ProtocolError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("frame length {0} exceeds maximum {MAX_AGENT_MESSAGE_LEN}")]
    FrameTooLarge(usize),
    #[error("truncated or malformed SSH agent message")]
    Malformed,
}

#[derive(Debug, PartialEq, Eq)]
pub enum AgentMessage {
    RequestIdentities,
    SignRequest {
        key_blob: Vec<u8>,
        data: Vec<u8>,
        flags: u32,
    },
    Unsupported(u8),
}

#[derive(Debug, PartialEq, Eq)]
pub enum AgentResponse {
    Failure,
    Success,
    IdentitiesAnswer(Vec<(Vec<u8>, String)>),
    SignResponse(Vec<u8>),
}

impl AgentMessage {
    pub fn decode(frame: &[u8]) -> Result<Self, ProtocolError> {
        let (&msg_type, mut rest) = frame.split_first().ok_or(ProtocolError::Malformed)?;
        match msg_type {
            SSH_AGENTC_REQUEST_IDENTITIES => {
                if !rest.is_empty() {
                    return Err(ProtocolError::Malformed);
                }
                Ok(Self::RequestIdentities)
            }
            SSH_AGENTC_SIGN_REQUEST => {
                let key_blob = read_ssh_string(&mut rest)?;
                let data = read_ssh_string(&mut rest)?;
                let flags = read_u32(&mut rest)?;
                if !rest.is_empty() {
                    return Err(ProtocolError::Malformed);
                }
                Ok(Self::SignRequest {
                    key_blob,
                    data,
                    flags,
                })
            }
            other => Ok(Self::Unsupported(other)),
        }
    }
}

impl AgentResponse {
    pub fn encode(&self) -> Vec<u8> {
        match self {
            Self::Failure => vec![SSH_AGENT_FAILURE],
            Self::Success => vec![SSH_AGENT_SUCCESS],
            Self::IdentitiesAnswer(keys) => {
                let mut out = vec![SSH_AGENT_IDENTITIES_ANSWER];
                out.extend_from_slice(&(keys.len() as u32).to_be_bytes());
                for (blob, comment) in keys {
                    write_ssh_string(&mut out, blob);
                    write_ssh_string(&mut out, comment.as_bytes());
                }
                out
            }
            Self::SignResponse(sig_blob) => {
                let mut out = vec![SSH_AGENT_SIGN_RESPONSE];
                write_ssh_string(&mut out, sig_blob);
                out
            }
        }
    }
}

fn read_u32(buf: &mut &[u8]) -> Result<u32, ProtocolError> {
    if buf.len() < 4 {
        return Err(ProtocolError::Malformed);
    }
    let val = u32::from_be_bytes(buf[..4].try_into().unwrap());
    *buf = &buf[4..];
    Ok(val)
}

fn read_ssh_string(buf: &mut &[u8]) -> Result<Vec<u8>, ProtocolError> {
    let len = read_u32(buf)? as usize;
    if buf.len() < len {
        return Err(ProtocolError::Malformed);
    }
    let out = buf[..len].to_vec();
    *buf = &buf[len..];
    Ok(out)
}

fn write_ssh_string(out: &mut Vec<u8>, data: &[u8]) {
    out.extend_from_slice(&(data.len() as u32).to_be_bytes());
    out.extend_from_slice(data);
}

pub async fn read_frame<R: AsyncRead + Unpin>(
    reader: &mut R,
) -> Result<Option<Vec<u8>>, ProtocolError> {
    let mut len_buf = [0u8; 4];
    match reader.read_exact(&mut len_buf).await {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(ProtocolError::Io(e)),
    }
    let len = u32::from_be_bytes(len_buf) as usize;
    if len == 0 {
        return Err(ProtocolError::Malformed);
    }
    if len > MAX_AGENT_MESSAGE_LEN {
        return Err(ProtocolError::FrameTooLarge(len));
    }
    let mut payload = vec![0u8; len];
    reader.read_exact(&mut payload).await?;
    Ok(Some(payload))
}

pub async fn write_frame<W: AsyncWrite + Unpin>(
    writer: &mut W,
    payload: &[u8],
) -> Result<(), ProtocolError> {
    if payload.len() > MAX_AGENT_MESSAGE_LEN {
        return Err(ProtocolError::FrameTooLarge(payload.len()));
    }
    let len = (payload.len() as u32).to_be_bytes();
    writer.write_all(&len).await?;
    writer.write_all(payload).await?;
    writer.flush().await?;
    Ok(())
}

/// Serves a single SSH Agent client stream until EOF or idle timeout.
/// `on_activity` is invoked on successful sign requests to refresh the auto-lock timer.
pub async fn serve_connection<S, F>(
    mut stream: S,
    vault: Arc<Mutex<VaultState>>,
    on_activity: F,
) -> Result<(), ProtocolError>
where
    S: AsyncRead + AsyncWrite + Unpin,
    F: Fn(),
{
    loop {
        let frame = match tokio::time::timeout(CLIENT_READ_TIMEOUT, read_frame(&mut stream)).await {
            Ok(Ok(Some(f))) => f,
            Ok(Ok(None)) => break,
            Ok(Err(e)) => return Err(e),
            Err(_) => {
                debug!("SSH agent client connection timed out");
                break;
            }
        };
        let msg = match AgentMessage::decode(&frame) {
            Ok(m) => m,
            Err(err) => {
                warn!(%err, "malformed SSH agent request");
                write_frame(&mut stream, &AgentResponse::Failure.encode()).await?;
                continue;
            }
        };

        let response = match msg {
            AgentMessage::RequestIdentities => {
                let guard = vault.lock().unwrap_or_else(|e| e.into_inner());
                let identities = guard
                    .keys()
                    .iter()
                    .map(|k| (k.public_key_blob.clone(), k.name.clone()))
                    .collect();
                debug!(count = guard.keys().len(), "SSH_AGENTC_REQUEST_IDENTITIES");
                AgentResponse::IdentitiesAnswer(identities)
            }
            AgentMessage::SignRequest {
                key_blob,
                data,
                flags,
            } => {
                let guard = vault.lock().unwrap_or_else(|e| e.into_inner());
                match guard.find_by_public_blob(&key_blob) {
                    Some(entry) => match sign_with_entry(entry, &data, flags) {
                        Ok(sig) => {
                            drop(guard);
                            on_activity();
                            debug!("SSH_AGENTC_SIGN_REQUEST succeeded");
                            AgentResponse::SignResponse(sig)
                        }
                        Err(err) => {
                            warn!(%err, "SSH sign failed");
                            AgentResponse::Failure
                        }
                    },
                    None => {
                        debug!("SSH_AGENTC_SIGN_REQUEST for unknown or locked key");
                        AgentResponse::Failure
                    }
                }
            }
            AgentMessage::Unsupported(code) => {
                debug!(msg_type = code, "unsupported SSH agent message");
                AgentResponse::Failure
            }
        };

        write_frame(&mut stream, &response.encode()).await?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use vkey_core::{SshKeyEntry, UserSymmetricKey};
    use zeroize::Zeroizing;

    struct TestRng(u64);
    impl ssh_key::rand_core::RngCore for TestRng {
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
        fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), ssh_key::rand_core::Error> {
            self.fill_bytes(dest);
            Ok(())
        }
    }
    impl ssh_key::rand_core::CryptoRng for TestRng {}

    #[tokio::test]
    async fn agent_roundtrip_identities_and_sign() {
        let priv_key =
            ssh_key::PrivateKey::random(&mut TestRng(99), ssh_key::Algorithm::Ed25519).unwrap();
        let pem = priv_key.to_openssh(ssh_key::LineEnding::LF).unwrap();
        let entry = SshKeyEntry::from_pem(
            "k1".into(),
            "my-ed25519".into(),
            Zeroizing::new(pem.to_string()),
            None,
            None,
        )
        .unwrap();
        let pub_blob = entry.public_key_blob.clone();

        let mut state = VaultState::Locked;
        state.unlock(
            1,
            "https://vault.bitwarden.com".into(),
            "alice@example.com".into(),
            UserSymmetricKey::from_bytes(&[1u8; 64]).unwrap(),
            Zeroizing::new("tok".into()),
            None,
            Vec::new(),
            Vec::new(),
            vec![entry],
        );
        let vault = Arc::new(Mutex::new(state));
        let touches = Arc::new(AtomicUsize::new(0));
        let touches_srv = touches.clone();

        let (mut client, server) = tokio::io::duplex(4096);
        let srv = tokio::spawn(async move {
            serve_connection(server, vault, move || {
                touches_srv.fetch_add(1, Ordering::SeqCst);
            })
            .await
            .unwrap();
        });

        // 1. Request identities (11)
        write_frame(&mut client, &[SSH_AGENTC_REQUEST_IDENTITIES])
            .await
            .unwrap();
        let resp = read_frame(&mut client).await.unwrap().unwrap();
        assert_eq!(resp[0], SSH_AGENT_IDENTITIES_ANSWER);
        let count = u32::from_be_bytes(resp[1..5].try_into().unwrap());
        assert_eq!(count, 1);

        // 2. Sign request (13)
        let mut req = vec![SSH_AGENTC_SIGN_REQUEST];
        write_ssh_string(&mut req, &pub_blob);
        write_ssh_string(&mut req, b"challenge");
        req.extend_from_slice(&0u32.to_be_bytes());
        write_frame(&mut client, &req).await.unwrap();

        let sig_resp = read_frame(&mut client).await.unwrap().unwrap();
        assert_eq!(sig_resp[0], SSH_AGENT_SIGN_RESPONSE);
        assert_eq!(touches.load(Ordering::SeqCst), 1);

        drop(client);
        srv.await.unwrap();
    }
}
