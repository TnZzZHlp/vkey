use crate::vault::{VaultFolder, VaultItem};
use serde::{Deserialize, Serialize};
use ssh_key::{HashAlg, PrivateKey, PublicKey};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// 64-byte Bitwarden decrypted user symmetric key: 32-byte AES-256 enc key + 32-byte HMAC-SHA256 mac key.
/// Automatically zeroized on drop.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct UserSymmetricKey {
    enc_key: [u8; 32],
    mac_key: [u8; 32],
}

impl UserSymmetricKey {
    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() != 64 {
            return None;
        }
        let mut enc_key = [0u8; 32];
        let mut mac_key = [0u8; 32];
        enc_key.copy_from_slice(&bytes[..32]);
        mac_key.copy_from_slice(&bytes[32..64]);
        Some(Self { enc_key, mac_key })
    }

    pub fn enc_key(&self) -> &[u8; 32] {
        &self.enc_key
    }

    pub fn mac_key(&self) -> &[u8; 32] {
        &self.mac_key
    }

    pub fn to_bytes(&self) -> Zeroizing<[u8; 64]> {
        let mut out = Zeroizing::new([0u8; 64]);
        out[..32].copy_from_slice(&self.enc_key);
        out[32..64].copy_from_slice(&self.mac_key);
        out
    }
}

impl std::fmt::Debug for UserSymmetricKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("UserSymmetricKey([REDACTED])")
    }
}

/// Non-secret metadata exposed to `vkey-ui` over IPC.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SshKeySummary {
    pub id: String,
    pub name: String,
    pub algorithm: String,
    pub fingerprint: String,
    pub public_key_openssh: String,
}

/// In-memory SSH key decrypted from a Bitwarden `type == 5` cipher.
/// Only the parsed `PrivateKey` is retained (intermediate PEM is dropped and zeroized immediately).
pub struct SshKeyEntry {
    pub id: String,
    pub name: String,
    pub fingerprint: String,
    pub public_key_openssh: String,
    pub public_key_blob: Vec<u8>,
    pub algorithm: String,
    private_key: PrivateKey,
}

impl Drop for SshKeyEntry {
    fn drop(&mut self) {
        self.public_key_blob.zeroize();
    }
}

impl SshKeyEntry {
    pub fn from_pem(
        id: String,
        name: String,
        private_key_pem: Zeroizing<String>,
        fallback_public_key: Option<String>,
        fallback_fingerprint: Option<String>,
    ) -> Result<Self, ssh_key::Error> {
        let private_key = PrivateKey::from_openssh(private_key_pem.as_bytes())?;
        // Drop and zeroize the raw PEM string immediately after parsing to minimize memory footprint.
        drop(private_key_pem);
        let public_key: PublicKey = private_key.public_key().clone();
        let public_key_blob = public_key.to_bytes()?;
        let algorithm = public_key.algorithm().as_str().to_string();
        let public_key_openssh = fallback_public_key
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| {
                public_key
                    .to_openssh()
                    .unwrap_or_else(|_| String::new())
            });
        let fingerprint = fallback_fingerprint
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| public_key.fingerprint(HashAlg::Sha256).to_string());

        Ok(Self {
            id,
            name,
            fingerprint,
            public_key_openssh,
            public_key_blob,
            algorithm,
            private_key,
        })
    }

    pub fn private_key(&self) -> &PrivateKey {
        &self.private_key
    }

    pub fn summary(&self) -> SshKeySummary {
        SshKeySummary {
            id: self.id.clone(),
            name: self.name.clone(),
            algorithm: self.algorithm.clone(),
            fingerprint: self.fingerprint.clone(),
            public_key_openssh: self.public_key_openssh.clone(),
        }
    }
}

impl std::fmt::Debug for SshKeyEntry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SshKeyEntry")
            .field("id", &self.id)
            .field("name", &self.name)
            .field("algorithm", &self.algorithm)
            .field("fingerprint", &self.fingerprint)
            .field("private_key", &"[REDACTED]")
            .finish()
    }
}

/// Vault runtime state held exclusively inside `vkey-daemon`.
#[derive(Default)]
#[allow(clippy::large_enum_variant)]
pub enum VaultState {
    #[default]
    Locked,
    Unlocked {
        session_id: u64,
        /// Server URL that issued `access_token`; Sync always binds to this server.
        server_url: String,
        /// Account email bound to this unlocked session.
        email: String,
        user_key: UserSymmetricKey,
        access_token: Zeroizing<String>,
        refresh_token: Option<Zeroizing<String>>,
        folders: Vec<VaultFolder>,
        items: Vec<VaultItem>,
        keys: Vec<SshKeyEntry>,
    },
}

impl VaultState {
    pub fn is_unlocked(&self) -> bool {
        matches!(self, Self::Unlocked { .. })
    }

    pub fn session_id(&self) -> Option<u64> {
        match self {
            Self::Locked => None,
            Self::Unlocked { session_id, .. } => Some(*session_id),
        }
    }

    pub fn session_server_url(&self) -> Option<&str> {
        match self {
            Self::Locked => None,
            Self::Unlocked { server_url, .. } => Some(server_url.as_str()),
        }
    }

    pub fn session_email(&self) -> Option<&str> {
        match self {
            Self::Locked => None,
            Self::Unlocked { email, .. } => Some(email.as_str()),
        }
    }

    /// Immediately drops and zeroizes all decrypted user symmetric keys, access tokens,
    /// vault items (passwords, TOTP, cards, notes), and SSH private keys.
    pub fn lock(&mut self) {
        *self = Self::Locked;
    }

    #[allow(clippy::too_many_arguments)]
    pub fn unlock(
        &mut self,
        session_id: u64,
        server_url: String,
        email: String,
        user_key: UserSymmetricKey,
        access_token: Zeroizing<String>,
        refresh_token: Option<Zeroizing<String>>,
        folders: Vec<VaultFolder>,
        items: Vec<VaultItem>,
        keys: Vec<SshKeyEntry>,
    ) {
        *self = Self::Unlocked {
            session_id,
            server_url,
            email,
            user_key,
            access_token,
            refresh_token,
            folders,
            items,
            keys,
        };
    }

    pub fn folders(&self) -> &[VaultFolder] {
        match self {
            Self::Locked => &[],
            Self::Unlocked { folders, .. } => folders,
        }
    }

    pub fn items(&self) -> &[VaultItem] {
        match self {
            Self::Locked => &[],
            Self::Unlocked { items, .. } => items,
        }
    }

    pub fn keys(&self) -> &[SshKeyEntry] {
        match self {
            Self::Locked => &[],
            Self::Unlocked { keys, .. } => keys,
        }
    }

    pub fn key_summaries(&self) -> Vec<SshKeySummary> {
        self.keys().iter().map(SshKeyEntry::summary).collect()
    }

    pub fn find_by_public_blob(&self, blob: &[u8]) -> Option<&SshKeyEntry> {
        self.keys().iter().find(|k| k.public_key_blob == blob)
    }

    pub fn user_key(&self) -> Option<&UserSymmetricKey> {
        match self {
            Self::Locked => None,
            Self::Unlocked { user_key, .. } => Some(user_key),
        }
    }

    pub fn access_token(&self) -> Option<&str> {
        match self {
            Self::Locked => None,
            Self::Unlocked { access_token, .. } => Some(access_token.as_str()),
        }
    }

    pub fn refresh_token(&self) -> Option<&str> {
        match self {
            Self::Locked => None,
            Self::Unlocked { refresh_token, .. } => refresh_token.as_deref().map(String::as_str),
        }
    }

    /// Updates session tokens only if the active session matches `expected_session_id`.
    /// When `new_refresh_token` is `None`, preserves the existing refresh token.
    pub fn update_tokens_for_session(
        &mut self,
        expected_session_id: u64,
        new_access_token: Zeroizing<String>,
        new_refresh_token: Option<Zeroizing<String>>,
    ) -> bool {
        if let Self::Unlocked {
            session_id,
            access_token,
            refresh_token,
            ..
        } = self
            && *session_id == expected_session_id
        {
            *access_token = new_access_token;
            if let Some(rt) = new_refresh_token {
                *refresh_token = Some(rt);
            }
            return true;
        }
        false
    }

    /// Replaces vault data only if the active session matches `expected_session_id`.
    pub fn replace_vault_for_session(
        &mut self,
        expected_session_id: u64,
        new_folders: Vec<VaultFolder>,
        new_items: Vec<VaultItem>,
        new_keys: Vec<SshKeyEntry>,
    ) -> bool {
        if let Self::Unlocked {
            session_id,
            folders,
            items,
            keys,
            ..
        } = self
            && *session_id == expected_session_id
        {
            *folders = new_folders;
            *items = new_items;
            *keys = new_keys;
            return true;
        }
        false
    }

    /// Immediately removes a deleted item (and any matching SSH key) from memory for the active session.
    pub fn remove_item_for_session(&mut self, expected_session_id: u64, id: &str) -> bool {
        if let Self::Unlocked {
            session_id,
            items,
            keys,
            ..
        } = self
            && *session_id == expected_session_id
        {
            items.retain(|i| i.id != id);
            keys.retain(|k| k.id != id);
            return true;
        }
        false
    }

    /// Immediately removes a deleted item (and any matching SSH key) from any unlocked session
    /// belonging to the exact same `(server_url, email)` account (closes lock+re-unlock races).
    pub fn remove_item_for_account(
        &mut self,
        expected_server_url: &str,
        expected_email: &str,
        id: &str,
    ) -> bool {
        if let Self::Unlocked {
            server_url,
            email,
            items,
            keys,
            ..
        } = self
            && server_url.trim().trim_end_matches('/')
                == expected_server_url.trim().trim_end_matches('/')
            && email.trim().eq_ignore_ascii_case(expected_email.trim())
        {
            items.retain(|i| i.id != id);
            keys.retain(|k| k.id != id);
            return true;
        }
        false
    }
}
