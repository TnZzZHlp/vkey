use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use thiserror::Error;
use uuid::Uuid;

pub const DEFAULT_SERVER_URL: &str = "https://vault.bitwarden.com";
pub const DEFAULT_SSH_AGENT_PIPE: &str = r"\\.\pipe\openssh-ssh-agent";

#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("failed to read config: {0}")]
    Io(#[from] std::io::Error),
    #[error("failed to parse config JSON: {0}")]
    Json(#[from] serde_json::Error),
}

/// Configurable auto-lock timeout options matching the v1 specification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(tag = "mode", content = "minutes", rename_all = "snake_case")]
pub enum LockTimeout {
    Minutes(u32),
    #[default]
    Never,
}

impl LockTimeout {
    pub const PRESETS: &'static [LockTimeout] = &[
        LockTimeout::Minutes(5),
        LockTimeout::Minutes(15),
        LockTimeout::Minutes(30),
        LockTimeout::Minutes(60),
        LockTimeout::Never,
    ];

    pub fn as_seconds(self) -> Option<u64> {
        match self {
            Self::Minutes(m) => Some(u64::from(m) * 60),
            Self::Never => None,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Minutes(5) => "5 分钟",
            Self::Minutes(15) => "15 分钟",
            Self::Minutes(30) => "30 分钟",
            Self::Minutes(60) => "60 分钟",
            Self::Minutes(_) => "自定义",
            Self::Never => "不锁定 (Never Lock)",
        }
    }
}

/// UI color theme preference (defaults to following the OS system theme).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ThemeMode {
    Light,
    Dark,
    #[default]
    System,
}

impl ThemeMode {
    pub fn label(self) -> &'static str {
        match self {
            Self::Light => "浅色",
            Self::Dark => "深色",
            Self::System => "跟随系统",
        }
    }
}

/// Persistent non-secret configuration stored in `%LOCALAPPDATA%\vkey\config.json`.
/// Never stores plaintext master passwords.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct VkeyConfig {
    pub server_url: String,
    pub email: String,
    pub device_id: String,
    pub theme_mode: ThemeMode,
    pub lock_timeout: LockTimeout,
    pub lock_on_session_lock: bool,
    pub lock_on_suspend: bool,
    pub windows_hello_enabled: bool,
    /// Explicit opt-in DPAPI auto-recovery on startup (requires user acknowledgement of DPAPI risks).
    pub dpapi_auto_recover: bool,
    /// Persisted flag set when the user explicitly locks the vault so a restart respects manual lock.
    pub manually_locked: bool,
    pub launch_at_login: bool,
    /// Optional override for the SSH Agent named pipe (defaults to `\\.\pipe\openssh-ssh-agent`).
    pub pipe_name_override: Option<String>,
    pub auto_check_updates: bool,
}

impl Default for VkeyConfig {
    fn default() -> Self {
        Self {
            server_url: DEFAULT_SERVER_URL.to_string(),
            email: String::new(),
            device_id: Uuid::new_v4().to_string(),
            theme_mode: ThemeMode::System,
            lock_timeout: LockTimeout::Never,
            lock_on_session_lock: false,
            lock_on_suspend: false,
            windows_hello_enabled: false,
            dpapi_auto_recover: true,
            manually_locked: false,
            launch_at_login: false,
            pipe_name_override: None,
            auto_check_updates: true,
        }
    }
}

impl VkeyConfig {
    pub fn effective_ssh_pipe_name(&self) -> &str {
        self.pipe_name_override
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or(DEFAULT_SSH_AGENT_PIPE)
    }

    pub fn data_dir() -> PathBuf {
        if let Ok(dir) = std::env::var("VKEY_DATA_DIR") {
            return PathBuf::from(dir);
        }
        #[cfg(windows)]
        if let Ok(local_app_data) = std::env::var("LOCALAPPDATA") {
            return PathBuf::from(local_app_data).join("vkey");
        }
        if let Ok(xdg) = std::env::var("XDG_CONFIG_HOME") {
            return PathBuf::from(xdg).join("vkey");
        }
        if let Ok(home) = std::env::var("HOME") {
            return PathBuf::from(home).join(".config").join("vkey");
        }
        PathBuf::from(".vkey")
    }

    pub fn config_path() -> PathBuf {
        Self::data_dir().join("config.json")
    }

    pub fn wrapped_key_path() -> PathBuf {
        Self::data_dir().join("wrapped_key.dpapi")
    }

    /// Encrypted-only cache of Bitwarden `type == 5` SSH key ciphers (no plaintext).
    pub fn vault_cache_path() -> PathBuf {
        Self::data_dir().join("vault_cache.json")
    }

    /// Per-session random IPC mutual-authentication token path.
    pub fn ipc_token_path() -> PathBuf {
        Self::data_dir().join("ipc.token")
    }

    /// Persisted updater monotonic sequence state path.
    pub fn update_state_path() -> PathBuf {
        Self::data_dir().join("update_state.json")
    }

    pub fn load_or_default(path: &Path) -> Result<Self, ConfigError> {
        let raw = match std::fs::read_to_string(path) {
            Ok(raw) => raw,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(Self::default()),
            Err(err) => return Err(ConfigError::Io(err)),
        };
        let mut cfg: Self = serde_json::from_str(&raw)?;
        if cfg.device_id.trim().is_empty() {
            cfg.device_id = Uuid::new_v4().to_string();
        }
        Ok(cfg)
    }

    pub fn save(&self, path: &Path) -> Result<(), ConfigError> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let tmp = path.with_extension("json.tmp");
        let serialized = serde_json::to_string_pretty(self)?;
        std::fs::write(&tmp, serialized)?;
        std::fs::rename(&tmp, path)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn config_roundtrip_and_pipe_override() {
        let dir = std::env::temp_dir().join(format!("vkey-cfg-test-{}", Uuid::new_v4()));
        let path = dir.join("config.json");

        let mut cfg = VkeyConfig::default();
        assert_eq!(cfg.effective_ssh_pipe_name(), DEFAULT_SSH_AGENT_PIPE);

        cfg.email = "alice@example.com".into();
        cfg.lock_timeout = LockTimeout::Minutes(30);
        cfg.pipe_name_override = Some(r"\\.\pipe\vkey-ssh-agent".into());
        cfg.save(&path).unwrap();

        let loaded = VkeyConfig::load_or_default(&path).unwrap();
        assert_eq!(loaded, cfg);
        assert_eq!(loaded.effective_ssh_pipe_name(), r"\\.\pipe\vkey-ssh-agent");

        let _ = std::fs::remove_dir_all(&dir);
    }
}
