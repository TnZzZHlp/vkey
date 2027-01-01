use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use thiserror::Error;
use uuid::Uuid;

pub const DEFAULT_SERVER_URL: &str = "https://vault.bitwarden.com";
pub const DEFAULT_SSH_AGENT_PIPE: &str = r"\\.\pipe\openssh-ssh-agent";

/// Build-time application version: uses `VKEY_BUILD_VERSION` (e.g. 7-char commit hash on snapshot
/// builds) when set at compile time, otherwise falls back to `CARGO_PKG_VERSION`.
pub const APP_VERSION: &str = match option_env!("VKEY_BUILD_VERSION") {
    Some(v) => v,
    None => env!("CARGO_PKG_VERSION"),
};

const fn parse_build_channel_const(raw: Option<&str>) -> UpdateChannel {
    match raw {
        None => UpdateChannel::Stable,
        Some(s) => match s.as_bytes() {
            b"stable" => UpdateChannel::Stable,
            b"snapshot" => UpdateChannel::Snapshot,
            _ => panic!("invalid VKEY_BUILD_CHANNEL: expected `stable` or `snapshot`"),
        },
    }
}

const fn parse_build_sequence_const(raw: Option<&str>) -> u64 {
    let Some(s) = raw else {
        return 0;
    };
    let bytes = s.as_bytes();
    if bytes.is_empty() {
        panic!("VKEY_BUILD_SEQUENCE cannot be empty");
    }
    let mut acc: u64 = 0;
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if b < b'0' || b > b'9' {
            panic!("invalid VKEY_BUILD_SEQUENCE: expected unsigned integer");
        }
        let digit = (b - b'0') as u64;
        let Some(mul) = acc.checked_mul(10) else {
            panic!("VKEY_BUILD_SEQUENCE overflowed u64");
        };
        let Some(next) = mul.checked_add(digit) else {
            panic!("VKEY_BUILD_SEQUENCE overflowed u64");
        };
        acc = next;
        i += 1;
    }
    acc
}

/// Build-time update channel (`stable` or `snapshot`), validated at compile time.
pub const CURRENT_BUILD_CHANNEL: UpdateChannel =
    parse_build_channel_const(option_env!("VKEY_BUILD_CHANNEL"));

/// Build-time monotonic sequence baseline (`0` when unset), validated at compile time.
pub const BUILD_SEQUENCE: u64 = parse_build_sequence_const(option_env!("VKEY_BUILD_SEQUENCE"));

const fn is_valid_snapshot_hash_bytes(bytes: &[u8]) -> bool {
    if bytes.len() < 7 || bytes.len() > 40 {
        return false;
    }
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        let is_hex = (b >= b'0' && b <= b'9') || (b >= b'a' && b <= b'f');
        if !is_hex {
            return false;
        }
        i += 1;
    }
    true
}

const fn looks_like_semver_bytes(bytes: &[u8]) -> bool {
    if bytes.is_empty() {
        return false;
    }
    let start = if bytes[0] == b'v' { 1 } else { 0 };
    if start >= bytes.len() || !(bytes[start] >= b'0' && bytes[start] <= b'9') {
        return false;
    }
    let mut i = start;
    let mut dots = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'.' {
            dots += 1;
        }
        i += 1;
    }
    dots >= 2
}

const _: () = {
    let ver = APP_VERSION.as_bytes();
    match CURRENT_BUILD_CHANNEL {
        UpdateChannel::Snapshot => {
            if !is_valid_snapshot_hash_bytes(ver) {
                panic!(
                    "VKEY_BUILD_VERSION must be a 7..=40 lowercase hex commit hash when VKEY_BUILD_CHANNEL=snapshot"
                );
            }
        }
        UpdateChannel::Stable => {
            if !looks_like_semver_bytes(ver) {
                panic!("VKEY_BUILD_VERSION must be a SemVer version when VKEY_BUILD_CHANNEL=stable");
            }
        }
    }
};

/// Build-time update channel string (`"stable"` or `"snapshot"`).
pub const BUILD_CHANNEL_STR: &str = match CURRENT_BUILD_CHANNEL {
    UpdateChannel::Stable => "stable",
    UpdateChannel::Snapshot => "snapshot",
};

pub const DEFAULT_VAULT_SIDEBAR_WIDTH: f32 = 196.0;
pub const MIN_VAULT_SIDEBAR_WIDTH: f32 = 150.0;
pub const MAX_VAULT_SIDEBAR_WIDTH: f32 = 360.0;

pub const DEFAULT_VAULT_LIST_WIDTH: f32 = 268.0;
pub const MIN_VAULT_LIST_WIDTH: f32 = 200.0;
pub const MAX_VAULT_LIST_WIDTH: f32 = 480.0;

pub const MIN_VAULT_INSPECTOR_WIDTH: f32 = 320.0;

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

/// Configurable background vault auto-sync interval.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "mode", content = "minutes", rename_all = "snake_case")]
pub enum SyncInterval {
    Minutes(u32),
    Disabled,
}

impl Default for SyncInterval {
    fn default() -> Self {
        Self::Minutes(15)
    }
}

impl SyncInterval {
    pub const PRESETS: &'static [SyncInterval] = &[
        SyncInterval::Minutes(5),
        SyncInterval::Minutes(15),
        SyncInterval::Minutes(30),
        SyncInterval::Minutes(60),
        SyncInterval::Disabled,
    ];

    pub fn as_duration(self) -> Option<std::time::Duration> {
        match self {
            Self::Minutes(m) if m > 0 => {
                Some(std::time::Duration::from_secs(u64::from(m) * 60))
            }
            Self::Minutes(_) | Self::Disabled => None,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Minutes(5) => "5 分钟",
            Self::Minutes(15) => "15 分钟",
            Self::Minutes(30) => "30 分钟",
            Self::Minutes(60) => "60 分钟",
            Self::Minutes(_) => "自定义",
            Self::Disabled => "关闭",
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

/// Update release channel preference (`stable` or `snapshot`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UpdateChannel {
    #[default]
    Stable,
    Snapshot,
}

impl UpdateChannel {
    pub const ALL: &'static [UpdateChannel] = &[UpdateChannel::Stable, UpdateChannel::Snapshot];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Stable => "stable",
            Self::Snapshot => "snapshot",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "stable" => Some(Self::Stable),
            "snapshot" => Some(Self::Snapshot),
            _ => None,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Stable => "稳定版",
            Self::Snapshot => "快照版",
        }
    }
}

/// Returns the compile-time build channel of the running binary.
pub fn current_build_channel() -> UpdateChannel {
    CURRENT_BUILD_CHANNEL
}

/// Strips whitespace and at most one leading `'v'` prefix.
pub fn normalize_version_str(raw: &str) -> &str {
    let trimmed = raw.trim();
    trimmed.strip_prefix('v').unwrap_or(trimmed)
}

/// Returns true iff `raw` is a valid lowercase ASCII hex Git commit hash (7..=40 chars).
pub fn is_valid_snapshot_hash(raw: &str) -> bool {
    let trimmed = raw.trim();
    (7..=40).contains(&trimmed.len())
        && trimmed
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Validates whether `raw` conforms to the expected version format for `channel`:
/// - `Stable`: strict SemVer (allowing at most one leading `'v'`)
/// - `Snapshot`: 7..=40 lowercase ASCII hex commit hash
pub fn is_valid_channel_version(channel: UpdateChannel, raw: &str) -> bool {
    match channel {
        UpdateChannel::Stable => semver::Version::parse(normalize_version_str(raw)).is_ok(),
        UpdateChannel::Snapshot => is_valid_snapshot_hash(raw),
    }
}

/// Formats a version string for human display:
/// - Strict SemVer versions (e.g. `"0.3.0"` or `"v0.3.0"`) -> `"v0.3.0"`
/// - Snapshot commit hashes (e.g. `"a1b2c3d"`) or non-SemVer strings -> displayed as-is without `"v"`
pub fn format_display_version(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    let normalized = normalize_version_str(trimmed);
    if semver::Version::parse(normalized).is_ok() {
        format!("v{normalized}")
    } else {
        trimmed.to_string()
    }
}

fn default_legacy_update_channel() -> UpdateChannel {
    UpdateChannel::Stable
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
    pub sync_interval: SyncInterval,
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
    #[serde(default = "default_legacy_update_channel")]
    pub update_channel: UpdateChannel,
}

impl Default for VkeyConfig {
    fn default() -> Self {
        Self {
            server_url: DEFAULT_SERVER_URL.to_string(),
            email: String::new(),
            device_id: Uuid::new_v4().to_string(),
            theme_mode: ThemeMode::System,
            sync_interval: SyncInterval::default(),
            lock_timeout: LockTimeout::Never,
            lock_on_session_lock: false,
            lock_on_suspend: false,
            windows_hello_enabled: false,
            dpapi_auto_recover: true,
            manually_locked: false,
            launch_at_login: false,
            pipe_name_override: None,
            auto_check_updates: true,
            update_channel: current_build_channel(),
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

    /// Persisted updater monotonic sequence state path (stable channel).
    pub fn update_state_path() -> PathBuf {
        Self::data_dir().join("update_state.json")
    }

    /// Persisted updater monotonic sequence state path for a specific update channel.
    pub fn update_state_path_for_channel(channel: UpdateChannel) -> PathBuf {
        match channel {
            UpdateChannel::Stable => Self::update_state_path(),
            UpdateChannel::Snapshot => Self::data_dir().join("update_state_snapshot.json"),
        }
    }

    /// UI-owned layout preferences (Vault three-column widths), never written by `vkey-daemon`.
    pub fn ui_layout_path() -> PathBuf {
        Self::data_dir().join("ui_layout.json")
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
        assert_eq!(loaded.update_channel, current_build_channel());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn sync_interval_roundtrip_legacy_default_and_zero_guard() {
        let legacy: VkeyConfig = serde_json::from_str(r#"{"email":"carol@example.com"}"#).unwrap();
        assert_eq!(legacy.sync_interval, SyncInterval::Minutes(15));
        assert_eq!(
            legacy.sync_interval.as_duration(),
            Some(std::time::Duration::from_secs(900))
        );

        let disabled: VkeyConfig =
            serde_json::from_str(r#"{"sync_interval":{"mode":"disabled"}}"#).unwrap();
        assert_eq!(disabled.sync_interval, SyncInterval::Disabled);
        assert_eq!(disabled.sync_interval.as_duration(), None);

        let custom: VkeyConfig =
            serde_json::from_str(r#"{"sync_interval":{"mode":"minutes","minutes":5}}"#).unwrap();
        assert_eq!(custom.sync_interval, SyncInterval::Minutes(5));
        assert_eq!(
            custom.sync_interval.as_duration(),
            Some(std::time::Duration::from_secs(300))
        );

        // Zero-minute manual JSON edit must be treated as disabled to prevent tight polling loops.
        assert_eq!(SyncInterval::Minutes(0).as_duration(), None);
    }

    #[test]
    fn update_channel_roundtrip_legacy_default_and_display_version() {
        let legacy: VkeyConfig = serde_json::from_str(r#"{"email":"bob@example.com"}"#).unwrap();
        assert_eq!(legacy.update_channel, UpdateChannel::Stable);

        let snap: VkeyConfig =
            serde_json::from_str(r#"{"update_channel":"snapshot"}"#).unwrap();
        assert_eq!(snap.update_channel, UpdateChannel::Snapshot);
        assert_eq!(UpdateChannel::parse("stable"), Some(UpdateChannel::Stable));
        assert_eq!(UpdateChannel::parse("SNAPSHOT"), Some(UpdateChannel::Snapshot));
        assert_eq!(UpdateChannel::parse("beta"), None);

        assert_eq!(format_display_version("0.3.0"), "v0.3.0");
        assert_eq!(format_display_version("v0.3.0"), "v0.3.0");
        assert_eq!(format_display_version("1.0.0-rc.1"), "v1.0.0-rc.1");
        assert_eq!(format_display_version("vv0.3.0"), "vv0.3.0");
        assert_eq!(format_display_version("1.foo"), "1.foo");
        assert_eq!(format_display_version("1."), "1.");
        assert_eq!(format_display_version("a1b2c3d"), "a1b2c3d");
        assert_eq!(format_display_version("0123456"), "0123456");
        assert_eq!(format_display_version(""), "");

        assert!(is_valid_channel_version(UpdateChannel::Stable, "0.3.0"));
        assert!(is_valid_channel_version(UpdateChannel::Stable, "v0.3.0"));
        assert!(!is_valid_channel_version(UpdateChannel::Stable, "vv0.3.0"));
        assert!(!is_valid_channel_version(UpdateChannel::Stable, "abcdef1"));
        assert!(is_valid_channel_version(UpdateChannel::Snapshot, "a1b2c3d"));
        assert!(is_valid_channel_version(
            UpdateChannel::Snapshot,
            "0123456789abcdef0123456789abcdef01234567"
        ));
        assert!(!is_valid_channel_version(UpdateChannel::Snapshot, "e4f5g6h"));
        assert!(!is_valid_channel_version(UpdateChannel::Snapshot, "ABCDEF1"));
        assert!(!is_valid_channel_version(UpdateChannel::Snapshot, "0.3.0"));
        assert!(!is_valid_channel_version(UpdateChannel::Snapshot, "abc123"));

        assert_eq!(
            VkeyConfig::update_state_path_for_channel(UpdateChannel::Stable)
                .file_name()
                .and_then(|n| n.to_str()),
            Some("update_state.json")
        );
        assert_eq!(
            VkeyConfig::update_state_path_for_channel(UpdateChannel::Snapshot)
                .file_name()
                .and_then(|n| n.to_str()),
            Some("update_state_snapshot.json")
        );
    }

    #[test]
    fn ui_layout_prefs_roundtrip_and_sanitize() {
        let dir = std::env::temp_dir().join(format!("vkey-layout-test-{}", Uuid::new_v4()));
        let path = dir.join("ui_layout.json");

        assert_eq!(
            UiLayoutPrefs::load_or_default(&path).unwrap(),
            UiLayoutPrefs::default()
        );

        let prefs = UiLayoutPrefs {
            sidebar_width: 240.0,
            list_width: 310.0,
        };
        prefs.save(&path).unwrap();
        assert_eq!(UiLayoutPrefs::load_or_default(&path).unwrap(), prefs);

        let raw = UiLayoutPrefs {
            sidebar_width: f32::NAN,
            list_width: 9999.0,
        }
        .sanitized();
        assert_eq!(raw.sidebar_width, DEFAULT_VAULT_SIDEBAR_WIDTH);
        assert_eq!(raw.list_width, MAX_VAULT_LIST_WIDTH);

        // Consecutive overwrites keep the latest value without leaving stray temp files.
        let prefs2 = UiLayoutPrefs {
            sidebar_width: 215.0,
            list_width: 295.0,
        };
        prefs2.save(&path).unwrap();
        assert_eq!(UiLayoutPrefs::load_or_default(&path).unwrap(), prefs2);
        let entries: Vec<_> = std::fs::read_dir(&dir)
            .unwrap()
            .filter_map(Result::ok)
            .collect();
        assert_eq!(entries.len(), 1);

        // Corrupt / truncated JSON returns a Json error instead of panicking.
        std::fs::write(&path, "{ invalid json").unwrap();
        assert!(matches!(
            UiLayoutPrefs::load_or_default(&path),
            Err(ConfigError::Json(_))
        ));

        // Reading a directory (non-NotFound I/O error) surfaces ConfigError::Io.
        assert!(matches!(
            UiLayoutPrefs::load_or_default(&dir),
            Err(ConfigError::Io(_))
        ));

        let _ = std::fs::remove_dir_all(&dir);
    }
}

/// UI-owned layout preferences stored in `%LOCALAPPDATA%\vkey\ui_layout.json`.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct UiLayoutPrefs {
    pub sidebar_width: f32,
    pub list_width: f32,
}

impl Default for UiLayoutPrefs {
    fn default() -> Self {
        Self {
            sidebar_width: DEFAULT_VAULT_SIDEBAR_WIDTH,
            list_width: DEFAULT_VAULT_LIST_WIDTH,
        }
    }
}

impl UiLayoutPrefs {
    pub fn sanitized(self) -> Self {
        let sidebar_width = if self.sidebar_width.is_finite() {
            self.sidebar_width
                .clamp(MIN_VAULT_SIDEBAR_WIDTH, MAX_VAULT_SIDEBAR_WIDTH)
        } else {
            DEFAULT_VAULT_SIDEBAR_WIDTH
        };
        let list_width = if self.list_width.is_finite() {
            self.list_width
                .clamp(MIN_VAULT_LIST_WIDTH, MAX_VAULT_LIST_WIDTH)
        } else {
            DEFAULT_VAULT_LIST_WIDTH
        };
        Self {
            sidebar_width,
            list_width,
        }
    }

    pub fn load_or_default(path: &Path) -> Result<Self, ConfigError> {
        let raw = match std::fs::read_to_string(path) {
            Ok(raw) => raw,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(Self::default()),
            Err(err) => return Err(ConfigError::Io(err)),
        };
        let prefs: Self = serde_json::from_str(&raw)?;
        Ok(prefs.sanitized())
    }

    pub fn save(&self, path: &Path) -> Result<(), ConfigError> {
        use std::io::Write;

        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let file_name = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("ui_layout.json");
        let tmp = path.with_file_name(format!("{file_name}.{}.tmp", Uuid::new_v4()));
        let serialized = serde_json::to_string_pretty(&self.sanitized())?;
        let write_result = (|| -> std::io::Result<()> {
            let mut file = std::fs::File::create(&tmp)?;
            file.write_all(serialized.as_bytes())?;
            drop(file);
            std::fs::rename(&tmp, path)?;
            Ok(())
        })();
        if let Err(err) = write_result {
            let _ = std::fs::remove_file(&tmp);
            return Err(ConfigError::Io(err));
        }
        Ok(())
    }
}
