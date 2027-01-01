use rune_update::model::Checksum;
use rune_update::tar_zst::{Policy, unpack_slice};
use rune_update::trust::{TargetSigningMeta, target_signing_message, verify_signature_strict};
use semver::Version;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};
use thiserror::Error;
use tracing::{info, warn};
use uuid::Uuid;
use vkey_core::{
    APP_VERSION, BUILD_SEQUENCE, UpdateChannel, VkeyConfig, current_build_channel,
    is_valid_channel_version, normalize_version_str,
};
use vkey_ipc::UpdateInfo;
use vkey_win::startup::{
    UpdateCliMode, UpdateTxnChannel, UpdateTxnJournal, UpdateTxnPhase, UpdateTxnStateSnapshot,
    old_executable_path, parse_update_txn_journal, set_launch_at_login, update_txn_journal_path,
    update_txn_state_snapshot_path, write_update_txn_journal, write_update_txn_state_snapshot,
};

pub const CURRENT_VERSION: &str = APP_VERSION;

/// Pinned stable update manifest URL (not mutable via ordinary UI settings RPC).
pub const PINNED_UPDATE_MANIFEST_URL: &str =
    "https://github.com/TnZzZHlp/vkey/releases/latest/download/update.json";

/// Pinned snapshot update manifest URL (rolling `snapshot` GitHub pre-release).
pub const PINNED_SNAPSHOT_MANIFEST_URL: &str =
    "https://github.com/TnZzZHlp/vkey/releases/download/snapshot/update.json";

/// Returns the compile-time pinned manifest URL for the given update channel.
pub fn manifest_url_for_channel(channel: UpdateChannel) -> &'static str {
    match channel {
        UpdateChannel::Stable => PINNED_UPDATE_MANIFEST_URL,
        UpdateChannel::Snapshot => PINNED_SNAPSHOT_MANIFEST_URL,
    }
}

/// Expected product identity & default channel enforced on signed manifests.
pub const EXPECTED_APP: &str = "vkey";
pub const EXPECTED_ARTIFACT: &str = "vkey";
pub const EXPECTED_CHANNEL: &str = "stable";

/// Default target key in schema 1 update manifests for Windows x86_64.
pub const TARGET_KEY_WIN_X64: &str = "windows-x86_64";

/// Hard upper bound for downloaded `.tar.zst` archive (64 MiB).
pub const MAX_UPDATE_ARCHIVE_BYTES: u64 = 64 * 1024 * 1024;

/// Default compile-time pinned publisher Ed25519 verifying key for `TnZzZHlp/vkey`.
pub const DEFAULT_PUBLISHER_PUBKEY_HEX: &str =
    "e9defc6936545987f601771499d9edd5a96ec2a4a638de0a6cc5818dc44529b3";

/// Compile-time pinned publisher Ed25519 verifying key(s).
/// Override at build time via `VKEY_UPDATE_PUBKEY_HEX` for custom release builds;
/// never mutable through runtime user settings RPC.
pub fn trusted_publisher_keys() -> Result<Vec<[u8; 32]>, UpdaterError> {
    let hex_key = option_env!("VKEY_UPDATE_PUBKEY_HEX").unwrap_or(DEFAULT_PUBLISHER_PUBKEY_HEX);
    let key = parse_public_key_hex(hex_key)?;
    if key == [0u8; 32] {
        return Err(UpdaterError::NoTrustedPublisherKey);
    }
    Ok(vec![key])
}

/// Compile-time pinned publisher Ed25519 verifying key(s) for `channel`.
/// Snapshot builds may pin an independent key via `VKEY_SNAPSHOT_PUBKEY_HEX`, falling back to
/// `trusted_publisher_keys()` when unset so single-key repositories continue to work seamlessly.
pub fn trusted_publisher_keys_for_channel(
    channel: UpdateChannel,
) -> Result<Vec<[u8; 32]>, UpdaterError> {
    if channel == UpdateChannel::Snapshot
        && let Some(hex_key) = option_env!("VKEY_SNAPSHOT_PUBKEY_HEX")
    {
        let key = parse_public_key_hex(hex_key)?;
        if key == [0u8; 32] {
            return Err(UpdaterError::NoTrustedPublisherKey);
        }
        return Ok(vec![key]);
    }
    trusted_publisher_keys()
}

/// Monotonic sequence enforcement policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SequencePolicy {
    /// Same-channel upgrades must have `sequence > last`.
    StrictlyGreater(u64),
    /// Cross-channel switches (or verifying an already-installed manifest) allow `sequence >= last`.
    AtLeast(u64),
}

impl SequencePolicy {
    pub fn check(self, found: u64) -> Result<(), UpdaterError> {
        if found == 0 {
            let last = match self {
                Self::StrictlyGreater(last) | Self::AtLeast(last) => last,
            };
            return Err(UpdaterError::SequenceRegression {
                found: 0,
                last,
                allow_equal: false,
            });
        }
        match self {
            Self::StrictlyGreater(last) if found <= last => Err(UpdaterError::SequenceRegression {
                found,
                last,
                allow_equal: false,
            }),
            Self::AtLeast(last) if found < last => Err(UpdaterError::SequenceRegression {
                found,
                last,
                allow_equal: true,
            }),
            _ => Ok(()),
        }
    }
}

/// Computes the effective monotonic sequence high-water mark for `target_channel`,
/// incorporating the compile-time `build_sequence` baseline when checking the current channel.
pub fn effective_high_water(
    target_channel: UpdateChannel,
    current_channel: UpdateChannel,
    state: &UpdateSequenceState,
    build_sequence: u64,
) -> u64 {
    if target_channel == current_channel {
        state.last_accepted_sequence.max(build_sequence)
    } else {
        state.last_accepted_sequence
    }
}

/// Selects the sequence policy for an update from `current_channel` to `target_channel`.
pub fn sequence_policy_for_update(
    target_channel: UpdateChannel,
    current_channel: UpdateChannel,
    high_water: u64,
) -> SequencePolicy {
    if target_channel != current_channel {
        SequencePolicy::AtLeast(high_water)
    } else {
        SequencePolicy::StrictlyGreater(high_water)
    }
}

#[derive(Debug, Error)]
pub enum UpdaterError {
    #[error("HTTP error: {0}")]
    Http(#[from] reqwest::Error),
    #[error("invalid manifest JSON: {0}")]
    Json(#[from] serde_json::Error),
    #[error("unsupported manifest schema version: {0} (expected 1)")]
    UnsupportedSchema(u32),
    #[error("manifest identity mismatch (expected {EXPECTED_APP}/{EXPECTED_ARTIFACT}/{expected_channel})")]
    IdentityMismatch { expected_channel: String },
    #[error("invalid version `{version}` for channel `{channel}`")]
    InvalidVersion { channel: String, version: String },
    #[error("manifest sequence {found} rejected against last accepted {last} ({})", if *allow_equal { "expected >=" } else { "expected >" })]
    SequenceRegression {
        found: u64,
        last: u64,
        allow_equal: bool,
    },
    #[error("manifest at sequence {sequence} does not match previously accepted artifact")]
    EqualSequenceArtifactMismatch { sequence: u64 },
    #[error("快照归档已被新版本替代（404），请重新检查更新")]
    SnapshotSuperseded,
    #[error("target `{0}` not found in update manifest")]
    TargetNotFound(String),
    #[error("no compile-time trusted Ed25519 publisher key configured")]
    NoTrustedPublisherKey,
    #[error("invalid Ed25519 verifying key hex")]
    InvalidPublicKey,
    #[error("signature verification failed: {0}")]
    SignatureInvalid(String),
    #[error("archive size {actual} does not match signed size {expected} (or exceeds limit)")]
    SizeMismatch { expected: u64, actual: u64 },
    #[error("SHA-256 digest mismatch: expected {expected}, got {actual}")]
    ChecksumMismatch { expected: String, actual: String },
    #[error("tar.zst unpack failed: {0}")]
    UnpackFailed(String),
    #[error("unpacked archive does not contain vkey.exe")]
    MissingBinaryInArchive,
    #[error("rollback failed after update error: {0}")]
    RollbackFailed(String),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

/// Persisted monotonic sequence state to prevent update rollback attacks.
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateSequenceState {
    pub last_accepted_sequence: u64,
    #[serde(default)]
    pub last_accepted_version: Option<String>,
    #[serde(default)]
    pub last_accepted_sha256: Option<String>,
}

impl UpdateSequenceState {
    pub fn load(path: &Path) -> Self {
        Self::load_strict(path).unwrap_or_default()
    }

    /// Strictly loads the persisted sequence state, returning default ONLY on `NotFound`
    /// and propagating any I/O or JSON parse error so update transactions never silently
    /// downgrade `prev_seq` to `0`.
    pub fn load_strict(path: &Path) -> Result<Self, UpdaterError> {
        let raw = match std::fs::read_to_string(path) {
            Ok(raw) => raw,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(Self::default()),
            Err(err) => return Err(UpdaterError::Io(err)),
        };
        serde_json::from_str(&raw).map_err(UpdaterError::Json)
    }

    /// When a manifest reuses `last_accepted_sequence` (e.g., switching back to a previously
    /// accepted release on another channel), verifies that its version and archive digest match
    /// the previously recorded artifact (when recorded).
    pub fn verify_equal_sequence_artifact(
        &self,
        sequence: u64,
        version: &str,
        sha256: &str,
    ) -> Result<(), UpdaterError> {
        if sequence > 0 && sequence == self.last_accepted_sequence {
            if let Some(prev_ver) = &self.last_accepted_version
                && prev_ver.trim() != version.trim()
            {
                return Err(UpdaterError::EqualSequenceArtifactMismatch { sequence });
            }
            if let Some(prev_sha) = &self.last_accepted_sha256
                && !prev_sha.trim().eq_ignore_ascii_case(sha256.trim())
            {
                return Err(UpdaterError::EqualSequenceArtifactMismatch { sequence });
            }
        }
        Ok(())
    }

    pub fn save(&self, path: &Path) -> Result<(), UpdaterError> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let tmp = path.with_extension("json.tmp");
        std::fs::write(&tmp, serde_json::to_string_pretty(self)?)?;
        std::fs::rename(&tmp, path)?;
        Ok(())
    }
}

/// Schema 1 update manifest compatible with `rune-update` Ed25519 canonical target signing.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Schema1Manifest {
    pub schema: u32,
    pub app: String,
    pub artifact: String,
    pub channel: String,
    pub sequence: u64,
    pub version: String,
    pub notes: Option<String>,
    pub targets: std::collections::HashMap<String, ManifestTarget>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManifestTarget {
    pub url: String,
    pub size: u64,
    pub sha256: String,
    /// Standard base64-encoded Ed25519 signature over `rune_update::trust::target_signing_message`.
    pub signature: String,
}

#[derive(Debug, Clone)]
pub struct StagedUpdate {
    pub version: String,
    pub channel: UpdateChannel,
    pub sequence: u64,
    pub sha256: String,
    pub staged_binary: PathBuf,
    pub staged_cli_binary: Option<PathBuf>,
    pub staging_dir: PathBuf,
}

/// Records how the companion `vkey-cli` binary participated in an update transaction so rollback
/// never leaves newly installed CLI binaries behind and never touches unrelated historical backups.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CliReplacement {
    Unchanged,
    NewlyInstalled,
    Replaced,
}

impl CliReplacement {
    fn to_journal_mode(self) -> UpdateCliMode {
        match self {
            Self::Unchanged => UpdateCliMode::Unchanged,
            Self::NewlyInstalled => UpdateCliMode::NewlyInstalled,
            Self::Replaced => UpdateCliMode::Replaced,
        }
    }
}

/// Transaction receipt returned by `replace_current_executable` and passed to
/// `rollback_executable_replacement` on any post-commit failure (such as daemon spawn failure).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReplacementTransaction {
    pub cli_replacement: CliReplacement,
    pub channel: UpdateChannel,
    pub prev_state: UpdateSequenceState,
    pub new_sequence: u64,
}

fn to_txn_channel(channel: UpdateChannel) -> UpdateTxnChannel {
    match channel {
        UpdateChannel::Stable => UpdateTxnChannel::Stable,
        UpdateChannel::Snapshot => UpdateTxnChannel::Snapshot,
    }
}

/// Resolves the companion CLI executable path (`vkey-cli.exe` / `vkey-cli`) next to `current_exe`.
pub fn sibling_cli_executable_path(current_exe: &Path) -> PathBuf {
    let is_exe = current_exe
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("exe"));
    let cli_name = if is_exe { "vkey-cli.exe" } else { "vkey-cli" };
    current_exe.with_file_name(cli_name)
}

fn is_retryable_fs_error(err: &std::io::Error) -> bool {
    matches!(
        err.kind(),
        std::io::ErrorKind::PermissionDenied | std::io::ErrorKind::WouldBlock
    ) || matches!(err.raw_os_error(), Some(5 | 32 | 33))
}

fn remove_file_retry(path: &Path) -> std::io::Result<()> {
    for attempt in 1..=5 {
        match std::fs::remove_file(path) {
            Ok(()) => return Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(e) if attempt < 5 && is_retryable_fs_error(&e) => {
                std::thread::sleep(std::time::Duration::from_millis(80));
            }
            Err(e) => return Err(e),
        }
    }
    unreachable!()
}

fn cleanup_update_txn_files(current_exe: &Path) -> std::io::Result<()> {
    remove_file_retry(&update_txn_journal_path(current_exe))?;
    let _ = remove_file_retry(&update_txn_state_snapshot_path(current_exe));
    Ok(())
}

fn rename_retry(from: &Path, to: &Path) -> std::io::Result<()> {
    for attempt in 1..=5 {
        match std::fs::rename(from, to) {
            Ok(()) => return Ok(()),
            Err(e) if attempt < 5 && is_retryable_fs_error(&e) => {
                std::thread::sleep(std::time::Duration::from_millis(80));
            }
            Err(e) => return Err(e),
        }
    }
    unreachable!()
}

pub fn parse_public_key_hex(hex_str: &str) -> Result<[u8; 32], UpdaterError> {
    let bytes = hex::decode(hex_str.trim()).map_err(|_| UpdaterError::InvalidPublicKey)?;
    let arr: [u8; 32] = bytes
        .try_into()
        .map_err(|_| UpdaterError::InvalidPublicKey)?;
    ed25519_dalek::VerifyingKey::from_bytes(&arr).map_err(|_| UpdaterError::InvalidPublicKey)?;
    Ok(arr)
}

/// Verifies schema 1, app/artifact/channel binding, channel-specific version format,
/// monotonic sequence policy, signed size bounds, and strict Ed25519 canonical signature.
pub fn verify_manifest_target(
    manifest: &Schema1Manifest,
    target_key: &str,
    expected_channel: UpdateChannel,
    public_keys: &[[u8; 32]],
    sequence_policy: SequencePolicy,
) -> Result<ManifestTarget, UpdaterError> {
    if manifest.schema != 1 {
        return Err(UpdaterError::UnsupportedSchema(manifest.schema));
    }
    let expected_channel_str = expected_channel.as_str();
    if manifest.app != EXPECTED_APP
        || manifest.artifact != EXPECTED_ARTIFACT
        || manifest.channel != expected_channel_str
    {
        return Err(UpdaterError::IdentityMismatch {
            expected_channel: expected_channel_str.to_string(),
        });
    }
    if !is_valid_channel_version(expected_channel, &manifest.version) {
        return Err(UpdaterError::InvalidVersion {
            channel: expected_channel_str.to_string(),
            version: manifest.version.clone(),
        });
    }
    sequence_policy.check(manifest.sequence)?;

    let target = manifest
        .targets
        .get(target_key)
        .ok_or_else(|| UpdaterError::TargetNotFound(target_key.to_string()))?;

    if target.size == 0 || target.size > MAX_UPDATE_ARCHIVE_BYTES {
        return Err(UpdaterError::SizeMismatch {
            expected: MAX_UPDATE_ARCHIVE_BYTES,
            actual: target.size,
        });
    }

    let checksum = Checksum::from_hex_sha256(&target.sha256)
        .map_err(|e| UpdaterError::SignatureInvalid(e.to_string()))?;
    let meta = TargetSigningMeta {
        app: &manifest.app,
        artifact: &manifest.artifact,
        channel: &manifest.channel,
        sequence: manifest.sequence,
        version: &manifest.version,
        target_key,
        size: target.size,
        checksum,
    };
    let message = target_signing_message(meta)
        .map_err(|e| UpdaterError::SignatureInvalid(e.to_string()))?;
    verify_signature_strict(public_keys, &message, &target.signature)
        .map_err(|e| UpdaterError::SignatureInvalid(e.to_string()))?;

    Ok(target.clone())
}

/// Verifies exact signed size & SHA-256 of downloaded `.tar.zst` payload and safely unpacks it
/// into a fresh private staging directory using `rune-update::tar_zst`.
pub fn verify_and_unpack_tar_zst(
    archive_bytes: &[u8],
    expected_size: u64,
    expected_sha256: &str,
    staging_root: &Path,
) -> Result<(PathBuf, Option<PathBuf>, PathBuf), UpdaterError> {
    if archive_bytes.len() as u64 != expected_size || expected_size > MAX_UPDATE_ARCHIVE_BYTES {
        return Err(UpdaterError::SizeMismatch {
            expected: expected_size,
            actual: archive_bytes.len() as u64,
        });
    }

    let actual_sha = hex::encode(Sha256::digest(archive_bytes));
    if !actual_sha.eq_ignore_ascii_case(expected_sha256.trim()) {
        return Err(UpdaterError::ChecksumMismatch {
            expected: expected_sha256.to_string(),
            actual: actual_sha,
        });
    }

    let staging_dir = staging_root.join(format!("stage-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&staging_dir)?;

    if let Err(err) = unpack_slice(archive_bytes, &staging_dir, Policy::default()) {
        let _ = std::fs::remove_dir_all(&staging_dir);
        return Err(UpdaterError::UnpackFailed(err));
    }

    let staged_cli = {
        let win_cli = staging_dir.join("vkey-cli.exe");
        let unix_cli = staging_dir.join("vkey-cli");
        if win_cli.is_file() {
            Some(win_cli)
        } else if unix_cli.is_file() {
            Some(unix_cli)
        } else {
            None
        }
    };

    let candidate = staging_dir.join("vkey.exe");
    if candidate.is_file() {
        return Ok((candidate, staged_cli, staging_dir));
    }
    let unix_candidate = staging_dir.join("vkey");
    if unix_candidate.is_file() {
        return Ok((unix_candidate, staged_cli, staging_dir));
    }

    let _ = std::fs::remove_dir_all(&staging_dir);
    Err(UpdaterError::MissingBinaryInArchive)
}

/// Evaluates a fetched schema 1 manifest against `seq_state`, `build_sequence`,
/// `target_channel`, `current_channel`, and `current_version`.
/// - Same channel (`target_channel == current_channel`):
///   - `Stable`: strict SemVer precedence `>` and strictly greater `sequence > high_water`.
///   - `Snapshot`: valid commit hash `version != current_version` and `sequence > high_water`.
///   - When the remote feed still points to the already-installed release (`!is_newer` and
///     `sequence == high_water`), verifies the Ed25519 signature + artifact binding and returns "up to date".
/// - Cross-channel switch (`target_channel != current_channel`):
///   - Verifies the target channel's signature, version format, `sequence >= high_water`, and
///     (when `sequence == last_accepted_sequence`) artifact binding against the previously accepted release.
#[allow(clippy::too_many_arguments)]
pub fn evaluate_update_manifest(
    manifest: Schema1Manifest,
    target_key: &str,
    target_channel: UpdateChannel,
    current_channel: UpdateChannel,
    public_keys: &[[u8; 32]],
    seq_state: &UpdateSequenceState,
    build_sequence: u64,
    current_version: &str,
) -> Result<(UpdateInfo, Option<Schema1Manifest>), UpdaterError> {
    let cross_channel = target_channel != current_channel;
    let high_water = effective_high_water(target_channel, current_channel, seq_state, build_sequence);

    if cross_channel {
        let target = verify_manifest_target(
            &manifest,
            target_key,
            target_channel,
            public_keys,
            SequencePolicy::AtLeast(high_water),
        )?;
        seq_state.verify_equal_sequence_artifact(
            manifest.sequence,
            &manifest.version,
            &target.sha256,
        )?;
        let info = UpdateInfo {
            current_version: current_version.to_string(),
            current_channel,
            checked_channel: Some(target_channel),
            available_version: Some(manifest.version.clone()),
            available_channel: Some(target_channel),
            release_notes: manifest.notes.clone(),
            ready_to_apply: true,
        };
        return Ok((info, Some(manifest)));
    }

    if !is_valid_channel_version(target_channel, &manifest.version) {
        return Err(UpdaterError::InvalidVersion {
            channel: target_channel.as_str().to_string(),
            version: manifest.version,
        });
    }

    let is_newer = match target_channel {
        UpdateChannel::Stable => is_semver_newer(&manifest.version, current_version),
        UpdateChannel::Snapshot => manifest.version.trim() != current_version.trim(),
    };

    if !is_newer && high_water > 0 && manifest.sequence == high_water {
        let target = verify_manifest_target(
            &manifest,
            target_key,
            target_channel,
            public_keys,
            SequencePolicy::AtLeast(high_water),
        )?;
        seq_state.verify_equal_sequence_artifact(
            manifest.sequence,
            &manifest.version,
            &target.sha256,
        )?;
        let info = UpdateInfo {
            current_version: current_version.to_string(),
            current_channel,
            checked_channel: Some(target_channel),
            available_version: None,
            available_channel: None,
            release_notes: None,
            ready_to_apply: false,
        };
        return Ok((info, None));
    }

    verify_manifest_target(
        &manifest,
        target_key,
        target_channel,
        public_keys,
        SequencePolicy::StrictlyGreater(high_water),
    )?;

    let info = UpdateInfo {
        current_version: current_version.to_string(),
        current_channel,
        checked_channel: Some(target_channel),
        available_version: is_newer.then(|| manifest.version.clone()),
        available_channel: is_newer.then_some(target_channel),
        release_notes: is_newer.then(|| manifest.notes.clone()).flatten(),
        ready_to_apply: is_newer,
    };

    Ok((info, is_newer.then_some(manifest)))
}

/// Fetches AND verifies the schema 1 manifest for `channel` inside `vkey-daemon` (never spawns `vkey-ui`).
/// Unverified releases and corrupt local sequence state are rejected before being advertised.
pub async fn check_for_update(
    channel: UpdateChannel,
) -> Result<(UpdateInfo, Option<Schema1Manifest>), UpdaterError> {
    let pub_keys = trusted_publisher_keys_for_channel(channel)?;
    let seq_state =
        UpdateSequenceState::load_strict(&VkeyConfig::update_state_path_for_channel(channel))?;

    let client = reqwest::Client::builder()
        .user_agent(format!("vkey/{CURRENT_VERSION}"))
        .build()?;

    let manifest: Schema1Manifest = client
        .get(manifest_url_for_channel(channel))
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?;

    evaluate_update_manifest(
        manifest,
        TARGET_KEY_WIN_X64,
        channel,
        current_build_channel(),
        &pub_keys,
        &seq_state,
        BUILD_SEQUENCE,
        CURRENT_VERSION,
    )
}

/// Downloads, size/SHA-256/Ed25519-verifies, and safely unpacks a `tar_zst` update archive.
pub async fn download_and_stage_update(
    manifest: &Schema1Manifest,
    channel: UpdateChannel,
) -> Result<StagedUpdate, UpdaterError> {
    let pub_keys = trusted_publisher_keys_for_channel(channel)?;
    let seq_state =
        UpdateSequenceState::load_strict(&VkeyConfig::update_state_path_for_channel(channel))?;
    let current_channel = current_build_channel();
    let high_water = effective_high_water(channel, current_channel, &seq_state, BUILD_SEQUENCE);
    let policy = sequence_policy_for_update(channel, current_channel, high_water);
    let target = verify_manifest_target(
        manifest,
        TARGET_KEY_WIN_X64,
        channel,
        &pub_keys,
        policy,
    )?;
    seq_state.verify_equal_sequence_artifact(manifest.sequence, &manifest.version, &target.sha256)?;

    let client = reqwest::Client::builder()
        .user_agent(format!("vkey/{CURRENT_VERSION}"))
        .build()?;
    let resp = client.get(&target.url).send().await?;
    if channel == UpdateChannel::Snapshot && resp.status() == reqwest::StatusCode::NOT_FOUND {
        return Err(UpdaterError::SnapshotSuperseded);
    }
    let resp = resp.error_for_status()?;
    if let Some(len) = resp.content_length()
        && (len != target.size || len > MAX_UPDATE_ARCHIVE_BYTES)
    {
        return Err(UpdaterError::SizeMismatch {
            expected: target.size,
            actual: len,
        });
    }
    let bytes = resp.bytes().await?;

    let staging_root = VkeyConfig::data_dir().join("staging");
    let (staged_binary, staged_cli_binary, staging_dir) =
        verify_and_unpack_tar_zst(&bytes, target.size, &target.sha256, &staging_root)?;

    info!(
        version = %manifest.version,
        channel = %channel.as_str(),
        path = %staged_binary.display(),
        has_cli = staged_cli_binary.is_some(),
        "staged verified update binary"
    );
    Ok(StagedUpdate {
        version: manifest.version.clone(),
        channel,
        sequence: manifest.sequence,
        sha256: target.sha256,
        staged_binary,
        staged_cli_binary,
        staging_dir,
    })
}

/// Performs recoverable Windows-compatible in-place self-replacement for `vkey.exe`
/// (and companion `vkey-cli.exe` when present in the update archive):
/// 1. Strictly load and re-verify monotonic sequence + artifact binding before touching files
/// 2. Stage-copy verified binaries onto the destination filesystem (`*.new`) first
/// 3. Pre-flight clean any historical `.old` backups BEFORE touching live binaries
/// 4. Rename running `vkey.exe` -> `vkey.exe.old` and commit `vkey.exe.new` -> `vkey.exe`
/// 5. Swap companion `vkey-cli.exe` (recording exact `CliReplacement` state)
/// 6. Persist accepted sequence/version/sha256 for `channel` and refresh `HKCU\...\Run`
#[allow(clippy::too_many_arguments)]
pub fn replace_current_executable(
    current_exe: &Path,
    staged_binary: &Path,
    staged_cli_binary: Option<&Path>,
    channel: UpdateChannel,
    new_sequence: u64,
    new_version: &str,
    new_sha256: &str,
    launch_at_login: bool,
) -> Result<ReplacementTransaction, UpdaterError> {
    replace_current_executable_with_state_path(
        current_exe,
        staged_binary,
        staged_cli_binary,
        channel,
        current_build_channel(),
        new_sequence,
        new_version,
        new_sha256,
        BUILD_SEQUENCE,
        launch_at_login,
        &VkeyConfig::update_state_path_for_channel(channel),
    )
}

#[allow(clippy::too_many_arguments)]
pub fn replace_current_executable_with_state_path(
    current_exe: &Path,
    staged_binary: &Path,
    staged_cli_binary: Option<&Path>,
    channel: UpdateChannel,
    current_channel: UpdateChannel,
    new_sequence: u64,
    new_version: &str,
    new_sha256: &str,
    build_sequence: u64,
    launch_at_login: bool,
    update_state_path: &Path,
) -> Result<ReplacementTransaction, UpdaterError> {
    // 0. Check for unresolved transaction journal and load strict `prev_sequence` BEFORE
    //    touching ANY `.new`, `.old`, or live binary file so previous recovery artifacts
    //    can never be damaged.
    let journal_path = update_txn_journal_path(current_exe);
    match std::fs::read_to_string(&journal_path) {
        Ok(raw) => match parse_update_txn_journal(&raw) {
            Some(j) if j.phase == UpdateTxnPhase::Committed => {}
            _ => {
                return Err(UpdaterError::Io(std::io::Error::other(
                    "检测到未解决的更新事务日志，已拒绝新更新以保护恢复现场，请重启或重新安装 VKey",
                )));
            }
        },
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => {
            return Err(UpdaterError::Io(std::io::Error::new(
                err.kind(),
                format!("无法读取更新事务日志，已拒绝新更新: {err}"),
            )));
        }
    }
    let prev_state = UpdateSequenceState::load_strict(update_state_path)?;
    let high_water = effective_high_water(channel, current_channel, &prev_state, build_sequence);
    sequence_policy_for_update(channel, current_channel, high_water).check(new_sequence)?;
    prev_state.verify_equal_sequence_artifact(new_sequence, new_version, new_sha256)?;
    let prev_sequence = prev_state.last_accepted_sequence;

    let old_path = old_executable_path(current_exe);
    let mut new_os = current_exe.as_os_str().to_os_string();
    new_os.push(".new");
    let new_on_dest = PathBuf::from(new_os);

    let cli_target = staged_cli_binary.map(|_| sibling_cli_executable_path(current_exe));
    let cli_old_path = cli_target.as_deref().map(old_executable_path);
    let cli_new_on_dest = cli_target.as_ref().map(|p| {
        let mut os = p.as_os_str().to_os_string();
        os.push(".new");
        PathBuf::from(os)
    });

    // 1. Prepare replacements on the destination filesystem BEFORE touching any live binary.
    if new_on_dest.exists() {
        let _ = remove_file_retry(&new_on_dest);
    }
    if let Err(err) = std::fs::copy(staged_binary, &new_on_dest) {
        let _ = remove_file_retry(&new_on_dest);
        return Err(UpdaterError::Io(err));
    }

    if let (Some(staged_cli), Some(cli_new)) = (staged_cli_binary, cli_new_on_dest.as_ref()) {
        if cli_new.exists() {
            let _ = remove_file_retry(cli_new);
        }
        if let Err(err) = std::fs::copy(staged_cli, cli_new) {
            let _ = remove_file_retry(&new_on_dest);
            let _ = remove_file_retry(cli_new);
            return Err(UpdaterError::Io(err));
        }
    }

    // 2. Pre-flight clean historical `.old` backups BEFORE modifying either live binary.
    //    If a previous crash left `vkey-cli` missing while `vkey-cli.old` exists, recover it first
    //    instead of deleting the only copy (fail closed if recovery fails).
    if let (Some(cli_exe), Some(cli_old)) = (cli_target.as_ref(), cli_old_path.as_ref())
        && !cli_exe.is_file()
        && cli_old.is_file()
        && let Err(err) = rename_retry(cli_old, cli_exe)
    {
        let _ = remove_file_retry(&new_on_dest);
        if let Some(cli_new) = &cli_new_on_dest {
            let _ = remove_file_retry(cli_new);
        }
        return Err(UpdaterError::Io(std::io::Error::new(
            err.kind(),
            format!(
                "检测到上次中断遗留的 CLI 备份 {}，恢复失败，已拒绝覆盖更新: {err}",
                cli_old.display()
            ),
        )));
    }

    if old_path.exists()
        && let Err(err) = remove_file_retry(&old_path)
    {
        let _ = remove_file_retry(&new_on_dest);
        if let Some(cli_new) = &cli_new_on_dest {
            let _ = remove_file_retry(cli_new);
        }
        return Err(UpdaterError::Io(std::io::Error::new(
            err.kind(),
            format!(
                "无法清理旧版本备份文件 {}（可能仍被旧窗口占用），请关闭 VKey 后重试: {err}",
                old_path.display()
            ),
        )));
    }

    if let Some(cli_old) = &cli_old_path
        && cli_old.exists()
        && let Err(err) = remove_file_retry(cli_old)
    {
        let _ = remove_file_retry(&new_on_dest);
        if let Some(cli_new) = &cli_new_on_dest {
            let _ = remove_file_retry(cli_new);
        }
        return Err(UpdaterError::Io(std::io::Error::new(
            err.kind(),
            format!(
                "无法清理旧版本 CLI 备份文件 {}（可能仍被终端占用），请关闭正在运行的 vkey-cli 后重试: {err}",
                cli_old.display()
            ),
        )));
    }

    let planned_cli_mode = match &cli_target {
        None => CliReplacement::Unchanged,
        Some(cli_exe) if cli_exe.exists() => CliReplacement::Replaced,
        Some(_) => CliReplacement::NewlyInstalled,
    };

    let txn_channel = to_txn_channel(channel);
    let next_seq_state = UpdateSequenceState {
        last_accepted_sequence: new_sequence,
        last_accepted_version: (!new_version.trim().is_empty())
            .then(|| new_version.trim().to_string()),
        last_accepted_sha256: (!new_sha256.trim().is_empty())
            .then(|| new_sha256.trim().to_string()),
    };
    let prev_state_json = serde_json::to_string_pretty(&prev_state)?;
    let new_state_json = serde_json::to_string_pretty(&next_seq_state)?;

    // Persist companion state snapshot + `preparing` journal BEFORE mutating any live binary so
    // crash recovery preserves full artifact bindings (`version` + `sha256`) on forward or rollback.
    if let Err(err) = write_update_txn_state_snapshot(
        current_exe,
        &UpdateTxnStateSnapshot {
            prev_state_json: Some(prev_state_json),
            new_state_json,
        },
    ) {
        let _ = remove_file_retry(&new_on_dest);
        if let Some(cli_new) = &cli_new_on_dest {
            let _ = remove_file_retry(cli_new);
        }
        return Err(UpdaterError::Io(err));
    }
    if let Err(err) = write_update_txn_journal(
        current_exe,
        UpdateTxnJournal {
            phase: UpdateTxnPhase::Preparing,
            cli_mode: planned_cli_mode.to_journal_mode(),
            prev_seq: prev_sequence,
            new_seq: new_sequence,
            channel: txn_channel,
        },
    ) {
        let _ = remove_file_retry(&new_on_dest);
        if let Some(cli_new) = &cli_new_on_dest {
            let _ = remove_file_retry(cli_new);
        }
        let _ = remove_file_retry(&update_txn_state_snapshot_path(current_exe));
        return Err(UpdaterError::Io(err));
    }

    // 3. Commit main executable.
    if let Err(err) = rename_retry(current_exe, &old_path) {
        let _ = remove_file_retry(&new_on_dest);
        if let Some(cli_new) = &cli_new_on_dest {
            let _ = remove_file_retry(cli_new);
        }
        if let Err(cleanup_err) = cleanup_update_txn_files(current_exe) {
            return Err(UpdaterError::RollbackFailed(format!(
                "backup rename error: {err}; journal cleanup error: {cleanup_err}"
            )));
        }
        return Err(UpdaterError::Io(err));
    }
    if let Err(err) = rename_retry(&new_on_dest, current_exe) {
        warn!(%err, "failed to commit new binary; rolling back");
        let _ = remove_file_retry(&new_on_dest);
        if let Some(cli_new) = &cli_new_on_dest {
            let _ = remove_file_retry(cli_new);
        }
        if let Err(rb_err) = rename_retry(&old_path, current_exe) {
            return Err(UpdaterError::RollbackFailed(format!(
                "commit error: {err}; rollback error: {rb_err}"
            )));
        }
        if let Err(cleanup_err) = cleanup_update_txn_files(current_exe) {
            return Err(UpdaterError::RollbackFailed(format!(
                "commit error: {err}; journal cleanup error after restore: {cleanup_err}"
            )));
        }
        return Err(UpdaterError::Io(err));
    }

    // Advance journal to `main_committed` (check result; roll back BEFORE removing `cli_new`).
    if let Err(err) = write_update_txn_journal(
        current_exe,
        UpdateTxnJournal {
            phase: UpdateTxnPhase::MainCommitted,
            cli_mode: planned_cli_mode.to_journal_mode(),
            prev_seq: prev_sequence,
            new_seq: new_sequence,
            channel: txn_channel,
        },
    ) {
        let main_only_txn = ReplacementTransaction {
            cli_replacement: CliReplacement::Unchanged,
            channel,
            prev_state: prev_state.clone(),
            new_sequence,
        };
        if let Err(rb_err) =
            rollback_executable_replacement_with_state_path(current_exe, &main_only_txn, update_state_path)
        {
            return Err(UpdaterError::RollbackFailed(format!(
                "journal main_committed error: {err}; rollback error: {rb_err}"
            )));
        }
        if let Some(cli_new) = &cli_new_on_dest {
            let _ = remove_file_retry(cli_new);
        }
        return Err(UpdaterError::Io(err));
    }

    // 4. Commit companion CLI executable with exact transaction tracking.
    let mut cli_replacement = CliReplacement::Unchanged;
    if let (Some(cli_exe), Some(cli_new), Some(cli_old)) = (
        cli_target.as_ref(),
        cli_new_on_dest.as_ref(),
        cli_old_path.as_ref(),
    ) {
        let had_previous = cli_exe.exists();
        if had_previous
            && let Err(err) = rename_retry(cli_exe, cli_old)
        {
            let main_only_txn = ReplacementTransaction {
                cli_replacement: CliReplacement::Unchanged,
                channel,
                prev_state: prev_state.clone(),
                new_sequence,
            };
            if let Err(rb_err) = rollback_executable_replacement_with_state_path(
                current_exe,
                &main_only_txn,
                update_state_path,
            ) {
                return Err(UpdaterError::RollbackFailed(format!(
                    "cli backup rename error ({}): {err}; rollback error: {rb_err}",
                    cli_exe.display()
                )));
            }
            let _ = remove_file_retry(cli_new);
            return Err(UpdaterError::Io(std::io::Error::new(
                err.kind(),
                format!(
                    "无法替换 {}（可能正被终端进程占用），已自动回滚: {err}",
                    cli_exe.display()
                ),
            )));
        }

        if let Err(err) = rename_retry(cli_new, cli_exe) {
            let partial_txn = ReplacementTransaction {
                cli_replacement: if had_previous {
                    CliReplacement::Replaced
                } else {
                    CliReplacement::Unchanged
                },
                channel,
                prev_state: prev_state.clone(),
                new_sequence,
            };
            if let Err(rb_err) = rollback_executable_replacement_with_state_path(
                current_exe,
                &partial_txn,
                update_state_path,
            ) {
                return Err(UpdaterError::RollbackFailed(format!(
                    "cli commit error ({}): {err}; rollback error: {rb_err}",
                    cli_exe.display()
                )));
            }
            let _ = remove_file_retry(cli_new);
            return Err(UpdaterError::Io(std::io::Error::new(
                err.kind(),
                format!(
                    "无法写入新版本 {}（可能正被占用），已自动回滚: {err}",
                    cli_exe.display()
                ),
            )));
        }

        cli_replacement = if had_previous {
            CliReplacement::Replaced
        } else {
            CliReplacement::NewlyInstalled
        };
    }

    let txn = ReplacementTransaction {
        cli_replacement,
        channel,
        prev_state,
        new_sequence,
    };

    // 5. Persist monotonic sequence state + artifact binding (rollback full transaction on failure).
    if let Err(err) = next_seq_state.save(update_state_path) {
        warn!(%err, "failed to persist accepted update sequence; rolling back transaction");
        if let Err(rb_err) =
            rollback_executable_replacement_with_state_path(current_exe, &txn, update_state_path)
        {
            return Err(UpdaterError::RollbackFailed(format!(
                "sequence save error: {err}; rollback error: {rb_err}"
            )));
        }
        return Err(err);
    }

    // Mark transaction committed in journal (check result; roll back if persistence fails).
    if let Err(err) = write_update_txn_journal(
        current_exe,
        UpdateTxnJournal {
            phase: UpdateTxnPhase::Committed,
            cli_mode: txn.cli_replacement.to_journal_mode(),
            prev_seq: prev_sequence,
            new_seq: new_sequence,
            channel: txn_channel,
        },
    ) {
        warn!(%err, "failed to persist committed journal; rolling back transaction");
        if let Err(rb_err) =
            rollback_executable_replacement_with_state_path(current_exe, &txn, update_state_path)
        {
            return Err(UpdaterError::RollbackFailed(format!(
                "journal committed error: {err}; rollback error: {rb_err}"
            )));
        }
        return Err(UpdaterError::Io(err));
    }

    let _ = remove_file_retry(staged_binary);
    if let Some(staged_cli) = staged_cli_binary {
        let _ = remove_file_retry(staged_cli);
    }

    if launch_at_login
        && let Err(err) = set_launch_at_login(true, current_exe)
    {
        warn!(%err, "failed to refresh HKCU Run key after update");
    }
    Ok(txn)
}

/// Rolls back an in-place executable replacement strictly according to `txn`:
/// - Restores `vkey.exe.old` -> `vkey.exe`
/// - `CliReplacement::Unchanged`: never touches any `vkey-cli` files
/// - `CliReplacement::NewlyInstalled`: removes the newly installed `vkey-cli`
/// - `CliReplacement::Replaced`: restores `vkey-cli.exe.old` -> `vkey-cli.exe`
///
/// Any failure in either main or CLI rollback returns `UpdaterError::RollbackFailed`.
pub fn rollback_executable_replacement(
    current_exe: &Path,
    txn: &ReplacementTransaction,
) -> Result<(), UpdaterError> {
    rollback_executable_replacement_with_state_path(
        current_exe,
        txn,
        &VkeyConfig::update_state_path_for_channel(txn.channel),
    )
}

pub fn rollback_executable_replacement_with_state_path(
    current_exe: &Path,
    txn: &ReplacementTransaction,
    update_state_path: &Path,
) -> Result<(), UpdaterError> {
    write_update_txn_journal(
        current_exe,
        UpdateTxnJournal {
            phase: UpdateTxnPhase::RollingBack,
            cli_mode: txn.cli_replacement.to_journal_mode(),
            prev_seq: txn.prev_state.last_accepted_sequence,
            new_seq: txn.new_sequence,
            channel: to_txn_channel(txn.channel),
        },
    )
    .map_err(|err| {
        UpdaterError::RollbackFailed(format!(
            "failed to persist rolling_back journal before rollback: {err}"
        ))
    })?;
    let old_path = old_executable_path(current_exe);
    if !old_path.exists() {
        return Err(UpdaterError::RollbackFailed(
            "previous executable backup not found".into(),
        ));
    }
    let mut failed_os = current_exe.as_os_str().to_os_string();
    failed_os.push(".failed");
    let failed_path = PathBuf::from(failed_os);
    if failed_path.exists() {
        let _ = remove_file_retry(&failed_path);
    }
    if current_exe.exists() {
        rename_retry(current_exe, &failed_path).map_err(|e| {
            UpdaterError::RollbackFailed(format!("failed to move new binary aside: {e}"))
        })?;
    }
    if let Err(err) = rename_retry(&old_path, current_exe) {
        let _ = rename_retry(&failed_path, current_exe);
        return Err(UpdaterError::RollbackFailed(format!(
            "failed to restore previous binary: {err}"
        )));
    }
    let _ = remove_file_retry(&failed_path);

    let cli_exe = sibling_cli_executable_path(current_exe);
    match txn.cli_replacement {
        CliReplacement::Unchanged => {}
        CliReplacement::NewlyInstalled => {
            if cli_exe.exists() {
                remove_file_retry(&cli_exe).map_err(|err| {
                    UpdaterError::RollbackFailed(format!(
                        "failed to remove newly installed CLI binary {}: {err}",
                        cli_exe.display()
                    ))
                })?;
            }
        }
        CliReplacement::Replaced => {
            let cli_old = old_executable_path(&cli_exe);
            if !cli_old.exists() {
                return Err(UpdaterError::RollbackFailed(format!(
                    "previous CLI backup not found: {}",
                    cli_old.display()
                )));
            }
            let mut cli_failed_os = cli_exe.as_os_str().to_os_string();
            cli_failed_os.push(".failed");
            let cli_failed = PathBuf::from(cli_failed_os);
            if cli_failed.exists() {
                let _ = remove_file_retry(&cli_failed);
            }
            let moved_new = if cli_exe.exists() {
                rename_retry(&cli_exe, &cli_failed).map_err(|err| {
                    UpdaterError::RollbackFailed(format!(
                        "failed to move new CLI binary aside ({}): {err}",
                        cli_exe.display()
                    ))
                })?;
                true
            } else {
                false
            };
            if let Err(err) = rename_retry(&cli_old, &cli_exe) {
                if moved_new {
                    let _ = rename_retry(&cli_failed, &cli_exe);
                }
                return Err(UpdaterError::RollbackFailed(format!(
                    "failed to restore previous CLI binary ({}): {err}",
                    cli_exe.display()
                )));
            }
            let _ = remove_file_retry(&cli_failed);
        }
    }

    txn.prev_state.save(update_state_path).map_err(|err| {
        UpdaterError::RollbackFailed(format!(
            "failed to restore previous update sequence during rollback: {err}"
        ))
    })?;

    cleanup_update_txn_files(current_exe).map_err(|err| {
        UpdaterError::RollbackFailed(format!(
            "failed to remove update transaction journal after rollback: {err}"
        ))
    })?;
    Ok(())
}

/// Strict SemVer precedence comparison (strips at most one `'v'`, ignores build metadata,
/// handles prereleases, and rejects malformed strings).
pub fn is_semver_newer(candidate: &str, current: &str) -> bool {
    match (
        Version::parse(normalize_version_str(candidate)),
        Version::parse(normalize_version_str(current)),
    ) {
        (Ok(cand), Ok(curr)) => cand.cmp_precedence(&curr) == std::cmp::Ordering::Greater,
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::{Engine as _, engine::general_purpose::STANDARD as B64};
    use ed25519_dalek::{Signer as _, SigningKey};
    use std::collections::HashMap;

    #[test]
    fn ed25519_manifest_verification_enforces_identity_sequence_and_signature() {
        let signing_key = SigningKey::from_bytes(&[0x33u8; 32]);
        let pub_key = signing_key.verifying_key().to_bytes();
        let sha = "a".repeat(64);
        let checksum = Checksum::from_hex_sha256(&sha).unwrap();

        let meta = TargetSigningMeta {
            app: EXPECTED_APP,
            artifact: EXPECTED_ARTIFACT,
            channel: EXPECTED_CHANNEL,
            sequence: 2,
            version: "0.2.0",
            target_key: TARGET_KEY_WIN_X64,
            size: 1024,
            checksum,
        };
        let msg = target_signing_message(meta).unwrap();
        let sig = B64.encode(signing_key.sign(&msg).to_bytes());

        let mut targets = HashMap::new();
        targets.insert(
            TARGET_KEY_WIN_X64.to_string(),
            ManifestTarget {
                url: "https://example.com/vkey-0.2.0.tar.zst".into(),
                size: 1024,
                sha256: sha,
                signature: sig,
            },
        );

        let mut manifest = Schema1Manifest {
            schema: 1,
            app: EXPECTED_APP.into(),
            artifact: EXPECTED_ARTIFACT.into(),
            channel: EXPECTED_CHANNEL.into(),
            sequence: 2,
            version: "0.2.0".into(),
            notes: Some("Security release".into()),
            targets,
        };

        assert!(verify_manifest_target(
            &manifest,
            TARGET_KEY_WIN_X64,
            UpdateChannel::Stable,
            &[pub_key],
            SequencePolicy::StrictlyGreater(1)
        )
        .is_ok());

        // Sequence rollback must fail
        assert!(matches!(
            verify_manifest_target(
                &manifest,
                TARGET_KEY_WIN_X64,
                UpdateChannel::Stable,
                &[pub_key],
                SequencePolicy::StrictlyGreater(2)
            ),
            Err(UpdaterError::SequenceRegression {
                found: 2,
                last: 2,
                allow_equal: false
            })
        ));

        // Channel mismatch must fail (both unknown channel and snapshot vs stable)
        assert!(matches!(
            verify_manifest_target(
                &manifest,
                TARGET_KEY_WIN_X64,
                UpdateChannel::Snapshot,
                &[pub_key],
                SequencePolicy::StrictlyGreater(1)
            ),
            Err(UpdaterError::IdentityMismatch { .. })
        ));
        let mut wrong_channel = manifest.clone();
        wrong_channel.channel = "nightly".into();
        assert!(matches!(
            verify_manifest_target(
                &wrong_channel,
                TARGET_KEY_WIN_X64,
                UpdateChannel::Stable,
                &[pub_key],
                SequencePolicy::StrictlyGreater(1)
            ),
            Err(UpdaterError::IdentityMismatch { .. })
        ));

        // Invalid version format for channel must fail
        let mut bad_ver = manifest.clone();
        bad_ver.version = "not-a-semver".into();
        assert!(matches!(
            verify_manifest_target(
                &bad_ver,
                TARGET_KEY_WIN_X64,
                UpdateChannel::Stable,
                &[pub_key],
                SequencePolicy::StrictlyGreater(1)
            ),
            Err(UpdaterError::InvalidVersion { .. })
        ));

        // Tamper version -> signature must fail!
        manifest.version = "0.2.1".into();
        assert!(matches!(
            verify_manifest_target(
                &manifest,
                TARGET_KEY_WIN_X64,
                UpdateChannel::Stable,
                &[pub_key],
                SequencePolicy::StrictlyGreater(1)
            ),
            Err(UpdaterError::SignatureInvalid(_))
        ));
    }

    #[test]
    fn check_update_treats_signed_same_sequence_current_version_as_up_to_date() {
        let signing_key = SigningKey::from_bytes(&[0x44u8; 32]);
        let pub_key = signing_key.verifying_key().to_bytes();
        let sha = "b".repeat(64);
        let checksum = Checksum::from_hex_sha256(&sha).unwrap();

        let sign_manifest = |sequence: u64, version: &str| {
            let meta = TargetSigningMeta {
                app: EXPECTED_APP,
                artifact: EXPECTED_ARTIFACT,
                channel: EXPECTED_CHANNEL,
                sequence,
                version,
                target_key: TARGET_KEY_WIN_X64,
                size: 2048,
                checksum,
            };
            let msg = target_signing_message(meta).unwrap();
            let sig = B64.encode(signing_key.sign(&msg).to_bytes());
            let mut targets = HashMap::new();
            targets.insert(
                TARGET_KEY_WIN_X64.to_string(),
                ManifestTarget {
                    url: format!("https://example.com/vkey-{version}.tar.zst"),
                    size: 2048,
                    sha256: sha.clone(),
                    signature: sig,
                },
            );
            Schema1Manifest {
                schema: 1,
                app: EXPECTED_APP.into(),
                artifact: EXPECTED_ARTIFACT.into(),
                channel: EXPECTED_CHANNEL.into(),
                sequence,
                version: version.into(),
                notes: Some("Release notes".into()),
                targets,
            }
        };

        let seq_1798 = UpdateSequenceState {
            last_accepted_sequence: 1798645790,
            last_accepted_version: Some("0.2.1".into()),
            last_accepted_sha256: Some(sha.clone()),
        };

        // 1. Same sequence + same version -> valid "already up to date", no error
        let current_manifest = sign_manifest(1798645790, "0.2.1");
        let (info, pending) = evaluate_update_manifest(
            current_manifest.clone(),
            TARGET_KEY_WIN_X64,
            UpdateChannel::Stable,
            UpdateChannel::Stable,
            &[pub_key],
            &seq_1798,
            0,
            "0.2.1",
        )
        .unwrap();
        assert_eq!(info.current_version, "0.2.1");
        assert_eq!(info.current_channel, UpdateChannel::Stable);
        assert_eq!(info.checked_channel, Some(UpdateChannel::Stable));
        assert_eq!(info.available_version, None);
        assert_eq!(info.available_channel, None);
        assert!(!info.ready_to_apply);
        assert!(pending.is_none());

        // 2. Same sequence + tampered signature -> still rejected
        let mut tampered = current_manifest;
        tampered
            .targets
            .get_mut(TARGET_KEY_WIN_X64)
            .unwrap()
            .signature = B64.encode([0u8; 64]);
        assert!(matches!(
            evaluate_update_manifest(
                tampered,
                TARGET_KEY_WIN_X64,
                UpdateChannel::Stable,
                UpdateChannel::Stable,
                &[pub_key],
                &seq_1798,
                0,
                "0.2.1"
            ),
            Err(UpdaterError::SignatureInvalid(_))
        ));

        // 3. Same sequence claiming a newer version -> rejected as SequenceRegression
        let same_seq_newer = sign_manifest(1798645790, "0.2.2");
        assert!(matches!(
            evaluate_update_manifest(
                same_seq_newer,
                TARGET_KEY_WIN_X64,
                UpdateChannel::Stable,
                UpdateChannel::Stable,
                &[pub_key],
                &seq_1798,
                0,
                "0.2.1"
            ),
            Err(UpdaterError::SequenceRegression { .. })
        ));

        // 4. Strictly older sequence -> rejected as SequenceRegression
        let older_seq = sign_manifest(1798645789, "0.2.1");
        assert!(matches!(
            evaluate_update_manifest(
                older_seq,
                TARGET_KEY_WIN_X64,
                UpdateChannel::Stable,
                UpdateChannel::Stable,
                &[pub_key],
                &seq_1798,
                0,
                "0.2.1"
            ),
            Err(UpdaterError::SequenceRegression { .. })
        ));
    }

    #[test]
    fn snapshot_channel_and_cross_channel_switching_enforce_signatures_and_monotonic_sequence() {
        let signing_key = SigningKey::from_bytes(&[0x55u8; 32]);
        let pub_key = signing_key.verifying_key().to_bytes();
        let sha = "c".repeat(64);
        let sha_alt = "d".repeat(64);

        let sign_for = |channel: UpdateChannel, sequence: u64, version: &str, digest: &str| {
            let checksum = Checksum::from_hex_sha256(digest).unwrap();
            let meta = TargetSigningMeta {
                app: EXPECTED_APP,
                artifact: EXPECTED_ARTIFACT,
                channel: channel.as_str(),
                sequence,
                version,
                target_key: TARGET_KEY_WIN_X64,
                size: 4096,
                checksum,
            };
            let msg = target_signing_message(meta).unwrap();
            let sig = B64.encode(signing_key.sign(&msg).to_bytes());
            let mut targets = HashMap::new();
            targets.insert(
                TARGET_KEY_WIN_X64.to_string(),
                ManifestTarget {
                    url: format!("https://example.com/vkey-{version}.tar.zst"),
                    size: 4096,
                    sha256: digest.to_string(),
                    signature: sig,
                },
            );
            Schema1Manifest {
                schema: 1,
                app: EXPECTED_APP.into(),
                artifact: EXPECTED_ARTIFACT.into(),
                channel: channel.as_str().into(),
                sequence,
                version: version.into(),
                notes: Some(format!("Build {version}")),
                targets,
            }
        };

        let snap_state_100 = UpdateSequenceState {
            last_accepted_sequence: 100,
            last_accepted_version: Some("a1b2c3d".into()),
            last_accepted_sha256: Some(sha.clone()),
        };
        let snap_state_200 = UpdateSequenceState {
            last_accepted_sequence: 200,
            last_accepted_version: Some("e4f5a6b".into()),
            last_accepted_sha256: Some(sha.clone()),
        };

        // 1. Snapshot -> Snapshot: new commit hash + higher sequence -> update available
        let snap_v2 = sign_for(UpdateChannel::Snapshot, 200, "e4f5a6b", &sha);
        let (info, pending) = evaluate_update_manifest(
            snap_v2.clone(),
            TARGET_KEY_WIN_X64,
            UpdateChannel::Snapshot,
            UpdateChannel::Snapshot,
            &[pub_key],
            &snap_state_100,
            0,
            "a1b2c3d",
        )
        .unwrap();
        assert_eq!(info.current_channel, UpdateChannel::Snapshot);
        assert_eq!(info.checked_channel, Some(UpdateChannel::Snapshot));
        assert_eq!(info.available_version.as_deref(), Some("e4f5a6b"));
        assert_eq!(info.available_channel, Some(UpdateChannel::Snapshot));
        assert!(info.ready_to_apply);
        assert!(pending.is_some());

        // 2. Snapshot -> Snapshot: same commit hash + same sequence -> up to date
        let (info_same, pending_same) = evaluate_update_manifest(
            snap_v2.clone(),
            TARGET_KEY_WIN_X64,
            UpdateChannel::Snapshot,
            UpdateChannel::Snapshot,
            &[pub_key],
            &snap_state_200,
            0,
            "e4f5a6b",
        )
        .unwrap();
        assert_eq!(info_same.available_version, None);
        assert_eq!(info_same.checked_channel, Some(UpdateChannel::Snapshot));
        assert!(!info_same.ready_to_apply);
        assert!(pending_same.is_none());

        // 3. Snapshot -> Snapshot: embedded build_sequence baseline blocks older snapshot even with empty state
        let older_snap = sign_for(UpdateChannel::Snapshot, 180, "0123456", &sha);
        assert!(matches!(
            evaluate_update_manifest(
                older_snap,
                TARGET_KEY_WIN_X64,
                UpdateChannel::Snapshot,
                UpdateChannel::Snapshot,
                &[pub_key],
                &UpdateSequenceState::default(),
                200,
                "e4f5a6b",
            ),
            Err(UpdaterError::SequenceRegression {
                found: 180,
                last: 200,
                allow_equal: false
            })
        ));

        // 4. Snapshot -> Snapshot: different commit hash but same/older sequence -> rejected
        assert!(matches!(
            evaluate_update_manifest(
                snap_v2.clone(),
                TARGET_KEY_WIN_X64,
                UpdateChannel::Snapshot,
                UpdateChannel::Snapshot,
                &[pub_key],
                &snap_state_200,
                0,
                "a1b2c3d",
            ),
            Err(UpdaterError::SequenceRegression { .. })
        ));

        // 5. Tampering channel of a valid signed snapshot manifest to `stable` -> rejected by signature
        let mut tampered_channel = snap_v2.clone();
        tampered_channel.channel = "stable".into();
        tampered_channel.version = "0.4.0".into();
        assert!(matches!(
            evaluate_update_manifest(
                tampered_channel,
                TARGET_KEY_WIN_X64,
                UpdateChannel::Stable,
                UpdateChannel::Snapshot,
                &[pub_key],
                &UpdateSequenceState::default(),
                0,
                "e4f5a6b",
            ),
            Err(UpdaterError::SignatureInvalid(_))
        ));

        // 6. Cross-channel Stable -> Snapshot: rejects invalid non-hex snapshot version
        let bad_snap = sign_for(UpdateChannel::Snapshot, 210, "not-hex!", &sha);
        assert!(matches!(
            evaluate_update_manifest(
                bad_snap,
                TARGET_KEY_WIN_X64,
                UpdateChannel::Snapshot,
                UpdateChannel::Stable,
                &[pub_key],
                &UpdateSequenceState::default(),
                0,
                "0.3.0",
            ),
            Err(UpdaterError::InvalidVersion { .. })
        ));

        // 7. Cross-channel Stable -> Snapshot: offers valid snapshot
        let (info_to_snap, pending_to_snap) = evaluate_update_manifest(
            snap_v2.clone(),
            TARGET_KEY_WIN_X64,
            UpdateChannel::Snapshot,
            UpdateChannel::Stable,
            &[pub_key],
            &UpdateSequenceState::default(),
            0,
            "0.3.0",
        )
        .unwrap();
        assert_eq!(info_to_snap.available_version.as_deref(), Some("e4f5a6b"));
        assert_eq!(info_to_snap.available_channel, Some(UpdateChannel::Snapshot));
        assert!(pending_to_snap.is_some());

        // 8. Cross-channel Snapshot -> Stable: allows switching back to exact previously accepted stable artifact
        let stable_state_150 = UpdateSequenceState {
            last_accepted_sequence: 150,
            last_accepted_version: Some("0.3.0".into()),
            last_accepted_sha256: Some(sha.clone()),
        };
        let stable_v3 = sign_for(UpdateChannel::Stable, 150, "0.3.0", &sha);
        let (info_to_stable, pending_to_stable) = evaluate_update_manifest(
            stable_v3,
            TARGET_KEY_WIN_X64,
            UpdateChannel::Stable,
            UpdateChannel::Snapshot,
            &[pub_key],
            &stable_state_150,
            0,
            "e4f5a6b",
        )
        .unwrap();
        assert_eq!(info_to_stable.available_version.as_deref(), Some("0.3.0"));
        assert_eq!(info_to_stable.available_channel, Some(UpdateChannel::Stable));
        assert!(pending_to_stable.is_some());

        // 9. Cross-channel Snapshot -> Stable: rejects equal sequence with different digest or version!
        let stable_v3_diff_sha = sign_for(UpdateChannel::Stable, 150, "0.3.0", &sha_alt);
        assert!(matches!(
            evaluate_update_manifest(
                stable_v3_diff_sha,
                TARGET_KEY_WIN_X64,
                UpdateChannel::Stable,
                UpdateChannel::Snapshot,
                &[pub_key],
                &stable_state_150,
                0,
                "e4f5a6b",
            ),
            Err(UpdaterError::EqualSequenceArtifactMismatch { sequence: 150 })
        ));

        // 10. Cross-channel Snapshot -> Stable: rejects rollback below stable channel high-water mark
        let older_stable = sign_for(UpdateChannel::Stable, 149, "0.2.9", &sha);
        assert!(matches!(
            evaluate_update_manifest(
                older_stable,
                TARGET_KEY_WIN_X64,
                UpdateChannel::Stable,
                UpdateChannel::Snapshot,
                &[pub_key],
                &stable_state_150,
                0,
                "e4f5a6b",
            ),
            Err(UpdaterError::SequenceRegression {
                found: 149,
                last: 150,
                allow_equal: true
            })
        ));

        // 11. Cross-channel first check must reject sequence == 0
        let zero_seq_snap = sign_for(UpdateChannel::Snapshot, 0, "abcdef1", &sha);
        assert!(matches!(
            evaluate_update_manifest(
                zero_seq_snap,
                TARGET_KEY_WIN_X64,
                UpdateChannel::Snapshot,
                UpdateChannel::Stable,
                &[pub_key],
                &UpdateSequenceState::default(),
                0,
                "0.3.0",
            ),
            Err(UpdaterError::SequenceRegression { found: 0, .. })
        ));
    }

    #[test]
    fn semver_comparison_handles_prerelease_and_build_metadata_strictly() {
        assert!(is_semver_newer("0.2.0", "0.1.0"));
        assert!(is_semver_newer("v1.0.0", "0.9.9"));
        assert!(is_semver_newer("1.0.0", "1.0.0-rc.1"));
        assert!(!is_semver_newer("1.0.0-rc.1", "1.0.0"));
        assert!(!is_semver_newer("0.1.0", "0.1.0"));
        assert!(!is_semver_newer("1.0.0+build.2", "1.0.0+build.1"));
        assert!(!is_semver_newer("vv1.0.0", "0.1.0"));
        assert!(!is_semver_newer("not-a-version", "0.1.0"));
    }

    #[test]
    fn self_replacement_stages_commits_and_rolls_back_all_cli_modes() {
        let dir = std::env::temp_dir().join(format!("vkey-replace-test-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let state_path = dir.join("update_state.json");
        let sha1 = "1".repeat(64);
        let sha2 = "2".repeat(64);

        // Case 0: Corrupt sequence file fails closed before touching binaries
        let current = dir.join("vkey.exe");
        let staged = dir.join("staged_vkey.exe");
        let current_cli = dir.join("vkey-cli.exe");
        let staged_cli = dir.join("staged_vkey_cli.exe");
        std::fs::write(&current, b"old-v1").unwrap();
        std::fs::write(&staged, b"new-v2").unwrap();
        std::fs::write(&state_path, "{ corrupt json").unwrap();
        assert!(matches!(
            replace_current_executable_with_state_path(
                &current,
                &staged,
                None,
                UpdateChannel::Stable,
                UpdateChannel::Stable,
                5,
                "0.4.0",
                &sha1,
                0,
                false,
                &state_path,
            ),
            Err(UpdaterError::Json(_))
        ));
        assert_eq!(std::fs::read(&current).unwrap(), b"old-v1");
        std::fs::remove_file(&state_path).unwrap();

        // Case 1: Both vkey.exe and vkey-cli.exe exist -> Replaced -> Rollback restores both
        std::fs::write(&current_cli, b"old-cli-v1").unwrap();
        std::fs::write(&staged_cli, b"new-cli-v2").unwrap();

        let txn = replace_current_executable_with_state_path(
            &current,
            &staged,
            Some(&staged_cli),
            UpdateChannel::Stable,
            UpdateChannel::Stable,
            5,
            "0.4.0",
            &sha1,
            0,
            false,
            &state_path,
        )
        .unwrap();
        assert_eq!(txn.cli_replacement, CliReplacement::Replaced);
        assert_eq!(std::fs::read(&current).unwrap(), b"new-v2");
        assert_eq!(std::fs::read(&current_cli).unwrap(), b"new-cli-v2");
        assert!(!staged.exists());
        assert!(!staged_cli.exists());
        let saved = UpdateSequenceState::load_strict(&state_path).unwrap();
        assert_eq!(saved.last_accepted_sequence, 5);
        assert_eq!(saved.last_accepted_version.as_deref(), Some("0.4.0"));
        assert_eq!(saved.last_accepted_sha256.as_deref(), Some(sha1.as_str()));

        // Pre-commit sequence regression check rejects seq <= 5
        std::fs::write(&staged, b"stale-v1").unwrap();
        assert!(matches!(
            replace_current_executable_with_state_path(
                &current,
                &staged,
                None,
                UpdateChannel::Stable,
                UpdateChannel::Stable,
                5,
                "0.4.1",
                &sha2,
                0,
                false,
                &state_path,
            ),
            Err(UpdaterError::SequenceRegression { .. })
        ));

        rollback_executable_replacement_with_state_path(&current, &txn, &state_path).unwrap();
        assert_eq!(std::fs::read(&current).unwrap(), b"old-v1");
        assert_eq!(std::fs::read(&current_cli).unwrap(), b"old-cli-v1");
        assert_eq!(UpdateSequenceState::load(&state_path).last_accepted_sequence, 0);

        // Case 2: First-time CLI introduction -> NewlyInstalled -> Rollback removes new CLI
        std::fs::remove_file(&current_cli).unwrap();
        std::fs::write(&staged, b"new-v3").unwrap();
        std::fs::write(&staged_cli, b"new-cli-v3").unwrap();
        let txn = replace_current_executable_with_state_path(
            &current,
            &staged,
            Some(&staged_cli),
            UpdateChannel::Snapshot,
            UpdateChannel::Stable,
            6,
            "abcdef1",
            &sha2,
            0,
            false,
            &state_path,
        )
        .unwrap();
        assert_eq!(txn.cli_replacement, CliReplacement::NewlyInstalled);
        assert_eq!(txn.channel, UpdateChannel::Snapshot);
        assert!(current_cli.exists());

        rollback_executable_replacement_with_state_path(&current, &txn, &state_path).unwrap();
        assert_eq!(std::fs::read(&current).unwrap(), b"old-v1");
        assert!(!current_cli.exists());

        // Case 3: Archive without CLI + stale historical vkey-cli.exe.old -> Unchanged -> Rollback
        // must NOT restore the unrelated historical CLI backup
        std::fs::write(&current_cli, b"existing-cli").unwrap();
        let stale_cli_old = old_executable_path(&current_cli);
        std::fs::write(&stale_cli_old, b"ancient-cli").unwrap();
        std::fs::write(&staged, b"new-v4").unwrap();
        let txn = replace_current_executable_with_state_path(
            &current,
            &staged,
            None,
            UpdateChannel::Stable,
            UpdateChannel::Stable,
            7,
            "0.4.2",
            &sha1,
            0,
            false,
            &state_path,
        )
        .unwrap();
        assert_eq!(txn.cli_replacement, CliReplacement::Unchanged);

        rollback_executable_replacement_with_state_path(&current, &txn, &state_path).unwrap();
        assert_eq!(std::fs::read(&current).unwrap(), b"old-v1");
        assert_eq!(std::fs::read(&current_cli).unwrap(), b"existing-cli");

        let _ = std::fs::remove_dir_all(&dir);
    }
}
