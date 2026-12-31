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
use vkey_core::VkeyConfig;
use vkey_ipc::UpdateInfo;
use vkey_win::startup::{old_executable_path, set_launch_at_login};

pub const CURRENT_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Pinned update manifest URL (not mutable via ordinary UI settings RPC).
pub const PINNED_UPDATE_MANIFEST_URL: &str =
    "https://github.com/TnZzZHlp/vkey/releases/latest/download/update.json";

/// Expected product identity & channel enforced on every signed manifest.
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

#[derive(Debug, Error)]
pub enum UpdaterError {
    #[error("HTTP error: {0}")]
    Http(#[from] reqwest::Error),
    #[error("invalid manifest JSON: {0}")]
    Json(#[from] serde_json::Error),
    #[error("unsupported manifest schema version: {0} (expected 1)")]
    UnsupportedSchema(u32),
    #[error("manifest identity mismatch (expected {EXPECTED_APP}/{EXPECTED_ARTIFACT}/{EXPECTED_CHANNEL})")]
    IdentityMismatch,
    #[error("manifest sequence {found} is not strictly greater than last accepted {last}")]
    SequenceRegression { found: u64, last: u64 },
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
#[derive(Debug, Default, Serialize, Deserialize)]
pub struct UpdateSequenceState {
    pub last_accepted_sequence: u64,
}

impl UpdateSequenceState {
    pub fn load(path: &Path) -> Self {
        std::fs::read_to_string(path)
            .ok()
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_default()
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

#[derive(Debug, Clone, Serialize, Deserialize)]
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
    pub sequence: u64,
    pub staged_binary: PathBuf,
    pub staging_dir: PathBuf,
}

pub fn parse_public_key_hex(hex_str: &str) -> Result<[u8; 32], UpdaterError> {
    let bytes = hex::decode(hex_str.trim()).map_err(|_| UpdaterError::InvalidPublicKey)?;
    bytes
        .try_into()
        .map_err(|_| UpdaterError::InvalidPublicKey)
}

/// Verifies schema 1, app/artifact/channel binding, monotonic sequence, signed size bounds,
/// and strict Ed25519 canonical signature via `rune-update`.
pub fn verify_manifest_target(
    manifest: &Schema1Manifest,
    target_key: &str,
    public_keys: &[[u8; 32]],
    min_sequence_exclusive: u64,
) -> Result<ManifestTarget, UpdaterError> {
    if manifest.schema != 1 {
        return Err(UpdaterError::UnsupportedSchema(manifest.schema));
    }
    if manifest.app != EXPECTED_APP
        || manifest.artifact != EXPECTED_ARTIFACT
        || manifest.channel != EXPECTED_CHANNEL
    {
        return Err(UpdaterError::IdentityMismatch);
    }
    if manifest.sequence <= min_sequence_exclusive {
        return Err(UpdaterError::SequenceRegression {
            found: manifest.sequence,
            last: min_sequence_exclusive,
        });
    }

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
) -> Result<(PathBuf, PathBuf), UpdaterError> {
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

    let candidate = staging_dir.join("vkey.exe");
    if candidate.is_file() {
        return Ok((candidate, staging_dir));
    }
    let unix_candidate = staging_dir.join("vkey");
    if unix_candidate.is_file() {
        return Ok((unix_candidate, staging_dir));
    }

    let _ = std::fs::remove_dir_all(&staging_dir);
    Err(UpdaterError::MissingBinaryInArchive)
}

/// Evaluates a fetched schema 1 manifest against `last_accepted_sequence` and `current_version`.
/// - Strictly rejects rollbacks (`sequence < last_accepted_sequence`) and any upgrade claiming a
///   newer version without a strictly greater sequence (`sequence <= last_accepted_sequence`).
/// - When the remote feed still points to the already-installed release (`sequence == last_accepted_sequence`
///   and `!is_semver_newer`), verifies the Ed25519 signature and returns "already up to date".
pub fn evaluate_update_manifest(
    manifest: Schema1Manifest,
    target_key: &str,
    public_keys: &[[u8; 32]],
    last_accepted_sequence: u64,
    current_version: &str,
) -> Result<(UpdateInfo, Option<Schema1Manifest>), UpdaterError> {
    let is_newer = is_semver_newer(&manifest.version, current_version);

    if !is_newer && last_accepted_sequence > 0 && manifest.sequence == last_accepted_sequence {
        verify_manifest_target(
            &manifest,
            target_key,
            public_keys,
            last_accepted_sequence - 1,
        )?;
        let info = UpdateInfo {
            current_version: current_version.to_string(),
            available_version: None,
            release_notes: None,
            ready_to_apply: false,
        };
        return Ok((info, None));
    }

    verify_manifest_target(&manifest, target_key, public_keys, last_accepted_sequence)?;

    let info = UpdateInfo {
        current_version: current_version.to_string(),
        available_version: is_newer.then(|| manifest.version.clone()),
        release_notes: is_newer.then(|| manifest.notes.clone()).flatten(),
        ready_to_apply: is_newer,
    };

    Ok((info, is_newer.then_some(manifest)))
}

/// Fetches AND verifies the schema 1 manifest inside `vkey-daemon` (never spawns `vkey-ui`).
/// Unverified releases are rejected before being advertised to the user.
pub async fn check_for_update() -> Result<(UpdateInfo, Option<Schema1Manifest>), UpdaterError> {
    let pub_keys = trusted_publisher_keys()?;
    let seq_state = UpdateSequenceState::load(&VkeyConfig::update_state_path());

    let client = reqwest::Client::builder()
        .user_agent(format!("vkey/{CURRENT_VERSION}"))
        .build()?;

    let manifest: Schema1Manifest = client
        .get(PINNED_UPDATE_MANIFEST_URL)
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?;

    evaluate_update_manifest(
        manifest,
        TARGET_KEY_WIN_X64,
        &pub_keys,
        seq_state.last_accepted_sequence,
        CURRENT_VERSION,
    )
}

/// Downloads, size/SHA-256/Ed25519-verifies, and safely unpacks a `tar_zst` update archive.
pub async fn download_and_stage_update(
    manifest: &Schema1Manifest,
) -> Result<StagedUpdate, UpdaterError> {
    let pub_keys = trusted_publisher_keys()?;
    let seq_state = UpdateSequenceState::load(&VkeyConfig::update_state_path());
    let target = verify_manifest_target(
        manifest,
        TARGET_KEY_WIN_X64,
        &pub_keys,
        seq_state.last_accepted_sequence,
    )?;

    let client = reqwest::Client::builder()
        .user_agent(format!("vkey/{CURRENT_VERSION}"))
        .build()?;
    let resp = client.get(&target.url).send().await?.error_for_status()?;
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
    let (staged_binary, staging_dir) =
        verify_and_unpack_tar_zst(&bytes, target.size, &target.sha256, &staging_root)?;

    info!(version = %manifest.version, path = %staged_binary.display(), "staged verified update binary");
    Ok(StagedUpdate {
        version: manifest.version.clone(),
        sequence: manifest.sequence,
        staged_binary,
        staging_dir,
    })
}

/// Performs recoverable Windows-compatible in-place self-replacement:
/// 1. Stage-copy verified binary onto the destination filesystem (`vkey.exe.new`) first
/// 2. Rename running `vkey.exe` -> `vkey.exe.old`
/// 3. Atomically rename `vkey.exe.new` -> `vkey.exe` (same volume, no partial copy failure)
/// 4. Persist accepted sequence and refresh `HKCU\...\Run` if `launch_at_login` is enabled
pub fn replace_current_executable(
    current_exe: &Path,
    staged_binary: &Path,
    new_sequence: u64,
    launch_at_login: bool,
) -> Result<(), UpdaterError> {
    let old_path = old_executable_path(current_exe);
    let mut new_os = current_exe.as_os_str().to_os_string();
    new_os.push(".new");
    let new_on_dest = PathBuf::from(new_os);

    // Prepare replacement on the destination filesystem BEFORE touching the live binary.
    if new_on_dest.exists() {
        let _ = std::fs::remove_file(&new_on_dest);
    }
    if let Err(err) = std::fs::copy(staged_binary, &new_on_dest) {
        let _ = std::fs::remove_file(&new_on_dest);
        return Err(UpdaterError::Io(err));
    }

    if old_path.exists()
        && let Err(err) = std::fs::remove_file(&old_path)
    {
        let _ = std::fs::remove_file(&new_on_dest);
        return Err(UpdaterError::Io(std::io::Error::new(
            err.kind(),
            format!(
                "无法清理旧版本备份文件（可能仍被旧窗口占用），请关闭 VKey 后重试: {err}"
            ),
        )));
    }

    if let Err(err) = std::fs::rename(current_exe, &old_path) {
        let _ = std::fs::remove_file(&new_on_dest);
        return Err(UpdaterError::Io(err));
    }
    if let Err(err) = std::fs::rename(&new_on_dest, current_exe) {
        warn!(%err, "failed to commit new binary; rolling back");
        let _ = std::fs::remove_file(&new_on_dest);
        if let Err(rb_err) = std::fs::rename(&old_path, current_exe) {
            return Err(UpdaterError::RollbackFailed(format!(
                "commit error: {err}; rollback error: {rb_err}"
            )));
        }
        return Err(UpdaterError::Io(err));
    }

    let seq_state = UpdateSequenceState {
        last_accepted_sequence: new_sequence,
    };
    if let Err(err) = seq_state.save(&VkeyConfig::update_state_path()) {
        warn!(%err, "failed to persist accepted update sequence; rolling back binary");
        if let Err(rb_err) = rollback_executable_replacement(current_exe) {
            return Err(UpdaterError::RollbackFailed(format!(
                "sequence save error: {err}; rollback error: {rb_err}"
            )));
        }
        return Err(err);
    }

    let _ = std::fs::remove_file(staged_binary);

    if launch_at_login
        && let Err(err) = set_launch_at_login(true, current_exe)
    {
        warn!(%err, "failed to refresh HKCU Run key after update");
    }
    Ok(())
}

/// Rolls back an in-place executable replacement by restoring `vkey.exe.old` -> `vkey.exe`.
pub fn rollback_executable_replacement(current_exe: &Path) -> Result<(), UpdaterError> {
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
        let _ = std::fs::remove_file(&failed_path);
    }
    if current_exe.exists() {
        std::fs::rename(current_exe, &failed_path)?;
    }
    if let Err(err) = std::fs::rename(&old_path, current_exe) {
        let _ = std::fs::rename(&failed_path, current_exe);
        return Err(UpdaterError::RollbackFailed(format!(
            "failed to restore previous binary: {err}"
        )));
    }
    let _ = std::fs::remove_file(&failed_path);
    Ok(())
}

/// Strict SemVer comparison (handles prereleases and rejects malformed strings).
pub fn is_semver_newer(candidate: &str, current: &str) -> bool {
    fn clean(s: &str) -> &str {
        s.trim().trim_start_matches('v')
    }
    match (
        Version::parse(clean(candidate)),
        Version::parse(clean(current)),
    ) {
        (Ok(cand), Ok(curr)) => cand > curr,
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

        assert!(verify_manifest_target(&manifest, TARGET_KEY_WIN_X64, &[pub_key], 1).is_ok());

        // Sequence rollback must fail
        assert!(matches!(
            verify_manifest_target(&manifest, TARGET_KEY_WIN_X64, &[pub_key], 2),
            Err(UpdaterError::SequenceRegression { .. })
        ));

        // Channel mismatch must fail
        let mut wrong_channel = manifest.clone();
        wrong_channel.channel = "nightly".into();
        assert!(matches!(
            verify_manifest_target(&wrong_channel, TARGET_KEY_WIN_X64, &[pub_key], 1),
            Err(UpdaterError::IdentityMismatch)
        ));

        // Tamper version -> signature must fail!
        manifest.version = "0.2.1".into();
        assert!(matches!(
            verify_manifest_target(&manifest, TARGET_KEY_WIN_X64, &[pub_key], 1),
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

        // 1. Same sequence + same version -> valid "already up to date", no error
        let current_manifest = sign_manifest(1798645790, "0.2.1");
        let (info, pending) = evaluate_update_manifest(
            current_manifest.clone(),
            TARGET_KEY_WIN_X64,
            &[pub_key],
            1798645790,
            "0.2.1",
        )
        .unwrap();
        assert_eq!(info.current_version, "0.2.1");
        assert_eq!(info.available_version, None);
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
            evaluate_update_manifest(tampered, TARGET_KEY_WIN_X64, &[pub_key], 1798645790, "0.2.1"),
            Err(UpdaterError::SignatureInvalid(_))
        ));

        // 3. Same sequence claiming a newer version -> rejected as SequenceRegression
        let same_seq_newer = sign_manifest(1798645790, "0.2.2");
        assert!(matches!(
            evaluate_update_manifest(
                same_seq_newer,
                TARGET_KEY_WIN_X64,
                &[pub_key],
                1798645790,
                "0.2.1"
            ),
            Err(UpdaterError::SequenceRegression { .. })
        ));

        // 4. Strictly older sequence -> rejected as SequenceRegression
        let older_seq = sign_manifest(1798645789, "0.2.1");
        assert!(matches!(
            evaluate_update_manifest(older_seq, TARGET_KEY_WIN_X64, &[pub_key], 1798645790, "0.2.1"),
            Err(UpdaterError::SequenceRegression { .. })
        ));
    }

    #[test]
    fn semver_comparison_handles_prerelease_strictly() {
        assert!(is_semver_newer("0.2.0", "0.1.0"));
        assert!(is_semver_newer("v1.0.0", "0.9.9"));
        assert!(is_semver_newer("1.0.0", "1.0.0-rc.1"));
        assert!(!is_semver_newer("1.0.0-rc.1", "1.0.0"));
        assert!(!is_semver_newer("0.1.0", "0.1.0"));
        assert!(!is_semver_newer("not-a-version", "0.1.0"));
    }

    #[test]
    fn self_replacement_stages_and_commits_cleanly() {
        let dir = std::env::temp_dir().join(format!("vkey-replace-test-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();

        let current = dir.join("vkey.exe");
        let staged = dir.join("staged_vkey.exe");
        std::fs::write(&current, b"old-v1").unwrap();
        std::fs::write(&staged, b"new-v2").unwrap();

        replace_current_executable(&current, &staged, 5, false).unwrap();

        assert_eq!(std::fs::read(&current).unwrap(), b"new-v2");
        assert_eq!(std::fs::read(old_executable_path(&current)).unwrap(), b"old-v1");
        assert!(!staged.exists());

        let _ = std::fs::remove_dir_all(&dir);
    }
}
