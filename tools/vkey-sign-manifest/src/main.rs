use base64::{Engine as _, engine::general_purpose::STANDARD as B64};
use ed25519_dalek::{Signer as _, SigningKey};
use rune_update::model::Checksum;
use rune_update::trust::{TargetSigningMeta, target_signing_message};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::path::PathBuf;
use vkey_core::{UpdateChannel, is_valid_channel_version};
use vkey_daemon::updater::{
    EXPECTED_APP, EXPECTED_ARTIFACT, ManifestTarget, Schema1Manifest, SequencePolicy,
    TARGET_KEY_WIN_X64, trusted_publisher_keys_for_channel, verify_manifest_target,
};

#[derive(Debug, PartialEq, Eq)]
struct SignArgs {
    channel: UpdateChannel,
    version: String,
    sequence: u64,
    archive_path: PathBuf,
    download_url: String,
    output_path: PathBuf,
    notes: Option<String>,
}

fn parse_args(raw_args: &[String]) -> Result<SignArgs, String> {
    let mut channel: Option<UpdateChannel> = None;
    let mut idx = 0;

    // Leading options only (prevents positional `notes` from ever being misinterpreted as flags).
    while idx < raw_args.len() {
        let arg = &raw_args[idx];
        if arg == "--" {
            idx += 1;
            break;
        }
        if arg == "--channel" {
            if channel.is_some() {
                return Err("duplicate `--channel` option".into());
            }
            let val = raw_args
                .get(idx + 1)
                .ok_or_else(|| "missing value after `--channel`".to_string())?;
            channel = Some(UpdateChannel::parse(val).ok_or_else(|| {
                format!("unsupported channel `{val}` (expected `stable` or `snapshot`)")
            })?);
            idx += 2;
        } else if let Some(val) = arg.strip_prefix("--channel=") {
            if channel.is_some() {
                return Err("duplicate `--channel` option".into());
            }
            channel = Some(UpdateChannel::parse(val).ok_or_else(|| {
                format!("unsupported channel `{val}` (expected `stable` or `snapshot`)")
            })?);
            idx += 1;
        } else if arg.starts_with("--") {
            return Err(format!("unknown option `{arg}`"));
        } else {
            break;
        }
    }

    let pos = &raw_args[idx..];
    if pos.len() < 5 || pos.len() > 6 {
        return Err(format!(
            "expected 5 or 6 positional arguments, got {}",
            pos.len()
        ));
    }

    let channel = channel.unwrap_or(UpdateChannel::Stable);
    let version = pos[0].clone();
    if !is_valid_channel_version(channel, &version) {
        return Err(format!(
            "invalid version `{version}` for channel `{}`",
            channel.as_str()
        ));
    }
    let sequence: u64 = pos[1]
        .parse()
        .map_err(|_| format!("sequence `{}` must be a positive integer", pos[1]))?;
    if sequence == 0 {
        return Err("sequence must be > 0".into());
    }

    Ok(SignArgs {
        channel,
        version,
        sequence,
        archive_path: PathBuf::from(&pos[2]),
        download_url: pos[3].clone(),
        output_path: PathBuf::from(&pos[4]),
        notes: pos.get(5).cloned(),
    })
}

fn usage() -> ! {
    eprintln!(
        "Usage: VKEY_UPDATE_SIGNING_KEY_HEX=<64-hex> vkey-sign-manifest \
         [--channel stable|snapshot] [--] <version> <sequence> <archive_path> <download_url> <output_json> [notes]"
    );
    std::process::exit(2);
}

fn main() {
    let raw_args: Vec<String> = std::env::args().skip(1).collect();
    let parsed = parse_args(&raw_args).unwrap_or_else(|err| {
        eprintln!("error: {err}");
        usage();
    });

    // Validate BOTH channels' pinned publisher public keys BEFORE signing so misconfigured
    // VKEY_SNAPSHOT_PUBKEY_HEX (invalid point, wrong length, or zero) fails immediately.
    let _ = trusted_publisher_keys_for_channel(UpdateChannel::Stable)
        .expect("trusted stable publisher key must be a valid Ed25519 verifying key");
    let _ = trusted_publisher_keys_for_channel(UpdateChannel::Snapshot)
        .expect("trusted snapshot publisher key must be a valid Ed25519 verifying key");

    let key_hex = zeroize::Zeroizing::new(
        std::env::var("VKEY_UPDATE_SIGNING_KEY_HEX").unwrap_or_else(|_| {
            eprintln!("error: VKEY_UPDATE_SIGNING_KEY_HEX env var must be set");
            std::process::exit(1);
        }),
    );
    let key_vec = zeroize::Zeroizing::new(hex::decode(key_hex.trim()).unwrap_or_else(|_| {
        eprintln!("error: VKEY_UPDATE_SIGNING_KEY_HEX is not valid hex");
        std::process::exit(1);
    }));
    if key_vec.len() != 32 {
        eprintln!(
            "error: signing key must be exactly 32 bytes (64 hex chars), got {} bytes",
            key_vec.len()
        );
        std::process::exit(1);
    }
    let mut key_bytes = zeroize::Zeroizing::new([0u8; 32]);
    key_bytes.copy_from_slice(&key_vec);
    let signing_key = SigningKey::from_bytes(&key_bytes);

    let archive_bytes = std::fs::read(&parsed.archive_path).expect("failed to read archive file");
    let size = archive_bytes.len() as u64;
    let sha256 = hex::encode(Sha256::digest(&archive_bytes));
    let checksum = Checksum::from_hex_sha256(&sha256).expect("valid sha256");

    let channel_str = parsed.channel.as_str();
    let meta = TargetSigningMeta {
        app: EXPECTED_APP,
        artifact: EXPECTED_ARTIFACT,
        channel: channel_str,
        sequence: parsed.sequence,
        version: &parsed.version,
        target_key: TARGET_KEY_WIN_X64,
        size,
        checksum,
    };
    let msg = target_signing_message(meta).expect("canonical signing message");
    let sig_b64 = B64.encode(signing_key.sign(&msg).to_bytes());

    let mut targets = HashMap::new();
    targets.insert(
        TARGET_KEY_WIN_X64.to_string(),
        ManifestTarget {
            url: parsed.download_url,
            size,
            sha256,
            signature: sig_b64,
        },
    );

    let manifest = Schema1Manifest {
        schema: 1,
        app: EXPECTED_APP.to_string(),
        artifact: EXPECTED_ARTIFACT.to_string(),
        channel: channel_str.to_string(),
        sequence: parsed.sequence,
        version: parsed.version.clone(),
        notes: parsed.notes,
        targets,
    };

    // Self-verify against the compile-time pinned publisher public key in `vkey-daemon`!
    let pinned_keys = trusted_publisher_keys_for_channel(parsed.channel)
        .expect("trusted publisher key must be pinned");
    verify_manifest_target(
        &manifest,
        TARGET_KEY_WIN_X64,
        parsed.channel,
        &pinned_keys,
        SequencePolicy::StrictlyGreater(0),
    )
    .expect("self-verification of signed manifest failed against pinned public key");

    let json = serde_json::to_string_pretty(&manifest).expect("serialize manifest");
    std::fs::write(&parsed.output_path, json).expect("write manifest JSON");
    println!(
        "Signed & self-verified schema 1 manifest [{channel_str}] {} (seq {}) -> {}",
        parsed.version,
        parsed.sequence,
        parsed.output_path.display()
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(items: &[&str]) -> Vec<String> {
        items.iter().map(|v| (*v).to_string()).collect()
    }

    #[test]
    fn parse_args_validates_channel_flags_and_versions() {
        let def = parse_args(&s(&[
            "0.3.0",
            "100",
            "a.tar.zst",
            "https://example.com/a.tar.zst",
            "out.json",
            "--channel=snapshot",
        ]))
        .unwrap();
        assert_eq!(def.channel, UpdateChannel::Stable);
        assert_eq!(def.notes.as_deref(), Some("--channel=snapshot"));

        let snap = parse_args(&s(&[
            "--channel",
            "snapshot",
            "abcdef1",
            "200",
            "a.tar.zst",
            "https://example.com/a.tar.zst",
            "out.json",
        ]))
        .unwrap();
        assert_eq!(snap.channel, UpdateChannel::Snapshot);
        assert_eq!(snap.version, "abcdef1");

        // Duplicate --channel rejected
        assert!(parse_args(&s(&[
            "--channel",
            "stable",
            "--channel=snapshot",
            "0.3.0",
            "1",
            "a",
            "u",
            "o",
        ]))
        .is_err());

        // Unknown option rejected
        assert!(parse_args(&s(&["--bogus", "0.3.0", "1", "a", "u", "o"])).is_err());

        // Invalid version for channel rejected
        assert!(parse_args(&s(&[
            "--channel=snapshot",
            "0.3.0",
            "1",
            "a",
            "u",
            "o",
        ]))
        .is_err());
        assert!(parse_args(&s(&["abcdef1", "1", "a", "u", "o"])).is_err());

        // Too many positional args rejected
        assert!(parse_args(&s(&["0.3.0", "1", "a", "u", "o", "n", "extra"])).is_err());
    }
}
