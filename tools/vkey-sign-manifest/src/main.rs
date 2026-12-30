use base64::{Engine as _, engine::general_purpose::STANDARD as B64};
use ed25519_dalek::{Signer as _, SigningKey};
use rune_update::model::Checksum;
use rune_update::trust::{TargetSigningMeta, target_signing_message};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::path::PathBuf;
use vkey_daemon::updater::{
    EXPECTED_APP, EXPECTED_ARTIFACT, EXPECTED_CHANNEL, ManifestTarget, Schema1Manifest,
    TARGET_KEY_WIN_X64, trusted_publisher_keys, verify_manifest_target,
};

fn usage() -> ! {
    eprintln!(
        "Usage: VKEY_UPDATE_SIGNING_KEY_HEX=<64-hex> vkey-sign-manifest \
         <version> <sequence> <archive_path> <download_url> <output_json> [notes]"
    );
    std::process::exit(2);
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.len() < 5 {
        usage();
    }
    let version = &args[0];
    let sequence: u64 = args[1].parse().expect("sequence must be a positive integer");
    let archive_path = PathBuf::from(&args[2]);
    let download_url = &args[3];
    let output_path = PathBuf::from(&args[4]);
    let notes = args.get(5).cloned();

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

    let archive_bytes = std::fs::read(&archive_path).expect("failed to read archive file");
    let size = archive_bytes.len() as u64;
    let sha256 = hex::encode(Sha256::digest(&archive_bytes));
    let checksum = Checksum::from_hex_sha256(&sha256).expect("valid sha256");

    let meta = TargetSigningMeta {
        app: EXPECTED_APP,
        artifact: EXPECTED_ARTIFACT,
        channel: EXPECTED_CHANNEL,
        sequence,
        version,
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
            url: download_url.clone(),
            size,
            sha256,
            signature: sig_b64,
        },
    );

    let manifest = Schema1Manifest {
        schema: 1,
        app: EXPECTED_APP.to_string(),
        artifact: EXPECTED_ARTIFACT.to_string(),
        channel: EXPECTED_CHANNEL.to_string(),
        sequence,
        version: version.clone(),
        notes,
        targets,
    };

    // Self-verify against the compile-time pinned publisher public key in `vkey-daemon`!
    let pinned_keys = trusted_publisher_keys().expect("trusted publisher key must be pinned");
    verify_manifest_target(&manifest, TARGET_KEY_WIN_X64, &pinned_keys, 0)
        .expect("self-verification of signed manifest failed against pinned public key");

    let json = serde_json::to_string_pretty(&manifest).expect("serialize manifest");
    std::fs::write(&output_path, json).expect("write manifest JSON");
    println!(
        "Signed & self-verified schema 1 manifest v{version} (seq {sequence}) -> {}",
        output_path.display()
    );
}
