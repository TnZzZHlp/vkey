fn main() {
    println!("cargo:rerun-if-env-changed=VKEY_BUILD_VERSION");
    println!("cargo:rerun-if-env-changed=VKEY_BUILD_CHANNEL");
    println!("cargo:rerun-if-env-changed=VKEY_BUILD_SEQUENCE");

    let channel = std::env::var("VKEY_BUILD_CHANNEL").unwrap_or_else(|_| "stable".to_string());
    match channel.as_str() {
        "stable" | "snapshot" => {}
        other => panic!("invalid VKEY_BUILD_CHANNEL `{other}`: expected `stable` or `snapshot`"),
    }

    let version = std::env::var("VKEY_BUILD_VERSION")
        .unwrap_or_else(|_| std::env::var("CARGO_PKG_VERSION").expect("CARGO_PKG_VERSION"));

    match channel.as_str() {
        "stable" => {
            let trimmed = version.trim();
            let normalized = trimmed.strip_prefix('v').unwrap_or(trimmed);
            if semver::Version::parse(normalized).is_err() {
                panic!(
                    "invalid VKEY_BUILD_VERSION `{version}` for stable channel: expected strict SemVer"
                );
            }
        }
        "snapshot" => {
            let trimmed = version.trim();
            let ok = (7..=40).contains(&trimmed.len())
                && trimmed
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
            if !ok {
                panic!(
                    "invalid VKEY_BUILD_VERSION `{version}` for snapshot channel: expected 7..=40 lowercase hex commit hash"
                );
            }
        }
        _ => unreachable!(),
    }

    if let Ok(seq_raw) = std::env::var("VKEY_BUILD_SEQUENCE") {
        let seq: u64 = seq_raw.parse().unwrap_or_else(|_| {
            panic!("invalid VKEY_BUILD_SEQUENCE `{seq_raw}`: expected positive u64 integer")
        });
        if seq == 0 {
            panic!("invalid VKEY_BUILD_SEQUENCE `0`: explicit build sequence must be > 0");
        }
    }
}
