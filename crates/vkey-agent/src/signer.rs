use ed25519_dalek::{Signer as _, SigningKey};
use rsa::pkcs1v15::SigningKey as RsaSigningKey;
use rsa::signature::SignatureEncoding;
use rsa::{BigUint, RsaPrivateKey};
use sha2::{Sha256, Sha512};
use ssh_key::private::KeypairData;
use thiserror::Error;
use vkey_core::SshKeyEntry;

/// RFC 9987 / draft-miller-ssh-agent flags for RSA SHA-2 signatures.
pub const SSH_AGENT_RSA_SHA2_256: u32 = 0x02;
pub const SSH_AGENT_RSA_SHA2_512: u32 = 0x04;

#[derive(Debug, Error)]
pub enum SignError {
    #[error("unsupported SSH key algorithm: {0}")]
    UnsupportedAlgorithm(String),
    #[error("unsupported or disallowed SSH sign flags: 0x{0:x}")]
    UnsupportedFlags(u32),
    #[error("RSA key conversion failed: {0}")]
    RsaKey(String),
    #[error("signing failed: {0}")]
    SignFailed(String),
}

/// Signs `data` using the given `SshKeyEntry` and returns the RFC 4253 / RFC 9987 encoded
/// signature blob (`string algorithm_name || string signature_bytes`).
pub fn sign_with_entry(
    entry: &SshKeyEntry,
    data: &[u8],
    flags: u32,
) -> Result<Vec<u8>, SignError> {
    match entry.private_key().key_data() {
        KeypairData::Ed25519(kp) => {
            if flags != 0 {
                return Err(SignError::UnsupportedFlags(flags));
            }
            let signing_key = SigningKey::from_bytes(&kp.private.to_bytes());
            let sig = signing_key.sign(data);
            Ok(encode_ssh_signature("ssh-ed25519", &sig.to_bytes()))
        }
        KeypairData::Rsa(kp) => {
            let allowed = SSH_AGENT_RSA_SHA2_256 | SSH_AGENT_RSA_SHA2_512;
            if (flags & !allowed) != 0 {
                return Err(SignError::UnsupportedFlags(flags));
            }
            // Reject ambiguous dual-flag requests or legacy SHA-1 (`flags == 0`).
            if flags == 0 || flags == allowed {
                return Err(SignError::UnsupportedFlags(flags));
            }

            let n = BigUint::from_bytes_be(kp.public.n.as_bytes());
            let e = BigUint::from_bytes_be(kp.public.e.as_bytes());
            let d = BigUint::from_bytes_be(kp.private.d.as_bytes());
            let p = BigUint::from_bytes_be(kp.private.p.as_bytes());
            let q = BigUint::from_bytes_be(kp.private.q.as_bytes());
            let rsa_priv = RsaPrivateKey::from_components(n, e, d, vec![p, q])
                .map_err(|err| SignError::RsaKey(err.to_string()))?;

            if flags == SSH_AGENT_RSA_SHA2_512 {
                let sk = RsaSigningKey::<Sha512>::new(rsa_priv);
                let sig = sk.sign(data);
                Ok(encode_ssh_signature("rsa-sha2-512", &sig.to_bytes()))
            } else {
                let sk = RsaSigningKey::<Sha256>::new(rsa_priv);
                let sig = sk.sign(data);
                Ok(encode_ssh_signature("rsa-sha2-256", &sig.to_bytes()))
            }
        }
        other => Err(SignError::UnsupportedAlgorithm(format!(
            "{:?}",
            other.algorithm()
        ))),
    }
}

fn encode_ssh_signature(alg: &str, raw_sig: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + alg.len() + 4 + raw_sig.len());
    out.extend_from_slice(&(alg.len() as u32).to_be_bytes());
    out.extend_from_slice(alg.as_bytes());
    out.extend_from_slice(&(raw_sig.len() as u32).to_be_bytes());
    out.extend_from_slice(raw_sig);
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signature, Verifier, VerifyingKey};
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

    #[test]
    fn ed25519_signature_verifies() {
        let priv_key =
            ssh_key::PrivateKey::random(&mut TestRng(7), ssh_key::Algorithm::Ed25519).unwrap();
        let pem = priv_key.to_openssh(ssh_key::LineEnding::LF).unwrap();
        let entry = SshKeyEntry::from_pem(
            "id-1".into(),
            "test-ed25519".into(),
            Zeroizing::new(pem.to_string()),
            None,
            None,
        )
        .unwrap();

        let payload = b"git-ssh-challenge-data";
        let sig_blob = sign_with_entry(&entry, payload, 0).unwrap();

        // Parse encoded signature blob: string alg || string sig
        let alg_len = u32::from_be_bytes(sig_blob[0..4].try_into().unwrap()) as usize;
        assert_eq!(&sig_blob[4..4 + alg_len], b"ssh-ed25519");
        let sig_off = 4 + alg_len;
        let sig_len = u32::from_be_bytes(sig_blob[sig_off..sig_off + 4].try_into().unwrap()) as usize;
        assert_eq!(sig_len, 64);
        let raw_sig = &sig_blob[sig_off + 4..sig_off + 4 + sig_len];

        let ed_pub = entry.private_key().public_key().key_data().ed25519().unwrap();
        let vk = VerifyingKey::from_bytes(&ed_pub.0).unwrap();
        vk.verify(payload, &Signature::from_slice(raw_sig).unwrap())
            .expect("Ed25519 signature must verify");
        assert!(matches!(
            sign_with_entry(&entry, payload, SSH_AGENT_RSA_SHA2_256),
            Err(SignError::UnsupportedFlags(_))
        ));
    }

    #[test]
    fn rsa_sha256_and_sha512_signatures_verify() {
        use rsa::pkcs1v15::{Signature as RsaSig, VerifyingKey as RsaVk};
        use rsa::signature::Verifier as _;

        let mut rng = TestRng(42);
        let rsa_priv = RsaPrivateKey::new(&mut rng, 2048).unwrap();
        let ssh_rsa_kp = ssh_key::private::RsaKeypair::try_from(rsa_priv.clone()).unwrap();
        let priv_key = ssh_key::PrivateKey::from(ssh_rsa_kp);
        let pem = priv_key.to_openssh(ssh_key::LineEnding::LF).unwrap();
        let entry = SshKeyEntry::from_pem(
            "id-rsa".into(),
            "test-rsa".into(),
            Zeroizing::new(pem.to_string()),
            None,
            None,
        )
        .unwrap();

        let payload = b"rsa-ssh-challenge";
        // Reject legacy SHA-1 (flags == 0) and unknown flags
        assert!(matches!(sign_with_entry(&entry, payload, 0), Err(SignError::UnsupportedFlags(0))));
        assert!(matches!(sign_with_entry(&entry, payload, 0x80), Err(SignError::UnsupportedFlags(0x80))));

        // Verify rsa-sha2-256
        let sig256 = sign_with_entry(&entry, payload, SSH_AGENT_RSA_SHA2_256).unwrap();
        let alg_len = u32::from_be_bytes(sig256[0..4].try_into().unwrap()) as usize;
        assert_eq!(&sig256[4..4 + alg_len], b"rsa-sha2-256");
        let raw256 = &sig256[8 + alg_len..];
        let vk256 = RsaVk::<Sha256>::new(rsa_priv.to_public_key());
        vk256.verify(payload, &RsaSig::try_from(raw256).unwrap()).unwrap();

        // Verify rsa-sha2-512
        let sig512 = sign_with_entry(&entry, payload, SSH_AGENT_RSA_SHA2_512).unwrap();
        let alg_len = u32::from_be_bytes(sig512[0..4].try_into().unwrap()) as usize;
        assert_eq!(&sig512[4..4 + alg_len], b"rsa-sha2-512");
        let raw512 = &sig512[8 + alg_len..];
        let vk512 = RsaVk::<Sha512>::new(rsa_priv.to_public_key());
        vk512.verify(payload, &RsaSig::try_from(raw512).unwrap()).unwrap();
    }
}
