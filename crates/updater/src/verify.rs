use minisign_verify::{PublicKey, Signature};
use sha2::{Digest, Sha256};

use crate::model::UpdateAsset;

pub fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    digest.iter().map(|b| format!("{b:02x}")).collect()
}

pub fn verify_manifest_bytes(
    bytes: &[u8],
    signature_text: &str,
    public_key_text: &str,
) -> Result<(), String> {
    let public_key = PublicKey::decode(public_key_text.trim())
        .map_err(|err| format!("invalid minisign public key: {err}"))?;
    let signature = Signature::decode(signature_text.trim())
        .map_err(|err| format!("invalid minisign manifest signature: {err}"))?;
    public_key
        .verify(bytes, &signature, false)
        .map_err(|err| format!("minisign manifest signature rejected: {err}"))
}

pub fn verify_bytes(
    bytes: &[u8],
    asset: &UpdateAsset,
    public_key_text: &str,
) -> Result<(), String> {
    if asset.size > 0 && bytes.len() as u64 != asset.size {
        return Err(format!(
            "size mismatch: expected {} bytes, got {}",
            asset.size,
            bytes.len()
        ));
    }
    let actual = sha256_hex(bytes);
    if !actual.eq_ignore_ascii_case(asset.sha256.trim()) {
        return Err(format!(
            "sha256 mismatch: expected {}, got {}",
            asset.sha256.trim(),
            actual
        ));
    }
    let public_key = PublicKey::decode(public_key_text.trim())
        .map_err(|err| format!("invalid minisign public key: {err}"))?;
    let signature = Signature::decode(asset.signature.trim())
        .map_err(|err| format!("invalid minisign signature: {err}"))?;
    public_key
        .verify(bytes, &signature, false)
        .map_err(|err| format!("minisign signature rejected: {err}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_tampered_digest() {
        let asset = UpdateAsset {
            url: "http://127.0.0.1/x".into(),
            sha256: "00".repeat(32),
            size: 4,
            signature: "bad".into(),
        };
        let err = verify_bytes(b"test", &asset, "bad").unwrap_err();
        assert!(err.contains("sha256 mismatch"), "{err}");
    }

    #[test]
    fn manifest_signature_round_trips_and_rejects_tampering() {
        let pair = minisign::KeyPair::generate_unencrypted_keypair(minisign::KeyAlgorithm::Ed25519)
            .expect("generate keypair");
        let public_key = pair.pk.to_box().expect("public key box").into_string();
        let manifest = br#"{"schema":1,"version":"0.2.0"}"#;
        let signature = minisign::sign(
            None,
            &pair.sk,
            std::io::Cursor::new(&manifest[..]),
            None,
            Some("weir update manifest"),
        )
        .expect("sign manifest")
        .into_string();
        verify_manifest_bytes(manifest, &signature, &public_key).expect("valid signature");
        let mut tampered = manifest.to_vec();
        tampered[0] = b'[';
        assert!(verify_manifest_bytes(&tampered, &signature, &public_key).is_err());
        assert!(verify_manifest_bytes(manifest, &signature, "").is_err());
    }
}
