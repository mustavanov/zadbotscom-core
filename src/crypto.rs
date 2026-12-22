use aes_gcm::{
    aead::{Aead, KeyInit, Payload},
    Aes256Gcm, Nonce,
};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::env;
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Encrypted credential envelope stored in PostgreSQL `api_credentials`
/// and mirrored in Redis `zb:creds:enc:<cred_id>` (zero plaintext ever touches Redis).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CredentialEnvelope {
    pub cred_id: String,
    pub user_id: String,
    pub exchange: String,
    pub ciphertext: String,
    pub iv: String,
    pub auth_tag: String,
    pub encrypted_dek: String,
    pub key_version: String,
}

/// Decrypted exchange credentials held strictly in local RAM of `transporter` / `account_watcher`.
/// Automatically wiped from memory on drop via `ZeroizeOnDrop`.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct DecryptedCred {
    pub api_key: String,
    pub api_secret: String,
}

#[derive(Deserialize)]
struct RawCredPayload {
    #[serde(rename = "apiKey")]
    api_key: String,
    #[serde(rename = "apiSecret")]
    api_secret: String,
}

fn derive_master_kek() -> Result<[u8; 32], String> {
    let raw = env::var("CREDENTIALS_ENCRYPTION_KEY")
        .or_else(|_| env::var("NEXTAUTH_SECRET"))
        .map_err(|_| "Missing CREDENTIALS_ENCRYPTION_KEY (or NEXTAUTH_SECRET)".to_string())?;
    if raw.trim().is_empty() {
        return Err("CREDENTIALS_ENCRYPTION_KEY is empty".to_string());
    }
    let mut hasher = Sha256::new();
    hasher.update(raw.as_bytes());
    let digest = hasher.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    Ok(out)
}

fn unwrap_dek(encrypted_dek: &str, kek: &[u8; 32]) -> Result<[u8; 32], String> {
    let parts: Vec<&str> = encrypted_dek.split('.').collect();
    if parts.len() != 3 {
        return Err("Invalid wrapped DEK format".to_string());
    }
    let iv = B64
        .decode(parts[0])
        .map_err(|e| format!("DEK iv b64 error: {}", e))?;
    let tag = B64
        .decode(parts[1])
        .map_err(|e| format!("DEK tag b64 error: {}", e))?;
    let enc = B64
        .decode(parts[2])
        .map_err(|e| format!("DEK enc b64 error: {}", e))?;
    if iv.len() != 12 || tag.len() != 16 {
        return Err("Invalid DEK iv/tag length".to_string());
    }
    let mut combined = Vec::with_capacity(enc.len() + tag.len());
    combined.extend_from_slice(&enc);
    combined.extend_from_slice(&tag);

    let cipher = Aes256Gcm::new_from_slice(kek).map_err(|e| format!("KEK init error: {}", e))?;
    let plain = cipher
        .decrypt(Nonce::from_slice(&iv), combined.as_ref())
        .map_err(|_| "DEK unwrap authentication failed".to_string())?;
    if plain.len() != 32 {
        return Err("Unwrapped DEK is not 32 bytes".to_string());
    }
    let mut dek = [0u8; 32];
    dek.copy_from_slice(&plain);
    Ok(dek)
}

/// Byte-for-byte mirror of Next.js `decryptCredentialEnvelope` (`credentialCrypto.ts`).
pub fn decrypt_credential_envelope(env_data: &CredentialEnvelope) -> Result<DecryptedCred, String> {
    let kek = derive_master_kek()?;
    let mut dek = unwrap_dek(&env_data.encrypted_dek, &kek)?;

    let iv = B64
        .decode(&env_data.iv)
        .map_err(|e| format!("iv b64 error: {}", e))?;
    let tag = B64
        .decode(&env_data.auth_tag)
        .map_err(|e| format!("auth_tag b64 error: {}", e))?;
    let ct = B64
        .decode(&env_data.ciphertext)
        .map_err(|e| format!("ciphertext b64 error: {}", e))?;
    if iv.len() != 12 || tag.len() != 16 {
        dek.zeroize();
        return Err("Invalid envelope iv/tag length".to_string());
    }

    let mut combined = Vec::with_capacity(ct.len() + tag.len());
    combined.extend_from_slice(&ct);
    combined.extend_from_slice(&tag);

    let aad = format!("{}:{}", env_data.user_id, env_data.cred_id);
    let cipher = Aes256Gcm::new_from_slice(&dek).map_err(|e| format!("DEK init error: {}", e))?;
    let res = cipher.decrypt(
        Nonce::from_slice(&iv),
        Payload {
            msg: combined.as_ref(),
            aad: aad.as_bytes(),
        },
    );
    dek.zeroize();

    let mut plain = res.map_err(|_| "Envelope decryption/AAD verification failed".to_string())?;
    let parsed: RawCredPayload = serde_json::from_slice(&plain)
        .map_err(|e| format!("Credential JSON parse error: {}", e))?;
    plain.zeroize();

    Ok(DecryptedCred {
        api_key: parsed.api_key,
        api_secret: parsed.api_secret,
    })
}

/// Sign a query string with HMAC-SHA256 hex (Binance Spot API).
pub fn hmac_sha256_hex(secret: &str, data: &str) -> String {
    type HmacSha256 = Hmac<Sha256>;
    let mut mac = <HmacSha256 as Mac>::new_from_slice(secret.as_bytes())
        .expect("HMAC accepts any key length");
    mac.update(data.as_bytes());
    hex::encode(mac.finalize().into_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;
    use aes_gcm::aead::Aead;

    #[test]
    fn roundtrip_envelope_matches_nodejs_format() {
        env::set_var("CREDENTIALS_ENCRYPTION_KEY", "test-master-secret-key-32bytes");
        let kek = derive_master_kek().unwrap();
        let dek = [7u8; 32];
        let dek_iv = [1u8; 12];
        let kek_cipher = Aes256Gcm::new_from_slice(&kek).unwrap();
        let dek_enc_full = kek_cipher
            .encrypt(Nonce::from_slice(&dek_iv), dek.as_ref())
            .unwrap();
        let (dek_ct, dek_tag) = dek_enc_full.split_at(dek_enc_full.len() - 16);
        let encrypted_dek = format!(
            "{}.{}.{}",
            B64.encode(dek_iv),
            B64.encode(dek_tag),
            B64.encode(dek_ct)
        );

        let user_id = "user_abc";
        let cred_id = "cred_123";
        let aad = format!("{}:{}", user_id, cred_id);
        let iv = [2u8; 12];
        let payload = br#"{"apiKey":"my_pub_key","apiSecret":"my_priv_secret"}"#;
        let dek_cipher = Aes256Gcm::new_from_slice(&dek).unwrap();
        let ct_full = dek_cipher
            .encrypt(
                Nonce::from_slice(&iv),
                Payload {
                    msg: payload,
                    aad: aad.as_bytes(),
                },
            )
            .unwrap();
        let (ct, tag) = ct_full.split_at(ct_full.len() - 16);

        let env_obj = CredentialEnvelope {
            cred_id: cred_id.to_string(),
            user_id: user_id.to_string(),
            exchange: "BINANCE".to_string(),
            ciphertext: B64.encode(ct),
            iv: B64.encode(iv),
            auth_tag: B64.encode(tag),
            encrypted_dek,
            key_version: "v1".to_string(),
        };

        let decrypted = decrypt_credential_envelope(&env_obj).unwrap();
        assert_eq!(decrypted.api_key, "my_pub_key");
        assert_eq!(decrypted.api_secret, "my_priv_secret");

        // Verify AAD tamper detection
        let mut tampered = env_obj.clone();
        tampered.user_id = "other_user".to_string();
        assert!(decrypt_credential_envelope(&tampered).is_err());
    }
}
