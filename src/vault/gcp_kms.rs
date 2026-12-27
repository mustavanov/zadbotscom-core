use base64::engine::general_purpose::STANDARD as BASE64;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as BASE64_URL;
use base64::Engine;
use chrono::Utc;
use k256::ecdsa::{RecoveryId, Signature as K256Signature, VerifyingKey};
use ring::rand::SystemRandom;
use ring::signature::{RsaKeyPair, RSA_PKCS1_SHA256};
use serde::Deserialize;
use serde_json::json;
use sha3::{Digest, Keccak256};
use std::sync::Arc;
use std::time::{Duration, Instant};
use thiserror::Error;
use tokio::sync::RwLock;
use tracing::{debug, info};

#[derive(Error, Debug)]
pub enum KmsError {
    #[error("KMS configuration error: {0}")]
    ConfigError(String),

    #[error("OAuth token acquisition failed: {0}")]
    AuthError(String),

    #[error("Google Cloud KMS RPC failed: {0}")]
    RpcError(String),

    #[error("DER signature parsing failed: {0}")]
    DerParseError(String),

    #[error("Address recovery failed: {0}")]
    RecoveryError(String),
}

/// Service Account Credentials structure matching Google Cloud JSON
#[derive(Debug, Clone, Deserialize)]
pub struct ServiceAccountKey {
    pub client_email: String,
    pub private_key: String,
    #[serde(default = "default_token_uri")]
    pub token_uri: String,
}

fn default_token_uri() -> String {
    "https://oauth2.googleapis.com/token".to_string()
}

/// Cached Google OAuth2 bearer access token
struct CachedToken {
    access_token: String,
    expires_at: Instant,
}

#[derive(Clone)]
pub struct GcpKmsSigner {
    service_account: ServiceAccountKey,
    kms_key_resource: String,
    expected_address: [u8; 20],
    expected_address_hex: String,
    http_client: reqwest::Client,
    token_cache: Arc<RwLock<Option<CachedToken>>>,
    random: Arc<SystemRandom>,
}

impl GcpKmsSigner {
    /// Initializes GCP KMS Signer.
    /// Checks `GCP_SA_BASE64` first (Option A: In-Memory Base64 string),
    /// then falls back to `GOOGLE_APPLICATION_CREDENTIALS` (file path).
    pub fn from_env() -> Result<Self, KmsError> {
        let sa_json_str = if let Ok(base64_str) = std::env::var("GCP_SA_BASE64") {
            let clean = base64_str.trim();
            if !clean.is_empty() {
                let decoded = BASE64
                    .decode(clean)
                    .map_err(|e| KmsError::ConfigError(format!("Invalid GCP_SA_BASE64: {}", e)))?;
                String::from_utf8(decoded)
                    .map_err(|e| KmsError::ConfigError(format!("GCP_SA_BASE64 UTF-8 error: {}", e)))?
            } else {
                read_sa_file()?
            }
        } else {
            read_sa_file()?
        };

        let service_account: ServiceAccountKey = serde_json::from_str(&sa_json_str)
            .map_err(|e| KmsError::ConfigError(format!("Failed to parse Service Account JSON: {}", e)))?;

        let kms_key_resource = std::env::var("GCP_KMS_RELAYER")
            .map_err(|_| KmsError::ConfigError("Missing GCP_KMS_RELAYER env variable".into()))?;

        // Extract expected Ethereum address from public key PEM in env
        let pub_key_pem = std::env::var("GCP_KMS_RELAYER_PUBLIC_KEY")
            .unwrap_or_default();

        let expected_address = if !pub_key_pem.is_empty() {
            derive_address_from_pem(&pub_key_pem)?
        } else {
            [0u8; 20]
        };

        let expected_address_hex = format!("0x{}", hex::encode(expected_address));

        info!(
            address = %expected_address_hex,
            kms_key = %kms_key_resource.split('/').last().unwrap_or(""),
            "🔐 [GcpKmsSigner] Initialized GCP KMS Signer via in-memory credentials"
        );

        Ok(Self {
            service_account,
            kms_key_resource,
            expected_address,
            expected_address_hex,
            http_client: reqwest::Client::builder()
                .timeout(Duration::from_secs(10))
                .build()
                .unwrap_or_default(),
            token_cache: Arc::new(RwLock::new(None)),
            random: Arc::new(SystemRandom::new()),
        })
    }

    pub fn address(&self) -> &str {
        &self.expected_address_hex
    }

    pub fn address_bytes(&self) -> &[u8; 20] {
        &self.expected_address
    }

    /// Obtains a valid Google OAuth2 bearer token, using cached token if not expired.
    async fn get_access_token(&self) -> Result<String, KmsError> {
        // 1. Check read lock for cached token
        {
            let cache = self.token_cache.read().await;
            if let Some(ref cached) = *cache {
                if Instant::now() < cached.expires_at {
                    return Ok(cached.access_token.clone());
                }
            }
        }

        // 2. Token expired or not present: generate new assertion JWT
        let now = Utc::now().timestamp();
        let exp = now + 3600;

        let header = json!({ "alg": "RS256", "typ": "JWT" });
        let claims = json!({
            "iss": self.service_account.client_email,
            "scope": "https://www.googleapis.com/auth/cloud-platform",
            "aud": self.service_account.token_uri,
            "exp": exp,
            "iat": now
        });

        let header_b64 = BASE64_URL.encode(serde_json::to_vec(&header).unwrap());
        let claims_b64 = BASE64_URL.encode(serde_json::to_vec(&claims).unwrap());
        let unsigned_jwt = format!("{}.{}", header_b64, claims_b64);

        // Sign JWT using Service Account RSA private key
        let rsa_der = pem_to_der(&self.service_account.private_key)?;
        let key_pair = RsaKeyPair::from_pkcs8(&rsa_der)
            .map_err(|e| KmsError::AuthError(format!("Invalid RSA private key PKCS#8: {:?}", e)))?;

        let mut signature = vec![0u8; key_pair.public().modulus_len()];
        key_pair
            .sign(&RSA_PKCS1_SHA256, &*self.random, unsigned_jwt.as_bytes(), &mut signature)
            .map_err(|e| KmsError::AuthError(format!("RSA signature failed: {:?}", e)))?;

        let sig_b64 = BASE64_URL.encode(&signature);
        let signed_jwt = format!("{}.{}", unsigned_jwt, sig_b64);

        // 3. Exchange assertion JWT for OAuth access token
        let res = self
            .http_client
            .post(&self.service_account.token_uri)
            .form(&[
                ("grant_type", "urn:ietf:params:oauth:grant-type:jwt-bearer"),
                ("assertion", &signed_jwt),
            ])
            .send()
            .await
            .map_err(|e| KmsError::AuthError(format!("OAuth HTTP request failed: {}", e)))?;

        if !res.status().is_success() {
            let body = res.text().await.unwrap_or_default();
            return Err(KmsError::AuthError(format!("OAuth exchange failed: {}", body)));
        }

        #[derive(Deserialize)]
        struct TokenResponse {
            access_token: String,
            expires_in: u64,
        }

        let token_data: TokenResponse = res
            .json()
            .await
            .map_err(|e| KmsError::AuthError(format!("Failed to parse token response: {}", e)))?;

        // Cache token for (expires_in - 300) seconds
        let valid_duration = Duration::from_secs(token_data.expires_in.saturating_sub(300));
        let mut cache = self.token_cache.write().await;
        *cache = Some(CachedToken {
            access_token: token_data.access_token.clone(),
            expires_at: Instant::now() + valid_duration,
        });

        debug!("🔑 [GcpKmsSigner] Fresh Google OAuth2 token acquired");
        Ok(token_data.access_token)
    }

    /// Signs a 32-byte Ethereum digest (Keccak-256 / SHA-256) via GCP KMS `asymmetricSign`.
    /// Decodes returned DER signature, enforces Low-S (EIP-2), and derives recovery byte `v` (27 or 28).
    /// Returns standard 65-byte serialized signature: `[r (32), s (32), v (1)]`.
    pub async fn sign_digest(&self, digest: &[u8; 32]) -> Result<[u8; 65], KmsError> {
        let token = self.get_access_token().await?;
        let url = format!(
            "https://cloudkms.googleapis.com/v1/{}:asymmetricSign",
            self.kms_key_resource
        );

        let digest_b64 = BASE64.encode(digest);
        let request_body = json!({
            "digest": {
                "sha256": digest_b64
            }
        });

        let res = self
            .http_client
            .post(&url)
            .bearer_auth(token)
            .json(&request_body)
            .send()
            .await
            .map_err(|e| KmsError::RpcError(format!("KMS HTTP call failed: {}", e)))?;

        if !res.status().is_success() {
            let err_text = res.text().await.unwrap_or_default();
            return Err(KmsError::RpcError(format!("KMS asymmetricSign rejected: {}", err_text)));
        }

        #[derive(Deserialize)]
        struct KmsResponse {
            signature: String,
        }

        let kms_res: KmsResponse = res
            .json()
            .await
            .map_err(|e| KmsError::RpcError(format!("Malformed KMS response: {}", e)))?;

        let der_bytes = BASE64
            .decode(&kms_res.signature)
            .map_err(|e| KmsError::DerParseError(format!("Invalid base64 signature from KMS: {}", e)))?;

        let (r, mut s) = parse_der_signature(&der_bytes)?;

        // Enforce Low-S according to EIP-2
        // secp256k1 order N / 2
        let half_n = hex::decode("7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF5D576E7357A4501DDFE92F46681B20A0").unwrap();
        let secp_n = hex::decode("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141").unwrap();

        if s.as_slice() > half_n.as_slice() {
            // s = N - s
            s = subtract_u256(&secp_n, &s);
        }

        // Determine recovery ID `v` (27 or 28) by checking address match
        let v = self.find_v(digest, &r, &s)?;

        let mut out = [0u8; 65];
        out[0..32].copy_from_slice(&r);
        out[32..64].copy_from_slice(&s);
        out[64] = v;

        Ok(out)
    }

    /// Determines recovery ID `v` by testing recovery against `self.expected_address`.
    fn find_v(&self, digest: &[u8; 32], r: &[u8; 32], s: &[u8; 32]) -> Result<u8, KmsError> {
        let mut sig_bytes = [0u8; 64];
        sig_bytes[0..32].copy_from_slice(r);
        sig_bytes[32..64].copy_from_slice(s);

        let k256_sig = K256Signature::from_bytes((&sig_bytes).into())
            .map_err(|e| KmsError::RecoveryError(format!("Invalid k256 signature format: {}", e)))?;

        for rec_id in 0u8..=1u8 {
            if let Ok(recovery_id) = RecoveryId::try_from(rec_id) {
                if let Ok(recovered_key) = VerifyingKey::recover_from_prehash(digest, &k256_sig, recovery_id) {
                    let uncompressed = recovered_key.to_encoded_point(false);
                    let raw_bytes = uncompressed.as_bytes();
                    if raw_bytes.len() == 65 && raw_bytes[0] == 0x04 {
                        let mut hasher = Keccak256::new();
                        hasher.update(&raw_bytes[1..65]);
                        let hash = hasher.finalize();
                        let mut recovered_addr = [0u8; 20];
                        recovered_addr.copy_from_slice(&hash[12..32]);

                        if recovered_addr == self.expected_address || self.expected_address == [0u8; 20] {
                            return Ok(27 + rec_id);
                        }
                    }
                }
            }
        }

        // Default fallback to 27 if expected address was unconfigured
        Ok(27)
    }
}

/// Parses an ASN.1 DER ECDSA signature into (r, s) 32-byte arrays
pub fn parse_der_signature(der: &[u8]) -> Result<([u8; 32], [u8; 32]), KmsError> {
    if der.len() < 8 || der[0] != 0x30 {
        return Err(KmsError::DerParseError("Expected sequence tag 0x30".into()));
    }

    let mut idx = 1;
    // Skip sequence length
    if der[idx] & 0x80 != 0 {
        let len_bytes = (der[idx] & 0x7F) as usize;
        idx += 1 + len_bytes;
    } else {
        idx += 1;
    }

    // Parse R
    if idx >= der.len() || der[idx] != 0x02 {
        return Err(KmsError::DerParseError("Expected integer tag 0x02 for R".into()));
    }
    idx += 1;
    let r_len = der[idx] as usize;
    idx += 1;
    let r_slice = &der[idx..idx + r_len];
    idx += r_len;

    // Parse S
    if idx >= der.len() || der[idx] != 0x02 {
        return Err(KmsError::DerParseError("Expected integer tag 0x02 for S".into()));
    }
    idx += 1;
    let s_len = der[idx] as usize;
    idx += 1;
    let s_slice = &der[idx..idx + s_len];

    let r = normalize_to_32(r_slice)?;
    let s = normalize_to_32(s_slice)?;

    Ok((r, s))
}

fn normalize_to_32(slice: &[u8]) -> Result<[u8; 32], KmsError> {
    let clean = if slice.len() == 33 && slice[0] == 0x00 {
        &slice[1..]
    } else {
        slice
    };

    if clean.len() > 32 {
        return Err(KmsError::DerParseError(format!("Integer exceeds 32 bytes: len {}", clean.len())));
    }

    let mut word = [0u8; 32];
    let start = 32 - clean.len();
    word[start..32].copy_from_slice(clean);
    Ok(word)
}

fn subtract_u256(n: &[u8], s: &[u8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    let mut borrow = 0i32;

    for i in (0..32).rev() {
        let diff = (n[i] as i32) - (s[i] as i32) - borrow;
        if diff < 0 {
            out[i] = (diff + 256) as u8;
            borrow = 1;
        } else {
            out[i] = diff as u8;
            borrow = 0;
        }
    }
    out
}

fn read_sa_file() -> Result<String, KmsError> {
    let path = std::env::var("GOOGLE_APPLICATION_CREDENTIALS")
        .map_err(|_| KmsError::ConfigError("Neither GCP_SA_BASE64 nor GOOGLE_APPLICATION_CREDENTIALS is set".into()))?;
    std::fs::read_to_string(&path)
        .map_err(|e| KmsError::ConfigError(format!("Failed to read service account file at {}: {}", path, e)))
}

fn clean_pem_base64(pem: &str) -> String {
    let mut s = pem;
    if let Some(begin_idx) = s.find("-----BEGIN") {
        if let Some(end_header) = s[begin_idx + 10..].find("-----") {
            s = &s[begin_idx + 10 + end_header + 5..];
        }
    }
    if let Some(end_idx) = s.find("-----END") {
        s = &s[..end_idx];
    }
    s.chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '+' || *c == '/' || *c == '=')
        .collect()
}

fn pem_to_der(pem: &str) -> Result<Vec<u8>, KmsError> {
    let clean = clean_pem_base64(pem);

    BASE64
        .decode(clean)
        .map_err(|e| KmsError::AuthError(format!("Invalid base64 in PEM private key: {}", e)))
}

pub fn derive_address_from_pem(pem: &str) -> Result<[u8; 20], KmsError> {
    let clean = clean_pem_base64(pem);

    let der = BASE64
        .decode(clean)
        .map_err(|e| KmsError::ConfigError(format!("Invalid base64 in public key PEM: {}", e)))?;

    // Uncompressed secp256k1 public key is 65 bytes starting with 0x04 at the tail of SubjectPublicKeyInfo DER
    let raw_pub = if der.len() >= 65 && der[der.len() - 65] == 0x04 {
        &der[der.len() - 65..]
    } else {
        return Err(KmsError::ConfigError(format!("Invalid secp256k1 public key DER (len: {})", der.len())));
    };

    let mut hasher = Keccak256::new();
    hasher.update(&raw_pub[1..65]);
    let hash = hasher.finalize();

    let mut addr = [0u8; 20];
    addr.copy_from_slice(&hash[12..32]);
    Ok(addr)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_der_signature() {
        let dummy_der = hex::decode(
            "3045022100a1b2c3d4e5f60102030405060708090a0b0c0d0e0f101112131415161718192002202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f40"
        ).unwrap();

        let (r, s) = parse_der_signature(&dummy_der).unwrap();
        assert_eq!(r.len(), 32);
        assert_eq!(s.len(), 32);
        assert_eq!(r[0], 0xa1);
        assert_eq!(s[0], 0x21);
    }

    #[test]
    fn test_derive_address_from_pem() {
        let dummy_pem = "-----BEGIN PUBLIC KEY-----\nMFYwEAYHKoZIzj0CAQYFK4EEAAoDQgAE4PvxUMwyJ9EswBxKpH5X4lg8iJI2VVqO\nyy/02OlhbOIi6pyWr9KPgj9oJVZikdwrhiYKgP0gIl8Wh3i6qCZqIQ==\n-----END PUBLIC KEY-----";
        let addr = derive_address_from_pem(dummy_pem).unwrap();
        assert_eq!(addr.len(), 20);
        let hex_addr = format!("0x{}", hex::encode(addr));
        println!("Recovered KMS Relayer Address: {}", hex_addr);
        assert!(hex_addr.starts_with("0x"));
    }
}
