use super::gcp_kms::{GcpKmsSigner, KmsError};
use serde_json::json;
use sha3::{Digest, Keccak256};
use std::sync::Arc;
use std::time::Duration;
use thiserror::Error;
use tracing::{debug, info};

#[derive(Error, Debug)]
pub enum NativeRelayerError {
    #[error("KMS signing error: {0}")]
    KmsError(#[from] KmsError),

    #[error("RPC error: {0}")]
    RpcError(String),

    #[error("Transaction execution reverted: {0}")]
    Revert(String),

    #[error("Serialization error: {0}")]
    Serialization(String),
}

/// Client for direct Native EOA execution on BSC via GCP KMS (Used on Testnet)
#[derive(Clone)]
pub struct NativeKmsClient {
    signer: Arc<GcpKmsSigner>,
    rpc_url: String,
    chain_id: u64,
    http_client: reqwest::Client,
    tx_mutex: Arc<tokio::sync::Mutex<()>>,
    last_nonce: Arc<tokio::sync::Mutex<Option<u64>>>,
}

impl NativeKmsClient {
    pub fn new(signer: Arc<GcpKmsSigner>, rpc_url: String, chain_id: u64) -> Self {
        Self {
            signer,
            rpc_url,
            chain_id,
            http_client: reqwest::Client::builder()
                .timeout(Duration::from_secs(12))
                .build()
                .unwrap_or_default(),
            tx_mutex: Arc::new(tokio::sync::Mutex::new(())),
            last_nonce: Arc::new(tokio::sync::Mutex::new(None)),
        }
    }

    pub fn address(&self) -> &str {
        self.signer.address()
    }

    /// JSON-RPC helper to call the BSC RPC node (Alchemy / Binance)
    async fn json_rpc(&self, method: &str, params: serde_json::Value) -> Result<serde_json::Value, NativeRelayerError> {
        let body = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": method,
            "params": params
        });

        let res = self
            .http_client
            .post(&self.rpc_url)
            .json(&body)
            .send()
            .await
            .map_err(|e| NativeRelayerError::RpcError(format!("RPC HTTP post failed: {}", e)))?;

        let res_json: serde_json::Value = res
            .json()
            .await
            .map_err(|e| NativeRelayerError::RpcError(format!("Malformed RPC response: {}", e)))?;

        if let Some(err) = res_json.get("error") {
            let msg = err["message"].as_str().unwrap_or("Unknown RPC error");
            let data = err.get("data").map(|d| d.to_string()).unwrap_or_default();
            return Err(NativeRelayerError::RpcError(format!("{}: {}", msg, data)));
        }

        Ok(res_json["result"].clone())
    }

    /// Fetches the current nonce for the KMS EOA
    pub async fn get_nonce(&self) -> Result<u64, NativeRelayerError> {
        let res = self
            .json_rpc("eth_getTransactionCount", json!([self.address(), "pending"]))
            .await?;
        let hex_str = res.as_str().unwrap_or("0x0").trim_start_matches("0x");
        let nonce = u64::from_str_radix(hex_str, 16).unwrap_or(0);
        Ok(nonce)
    }

    /// Fetches current gas price or falls back to 3 Gwei
    pub async fn get_gas_price(&self) -> Result<u128, NativeRelayerError> {
        let res = self.json_rpc("eth_gasPrice", json!([])).await;
        match res {
            Ok(val) => {
                let hex_str = val.as_str().unwrap_or("0x0").trim_start_matches("0x");
                let gp = u128::from_str_radix(hex_str, 16).unwrap_or(3_000_000_000);
                // Enforce minimum 3 Gwei on BSC Testnet
                Ok(gp.max(3_000_000_000))
            }
            Err(_) => Ok(3_000_000_000), // 3 Gwei default
        }
    }

    /// Estimates gas limit for the call or provides a safe default
    pub async fn estimate_gas(&self, to: &str, data: &[u8]) -> u64 {
        let req = json!([{
            "from": self.address(),
            "to": to,
            "data": format!("0x{}", hex::encode(data))
        }]);

        if let Ok(res) = self.json_rpc("eth_estimateGas", req).await {
            if let Some(hex_str) = res.as_str() {
                let clean = hex_str.trim_start_matches("0x");
                if let Ok(gas) = u64::from_str_radix(clean, 16) {
                    // Add 25% safety buffer
                    return (gas * 125) / 100;
                }
            }
        }
        350_000 // Safe default for account deployment & escrow actions
    }

    /// Encodes, signs via GCP KMS, and broadcasts a native BSC transaction
    pub async fn execute_transaction(
        &self,
        target_contract: &str,
        calldata: &[u8],
    ) -> Result<String, NativeRelayerError> {
        // Enforce strict sequential execution for the EOA on Testnet
        let _tx_guard = self.tx_mutex.lock().await;

        let target_clean = target_contract.trim_start_matches("0x");
        let target_bytes = hex::decode(target_clean)
            .map_err(|e| NativeRelayerError::Serialization(format!("Invalid target address: {}", e)))?;
        if target_bytes.len() != 20 {
            return Err(NativeRelayerError::Serialization("Target address must be 20 bytes".into()));
        }

        // Monotonic Nonce Management + auto-retry on Alchemy stale-node "nonce too low"
        let gas_price = self.get_gas_price().await?;
        let gas_limit = self.estimate_gas(target_contract, calldata).await;

        let mut forced_nonce: Option<u64> = None;
        let mut final_tx_hash: Option<String> = None;
        let mut final_nonce: u64 = 0;

        for attempt in 0..3 {
            let rpc_nonce = self.get_nonce().await?;
            let mut last_nonce_guard = self.last_nonce.lock().await;
            let nonce = if let Some(fn_val) = forced_nonce.take() {
                fn_val.max(rpc_nonce)
            } else {
                match *last_nonce_guard {
                    Some(prev) if prev >= rpc_nonce => {
                        let next = prev + 1;
                        info!(
                            rpc_nonce = rpc_nonce,
                            prev_nonce = prev,
                            assigned_nonce = next,
                            "⚡ [NativeKmsClient] RPC nonce lagging behind mempool; advancing monotonic nonce"
                        );
                        next
                    }
                    _ => rpc_nonce,
                }
            };
            *last_nonce_guard = Some(nonce);
            drop(last_nonce_guard);

            info!(
                from = %self.address(),
                to = %target_contract,
                nonce = nonce,
                gas_price_gwei = gas_price / 1_000_000_000,
                gas_limit = gas_limit,
                chain_id = self.chain_id,
                attempt = attempt + 1,
                "🚀 [NativeKmsClient] Preparing & Signing EIP-155 BSC Transaction via GCP KMS"
            );

            // 1. Build Unsigned EIP-155 Transaction:
            // [nonce, gasPrice, gasLimit, to, value, data, chainId, 0, 0]
            let unsigned_rlp = rlp_encode_unsigned(
                nonce,
                gas_price,
                gas_limit,
                &target_bytes,
                0,
                calldata,
                self.chain_id,
            );

            // 2. Compute Keccak-256 Digest
            let digest = Keccak256::digest(&unsigned_rlp);
            let mut digest_arr = [0u8; 32];
            digest_arr.copy_from_slice(&digest);

            debug!(
                digest = %hex::encode(digest_arr),
                "🔐 Signing Transaction Digest with GCP KMS"
            );

            // 3. Sign with GCP KMS
            let sig_65 = self.signer.sign_digest(&digest_arr).await?;
            let mut r = [0u8; 32];
            let mut s = [0u8; 32];
            r.copy_from_slice(&sig_65[0..32]);
            s.copy_from_slice(&sig_65[32..64]);
            let v_base = sig_65[64]; // 27 or 28

            // Compute EIP-155 v: chain_id * 2 + 35 + (v_base - 27)
            let rec_id = (v_base.saturating_sub(27)) as u64;
            let v_eip155 = self.chain_id * 2 + 35 + rec_id;

            // 4. Build Signed EIP-155 Transaction:
            // [nonce, gasPrice, gasLimit, to, value, data, v, r, s]
            let signed_rlp = rlp_encode_signed(
                nonce,
                gas_price,
                gas_limit,
                &target_bytes,
                0,
                calldata,
                v_eip155,
                &r,
                &s,
            );

            let raw_hex = format!("0x{}", hex::encode(&signed_rlp));

            info!(
                raw_len = signed_rlp.len(),
                "📡 Broadcasting Native Transaction via eth_sendRawTransaction..."
            );

            // 5. Broadcast to RPC
            match self.json_rpc("eth_sendRawTransaction", json!([raw_hex])).await {
                Ok(res) => {
                    final_tx_hash = Some(res.as_str().unwrap_or("0x0").to_string());
                    final_nonce = nonce;
                    break;
                }
                Err(e) => {
                    let msg = e.to_string();
                    let lower = msg.to_lowercase();
                    if attempt < 2 && (lower.contains("nonce too low") || lower.contains("already known")) {
                        // Parse "next nonce <N>" if provided by geth/BSC node, else bump nonce + 1
                        let parsed_next = lower
                            .split("next nonce ")
                            .nth(1)
                            .and_then(|rest| rest.split(|c: char| !c.is_ascii_digit()).next())
                            .and_then(|digits| digits.parse::<u64>().ok());
                        let next_n = parsed_next.unwrap_or(nonce + 1).max(nonce + 1);
                        tracing::warn!(
                            old_nonce = nonce,
                            next_nonce = next_n,
                            "🔄 [NativeKmsClient] RPC returned nonce too low; retrying with next nonce"
                        );
                        forced_nonce = Some(next_n);
                        continue;
                    }
                    let mut last_nonce_guard = self.last_nonce.lock().await;
                    *last_nonce_guard = None;
                    return Err(e);
                }
            }
        }

        let tx_hash = final_tx_hash
            .ok_or_else(|| NativeRelayerError::RpcError("Broadcast exhausted nonce retries".into()))?;
        let nonce = final_nonce;

        info!(
            tx_hash = %tx_hash,
            nonce = nonce,
            "📡 [NativeKmsClient] Transaction broadcast, awaiting on-chain confirmation..."
        );

        // 6. Wait for transaction receipt and confirm status == "0x1"
        for _ in 0..15 {
            tokio::time::sleep(tokio::time::Duration::from_millis(1500)).await;

            if let Ok(receipt) = self.json_rpc("eth_getTransactionReceipt", json!([&tx_hash])).await {
                if !receipt.is_null() && !receipt["status"].is_null() {
                    let status = receipt["status"].as_str().unwrap_or("0x0");
                    if status == "0x1" {
                        info!(
                            tx_hash = %tx_hash,
                            nonce = nonce,
                            "✅ [NativeKmsClient] Transaction mined and verified successfully on-chain! (status: 0x1)"
                        );
                        return Ok(tx_hash);
                    } else {
                        let err_msg = format!(
                            "❌ [NativeKmsClient] Transaction {} reverted on-chain (status: {})",
                            tx_hash, status
                        );
                        tracing::error!(%err_msg);
                        let mut last_nonce_guard = self.last_nonce.lock().await;
                        *last_nonce_guard = None;
                        return Err(NativeRelayerError::Revert(err_msg));
                    }
                }
            }
        }

        info!(
            tx_hash = %tx_hash,
            nonce = nonce,
            "✅ [NativeKmsClient] Transaction broadcast accepted by RPC mempool"
        );

        Ok(tx_hash)
    }
}

// =============================================================================
// Minimal Pure Rust RLP Encoding (EIP-155 Standard)
// =============================================================================

fn to_min_be(val: u64) -> Vec<u8> {
    if val == 0 {
        return Vec::new();
    }
    let be = val.to_be_bytes();
    let start = be.iter().position(|&x| x != 0).unwrap_or(7);
    be[start..].to_vec()
}

fn to_min_be_u128(val: u128) -> Vec<u8> {
    if val == 0 {
        return Vec::new();
    }
    let be = val.to_be_bytes();
    let start = be.iter().position(|&x| x != 0).unwrap_or(15);
    be[start..].to_vec()
}

fn to_min_be_u256_bytes(bytes: &[u8; 32]) -> Vec<u8> {
    let start = bytes.iter().position(|&x| x != 0).unwrap_or(31);
    bytes[start..].to_vec()
}

fn encode_bytes(b: &[u8]) -> Vec<u8> {
    if b.is_empty() {
        vec![0x80]
    } else if b.len() == 1 && b[0] < 0x80 {
        vec![b[0]]
    } else if b.len() <= 55 {
        let mut out = Vec::with_capacity(1 + b.len());
        out.push(0x80 + b.len() as u8);
        out.extend_from_slice(b);
        out
    } else {
        let len_bytes = to_min_be(b.len() as u64);
        let mut out = Vec::with_capacity(1 + len_bytes.len() + b.len());
        out.push(0xb7 + len_bytes.len() as u8);
        out.extend_from_slice(&len_bytes);
        out.extend_from_slice(b);
        out
    }
}

fn encode_u64(val: u64) -> Vec<u8> {
    encode_bytes(&to_min_be(val))
}

fn encode_u128(val: u128) -> Vec<u8> {
    encode_bytes(&to_min_be_u128(val))
}

fn encode_list(items: &[Vec<u8>]) -> Vec<u8> {
    let total_len: usize = items.iter().map(|it| it.len()).sum();
    let mut out = Vec::new();
    if total_len <= 55 {
        out.push(0xc0 + total_len as u8);
    } else {
        let len_bytes = to_min_be(total_len as u64);
        out.push(0xf7 + len_bytes.len() as u8);
        out.extend_from_slice(&len_bytes);
    }
    for item in items {
        out.extend_from_slice(item);
    }
    out
}

pub fn rlp_encode_unsigned(
    nonce: u64,
    gas_price: u128,
    gas_limit: u64,
    to: &[u8],
    value: u128,
    data: &[u8],
    chain_id: u64,
) -> Vec<u8> {
    let items = vec![
        encode_u64(nonce),
        encode_u128(gas_price),
        encode_u64(gas_limit),
        encode_bytes(to),
        encode_u128(value),
        encode_bytes(data),
        encode_u64(chain_id),
        vec![0x80], // 0
        vec![0x80], // 0
    ];
    encode_list(&items)
}

pub fn rlp_encode_signed(
    nonce: u64,
    gas_price: u128,
    gas_limit: u64,
    to: &[u8],
    value: u128,
    data: &[u8],
    v: u64,
    r: &[u8; 32],
    s: &[u8; 32],
) -> Vec<u8> {
    let r_min = to_min_be_u256_bytes(r);
    let s_min = to_min_be_u256_bytes(s);

    let items = vec![
        encode_u64(nonce),
        encode_u128(gas_price),
        encode_u64(gas_limit),
        encode_bytes(to),
        encode_u128(value),
        encode_bytes(data),
        encode_u64(v),
        encode_bytes(&r_min),
        encode_bytes(&s_min),
    ];
    encode_list(&items)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_rlp_unsigned_exact_match() {
        // Matches Viem vector:
        // chainId: 97, nonce: 0, gasPrice: 3000000000, gas: 100000,
        // to: 0xa628b76ee84852c918cbb38b0ceb8a0fb08e8cff, value: 0, data: 0x12345678
        let to = hex::decode("a628b76ee84852c918cbb38b0ceb8a0fb08e8cff").unwrap();
        let data = [0x12, 0x34, 0x56, 0x78];

        let rlp = rlp_encode_unsigned(0, 3_000_000_000, 100_000, &to, 0, &data, 97);
        let hex_rlp = hex::encode(&rlp);

        assert_eq!(
            hex_rlp,
            "e88084b2d05e00830186a094a628b76ee84852c918cbb38b0ceb8a0fb08e8cff808412345678618080"
        );
    }

    #[test]
    fn test_rlp_signed_exact_match() {
        let to = hex::decode("a628b76ee84852c918cbb38b0ceb8a0fb08e8cff").unwrap();
        let data = [0x12, 0x34, 0x56, 0x78];
        let mut r = [0u8; 32];
        let mut s = [0u8; 32];
        r[31] = 1;
        s[31] = 2;

        let rlp = rlp_encode_signed(0, 3_000_000_000, 100_000, &to, 0, &data, 229, &r, &s);
        let hex_rlp = hex::encode(&rlp);

        assert_eq!(
            hex_rlp,
            "e98084b2d05e00830186a094a628b76ee84852c918cbb38b0ceb8a0fb08e8cff80841234567881e50102"
        );
    }
}
