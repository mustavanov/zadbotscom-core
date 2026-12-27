use sha3::{Digest, Keccak256};

/// Computes the 4-byte Solidity function selector from a signature string.
pub fn function_selector(signature: &str) -> [u8; 4] {
    let mut hasher = Keccak256::new();
    hasher.update(signature.as_bytes());
    let hash = hasher.finalize();
    let mut selector = [0u8; 4];
    selector.copy_from_slice(&hash[..4]);
    selector
}

/// Parses a 20-byte Ethereum address (with or without `0x`).
pub fn parse_address(addr: &str) -> Result<[u8; 20], String> {
    let clean = addr.trim().strip_prefix("0x").unwrap_or(addr.trim());
    if clean.len() != 40 {
        return Err(format!("Invalid address length: {}", clean.len()));
    }
    let bytes = hex::decode(clean).map_err(|e| format!("Invalid hex address: {}", e))?;
    let mut out = [0u8; 20];
    out.copy_from_slice(&bytes[..20]);
    Ok(out)
}

pub fn encode_address_word(addr: &[u8; 20]) -> [u8; 32] {
    let mut word = [0u8; 32];
    word[12..32].copy_from_slice(addr);
    word
}

pub fn encode_u256_word(val: u128) -> [u8; 32] {
    let mut word = [0u8; 32];
    word[16..32].copy_from_slice(&val.to_be_bytes());
    word
}

/// Computes `keccak256(bytes(s))`, or decodes directly if `s` is a `0x`-prefixed 32-byte hex string.
pub fn parse_or_hash_bytes32(s: &str) -> [u8; 32] {
    let trimmed = s.trim();
    if let Some(hex_str) = trimmed.strip_prefix("0x") {
        if hex_str.len() == 64 {
            if let Ok(bytes) = hex::decode(hex_str) {
                let mut out = [0u8; 32];
                out.copy_from_slice(&bytes[..32]);
                return out;
            }
        }
    }
    let mut hasher = Keccak256::new();
    hasher.update(trimmed.as_bytes());
    let hash = hasher.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&hash[..32]);
    out
}

/// Converts a human USD/stablecoin amount (e.g. `10.50`) into integer token units for `decimals` (18 on BSC Mainnet).
pub fn to_token_units(amount: f64, decimals: u32) -> u128 {
    if !amount.is_finite() || amount <= 0.0 {
        return 0;
    }
    // Split through micro-USD (6 decimals) to avoid f64 precision noise
    let micro = (amount * 1_000_000.0).round() as u128;
    if decimals >= 6 {
        micro.saturating_mul(10u128.pow(decimals - 6))
    } else {
        micro / 10u128.pow(6 - decimals)
    }
}

/// Encodes `ZadAccountFactory.createAccount(address masterWallet)`
pub fn encode_create_account(master_wallet: &str) -> Result<Vec<u8>, String> {
    let selector = function_selector("createAccount(address)");
    let addr = parse_address(master_wallet)?;
    let mut calldata = Vec::with_capacity(36);
    calldata.extend_from_slice(&selector);
    calldata.extend_from_slice(&encode_address_word(&addr));
    Ok(calldata)
}

/// Encodes `ZadTraderAccount.pay(address token, address recipient, uint256 grossAmount, bytes32 feePlanId, bytes32 orderRef)`
pub fn encode_pay_v2(
    token_address: &str,
    recipient_address: &str,
    gross_amount_wei: u128,
    fee_plan_id: [u8; 32],
    order_ref: [u8; 32],
) -> Result<Vec<u8>, String> {
    let selector = function_selector("pay(address,address,uint256,bytes32,bytes32)");
    let token = parse_address(token_address)?;
    let recipient = parse_address(recipient_address)?;
    let mut calldata = Vec::with_capacity(4 + 32 * 5);
    calldata.extend_from_slice(&selector);
    calldata.extend_from_slice(&encode_address_word(&token));
    calldata.extend_from_slice(&encode_address_word(&recipient));
    calldata.extend_from_slice(&encode_u256_word(gross_amount_wei));
    calldata.extend_from_slice(&fee_plan_id);
    calldata.extend_from_slice(&order_ref);
    Ok(calldata)
}

/// Encodes `ZadTraderAccount.withdraw(address token, uint256 grossAmount, bytes32 feePlanId)`
pub fn encode_withdraw_v2(
    token_address: &str,
    gross_amount_wei: u128,
    fee_plan_id: [u8; 32],
) -> Result<Vec<u8>, String> {
    let selector = function_selector("withdraw(address,uint256,bytes32)");
    let token = parse_address(token_address)?;
    let mut calldata = Vec::with_capacity(4 + 32 * 3);
    calldata.extend_from_slice(&selector);
    calldata.extend_from_slice(&encode_address_word(&token));
    calldata.extend_from_slice(&encode_u256_word(gross_amount_wei));
    calldata.extend_from_slice(&fee_plan_id);
    Ok(calldata)
}

/// Encodes `ZADParams.commitCreditSnapshot(uint256 snapshotId, bytes32 merkleRoot, uint256 totalCreditsMicroUsd)`
pub fn encode_commit_credit_snapshot(
    snapshot_id: u64,
    merkle_root: [u8; 32],
    total_credits_micro_usd: u128,
) -> Vec<u8> {
    let selector = function_selector("commitCreditSnapshot(uint256,bytes32,uint256)");
    let mut calldata = Vec::with_capacity(4 + 32 * 3);
    calldata.extend_from_slice(&selector);
    calldata.extend_from_slice(&encode_u256_word(snapshot_id as u128));
    calldata.extend_from_slice(&merkle_root);
    calldata.extend_from_slice(&encode_u256_word(total_credits_micro_usd));
    calldata
}
