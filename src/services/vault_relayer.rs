use crate::vault::contracts::{
    encode_commit_credit_snapshot, encode_create_account, encode_pay_v2, encode_withdraw_v2,
    parse_or_hash_bytes32, to_token_units,
};
use crate::vault::{GcpKmsSigner, NativeKmsClient};
use crate::wire::{
    xack_ids, xadd_json, xgroup_ensure, xread_group_bytes, STREAM_DB_EVENTS, STREAM_DB_MAXLEN,
    STREAM_USAGE_EVENTS, STREAM_USAGE_MAXLEN,
};
use futures_util::StreamExt;
use serde::Deserialize;
use std::collections::HashSet;
use std::env;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::RwLock;
use tracing::{error, info, warn};

const STREAM_ONCHAIN_TASKS: &str = "stream:onchain:tasks";
const GROUP_VAULT_RELAYER: &str = "cg:vault_relayer";
const ZERO_ADDR: &str = "0x0000000000000000000000000000000000000000";
const ERC20_TRANSFER_TOPIC: &str =
    "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef";

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct OnchainTask {
    id: Option<String>,
    task_type: String,
    payload: serde_json::Value,
}

#[derive(Clone)]
struct VaultConfig {
    chain_id: u64,
    rpc_url: String,
    params_address: String,
    factory_address: String,
    treasury_address: String,
    usdt_address: String,
    usdc_address: String,
}

impl VaultConfig {
    fn from_env() -> Self {
        let chain_id: u64 = env::var("BSC_CHAIN_ID")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(56);
        let rpc_url = if chain_id == 97 {
            env::var("BSC_RPC_URL_TESTNET")
                .or_else(|_| env::var("BSC_TESTNET_RPC_URL"))
                .unwrap_or_else(|_| "https://data-seed-prebsc-1-s1.binance.org:8545".to_string())
        } else {
            env::var("BSC_RPC_URL_MAINNET")
                .or_else(|_| env::var("BSC_RPC_URL"))
                .unwrap_or_else(|_| "https://bsc-dataseed.binance.org".to_string())
        };
        Self {
            chain_id,
            rpc_url,
            params_address: env::var("ZAD_PARAMS_ADDRESS")
                .or_else(|_| env::var("BSC_PARAMS_CONTRACT_ADDRESS"))
                .unwrap_or_default(),
            factory_address: env::var("ZAD_FACTORY_ADDRESS")
                .or_else(|_| env::var("BSC_FACTORY_CONTRACT_ADDRESS"))
                .unwrap_or_default(),
            treasury_address: env::var("ZAD_TREASURY_ADDRESS")
                .or_else(|_| env::var("BSC_TREASURY_ADDRESS"))
                .unwrap_or_default(),
            usdt_address: env::var("USDT_CONTRACT")
                .or_else(|_| env::var("BSC_USDT_ADDRESS"))
                .unwrap_or_else(|_| "0x55d398326f99059fF775485246999027B3197955".to_string()),
            usdc_address: env::var("USDC_CONTRACT")
                .or_else(|_| env::var("BSC_USDC_ADDRESS"))
                .unwrap_or_else(|_| "0x8AC76a51cc950d9822D68b83fE1Ad97B32Cd580d".to_string()),
        }
    }

    fn token_decimals(&self, token_addr: &str) -> u32 {
        if self.chain_id == 56 {
            18 // BSC Mainnet USDT & USDC are both 18 decimals
        } else if token_addr.eq_ignore_ascii_case(&self.usdc_address) {
            18
        } else {
            6
        }
    }

    fn token_symbol(&self, token_addr: &str) -> &'static str {
        if token_addr.eq_ignore_ascii_case(&self.usdc_address) {
            "USDC"
        } else {
            "USDT"
        }
    }
}

async fn call_params_address_getter(
    http: &reqwest::Client,
    cfg: &VaultConfig,
    selector: &str,
) -> Option<String> {
    if cfg.params_address.trim().is_empty() {
        return None;
    }
    let body = serde_json::json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "eth_call",
        "params": [{ "to": &cfg.params_address, "data": selector }, "latest"]
    });
    let resp = http.post(&cfg.rpc_url).json(&body).timeout(Duration::from_secs(6)).send().await.ok()?;
    let json = resp.json::<serde_json::Value>().await.ok()?;
    let raw = json["result"].as_str()?.trim_start_matches("0x");
    if raw.len() < 64 {
        return None;
    }
    let addr = format!("0x{}", &raw[24..64]).to_lowercase();
    if addr == ZERO_ADDR { None } else { Some(addr) }
}

async fn resolve_factory(http: &reqwest::Client, cfg: &VaultConfig) -> Option<String> {
    // Prefer live ZADParams.factory() (0xc45a0155) so on-chain updates take effect automatically
    if let Some(live) = call_params_address_getter(http, cfg, "0xc45a0155").await {
        return Some(live);
    }
    if !cfg.factory_address.trim().is_empty() {
        return Some(cfg.factory_address.trim().to_lowercase());
    }
    None
}

async fn resolve_treasury(http: &reqwest::Client, cfg: &VaultConfig) -> Option<String> {
    // Prefer live ZADParams.treasury() (0x61d027b3) so setTreasury() takes effect immediately
    if let Some(live) = call_params_address_getter(http, cfg, "0x61d027b3").await {
        return Some(live);
    }
    if !cfg.treasury_address.trim().is_empty() {
        return Some(cfg.treasury_address.trim().to_lowercase());
    }
    None
}

async fn get_account_of(
    http: &reqwest::Client,
    cfg: &VaultConfig,
    factory_addr: &str,
    master_wallet: &str,
) -> Option<String> {
    if factory_addr.trim().is_empty() {
        return None;
    }
    let clean = master_wallet.trim().trim_start_matches("0x").to_lowercase();
    if clean.len() != 40 {
        return None;
    }
    // ZadAccountFactory.accountOf(address) = 0x8086b8ba
    let calldata = format!("0x8086b8ba{:0>64}", clean);
    let body = serde_json::json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "eth_call",
        "params": [{ "to": factory_addr, "data": calldata }, "latest"]
    });
    let resp = http.post(&cfg.rpc_url).json(&body).timeout(Duration::from_secs(6)).send().await.ok()?;
    let json = resp.json::<serde_json::Value>().await.ok()?;
    let raw = json["result"].as_str()?.trim_start_matches("0x");
    if raw.len() < 64 {
        return None;
    }
    let addr = format!("0x{}", &raw[24..64]).to_lowercase();
    if addr == ZERO_ADDR { None } else { Some(addr) }
}

async fn set_task_status(
    conn: &mut redis::aio::ConnectionManager,
    task_id: Option<&str>,
    status: &str,
    tx_hash: Option<&str>,
    error_msg: Option<&str>,
) {
    let Some(tid) = task_id else { return };
    let val = serde_json::json!({
        "status": status,
        "taskId": tid,
        "txHash": tx_hash,
        "error": error_msg,
        "updatedAt": chrono::Utc::now().to_rfc3339(),
    });
    let _: redis::RedisResult<()> = redis::cmd("SET")
        .arg(format!("zad:task:status:{}", tid))
        .arg(val.to_string())
        .arg("EX")
        .arg(600)
        .query_async(conn)
        .await;
}

async fn handle_task(
    raw_json: &str,
    kms: &NativeKmsClient,
    http: &reqwest::Client,
    cfg: &VaultConfig,
    app_conn: &mut redis::aio::ConnectionManager,
    trading_conn: &mut redis::aio::ConnectionManager,
    watched_vaults: &Arc<RwLock<HashSet<String>>>,
) -> Result<(), String> {
    let task: OnchainTask = serde_json::from_str(raw_json).map_err(|e| format!("Invalid task JSON: {}", e))?;
    info!(task_type = %task.task_type, task_id = ?task.id, "📥 [vault_relayer] Processing task");
    set_task_status(app_conn, task.id.as_deref(), "PROCESSING", None, None).await;

    let now_sec = chrono::Utc::now().timestamp();
    let tx_hash = match task.task_type.as_str() {
        "DEPLOY_TRADER_ACCOUNT" => {
            let master_wallet = task.payload["masterWallet"]
                .as_str()
                .ok_or("Missing masterWallet")?;
            let factory_addr = resolve_factory(http, cfg)
                .await
                .ok_or("Could not resolve factory from ZAD_PARAMS_ADDRESS")?;
            let (tx, account_addr) = if let Some(existing) =
                get_account_of(http, cfg, &factory_addr, master_wallet).await
            {
                info!("ℹ️ [vault_relayer] Vault already deployed for {} -> {}", master_wallet, existing);
                ("already_deployed".to_string(), Some(existing))
            } else {
                let calldata = encode_create_account(master_wallet)?;
                let tx = kms
                    .execute_transaction(&factory_addr, &calldata)
                    .await
                    .map_err(|e| e.to_string())?;
                let deployed = get_account_of(http, cfg, &factory_addr, master_wallet).await;
                (tx, deployed)
            };

            if let Some(acct) = account_addr {
                let acct_lower = acct.to_lowercase();
                watched_vaults.write().await.insert(acct_lower.clone());
                let ev = serde_json::json!({
                    "type": "VAULT_ACCOUNT_CREATED",
                    "master_wallet": master_wallet.to_lowercase(),
                    "trader_account": acct_lower,
                    "tx_hash": &tx,
                    "ts": now_sec
                });
                xadd_json(trading_conn, STREAM_DB_EVENTS, STREAM_DB_MAXLEN, &ev.to_string()).await;
            }
            tx
        }
        "CHECKOUT_PAY" => {
            let trader_account = task.payload["traderAccount"]
                .as_str()
                .ok_or("Missing traderAccount")?;
            let token_address = task.payload["tokenAddress"]
                .as_str()
                .ok_or("Missing tokenAddress")?;
            let fee_plan = task.payload["feePlan"].as_str().unwrap_or("CREDIT_TOPUP");
            let live_treasury = resolve_treasury(http, cfg).await.unwrap_or_default();
            let raw_recipient = task.payload["recipient"].as_str().unwrap_or("").trim();
            // For CREDIT_TOPUP (or omitted recipient), always route to live on-chain ZADParams.treasury()
            let recipient = if fee_plan.eq_ignore_ascii_case("CREDIT_TOPUP") || raw_recipient.is_empty() {
                if live_treasury.is_empty() {
                    return Err("Could not resolve live treasury from ZAD_PARAMS_ADDRESS".to_string());
                }
                live_treasury.clone()
            } else {
                raw_recipient.to_string()
            };
            let amount: f64 = task.payload["amount"]
                .as_str()
                .and_then(|s| s.parse().ok())
                .or_else(|| task.payload["amount"].as_f64())
                .ok_or("Missing or invalid amount")?;
            let order_ref = task.payload["orderRef"]
                .as_str()
                .ok_or("Missing orderRef")?;
            let user_id = task.payload["userId"].as_str().unwrap_or("");

            let decimals = cfg.token_decimals(token_address);
            let gross_wei = to_token_units(amount, decimals);
            if gross_wei == 0 {
                return Err("Payment amount must be > 0".to_string());
            }

            let calldata = encode_pay_v2(
                token_address,
                &recipient,
                gross_wei,
                parse_or_hash_bytes32(fee_plan),
                parse_or_hash_bytes32(order_ref),
            )?;
            let tx = kms
                .execute_transaction(trader_account, &calldata)
                .await
                .map_err(|e| e.to_string())?;

            // Immediately invalidate cached on-chain balance so Wallet UI reflects the deduction
            let _: redis::RedisResult<()> = redis::cmd("DEL")
                .arg(format!("balance:cache:{}:{}", cfg.chain_id, trader_account.to_lowercase()))
                .query_async(app_conn)
                .await;

            // Closed-loop credit top-up: immediately credit Postgres `credit_ledger` + Redis `zb:credits`!
            let is_credit_topup = fee_plan.eq_ignore_ascii_case("CREDIT_TOPUP")
                || (!live_treasury.is_empty() && recipient.eq_ignore_ascii_case(&live_treasury));

            // Record the on-chain payment in MongoDB `transactions` (Billing -> Transactions -> Credit Top-Ups / Purchases)
            let vault_tx_ev = serde_json::json!({
                "type": "VAULT_TRANSACTION",
                "tx_type": if is_credit_topup { "CREDIT_TOPUP" } else { "PURCHASE" },
                "trader_account": trader_account.to_lowercase(),
                "wallet_address": trader_account.to_lowercase(),
                "destination_address": recipient.to_lowercase(),
                "asset": cfg.token_symbol(token_address),
                "amount": amount,
                "tx_hash": &tx,
                "status": "COMPLETED",
                "ts": now_sec
            });
            xadd_json(trading_conn, STREAM_DB_EVENTS, STREAM_DB_MAXLEN, &vault_tx_ev.to_string()).await;

            if is_credit_topup {
                let delta_micro = (amount * 1_000_000.0).round() as i64;
                if !user_id.is_empty() && delta_micro > 0 {
                    let usage_ev = serde_json::json!({
                        "kind": "DIRECT_LEDGER",
                        "idempotency_key": format!("topup:{}", order_ref),
                        "user_id": user_id,
                        "event_type": "TOPUP",
                        "delta_micro_usd": delta_micro,
                        "ref_id": &tx,
                        "meta": {
                            "orderRef": order_ref,
                            "token": token_address,
                            "traderAccount": trader_account,
                            "txHash": &tx
                        },
                        "ts": now_sec
                    });
                    xadd_json(trading_conn, STREAM_USAGE_EVENTS, STREAM_USAGE_MAXLEN, &usage_ev.to_string()).await;
                }
            } else if fee_plan.eq_ignore_ascii_case("MARKETPLACE_STD") {
                let listing_id = task.payload["listingId"].as_str().unwrap_or("");
                let bundle_id = task.payload["bundleId"].as_str().unwrap_or("");
                let included_listing_ids: Vec<String> = task.payload["includedListingIds"]
                    .as_array()
                    .map(|arr| arr.iter().filter_map(|v| v.as_str().map(|s| s.to_string())).collect())
                    .unwrap_or_default();
                let builder_id = task.payload["builderId"].as_str().unwrap_or("");
                let pricing_model = task.payload["pricingModel"].as_str().unwrap_or("OTP");
                let version = task.payload["version"].as_i64().unwrap_or(1);
                if !user_id.is_empty() && (!listing_id.is_empty() || !included_listing_ids.is_empty()) {
                    // Invalidate builder's balance cache so their 70% payout reflects immediately in Billing
                    let _: redis::RedisResult<()> = redis::cmd("DEL")
                        .arg(format!("balance:cache:{}:{}", cfg.chain_id, recipient.to_lowercase()))
                        .query_async(app_conn)
                        .await;
                    let mkt_ev = serde_json::json!({
                        "type": "MARKETPLACE_PURCHASE",
                        "user_id": user_id,
                        "listing_id": listing_id,
                        "bundle_id": bundle_id,
                        "included_listing_ids": included_listing_ids,
                        "builder_id": builder_id,
                        "pricing_model": pricing_model,
                        "version": version,
                        "price_usdt": amount,
                        "order_ref": order_ref,
                        "tx_hash": &tx,
                        "ts": now_sec
                    });
                    xadd_json(trading_conn, STREAM_DB_EVENTS, STREAM_DB_MAXLEN, &mkt_ev.to_string()).await;
                }
            }
            tx
        }
        "WITHDRAW_VAULT" | "WITHDRAW_STABLECOIN" => {
            let trader_account = task.payload["traderAccount"]
                .as_str()
                .ok_or("Missing traderAccount")?;
            let token_address = task.payload["tokenAddress"]
                .as_str()
                .ok_or("Missing tokenAddress")?;
            let amount: f64 = task.payload["amount"]
                .as_str()
                .and_then(|s| s.parse().ok())
                .or_else(|| task.payload["amount"].as_f64())
                .ok_or("Missing or invalid amount")?;
            let fee_plan = task.payload["feePlan"].as_str().unwrap_or("WITHDRAW_STD");
            let master_wallet = task.payload["masterWallet"].as_str().unwrap_or("");
            let gross_wei = to_token_units(amount, cfg.token_decimals(token_address));
            if gross_wei == 0 {
                return Err("Withdrawal amount must be > 0".to_string());
            }
            let calldata = encode_withdraw_v2(token_address, gross_wei, parse_or_hash_bytes32(fee_plan))?;
            let tx = kms
                .execute_transaction(trader_account, &calldata)
                .await
                .map_err(|e| e.to_string())?;

            // Immediately invalidate cached on-chain balance so Wallet UI reflects the deduction
            let acct_lower = trader_account.to_lowercase();
            let _: redis::RedisResult<()> = redis::cmd("DEL")
                .arg(format!("balance:cache:{}:{}", cfg.chain_id, acct_lower))
                .query_async(app_conn)
                .await;

            let ev = serde_json::json!({
                "type": "VAULT_TRANSACTION",
                "tx_type": "WITHDRAWAL",
                "trader_account": acct_lower,
                "wallet_address": acct_lower,
                "destination_address": master_wallet.to_lowercase(),
                "asset": cfg.token_symbol(token_address),
                "amount": amount,
                "tx_hash": &tx,
                "status": "COMPLETED",
                "ts": now_sec
            });
            xadd_json(trading_conn, STREAM_DB_EVENTS, STREAM_DB_MAXLEN, &ev.to_string()).await;
            tx
        }
        "COMMIT_SNAPSHOT" => {
            if cfg.params_address.is_empty() {
                return Err("ZAD_PARAMS_ADDRESS not set".to_string());
            }
            let snapshot_id = task.payload["snapshotId"]
                .as_u64()
                .ok_or("Missing snapshotId")?;
            let merkle_root = task.payload["merkleRoot"]
                .as_str()
                .ok_or("Missing merkleRoot")?;
            let total_micro: u128 = task.payload["totalCreditsMicroUsd"]
                .as_str()
                .and_then(|s| s.parse().ok())
                .or_else(|| task.payload["totalCreditsMicroUsd"].as_u64().map(|v| v as u128))
                .ok_or("Missing totalCreditsMicroUsd")?;
            let calldata = encode_commit_credit_snapshot(
                snapshot_id,
                parse_or_hash_bytes32(merkle_root),
                total_micro,
            );
            let tx = kms
                .execute_transaction(&cfg.params_address, &calldata)
                .await
                .map_err(|e| e.to_string())?;
            let snap_ev = serde_json::json!({
                "type": "SNAPSHOT_COMMITTED",
                "snapshot_id": snapshot_id,
                "tx_hash": &tx,
            });
            xadd_json(trading_conn, STREAM_DB_EVENTS, STREAM_DB_MAXLEN, &snap_ev.to_string()).await;
            tx
        }
        other => return Err(format!("Unsupported vault task: {}", other)),
    };

    info!("✅ [vault_relayer] Confirmed {} | tx={}", task.task_type, tx_hash);
    set_task_status(app_conn, task.id.as_deref(), "CONFIRMED", Some(&tx_hash), None).await;
    Ok(())
}

pub async fn run() {
    let trading_redis_url =
        env::var("REDIS_URL").unwrap_or_else(|_| "redis://127.0.0.1:6379/0".to_string());
    let app_redis_url = env::var("APP_REDIS_URL")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| trading_redis_url.clone());
    let cfg = VaultConfig::from_env();
    let signer = match GcpKmsSigner::from_env() {
        Ok(s) => Arc::new(s),
        Err(e) => {
            error!("❌ [vault_relayer] GCP KMS Signer init failed: {} — vault_relayer exiting", e);
            return;
        }
    };
    let kms = NativeKmsClient::new(signer, cfg.rpc_url.clone(), cfg.chain_id);
    let http = reqwest::Client::new();

    info!(
        "⛓️ [ZADBOLT vault_relayer] Ready | chain_id={} | relayer={} | factory={} | split_app_redis={}",
        cfg.chain_id,
        kms.address(),
        cfg.factory_address,
        app_redis_url != trading_redis_url
    );

    let app_client = redis::Client::open(app_redis_url.as_str()).expect("Invalid APP_REDIS_URL");
    let mut app_conn = app_client
        .get_connection_manager()
        .await
        .expect("Failed to connect App Redis");

    let mut trading_conn = if app_redis_url == trading_redis_url {
        app_conn.clone()
    } else {
        let trading_client =
            redis::Client::open(trading_redis_url.as_str()).expect("Invalid REDIS_URL");
        trading_client
            .get_connection_manager()
            .await
            .expect("Failed to connect Trading Redis")
    };

    xgroup_ensure(&mut app_conn, STREAM_ONCHAIN_TASKS, GROUP_VAULT_RELAYER).await;
    let watched_vaults: Arc<RwLock<HashSet<String>>> = Arc::new(RwLock::new(HashSet::new()));
    spawn_deposit_watcher(
        cfg.clone(),
        app_redis_url.clone(),
        trading_redis_url.clone(),
        watched_vaults.clone(),
    );

    let consumer = "vault_relayer_1";
    let mut draining_pending = true;

    loop {
        let start_id = if draining_pending { "0" } else { ">" };
        let block_ms = if draining_pending { 0 } else { 3000 };
        match xread_group_bytes(
            &mut app_conn,
            STREAM_ONCHAIN_TASKS,
            GROUP_VAULT_RELAYER,
            consumer,
            "payload",
            start_id,
            10,
            block_ms,
        )
        .await
        {
            Ok(entries) if !entries.is_empty() => {
                let mut acked = Vec::with_capacity(entries.len());
                for (entry_id, raw) in entries {
                    if let Ok(payload) = String::from_utf8(raw) {
                        if let Err(err) = handle_task(
                            &payload,
                            &kms,
                            &http,
                            &cfg,
                            &mut app_conn,
                            &mut trading_conn,
                            &watched_vaults,
                        )
                        .await
                        {
                            warn!("❌ [vault_relayer] Task {} failed: {}", entry_id, err);
                            if let Ok(t) = serde_json::from_str::<OnchainTask>(&payload) {
                                set_task_status(&mut app_conn, t.id.as_deref(), "FAILED", None, Some(&err)).await;
                            }
                        }
                    }
                    acked.push(entry_id);
                }
                xack_ids(&mut app_conn, STREAM_ONCHAIN_TASKS, GROUP_VAULT_RELAYER, &acked).await;
            }
            Ok(_) => {
                if draining_pending {
                    draining_pending = false;
                }
            }
            Err(e) => {
                warn!("⚠️ [vault_relayer] XREADGROUP error: {}", e);
                xgroup_ensure(&mut app_conn, STREAM_ONCHAIN_TASKS, GROUP_VAULT_RELAYER).await;
                tokio::time::sleep(Duration::from_secs(2)).await;
            }
        }
    }
}

async fn refresh_watched_vaults(watched_vaults: &Arc<RwLock<HashSet<String>>>) {
    let Ok(mongo_uri) = env::var("MONGODB_URI") else { return };
    let Ok(mut opts) = mongodb::options::ClientOptions::parse(&mongo_uri).await else { return };
    let db_name = opts
        .default_database
        .clone()
        .or_else(|| env::var("MONGODB_DB").ok())
        .unwrap_or_else(|| "zadbots".to_string());
    opts.app_name = Some("zb_vault_watcher".to_string());
    let Ok(mc) = mongodb::Client::with_options(opts) else { return };
    let coll = mc.database(&db_name).collection::<mongodb::bson::Document>("wallets");
    let filter = mongodb::bson::doc! {
        "$or": [
            { "smart_contract": { "$exists": true, "$ne": mongodb::bson::Bson::Null } },
            { "trader_contract": { "$exists": true, "$ne": mongodb::bson::Bson::Null } }
        ]
    };
    let Ok(mut cursor) = coll.find(filter).await else { return };
    let mut set = watched_vaults.write().await;
    while let Some(Ok(doc)) = cursor.next().await {
        for field in ["smart_contract", "trader_contract"] {
            if let Ok(addr) = doc.get_str(field) {
                let clean = addr.trim().to_lowercase();
                if clean.starts_with("0x") && clean.len() == 42 && clean != ZERO_ADDR {
                    set.insert(clean);
                }
            }
        }
    }
}

async fn rpc_block_number(http: &reqwest::Client, rpc_url: &str) -> Option<u64> {
    let body = serde_json::json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "eth_blockNumber",
        "params": []
    });
    let resp = http.post(rpc_url).json(&body).timeout(Duration::from_secs(6)).send().await.ok()?;
    let json: serde_json::Value = resp.json().await.ok()?;
    let hex_str = json["result"].as_str()?.trim_start_matches("0x");
    u64::from_str_radix(hex_str, 16).ok()
}

fn spawn_deposit_watcher(
    cfg: VaultConfig,
    app_redis_url: String,
    trading_redis_url: String,
    watched_vaults: Arc<RwLock<HashSet<String>>>,
) {
    tokio::spawn(async move {
        let http = reqwest::Client::new();
        let Ok(app_client) = redis::Client::open(app_redis_url.as_str()) else { return };
        let Ok(mut app_conn) = app_client.get_connection_manager().await else { return };
        let mut trading_conn = if app_redis_url == trading_redis_url {
            app_conn.clone()
        } else {
            let Ok(tc) = redis::Client::open(trading_redis_url.as_str()) else { return };
            let Ok(tm) = tc.get_connection_manager().await else { return };
            tm
        };

        let mut token_addrs: Vec<String> = Vec::new();
        if cfg.usdt_address.starts_with("0x") && cfg.usdt_address.len() == 42 {
            token_addrs.push(cfg.usdt_address.to_lowercase());
        }
        if cfg.usdc_address.starts_with("0x") && cfg.usdc_address.len() == 42 {
            token_addrs.push(cfg.usdc_address.to_lowercase());
        }
        if token_addrs.is_empty() {
            warn!("⚠️ [deposit_watcher] No USDT/USDC addresses configured — deposit polling disabled");
            return;
        }

        refresh_watched_vaults(&watched_vaults).await;
        let initial_count = watched_vaults.read().await.len();
        let mut last_block = rpc_block_number(&http, &cfg.rpc_url)
            .await
            .map(|b| b.saturating_sub(40))
            .unwrap_or(0);
        info!(
            "🛰️ [deposit_watcher] Active | vaults={} | tokens={:?} | start_block={}",
            initial_count, token_addrs, last_block
        );

        let mut tick_count: u64 = 0;
        loop {
            tokio::time::sleep(Duration::from_secs(6)).await;
            tick_count += 1;
            if tick_count % 5 == 0 {
                refresh_watched_vaults(&watched_vaults).await;
            }
            if watched_vaults.read().await.is_empty() {
                continue;
            }
            let Some(head) = rpc_block_number(&http, &cfg.rpc_url).await else { continue };
            if last_block == 0 {
                last_block = head.saturating_sub(10);
            }
            if head <= last_block {
                continue;
            }

            // Cap catch-up window to 60 blocks max, chunked by 10 blocks for Alchemy free-tier compatibility
            let mut from_blk = (last_block + 1).max(head.saturating_sub(60));
            while from_blk <= head {
                let to_blk = (from_blk + 9).min(head);
                let body = serde_json::json!({
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "eth_getLogs",
                    "params": [{
                        "fromBlock": format!("0x{:x}", from_blk),
                        "toBlock": format!("0x{:x}", to_blk),
                        "address": &token_addrs,
                        "topics": [ERC20_TRANSFER_TOPIC]
                    }]
                });

                if let Ok(resp) = http.post(&cfg.rpc_url).json(&body).timeout(Duration::from_secs(8)).send().await {
                    if let Ok(json) = resp.json::<serde_json::Value>().await {
                        if let Some(logs) = json["result"].as_array() {
                            let vaults_guard = watched_vaults.read().await;
                            for lg in logs {
                                let Some(topics) = lg["topics"].as_array() else { continue };
                                if topics.len() < 3 { continue; }
                                let Some(to_topic) = topics[2].as_str() else { continue };
                                let clean_to = to_topic.trim_start_matches("0x");
                                if clean_to.len() < 40 { continue; }
                                let to_addr = format!("0x{}", &clean_to[clean_to.len() - 40..]).to_lowercase();
                                if !vaults_guard.contains(&to_addr) {
                                    continue;
                                }

                                let from_addr = topics[1]
                                    .as_str()
                                    .map(|s| s.trim_start_matches("0x"))
                                    .filter(|s| s.len() >= 40)
                                    .map(|s| format!("0x{}", &s[s.len() - 40..]).to_lowercase())
                                    .unwrap_or_default();
                                let token_addr = lg["address"].as_str().unwrap_or("").to_lowercase();
                                let data_hex = lg["data"].as_str().unwrap_or("0x0").trim_start_matches("0x");
                                let raw_val = u128::from_str_radix(data_hex, 16).unwrap_or(0);
                                if raw_val == 0 { continue; }
                                let dec = cfg.token_decimals(&token_addr);
                                let amount = (raw_val as f64) / 10f64.powi(dec as i32);
                                let asset = cfg.token_symbol(&token_addr);
                                let tx_hash = lg["transactionHash"].as_str().unwrap_or("").to_lowercase();
                                let blk_num = lg["blockNumber"]
                                    .as_str()
                                    .and_then(|s| u64::from_str_radix(s.trim_start_matches("0x"), 16).ok());

                                info!(
                                    "💰 [deposit_watcher] Detected DEPOSIT {} {} -> vault {} (from={}, tx={})",
                                    amount, asset, to_addr, from_addr, tx_hash
                                );

                                let _: redis::RedisResult<()> = redis::cmd("DEL")
                                    .arg(format!("balance:cache:{}:{}", cfg.chain_id, to_addr))
                                    .query_async(&mut app_conn)
                                    .await;

                                let ev = serde_json::json!({
                                    "type": "VAULT_TRANSACTION",
                                    "tx_type": "DEPOSIT",
                                    "trader_account": to_addr,
                                    "wallet_address": from_addr,
                                    "destination_address": to_addr,
                                    "asset": asset,
                                    "amount": amount,
                                    "tx_hash": tx_hash,
                                    "block_number": blk_num,
                                    "status": "COMPLETED",
                                    "ts": chrono::Utc::now().timestamp()
                                });
                                xadd_json(&mut trading_conn, STREAM_DB_EVENTS, STREAM_DB_MAXLEN, &ev.to_string()).await;
                            }
                        }
                    }
                }
                from_blk = to_blk + 1;
            }
            last_block = head;
        }
    });
}
