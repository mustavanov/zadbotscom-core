use crate::crypto::{decrypt_credential_envelope, hmac_sha256_hex, CredentialEnvelope};
use crate::wire::{
    decode_bin, encode_bin, key_account_balance, key_cred_envelope, key_price, xadd_bin, xadd_json,
    ExternalReconcileEvent, FillEvent, PriceTick, CH_BOTS_EXEC_UPDATED, CH_EXTERNAL_RECONCILE,
    KEY_BOTS_EXEC, STREAM_DB_EVENTS, STREAM_DB_MAXLEN, STREAM_EXEC_FILLS, STREAM_EXEC_MAXLEN,
    WIRE_VERSION,
};
use crate::workflow::exec_ir::CompiledBotExec;
use futures_util::{SinkExt, StreamExt};
use redis::AsyncCommands;
use reqwest::Client;
use serde_json::Value;
use std::collections::{HashMap, HashSet};
use std::env;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::task::JoinHandle;
use tokio_tungstenite::{connect_async, tungstenite::protocol::Message};
use tracing::{error, info, warn};

fn binance_rest_base() -> String {
    env::var("BINANCE_REST_BASE").unwrap_or_else(|_| "https://api.binance.com".to_string())
}

/// Fetches Binance `/api/v3/time` and returns `(server_time_ms - local_time_ms)` to prevent
/// `-1021 Timestamp for this request was 1000ms ahead of the server's time` on drifted clocks.
async fn fetch_binance_time_offset_ms(http: &Client, rest_base: &str) -> i64 {
    let url = format!("{}/api/v3/time", rest_base);
    let local_before = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis() as i64;
    if let Ok(resp) = http.get(&url).send().await {
        if let Ok(json) = resp.json::<Value>().await {
            if let Some(server_ms) = json.get("serverTime").and_then(|v| v.as_i64()) {
                let local_after = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap()
                    .as_millis() as i64;
                let local_mid = (local_before + local_after) / 2;
                return server_ms - local_mid;
            }
        }
    }
    0
}

fn synced_now_ms(offset_ms: i64) -> u64 {
    let local = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis() as i64;
    (local + offset_ms).max(0) as u64
}

fn normalize_symbol(symbol: &str) -> String {
    let mut s = symbol.to_uppercase().replace('-', "").replace('_', "");
    if s.ends_with("USDT") && s.len() > 4 {
        s.truncate(s.len() - 4);
    } else if s.ends_with("USDC") && s.len() > 4 {
        s.truncate(s.len() - 4);
    }
    s
}

async fn run_binance_user_stream(
    cred_id: String,
    redis_url: String,
    mut redis_conn: redis::aio::ConnectionManager,
) {
    let http = Client::new();
    let rest_base = binance_rest_base();
    let ws_api_url = env::var("BINANCE_WS_API_BASE")
        .unwrap_or_else(|_| "wss://ws-api.binance.com:443/ws-api/v3".to_string());

    loop {
        let raw_env: Option<Vec<u8>> = redis_conn
            .get(key_cred_envelope(&cred_id))
            .await
            .ok()
            .flatten();
        let Some(env_bytes) = raw_env else {
            warn!("⚠️ [account_watcher] Cred '{}' missing from Redis; retrying in 15s", cred_id);
            tokio::time::sleep(Duration::from_secs(15)).await;
            continue;
        };
        let env_obj: CredentialEnvelope = match decode_bin(&env_bytes) {
            Ok(e) => e,
            Err(e) => {
                error!("❌ [account_watcher] Cred '{}' decode error: {}", cred_id, e);
                tokio::time::sleep(Duration::from_secs(30)).await;
                continue;
            }
        };
        if env_obj.exchange.eq_ignore_ascii_case("demo") {
            info!("ℹ️ [account_watcher] Skipping virtual DEMO cred '{}'", cred_id);
            return;
        }
        let cred = match decrypt_credential_envelope(&env_obj) {
            Ok(c) => c,
            Err(e) => {
                error!("❌ [account_watcher] Cred '{}' decrypt error: {}", cred_id, e);
                tokio::time::sleep(Duration::from_secs(30)).await;
                continue;
            }
        };

        // 0. Sync clock offset with Binance `/api/v3/time` to avoid `-1021` timestamp skew errors
        let time_offset_ms = fetch_binance_time_offset_ms(&http, &rest_base).await;

        // 1. Spot balance sync -> zb:account:balance:<cred_id> + durable BALANCE_UPDATED event
        let mut local_balances: HashMap<String, f64> = HashMap::new();
        let mut local_locked: HashMap<String, f64> = HashMap::new();
        // Tracks recent non-zb_ manual SELL fills: symbol -> (cum_qty, avg_px, order_id, ts_ms)
        let mut last_external_sell: HashMap<String, (f64, f64, String, i64)> = HashMap::new();
        let ts = synced_now_ms(time_offset_ms);
        let qs = format!("timestamp={}&recvWindow=5000", ts);
        let sig = hmac_sha256_hex(&cred.api_secret, &qs);
        let bal_url = format!("{}/api/v3/account?{}&signature={}", rest_base, qs, sig);
        if let Ok(resp) = http
            .get(&bal_url)
            .header("X-MBX-APIKEY", &cred.api_key)
            .send()
            .await
        {
            if let Ok(json) = resp.json::<Value>().await {
                if let Some(balances) = json.get("balances").and_then(|v| v.as_array()) {
                    for b in balances {
                        let asset = b
                            .get("asset")
                            .and_then(|v| v.as_str())
                            .unwrap_or("")
                            .to_uppercase();
                        let free = b
                            .get("free")
                            .and_then(|v| v.as_str())
                            .and_then(|x| x.parse::<f64>().ok())
                            .unwrap_or(0.0);
                        let locked = b
                            .get("locked")
                            .and_then(|v| v.as_str())
                            .and_then(|x| x.parse::<f64>().ok())
                            .unwrap_or(0.0);
                        if !asset.is_empty() && (free > 0.0 || locked > 0.0 || asset == "USDT" || asset == "USDC") {
                            local_balances.insert(asset.clone(), free);
                            if locked > 0.0 {
                                local_locked.insert(asset.clone(), locked);
                            }
                            let _: redis::RedisResult<()> = redis::cmd("HSET")
                                .arg(key_account_balance(&cred_id))
                                .arg(&asset)
                                .arg(free)
                                .query_async(&mut redis_conn)
                                .await;
                        }
                    }
                    let ev = serde_json::json!({
                        "type": "BALANCE_UPDATED",
                        "integration_id": &cred_id,
                        "user_id": &env_obj.user_id,
                        "exchange": &env_obj.exchange,
                        "balances": &local_balances,
                        "updated_at": chrono::Utc::now().timestamp(),
                    });
                    xadd_json(
                        &mut redis_conn,
                        STREAM_DB_EVENTS,
                        STREAM_DB_MAXLEN,
                        &ev.to_string(),
                    )
                    .await;
                    info!("💰 [account_watcher] Synced Spot balances for cred {}", cred_id);
                }
            }
        }

        // 2. Connect directly to Binance WebSocket API v3 and subscribe via HMAC signature
        //    (replaces retired REST POST /api/v3/userDataStream listenKey endpoint)
        let ws = match connect_async(&ws_api_url).await {
            Ok((stream, _)) => stream,
            Err(e) => {
                warn!("⚠️ [account_watcher] WS-API v3 connect failed for {}: {}", cred_id, e);
                tokio::time::sleep(Duration::from_secs(5)).await;
                continue;
            }
        };

        let (mut write, mut read) = ws.split();
        let sub_ts = synced_now_ms(time_offset_ms);
        // Alphabetically sorted params for Binance WS-API v3 HMAC signature
        let sub_qs = format!("apiKey={}&recvWindow=5000&timestamp={}", cred.api_key, sub_ts);
        let sub_sig = hmac_sha256_hex(&cred.api_secret, &sub_qs);
        let sub_req = serde_json::json!({
            "id": "zb_uds_sub",
            "method": "userDataStream.subscribe.signature",
            "params": {
                "apiKey": cred.api_key,
                "recvWindow": 5000,
                "timestamp": sub_ts,
                "signature": sub_sig
            }
        });
        if let Err(e) = write.send(Message::Text(sub_req.to_string().into())).await {
            warn!("⚠️ [account_watcher] WS-API v3 subscribe send failed for {}: {}", cred_id, e);
            tokio::time::sleep(Duration::from_secs(5)).await;
            continue;
        }

        // Wait for subscription ACK
        let mut subscribed = false;
        if let Some(Ok(Message::Text(ack_text))) = read.next().await {
            if let Ok(ack) = serde_json::from_str::<Value>(&ack_text) {
                let status = ack.get("status").and_then(|v| v.as_u64()).unwrap_or(0);
                if status == 200 {
                    subscribed = true;
                    let sub_id = ack
                        .get("result")
                        .and_then(|r| r.get("subscriptionId"))
                        .and_then(|v| v.as_u64())
                        .unwrap_or(0);
                    info!(
                        "✅ [account_watcher] Binance WS-API v3 User Data Stream subscribed for cred {} (subId={})",
                        cred_id, sub_id
                    );
                } else {
                    warn!(
                        "⚠️ [account_watcher] WS-API v3 subscribe rejected for {} (status {}): {}",
                        cred_id, status, ack_text
                    );
                }
            }
        }
        if !subscribed {
            tokio::time::sleep(Duration::from_secs(15)).await;
            continue;
        }

        let mut ping_iv = tokio::time::interval(Duration::from_secs(120));
        ping_iv.tick().await; // skip immediate tick

        loop {
            tokio::select! {
                _ = ping_iv.tick() => {
                    if write.send(Message::Ping(vec![].into())).await.is_err() {
                        break;
                    }
                }
                maybe_msg = read.next() => {
                    let Some(Ok(Message::Text(text))) = maybe_msg else {
                        if matches!(maybe_msg, None | Some(Err(_)) | Some(Ok(Message::Close(_)))) {
                            break;
                        }
                        continue;
                    };
                    let Ok(raw_msg) = serde_json::from_str::<Value>(&text) else { continue; };
                    // Binance WS-API v3 wraps pushed events inside `{ "subscriptionId": N, "event": { ... } }`
                    let ev = raw_msg.get("event").unwrap_or(&raw_msg);
                    match ev.get("e").and_then(|v| v.as_str()).unwrap_or("") {
                        "outboundAccountPosition" => {
                            if let Some(arr) = ev.get("B").and_then(|v| v.as_array()) {
                                let mut changed = false;
                                let now_ms = chrono::Utc::now().timestamp_millis();
                                for bal in arr {
                                    let asset = bal.get("a").and_then(|v| v.as_str()).unwrap_or("").to_uppercase();
                                    let free = bal.get("f").and_then(|v| v.as_str()).and_then(|x| x.parse::<f64>().ok()).unwrap_or(0.0);
                                    let locked = bal.get("l").and_then(|v| v.as_str()).and_then(|x| x.parse::<f64>().ok()).unwrap_or(0.0);
                                    if !asset.is_empty() {
                                        let prev_total = local_balances.get(&asset).copied().unwrap_or(0.0)
                                            + local_locked.get(&asset).copied().unwrap_or(0.0);
                                        let new_total = (free + locked).max(0.0);
                                        if free > 0.0 || asset == "USDT" || asset == "USDC" {
                                            local_balances.insert(asset.clone(), free);
                                        } else {
                                            local_balances.remove(&asset);
                                        }
                                        if locked > 0.0 {
                                            local_locked.insert(asset.clone(), locked);
                                        } else {
                                            local_locked.remove(&asset);
                                        }
                                        changed = true;
                                        let _: redis::RedisResult<()> = redis::cmd("HSET")
                                            .arg(key_account_balance(&cred_id))
                                            .arg(&asset)
                                            .arg(free)
                                            .query_async(&mut redis_conn)
                                            .await;

                                        // Notify executor if a non-quote asset's total balance (free + locked) dropped
                                        if !matches!(asset.as_str(), "USDT" | "USDC" | "BUSD" | "FDUSD")
                                            && new_total + 1e-12 < prev_total
                                        {
                                            let (sold_qty, fill_px, ext_oid) =
                                                if let Some((q, px, oid, ts)) = last_external_sell.get(&asset) {
                                                    if now_ms - *ts <= 10_000 {
                                                        (*q, *px, Some(oid.clone()))
                                                    } else {
                                                        (0.0, 0.0, None)
                                                    }
                                                } else {
                                                    (0.0, 0.0, None)
                                                };
                                            if ext_oid.is_some() {
                                                last_external_sell.remove(&asset);
                                            }
                                            let rec = ExternalReconcileEvent {
                                                cred_id: cred_id.clone(),
                                                symbol: asset.clone(),
                                                exchange_total_qty: new_total,
                                                manual_sold_qty: sold_qty,
                                                manual_fill_price: fill_px,
                                                manual_order_id: ext_oid,
                                                ts_ms: now_ms,
                                            };
                                            if let Ok(js) = serde_json::to_string(&rec) {
                                                let _: redis::RedisResult<()> = redis::cmd("PUBLISH")
                                                    .arg(CH_EXTERNAL_RECONCILE)
                                                    .arg(js)
                                                    .query_async(&mut redis_conn)
                                                    .await;
                                            }
                                        }
                                    }
                                }
                                if changed {
                                    let bal_ev = serde_json::json!({
                                        "type": "BALANCE_UPDATED",
                                        "integration_id": &cred_id,
                                        "user_id": &env_obj.user_id,
                                        "exchange": &env_obj.exchange,
                                        "balances": &local_balances,
                                        "updated_at": chrono::Utc::now().timestamp(),
                                    });
                                    xadd_json(
                                        &mut redis_conn,
                                        STREAM_DB_EVENTS,
                                        STREAM_DB_MAXLEN,
                                        &bal_ev.to_string(),
                                    )
                                    .await;
                                }
                            }
                        }
                        "balanceUpdate" => {
                            let asset = ev.get("a").and_then(|v| v.as_str()).unwrap_or("").to_uppercase();
                            let delta = ev.get("d").and_then(|v| v.as_str()).and_then(|x| x.parse::<f64>().ok()).unwrap_or(0.0);
                            if !asset.is_empty() && delta != 0.0 {
                                let next_val = (local_balances.get(&asset).copied().unwrap_or(0.0) + delta).max(0.0);
                                if next_val > 0.0 || asset == "USDT" || asset == "USDC" {
                                    local_balances.insert(asset.clone(), next_val);
                                } else {
                                    local_balances.remove(&asset);
                                }
                                let _: redis::RedisResult<()> = redis::cmd("HINCRBYFLOAT")
                                    .arg(key_account_balance(&cred_id))
                                    .arg(&asset)
                                    .arg(delta)
                                    .query_async(&mut redis_conn)
                                    .await;
                                if delta < 0.0 && !matches!(asset.as_str(), "USDT" | "USDC" | "BUSD" | "FDUSD") {
                                    let new_total = next_val + local_locked.get(&asset).copied().unwrap_or(0.0);
                                    let rec = ExternalReconcileEvent {
                                        cred_id: cred_id.clone(),
                                        symbol: asset.clone(),
                                        exchange_total_qty: new_total,
                                        manual_sold_qty: delta.abs(),
                                        manual_fill_price: 0.0,
                                        manual_order_id: None,
                                        ts_ms: chrono::Utc::now().timestamp_millis(),
                                    };
                                    if let Ok(js) = serde_json::to_string(&rec) {
                                        let _: redis::RedisResult<()> = redis::cmd("PUBLISH")
                                            .arg(CH_EXTERNAL_RECONCILE)
                                            .arg(js)
                                            .query_async(&mut redis_conn)
                                            .await;
                                    }
                                }
                                let bal_ev = serde_json::json!({
                                    "type": "BALANCE_UPDATED",
                                    "integration_id": &cred_id,
                                    "user_id": &env_obj.user_id,
                                    "exchange": &env_obj.exchange,
                                    "balances": &local_balances,
                                    "updated_at": chrono::Utc::now().timestamp(),
                                });
                                xadd_json(
                                    &mut redis_conn,
                                    STREAM_DB_EVENTS,
                                    STREAM_DB_MAXLEN,
                                    &bal_ev.to_string(),
                                )
                                .await;
                            }
                        }
                        "executionReport" => {
                            let status = ev.get("X").and_then(|v| v.as_str()).unwrap_or("").to_uppercase();
                            if !matches!(status.as_str(), "NEW" | "PARTIALLY_FILLED" | "FILLED" | "CANCELED" | "EXPIRED" | "REJECTED") {
                                continue;
                            }
                            let side = ev.get("S").and_then(|v| v.as_str()).unwrap_or("").to_uppercase();
                            let mut cid = ev.get("c").and_then(|v| v.as_str()).unwrap_or("").to_string();
                            if let Some(orig) = ev.get("C").and_then(|v| v.as_str()) {
                                if !orig.is_empty() {
                                    cid = orig.to_string();
                                }
                            }
                            // Capture non-ZADBOTS manual SELL fills so outboundAccountPosition carries exact exit price & qty
                            if !cid.starts_with("zb_") {
                                if side == "SELL" && status == "FILLED" {
                                    let raw_sym = ev.get("s").and_then(|v| v.as_str()).unwrap_or("");
                                    let base_sym = normalize_symbol(raw_sym);
                                    let oid = ev.get("i").map(|v| v.to_string()).unwrap_or_default();
                                    let last_qty = ev.get("l").and_then(|v| v.as_str()).and_then(|x| x.parse::<f64>().ok()).unwrap_or(0.0);
                                    let last_px = ev.get("L").and_then(|v| v.as_str()).and_then(|x| x.parse::<f64>().ok()).unwrap_or(0.0);
                                    let cum_qty = ev.get("z").and_then(|v| v.as_str()).and_then(|x| x.parse::<f64>().ok()).unwrap_or(last_qty).max(last_qty);
                                    let cum_quote = ev.get("Z").and_then(|v| v.as_str()).and_then(|x| x.parse::<f64>().ok()).unwrap_or(0.0);
                                    let avg_px = if cum_qty > 0.0 && cum_quote > 0.0 { cum_quote / cum_qty } else { last_px };
                                    if !base_sym.is_empty() && cum_qty > 0.0 {
                                        last_external_sell.insert(
                                            base_sym,
                                            (cum_qty, avg_px, oid, chrono::Utc::now().timestamp_millis()),
                                        );
                                    }
                                }
                                continue;
                            }
                            let oid = ev.get("i").map(|v| v.to_string()).unwrap_or_default();
                            let raw_sym = ev.get("s").and_then(|v| v.as_str()).unwrap_or("");
                            let base_sym = normalize_symbol(raw_sym);
                            let last_qty = ev.get("l").and_then(|v| v.as_str()).and_then(|x| x.parse::<f64>().ok()).unwrap_or(0.0);
                            let last_px = ev.get("L").and_then(|v| v.as_str()).and_then(|x| x.parse::<f64>().ok()).unwrap_or(0.0);
                            let cum_qty = ev
                                .get("z")
                                .and_then(|v| v.as_str())
                                .and_then(|x| x.parse::<f64>().ok())
                                .unwrap_or(last_qty)
                                .max(last_qty);
                            let cum_quote = ev
                                .get("Z")
                                .and_then(|v| v.as_str())
                                .and_then(|x| x.parse::<f64>().ok())
                                .unwrap_or(0.0);
                            let avg_px = if cum_qty > 0.0 && cum_quote > 0.0 {
                                cum_quote / cum_qty
                            } else {
                                last_px
                            };
                            let comm_qty = ev.get("n").and_then(|v| v.as_str()).and_then(|x| x.parse::<f64>().ok()).unwrap_or(0.0);
                            let comm_asset = ev.get("N").and_then(|v| v.as_str()).unwrap_or("").to_uppercase();

                            let fee_usdt_slice = if comm_asset == "USDT" || comm_asset == "USDC" {
                                comm_qty
                            } else if last_px > 0.0 && comm_asset == base_sym {
                                comm_qty * last_px
                            } else if comm_qty > 0.0 && !comm_asset.is_empty() {
                                // Convert BNB (or any non-USDT fee asset) via live Redis PriceTick
                                let px_raw: Option<Vec<u8>> = redis_conn
                                    .get(key_price("binance", &comm_asset))
                                    .await
                                    .ok()
                                    .flatten();
                                let mid = px_raw
                                    .and_then(|b| decode_bin::<PriceTick>(&b).ok())
                                    .map(|t| (t.bid + t.ask) * 0.5)
                                    .unwrap_or(0.0);
                                if mid > 0.0 && mid.is_finite() {
                                    comm_qty * mid
                                } else {
                                    0.0
                                }
                            } else {
                                0.0
                            };
                            // Scale slice commission proportionally to cumulative executed qty so FillEvent
                            // is strictly cumulative & idempotent with transporter REST fills.
                            let cum_scale = if last_qty > 0.0 && cum_qty > last_qty {
                                cum_qty / last_qty
                            } else {
                                1.0
                            };
                            let cum_fee_usdt = fee_usdt_slice * cum_scale;
                            let cum_net_qty = if side == "BUY" && comm_asset == base_sym {
                                (cum_qty - comm_qty * cum_scale).max(0.0)
                            } else {
                                cum_qty
                            };

                            let fill = FillEvent {
                                v: WIRE_VERSION,
                                cred_id: cred_id.clone(),
                                exchange: "binance".to_string(),
                                symbol: base_sym.clone(),
                                client_order_id: cid.clone(),
                                exchange_order_id: oid.clone(),
                                side: side.clone(),
                                status: status.clone(),
                                executed_price: avg_px,
                                gross_qty: cum_qty,
                                net_qty: cum_net_qty,
                                fee_usdt: cum_fee_usdt,
                                error_msg: None,
                                ts_ms: chrono::Utc::now().timestamp_millis(),
                            };
                            if let Ok(bytes) = encode_bin(&fill) {
                                xadd_bin(&mut redis_conn, STREAM_EXEC_FILLS, STREAM_EXEC_MAXLEN, &bytes).await;
                            }
                            if let Ok(db_ev) = serde_json::to_string(&serde_json::json!({
                                "type": "ORDER_UPDATED",
                                "client_order_id": cid,
                                "exchange_order_id": oid,
                                "status": status,
                                "executed_qty": cum_qty,
                                "avg_price": avg_px,
                                "fee_usdt": cum_fee_usdt,
                                "updated_at": chrono::Utc::now().timestamp()
                            })) {
                                xadd_json(&mut redis_conn, STREAM_DB_EVENTS, STREAM_DB_MAXLEN, &db_ev).await;
                            }
                        }
                        _ => {}
                    }
                }
            }
        }

        warn!("⚠️ [account_watcher] User stream dropped for cred {}; reconnecting in 5s", cred_id);
        let _ = &redis_url;
        tokio::time::sleep(Duration::from_secs(5)).await;
    }
}

async fn load_active_cred_ids(redis_conn: &mut redis::aio::ConnectionManager) -> HashSet<String> {
    let mut out = HashSet::new();
    let raw_map: Result<HashMap<String, Vec<u8>>, _> = redis_conn.hgetall(KEY_BOTS_EXEC).await;
    if let Ok(map) = raw_map {
        for (_, bytes) in map {
            if let Ok(bundle) = decode_bin::<CompiledBotExec>(&bytes) {
                if bundle.exchange.eq_ignore_ascii_case("demo") {
                    continue;
                }
                if let Some(cid) = bundle.cred_id {
                    if !cid.trim().is_empty() {
                        out.insert(cid);
                    }
                }
            }
        }
    }
    out
}

pub async fn run() {
    let redis_url = env::var("REDIS_URL").unwrap_or_else(|_| "redis://127.0.0.1:6379/0".to_string());
    info!("⚡ [ZADBOLT account_watcher] Multi-Account Supervisor starting | Redis={}", redis_url);

    let client = redis::Client::open(redis_url.as_str()).expect("Invalid REDIS_URL");
    let mut cmd_conn = client
        .get_connection_manager()
        .await
        .expect("Failed to connect Redis");

    let mut active_tasks: HashMap<String, JoinHandle<()>> = HashMap::new();

    // Reconcile helper
    let reconcile = |desired: HashSet<String>,
                     tasks: &mut HashMap<String, JoinHandle<()>>,
                     r_url: &str,
                     conn: &redis::aio::ConnectionManager| {
        tasks.retain(|cid, handle| {
            if !desired.contains(cid) {
                handle.abort();
                info!("🛑 [account_watcher] Stopped user stream for inactive cred {}", cid);
                false
            } else {
                true
            }
        });
        for cid in desired {
            if !tasks.contains_key(&cid) {
                let c_clone = cid.clone();
                let u_clone = r_url.to_string();
                let conn_clone = conn.clone();
                let h = tokio::spawn(async move {
                    run_binance_user_stream(c_clone, u_clone, conn_clone).await;
                });
                tasks.insert(cid, h);
            }
        }
    };

    let initial = load_active_cred_ids(&mut cmd_conn).await;
    reconcile(initial, &mut active_tasks, &redis_url, &cmd_conn);

    loop {
        let mut pubsub = match client.get_async_pubsub().await {
            Ok(p) => p,
            Err(e) => {
                error!("❌ [account_watcher] PubSub connect failed: {}", e);
                tokio::time::sleep(Duration::from_secs(2)).await;
                continue;
            }
        };
        let _ = pubsub.subscribe(CH_BOTS_EXEC_UPDATED).await;
        let mut stream = pubsub.on_message();
        while stream.next().await.is_some() {
            let desired = load_active_cred_ids(&mut cmd_conn).await;
            reconcile(desired, &mut active_tasks, &redis_url, &cmd_conn);
        }
        tokio::time::sleep(Duration::from_secs(2)).await;
    }
}
