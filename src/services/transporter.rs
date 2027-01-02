use crate::crypto::{decrypt_credential_envelope, hmac_sha256_hex, CredentialEnvelope, DecryptedCred};
use crate::wire::{
    decode_bin, encode_bin, key_cred_envelope, key_price, xack_ids, xadd_bin, xadd_json,
    xgroup_ensure, xread_group_bytes, FillEvent, PriceTick, SymbolFilter, TransporterCommand,
    CH_BOTS_EXEC_UPDATED, KEY_EXCHANGE_FILTERS_BINANCE, STREAM_DB_EVENTS,
    STREAM_DB_MAXLEN, STREAM_EXEC_FILLS, STREAM_EXEC_MAXLEN, STREAM_TRANSPORTER_CMD, WIRE_VERSION,
};
use dashmap::DashMap;
use futures_util::StreamExt;
use redis::AsyncCommands;
use reqwest::Client;
use serde_json::Value;
use std::env;
use std::net::IpAddr;
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tracing::{error, info, warn};

static BINANCE_TIME_OFFSET_MS: AtomicI64 = AtomicI64::new(0);

async fn sync_binance_time_offset() {
    let url = format!("{}/api/v3/time", binance_rest_base());
    let http = Client::new();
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
                let offset = server_ms - (local_before + local_after) / 2;
                BINANCE_TIME_OFFSET_MS.store(offset, Ordering::Relaxed);
                info!("🕒 [transporter] Synced Binance clock offset: {}ms", offset);
            }
        }
    }
}

fn synced_binance_ts_ms() -> u64 {
    let local = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis() as i64;
    let offset = BINANCE_TIME_OFFSET_MS.load(Ordering::Relaxed);
    (local + offset).max(0) as u64
}

/// Round `value` down to the nearest multiple of `step` (Binance LOT_SIZE / PRICE_FILTER).
pub fn floor_to_step(value: f64, step: f64) -> f64 {
    if !value.is_finite() || value <= 0.0 || !step.is_finite() || step <= 0.0 {
        return value;
    }
    let precision = ((-step.log10()).ceil().max(0.0) as i32).min(12);
    let factor = 10f64.powi(precision);
    let stepped = (value / step).floor() * step;
    (stepped * factor).round() / factor
}

pub fn format_step_str(value: f64, step: f64) -> String {
    let rounded = floor_to_step(value, step);
    let decimals = if step > 0.0 && step < 1.0 {
        ((-step.log10()).ceil().max(0.0) as usize).min(10)
    } else {
        0
    };
    let s = format!("{:.*}", decimals, rounded);
    if s.contains('.') {
        s.trim_end_matches('0').trim_end_matches('.').to_string()
    } else {
        s
    }
}

struct EgressPool {
    clients: Vec<Client>,
}

impl EgressPool {
    fn from_env() -> Self {
        let mut clients = Vec::new();
        if let Ok(raw) = env::var("EGRESS_IP_POOL") {
            for part in raw.split(',') {
                let trimmed = part.trim();
                if let Ok(ip) = trimmed.parse::<IpAddr>() {
                    if let Ok(c) = Client::builder()
                        .local_address(ip)
                        .tcp_keepalive(Duration::from_secs(60))
                        .timeout(Duration::from_secs(10))
                        .build()
                    {
                        clients.push(c);
                    }
                }
            }
        }
        if clients.is_empty() {
            clients.push(
                Client::builder()
                    .tcp_keepalive(Duration::from_secs(60))
                    .timeout(Duration::from_secs(10))
                    .build()
                    .expect("Failed to build reqwest client"),
            );
        }
        Self { clients }
    }

    fn client_for(&self, cred_id: &str) -> &Client {
        if self.clients.len() == 1 {
            return &self.clients[0];
        }
        let mut h: u64 = 14695981039346656037;
        for b in cred_id.as_bytes() {
            h ^= *b as u64;
            h = h.wrapping_mul(1099511628211);
        }
        let idx = (h as usize) % self.clients.len();
        &self.clients[idx]
    }
}

fn binance_rest_base() -> String {
    env::var("BINANCE_REST_BASE").unwrap_or_else(|_| "https://api.binance.com".to_string())
}

async fn resolve_cred(
    cred_id: &str,
    cache: &DashMap<String, DecryptedCred>,
    redis_conn: &mut redis::aio::ConnectionManager,
) -> Result<DecryptedCred, String> {
    if let Some(c) = cache.get(cred_id) {
        return Ok(c.clone());
    }
    let raw: Option<Vec<u8>> = redis_conn
        .get(key_cred_envelope(cred_id))
        .await
        .map_err(|e| format!("Redis GET cred error: {}", e))?;
    let bytes = raw.ok_or_else(|| format!("Credential '{}' not found in Redis", cred_id))?;
    let env_obj: CredentialEnvelope =
        decode_bin(&bytes).map_err(|e| format!("Credential decode error: {}", e))?;
    let decrypted = decrypt_credential_envelope(&env_obj)?;
    cache.insert(cred_id.to_string(), decrypted.clone());
    Ok(decrypted)
}

async fn load_symbol_filter(
    symbol: &str,
    redis_conn: &mut redis::aio::ConnectionManager,
) -> Option<SymbolFilter> {
    let pair = format!("{}USDT", symbol.to_uppercase().trim_end_matches("USDT"));
    let raw: Option<Vec<u8>> = redis_conn
        .hget(KEY_EXCHANGE_FILTERS_BINANCE, &pair)
        .await
        .ok()
        .flatten();
    raw.and_then(|b| decode_bin::<SymbolFilter>(&b).ok())
}

async fn publish_sync_reject(
    redis_conn: &mut redis::aio::ConnectionManager,
    cred_id: &str,
    exchange: &str,
    symbol: &str,
    client_order_id: &str,
    side: &str,
    err_msg: String,
) {
    let ev = FillEvent {
        v: WIRE_VERSION,
        cred_id: cred_id.to_string(),
        exchange: exchange.to_string(),
        symbol: symbol.to_string(),
        client_order_id: client_order_id.to_string(),
        exchange_order_id: String::new(),
        side: side.to_string(),
        status: "REJECTED".to_string(),
        executed_price: 0.0,
        gross_qty: 0.0,
        net_qty: 0.0,
        fee_usdt: 0.0,
        error_msg: Some(err_msg),
        ts_ms: chrono::Utc::now().timestamp_millis(),
    };
    if let Ok(bytes) = encode_bin(&ev) {
        xadd_bin(redis_conn, STREAM_EXEC_FILLS, STREAM_EXEC_MAXLEN, &bytes).await;
    }
    // Also mark the Postgres order row REJECTED via `db_worker` so it never stays stuck in PENDING
    if let Ok(db_ev) = serde_json::to_string(&serde_json::json!({
        "type": "ORDER_UPDATED",
        "client_order_id": client_order_id,
        "exchange_order_id": "",
        "status": "REJECTED",
        "executed_qty": 0.0,
        "avg_price": 0.0,
        "fee_usdt": 0.0,
        "updated_at": chrono::Utc::now().timestamp()
    })) {
        xadd_json(redis_conn, STREAM_DB_EVENTS, STREAM_DB_MAXLEN, &db_ev).await;
    }
}

async fn publish_demo_terminal_status(
    redis_conn: &mut redis::aio::ConnectionManager,
    cred_id: &str,
    symbol: &str,
    client_order_id: &str,
    side: &str,
    status: &str,
    msg: String,
) {
    let ev = FillEvent {
        v: WIRE_VERSION,
        cred_id: cred_id.to_string(),
        exchange: "demo".to_string(),
        symbol: symbol.to_string(),
        client_order_id: client_order_id.to_string(),
        exchange_order_id: String::new(),
        side: side.to_string(),
        status: status.to_string(),
        executed_price: 0.0,
        gross_qty: 0.0,
        net_qty: 0.0,
        fee_usdt: 0.0,
        error_msg: Some(msg),
        ts_ms: chrono::Utc::now().timestamp_millis(),
    };
    if let Ok(bytes) = encode_bin(&ev) {
        xadd_bin(redis_conn, STREAM_EXEC_FILLS, STREAM_EXEC_MAXLEN, &bytes).await;
    }
    if let Ok(db_ev) = serde_json::to_string(&serde_json::json!({
        "type": "ORDER_UPDATED",
        "client_order_id": client_order_id,
        "exchange_order_id": "",
        "status": status,
        "executed_qty": 0.0,
        "avg_price": 0.0,
        "fee_usdt": 0.0,
        "updated_at": chrono::Utc::now().timestamp()
    })) {
        xadd_json(redis_conn, STREAM_DB_EVENTS, STREAM_DB_MAXLEN, &db_ev).await;
    }
}

#[derive(Debug, Clone)]
struct DemoRestingOrder {
    cred_id: String,
    user_id: String,
    symbol: String,
    side: String,
    client_order_id: String,
    qty: Option<f64>,
    quote_qty: Option<f64>,
    limit_price: f64,
    created_at: std::time::Instant,
}

const DEMO_RESTING_ORDER_MAX_AGE_SECS: u64 = 86_400;

type DemoOrderBook = Arc<DashMap<String, DemoRestingOrder>>;

async fn fetch_live_binance_tick(
    redis_conn: &mut redis::aio::ConnectionManager,
    symbol: &str,
) -> Option<PriceTick> {
    let pair = format!("{}USDT", symbol.to_uppercase().trim_end_matches("USDT"));
    let base_asset = pair.trim_end_matches("USDT").to_string();
    let mut tick: Option<PriceTick> = redis_conn
        .get::<_, Option<Vec<u8>>>(key_price("binance", &base_asset))
        .await
        .ok()
        .flatten()
        .and_then(|b| decode_bin::<PriceTick>(&b).ok());
    if tick.is_none() {
        tick = redis_conn
            .get::<_, Option<Vec<u8>>>(key_price("binance", &pair))
            .await
            .ok()
            .flatten()
            .and_then(|b| decode_bin::<PriceTick>(&b).ok());
    }
    tick
}

async fn execute_demo_order(
    redis_conn: &mut redis::aio::ConnectionManager,
    demo_book: &DemoOrderBook,
    cred_id: &str,
    user_id: &str,
    symbol: &str,
    side: &str,
    order_type: &str,
    client_order_id: &str,
    qty: Option<f64>,
    quote_qty: Option<f64>,
    limit_price: Option<f64>,
    forced_fill_price: Option<f64>,
) {
    let pair = format!("{}USDT", symbol.to_uppercase().trim_end_matches("USDT"));
    let base_asset = pair.trim_end_matches("USDT").to_string();

    // 1. Resolve live Binance price from Redis (`watcher_binance` keys by base symbol e.g. `ETH`, fallback `ETHUSDT`)
    let tick = fetch_live_binance_tick(redis_conn, symbol).await;
    let is_buy = side.eq_ignore_ascii_case("BUY");

    let raw_price = if let Some(fp) = forced_fill_price {
        fp
    } else if is_buy {
        tick.as_ref()
            .map(|t| if t.ask > 0.0 { t.ask } else { t.bid })
            .or(limit_price)
            .unwrap_or(0.0)
    } else {
        tick.as_ref()
            .map(|t| if t.bid > 0.0 { t.bid } else { t.ask })
            .or(limit_price)
            .unwrap_or(0.0)
    };

    if !raw_price.is_finite() || raw_price <= 0.0 {
        publish_sync_reject(
            redis_conn,
            cred_id,
            "demo",
            symbol,
            client_order_id,
            side,
            format!("No live price available for {}", pair),
        )
        .await;
        return;
    }

    // 2. Order-type semantics in Demo mode (MARKET vs LIMIT_IOC vs resting LIMIT GTC)
    let slippage = 0.0005; // 0.05% realistic taker slippage
    let fee_rate = 0.001;  // 0.10% Spot fee
    let exec_price = if let Some(fp) = forced_fill_price {
        fp
    } else if order_type.eq_ignore_ascii_case("LIMIT_IOC") {
        let candidate = if is_buy {
            raw_price * (1.0 + slippage)
        } else {
            raw_price * (1.0 - slippage)
        };
        if let Some(lp) = limit_price.filter(|v| v.is_finite() && *v > 0.0) {
            if (is_buy && candidate > lp) || (!is_buy && candidate < lp) {
                info!(
                    "🧪 [transporter:demo] LIMIT_IOC {} {} EXPIRED (mkt={:.6} vs limit={:.6}) | cid={}",
                    side, pair, candidate, lp, client_order_id
                );
                publish_demo_terminal_status(
                    redis_conn,
                    cred_id,
                    symbol,
                    client_order_id,
                    side,
                    "EXPIRED",
                    format!("Demo LIMIT_IOC expired (price {:.6} beyond limit {:.6})", candidate, lp),
                )
                .await;
                return;
            }
        }
        candidate
    } else if order_type.eq_ignore_ascii_case("LIMIT") {
        if let Some(lp) = limit_price.filter(|v| v.is_finite() && *v > 0.0) {
            let marketable = if is_buy { raw_price <= lp } else { raw_price >= lp };
            if !marketable {
                // Rest in virtual Demo orderbook until live Binance price touches `lp` or CancelOrder arrives
                demo_book.insert(
                    client_order_id.to_string(),
                    DemoRestingOrder {
                        cred_id: cred_id.to_string(),
                        user_id: user_id.to_string(),
                        symbol: symbol.to_string(),
                        side: side.to_string(),
                        client_order_id: client_order_id.to_string(),
                        qty,
                        quote_qty,
                        limit_price: lp,
                        created_at: std::time::Instant::now(),
                    },
                );
                info!(
                    "🧪 [transporter:demo] Resting LIMIT GTC {} {} @ {:.6} (live={:.6}) | cid={}",
                    side, pair, lp, raw_price, client_order_id
                );
                return;
            }
            raw_price
        } else {
            raw_price
        }
    } else if is_buy {
        raw_price * (1.0 + slippage)
    } else {
        raw_price * (1.0 - slippage)
    };

    let filter = load_symbol_filter(symbol, redis_conn).await;
    let step_size = filter.as_ref().map(|f| f.step_size).unwrap_or(0.00001);

    let gross_qty = if let Some(q) = qty.filter(|v| v.is_finite() && *v > 0.0) {
        floor_to_step(q, step_size)
    } else if let Some(qq) = quote_qty.filter(|v| v.is_finite() && *v > 0.0) {
        floor_to_step(qq / exec_price, step_size)
    } else {
        0.0
    };

    if gross_qty <= 0.0 {
        publish_sync_reject(
            redis_conn,
            cred_id,
            "demo",
            symbol,
            client_order_id,
            side,
            "Order quantity too small".to_string(),
        )
        .await;
        return;
    }

    let notional = gross_qty * exec_price;
    let fee_usdt = notional * fee_rate;
    let bal_key = format!("zb:acct:bal:{}", cred_id);

    // Load or auto-seed $10,000 virtual USDT balance
    let cur_usdt_opt: Option<String> = redis_conn.hget(&bal_key, "USDT").await.ok().flatten();
    let mut usdt_bal = cur_usdt_opt
        .and_then(|s| s.parse::<f64>().ok())
        .unwrap_or(10_000.0);
    let cur_base_bal: f64 = redis_conn
        .hget::<_, _, Option<String>>(&bal_key, &base_asset)
        .await
        .ok()
        .flatten()
        .and_then(|s| s.parse::<f64>().ok())
        .unwrap_or(0.0);

    let (new_usdt, new_base, net_qty) = if side.eq_ignore_ascii_case("BUY") {
        let total_cost = notional + fee_usdt;
        if usdt_bal + 0.01 < total_cost {
            publish_sync_reject(
                redis_conn,
                cred_id,
                "demo",
                symbol,
                client_order_id,
                side,
                format!(
                    "Insufficient Demo USDT balance (${:.2} available, need ${:.2})",
                    usdt_bal, total_cost
                ),
            )
            .await;
            return;
        }
        usdt_bal = (usdt_bal - total_cost).max(0.0);
        let net_q = gross_qty;
        (usdt_bal, cur_base_bal + net_q, net_q)
    } else {
        let proceeds = (notional - fee_usdt).max(0.0);
        let rem_base = (cur_base_bal - gross_qty).max(0.0);
        (usdt_bal + proceeds, rem_base, gross_qty)
    };

    let _: Result<(), _> = redis_conn
        .hset_multiple(
            &bal_key,
            &[
                ("USDT", format!("{:.4}", new_usdt)),
                (base_asset.as_str(), format!("{:.8}", new_base)),
            ],
        )
        .await;

    let now_ms = chrono::Utc::now().timestamp_millis();
    let now_sec = now_ms / 1000;
    let demo_oid = format!("DEMO-{}", now_ms);

    let ev = FillEvent {
        v: WIRE_VERSION,
        cred_id: cred_id.to_string(),
        exchange: "demo".to_string(),
        symbol: symbol.to_string(),
        client_order_id: client_order_id.to_string(),
        exchange_order_id: demo_oid.clone(),
        side: side.to_string(),
        status: "FILLED".to_string(),
        executed_price: exec_price,
        gross_qty,
        net_qty,
        fee_usdt,
        error_msg: None,
        ts_ms: now_ms,
    };
    if let Ok(bytes) = encode_bin(&ev) {
        xadd_bin(redis_conn, STREAM_EXEC_FILLS, STREAM_EXEC_MAXLEN, &bytes).await;
    }

    if let Ok(db_ev) = serde_json::to_string(&serde_json::json!({
        "type": "ORDER_UPDATED",
        "client_order_id": client_order_id,
        "exchange_order_id": demo_oid,
        "status": "FILLED",
        "executed_qty": gross_qty,
        "avg_price": exec_price,
        "fee_usdt": fee_usdt,
        "updated_at": now_sec
    })) {
        xadd_json(redis_conn, STREAM_DB_EVENTS, STREAM_DB_MAXLEN, &db_ev).await;
    }

    // Sync updated virtual Demo wallet balance to DB + WebSocket
    let all_bals: std::collections::HashMap<String, String> =
        redis_conn.hgetall(&bal_key).await.unwrap_or_default();
    let parsed_bals: serde_json::Map<String, Value> = all_bals
        .into_iter()
        .filter_map(|(k, v)| {
            v.parse::<f64>()
                .ok()
                .filter(|n| *n > 1e-8 || k == "USDT")
                .map(|n| (k, serde_json::json!(n)))
        })
        .collect();
    if let Ok(bal_ev) = serde_json::to_string(&serde_json::json!({
        "type": "BALANCE_UPDATED",
        "user_id": user_id,
        "integration_id": cred_id,
        "exchange": "demo",
        "balances": parsed_bals,
        "updated_at": now_sec
    })) {
        xadd_json(redis_conn, STREAM_DB_EVENTS, STREAM_DB_MAXLEN, &bal_ev).await;
    }

    info!(
        "🧪 [transporter:demo] Filled {} {} qty={:.6} @ {:.6} (fee=${:.4}, rem_usdt=${:.2}) | cid={}",
        side, pair, gross_qty, exec_price, fee_usdt, new_usdt, client_order_id
    );
}

async fn execute_command(
    cmd: TransporterCommand,
    egress: Arc<EgressPool>,
    cred_cache: Arc<DashMap<String, DecryptedCred>>,
    demo_book: DemoOrderBook,
    mut redis_conn: redis::aio::ConnectionManager,
) {
    match cmd {
        TransporterCommand::PlaceOrder {
            trade_id,
            bot_id,
            user_id,
            cred_id,
            exchange,
            symbol,
            side,
            order_type,
            leg,
            client_order_id,
            qty,
            quote_qty,
            price,
            ts_ms,
            ..
        } => {
            // Freshness guard: never execute stale ENTRY orders after a prolonged restart,
            // while EXIT/TP/SL/MANUAL_CLOSE commands ALWAYS execute to protect open positions.
            let now_ms = chrono::Utc::now().timestamp_millis();
            if leg.eq_ignore_ascii_case("ENTRY") && ts_ms > 0 && now_ms - ts_ms > 30_000 {
                warn!(
                    "⏱️ [transporter] Skipped stale ENTRY {} {} (age={}ms) | cid={}",
                    side,
                    symbol,
                    now_ms - ts_ms,
                    client_order_id
                );
                publish_sync_reject(
                    &mut redis_conn,
                    &cred_id,
                    &exchange,
                    &symbol,
                    &client_order_id,
                    &side,
                    "STALE_ORDER_EXPIRED".to_string(),
                )
                .await;
                return;
            }
            if exchange.eq_ignore_ascii_case("demo") {
                execute_demo_order(
                    &mut redis_conn,
                    &demo_book,
                    &cred_id,
                    &user_id,
                    &symbol,
                    &side,
                    &order_type,
                    &client_order_id,
                    qty,
                    quote_qty,
                    price,
                    None,
                )
                .await;
                return;
            }
            let cred = match resolve_cred(&cred_id, &cred_cache, &mut redis_conn).await {
                Ok(c) => c,
                Err(e) => {
                    error!("❌ [transporter] Cred resolve failed for {}: {}", cred_id, e);
                    publish_sync_reject(
                        &mut redis_conn,
                        &cred_id,
                        &exchange,
                        &symbol,
                        &client_order_id,
                        &side,
                        e,
                    )
                    .await;
                    return;
                }
            };

            let pair = format!("{}USDT", symbol.to_uppercase().trim_end_matches("USDT"));
            let filter = load_symbol_filter(&symbol, &mut redis_conn).await;
            let step_size = filter.as_ref().map(|f| f.step_size).unwrap_or(0.0001);
            let tick_size = filter.as_ref().map(|f| f.tick_size).unwrap_or(0.0001);

            let ts = synced_binance_ts_ms();

            let is_limit_ioc = order_type.eq_ignore_ascii_case("LIMIT_IOC");
            let is_limit_gtc = order_type.eq_ignore_ascii_case("LIMIT");
            let wire_order_type = if is_limit_ioc || is_limit_gtc {
                "LIMIT".to_string()
            } else {
                order_type.to_uppercase()
            };

            let mut params = vec![
                format!("symbol={}", pair),
                format!("side={}", side.to_uppercase()),
                format!("type={}", wire_order_type),
                format!("newClientOrderId={}", client_order_id),
                format!("recvWindow=5000"),
                format!("timestamp={}", ts),
            ];

            if is_limit_ioc || is_limit_gtc {
                params.push(format!(
                    "timeInForce={}",
                    if is_limit_ioc { "IOC" } else { "GTC" }
                ));
                if let Some(p) = price {
                    params.push(format!("price={}", format_step_str(p, tick_size)));
                }
                if let Some(q) = qty {
                    params.push(format!("quantity={}", format_step_str(q, step_size)));
                }
            } else if side.eq_ignore_ascii_case("BUY") {
                if let Some(qq) = quote_qty {
                    params.push(format!("quoteOrderQty={:.2}", qq));
                } else if let Some(q) = qty {
                    params.push(format!("quantity={}", format_step_str(q, step_size)));
                }
            } else if let Some(q) = qty {
                params.push(format!("quantity={}", format_step_str(q, step_size)));
            }

            let qs = params.join("&");
            let sig = hmac_sha256_hex(&cred.api_secret, &qs);
            let url = format!("{}/api/v3/order?{}&signature={}", binance_rest_base(), qs, sig);

            let http = egress.client_for(&cred_id);
            match http
                .post(&url)
                .header("X-MBX-APIKEY", &cred.api_key)
                .send()
                .await
            {
                Ok(resp) => {
                    let status_code = resp.status();
                    let body_text = resp.text().await.unwrap_or_default();
                    if status_code.is_success() {
                        let parsed_body = serde_json::from_str::<Value>(&body_text).ok();
                        let ex_oid = parsed_body
                            .as_ref()
                            .and_then(|v| v.get("orderId").map(|id| id.to_string()))
                            .unwrap_or_default();
                        info!(
                            "🚚 [transporter] Placed {} {} {} ({}) | bot={} | cid={} | oid={}",
                            side, order_type, pair, leg, bot_id, client_order_id, ex_oid
                        );
                        crate::wire::emit_bot_log(
                            &mut redis_conn,
                            &bot_id,
                            "ORDER",
                            "INFO",
                            &symbol,
                            format!(
                                "Exchange accepted {} {} ({}) · oid={}",
                                side, order_type, leg, ex_oid
                            ),
                        )
                        .await;
                        if let Ok(ev) = serde_json::to_string(&serde_json::json!({
                            "type": "ORDER_SUBMITTED",
                            "trade_id": trade_id,
                            "bot_id": bot_id,
                            "user_id": user_id,
                            "cred_id": cred_id,
                            "client_order_id": client_order_id,
                            "exchange_order_id": ex_oid,
                            "updated_at": chrono::Utc::now().timestamp()
                        })) {
                            xadd_json(&mut redis_conn, STREAM_DB_EVENTS, STREAM_DB_MAXLEN, &ev).await;
                        }

                        // Synchronous fill fast-path: Binance POST /api/v3/order (FULL response) already
                        // includes status, executedQty, cummulativeQuoteQty, and fills[] for MARKET &
                        // immediately-filled LIMIT orders. Publishing FillEvent here guarantees instant
                        // executor state transitions (PENDING -> OPEN -> Exit Engine armed) even if the
                        // User Data Stream WebSocket is disconnected or delayed. (executor deduplicates
                        // via KEY_CID_MAP deletion on FILLED.)
                        if let Some(ref v) = parsed_body {
                            let ex_status = v
                                .get("status")
                                .and_then(|s| s.as_str())
                                .unwrap_or("")
                                .to_uppercase();
                            let executed_qty = v
                                .get("executedQty")
                                .and_then(|s| s.as_str())
                                .and_then(|x| x.parse::<f64>().ok())
                                .unwrap_or(0.0);
                            let cum_quote = v
                                .get("cummulativeQuoteQty")
                                .and_then(|s| s.as_str())
                                .and_then(|x| x.parse::<f64>().ok())
                                .unwrap_or(0.0);
                            if matches!(ex_status.as_str(), "FILLED" | "PARTIALLY_FILLED")
                                && executed_qty > 0.0
                            {
                                let base_sym = symbol.to_uppercase().trim_end_matches("USDT").to_string();
                                let mut avg_px = if cum_quote > 0.0 {
                                    cum_quote / executed_qty
                                } else {
                                    0.0
                                };
                                let mut fee_usdt = 0.0f64;
                                let mut base_comm_qty = 0.0f64;

                                if let Some(fills) = v.get("fills").and_then(|f| f.as_array()) {
                                    let mut notional_sum = 0.0f64;
                                    let mut qty_sum = 0.0f64;
                                    for f in fills {
                                        let fp = f
                                            .get("price")
                                            .and_then(|s| s.as_str())
                                            .and_then(|x| x.parse::<f64>().ok())
                                            .unwrap_or(0.0);
                                        let fq = f
                                            .get("qty")
                                            .and_then(|s| s.as_str())
                                            .and_then(|x| x.parse::<f64>().ok())
                                            .unwrap_or(0.0);
                                        let fc = f
                                            .get("commission")
                                            .and_then(|s| s.as_str())
                                            .and_then(|x| x.parse::<f64>().ok())
                                            .unwrap_or(0.0);
                                        let fa = f
                                            .get("commissionAsset")
                                            .and_then(|s| s.as_str())
                                            .unwrap_or("")
                                            .to_uppercase();
                                        if fp > 0.0 && fq > 0.0 {
                                            notional_sum += fp * fq;
                                            qty_sum += fq;
                                        }
                                        if fc > 0.0 {
                                            if fa == "USDT" || fa == "USDC" {
                                                fee_usdt += fc;
                                            } else if fa == base_sym {
                                                base_comm_qty += fc;
                                                if fp > 0.0 {
                                                    fee_usdt += fc * fp;
                                                }
                                            } else if !fa.is_empty() {
                                                let px_raw: Option<Vec<u8>> = redis_conn
                                                    .get(key_price("binance", &fa))
                                                    .await
                                                    .ok()
                                                    .flatten();
                                                let mid = px_raw
                                                    .and_then(|b| decode_bin::<PriceTick>(&b).ok())
                                                    .map(|t| (t.bid + t.ask) * 0.5)
                                                    .unwrap_or(0.0);
                                                if mid > 0.0 && mid.is_finite() {
                                                    fee_usdt += fc * mid;
                                                }
                                            }
                                        }
                                    }
                                    if qty_sum > 0.0 && notional_sum > 0.0 {
                                        avg_px = notional_sum / qty_sum;
                                    }
                                }

                                let net_qty = if side.eq_ignore_ascii_case("BUY") {
                                    (executed_qty - base_comm_qty).max(0.0)
                                } else {
                                    executed_qty
                                };

                                let fill = FillEvent {
                                    v: WIRE_VERSION,
                                    cred_id: cred_id.clone(),
                                    exchange: exchange.clone(),
                                    symbol: base_sym,
                                    client_order_id: client_order_id.clone(),
                                    exchange_order_id: ex_oid.clone(),
                                    side: side.to_uppercase(),
                                    status: ex_status.clone(),
                                    executed_price: avg_px,
                                    gross_qty: executed_qty,
                                    net_qty,
                                    fee_usdt,
                                    error_msg: None,
                                    ts_ms: chrono::Utc::now().timestamp_millis(),
                                };
                                if let Ok(bytes) = encode_bin(&fill) {
                                    xadd_bin(&mut redis_conn, STREAM_EXEC_FILLS, STREAM_EXEC_MAXLEN, &bytes).await;
                                }
                                if let Ok(ev) = serde_json::to_string(&serde_json::json!({
                                    "type": "ORDER_UPDATED",
                                    "client_order_id": client_order_id,
                                    "exchange_order_id": ex_oid,
                                    "status": ex_status,
                                    "executed_qty": executed_qty,
                                    "avg_price": avg_px,
                                    "fee_usdt": fee_usdt,
                                    "updated_at": chrono::Utc::now().timestamp()
                                })) {
                                    xadd_json(&mut redis_conn, STREAM_DB_EVENTS, STREAM_DB_MAXLEN, &ev).await;
                                }
                            }
                        }
                    } else {
                        let msg = serde_json::from_str::<Value>(&body_text)
                            .ok()
                            .and_then(|v| v.get("msg").and_then(|m| m.as_str()).map(|s| s.to_string()))
                            .unwrap_or_else(|| format!("HTTP {}: {}", status_code, body_text));
                        warn!(
                            "⚠️ [transporter] Exchange rejected {} {} | cid={} | {}",
                            side, pair, client_order_id, msg
                        );
                        crate::wire::emit_bot_log(
                            &mut redis_conn,
                            &bot_id,
                            "ORDER",
                            "ERROR",
                            &symbol,
                            format!("Exchange rejected {} {}: {}", side, order_type, msg),
                        )
                        .await;
                        publish_sync_reject(
                            &mut redis_conn,
                            &cred_id,
                            &exchange,
                            &symbol,
                            &client_order_id,
                            &side,
                            msg,
                        )
                        .await;
                    }
                }
                Err(e) => {
                    let msg = format!("Network error submitting order: {}", e);
                    error!("❌ [transporter] {}", msg);
                    publish_sync_reject(
                        &mut redis_conn,
                        &cred_id,
                        &exchange,
                        &symbol,
                        &client_order_id,
                        &side,
                        msg,
                    )
                    .await;
                }
            }
        }
        TransporterCommand::CancelOrder {
            cred_id,
            exchange,
            symbol,
            client_order_id,
            ..
        } => {
            if exchange.eq_ignore_ascii_case("demo") {
                if let Some((_, resting)) = demo_book.remove(&client_order_id) {
                    info!(
                        "🧪 [transporter:demo] Canceled resting LIMIT GTC {} {} | cid={}",
                        resting.side, resting.symbol, client_order_id
                    );
                    publish_demo_terminal_status(
                        &mut redis_conn,
                        &resting.cred_id,
                        &resting.symbol,
                        &client_order_id,
                        &resting.side,
                        "CANCELED",
                        "Demo resting LIMIT GTC canceled".to_string(),
                    )
                    .await;
                } else {
                    // Order is not in in-memory `demo_book` (e.g. after a transporter restart).
                    // Emit terminal CANCELED anyway so executor releases reserved_usdt & cleans Postgres.
                    warn!(
                        "🧪 [transporter:demo] CancelOrder for absent resting order {} ({}) — emitting reconciled CANCELED",
                        client_order_id, symbol
                    );
                    publish_demo_terminal_status(
                        &mut redis_conn,
                        &cred_id,
                        &symbol,
                        &client_order_id,
                        "BUY",
                        "CANCELED",
                        "Demo resting LIMIT GTC reconciled cancel".to_string(),
                    )
                    .await;
                }
                return;
            }
            if let Ok(cred) = resolve_cred(&cred_id, &cred_cache, &mut redis_conn).await {
                let pair = format!("{}USDT", symbol.to_uppercase().trim_end_matches("USDT"));
                let ts = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap()
                    .as_millis();
                let qs = format!(
                    "symbol={}&origClientOrderId={}&recvWindow=5000&timestamp={}",
                    pair, client_order_id, ts
                );
                let sig = hmac_sha256_hex(&cred.api_secret, &qs);
                let url = format!("{}/api/v3/order?{}&signature={}", binance_rest_base(), qs, sig);
                let http = egress.client_for(&cred_id);
                if let Ok(resp) = http
                    .delete(&url)
                    .header("X-MBX-APIKEY", &cred.api_key)
                    .send()
                    .await
                {
                    if !resp.status().is_success() {
                        if let Ok(body) = resp.text().await {
                            // Binance -2011 = Unknown order sent (already canceled/expired on exchange)
                            if body.contains("-2011") {
                                warn!(
                                    "⚠️ [transporter] CancelOrder {} {} returned -2011 (already gone) — emitting reconciled CANCELED",
                                    pair, client_order_id
                                );
                                let ev = FillEvent {
                                    v: WIRE_VERSION,
                                    cred_id: cred_id.clone(),
                                    exchange: exchange.clone(),
                                    symbol: symbol.clone(),
                                    client_order_id: client_order_id.clone(),
                                    exchange_order_id: String::new(),
                                    side: "BUY".to_string(),
                                    status: "CANCELED".to_string(),
                                    executed_price: 0.0,
                                    gross_qty: 0.0,
                                    net_qty: 0.0,
                                    fee_usdt: 0.0,
                                    error_msg: Some("Binance -2011 unknown order (reconciled cancel)".to_string()),
                                    ts_ms: chrono::Utc::now().timestamp_millis(),
                                };
                                if let Ok(bytes) = encode_bin(&ev) {
                                    xadd_bin(&mut redis_conn, STREAM_EXEC_FILLS, STREAM_EXEC_MAXLEN, &bytes).await;
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

pub async fn run() {
    let redis_url = env::var("REDIS_URL").unwrap_or_else(|_| "redis://127.0.0.1:6379/0".to_string());
    let egress = Arc::new(EgressPool::from_env());
    let cred_cache: Arc<DashMap<String, DecryptedCred>> = Arc::new(DashMap::new());
    info!(
        "⚡ [ZADBOLT transporter] Exchange HTTP Gateway ready | Redis={} | egress_ips={}",
        redis_url,
        egress.clients.len()
    );

    let client = redis::Client::open(redis_url.as_str()).expect("Invalid REDIS_URL");
    let cmd_conn = client
        .get_connection_manager()
        .await
        .expect("Failed to connect Redis");

    // Sync Binance server clock offset on boot + every 15m to prevent -1021 timestamp errors
    sync_binance_time_offset().await;
    tokio::spawn(async move {
        let mut iv = tokio::time::interval(Duration::from_secs(900));
        iv.tick().await;
        loop {
            iv.tick().await;
            sync_binance_time_offset().await;
        }
    });

    // Background queue drainer (`zb:queue:transporter`) using its own dedicated Redis connection
    let demo_book: DemoOrderBook = Arc::new(DashMap::new());

    // 500ms virtual Demo resting LIMIT GTC orderbook matcher
    {
        let db_match = demo_book.clone();
        let mut match_conn = cmd_conn.clone();
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(Duration::from_millis(500)).await;
                if db_match.is_empty() {
                    continue;
                }
                let snapshot: Vec<DemoRestingOrder> =
                    db_match.iter().map(|e| e.value().clone()).collect();
                for ord in snapshot {
                    if ord.created_at.elapsed().as_secs() >= DEMO_RESTING_ORDER_MAX_AGE_SECS {
                        if db_match.remove(&ord.client_order_id).is_some() {
                            warn!(
                                "🧹 [transporter:demo] Evicted stale resting LIMIT GTC {} {} (age >= 24h) | cid={}",
                                ord.side, ord.symbol, ord.client_order_id
                            );
                        }
                        continue;
                    }
                    let Some(tick) = fetch_live_binance_tick(&mut match_conn, &ord.symbol).await else {
                        continue;
                    };
                    let is_buy = ord.side.eq_ignore_ascii_case("BUY");
                    let px = if is_buy {
                        if tick.ask > 0.0 { tick.ask } else { tick.bid }
                    } else if tick.bid > 0.0 {
                        tick.bid
                    } else {
                        tick.ask
                    };
                    if px <= 0.0 {
                        continue;
                    }
                    let hit = if is_buy {
                        px <= ord.limit_price
                    } else {
                        px >= ord.limit_price
                    };
                    if hit && db_match.remove(&ord.client_order_id).is_some() {
                        execute_demo_order(
                            &mut match_conn,
                            &db_match,
                            &ord.cred_id,
                            &ord.user_id,
                            &ord.symbol,
                            &ord.side,
                            "LIMIT",
                            &ord.client_order_id,
                            ord.qty,
                            ord.quote_qty,
                            Some(ord.limit_price),
                            Some(ord.limit_price),
                        )
                        .await;
                    }
                }
            }
        });
    }

    // Durable Redis Stream consumer (`zb:xstream:transporter:cmd`) — zero dropped orders across restarts.
    // IMPORTANT: Uses its own dedicated Redis connection so `XREADGROUP BLOCK` NEVER stalls `cmd_conn`.
    {
        let s_client = client.clone();
        let nonblock_conn = cmd_conn.clone();
        let egress_s = egress.clone();
        let cache_s = cred_cache.clone();
        let demo_s = demo_book.clone();
        tokio::spawn(async move {
            const GRP: &str = "transporters";
            const CONSUMER: &str = "transporter_1";
            let mut stream_conn = match s_client.get_connection_manager().await {
                Ok(c) => c,
                Err(e) => {
                    error!("❌ [transporter] Dedicated cmd-stream Redis connect failed: {}", e);
                    return;
                }
            };
            xgroup_ensure(&mut stream_conn, STREAM_TRANSPORTER_CMD, GRP).await;
            let mut draining_pending = true;
            info!(
                "⚡ [transporter] Consuming durable Redis Stream {} (group={})",
                STREAM_TRANSPORTER_CMD, GRP
            );
            loop {
                let start_id = if draining_pending { "0" } else { ">" };
                let block_ms = if draining_pending { 0 } else { 2000 };
                match xread_group_bytes(
                    &mut stream_conn,
                    STREAM_TRANSPORTER_CMD,
                    GRP,
                    CONSUMER,
                    "data",
                    start_id,
                    20,
                    block_ms,
                )
                .await
                {
                    Ok(entries) if !entries.is_empty() => {
                        for (entry_id, bytes) in entries {
                            if let Ok(cmd) = decode_bin::<TransporterCommand>(&bytes) {
                                let c_conn = nonblock_conn.clone();
                                let mut ack_conn = nonblock_conn.clone();
                                let eg = egress_s.clone();
                                let cc = cache_s.clone();
                                let db = demo_s.clone();
                                tokio::spawn(async move {
                                    execute_command(cmd, eg, cc, db, c_conn).await;
                                    xack_ids(&mut ack_conn, STREAM_TRANSPORTER_CMD, GRP, &[entry_id]).await;
                                });
                            } else {
                                let mut ack_conn = nonblock_conn.clone();
                                xack_ids(&mut ack_conn, STREAM_TRANSPORTER_CMD, GRP, &[entry_id]).await;
                            }
                        }
                    }
                    Ok(_) => {
                        if draining_pending {
                            draining_pending = false;
                        }
                    }
                    Err(e) => {
                        warn!("⚠️ [transporter] XREADGROUP error: {}", e);
                        xgroup_ensure(&mut stream_conn, STREAM_TRANSPORTER_CMD, GRP).await;
                        tokio::time::sleep(Duration::from_secs(2)).await;
                    }
                }
            }
        });
    }

    // Lightweight PubSub listener for credential cache invalidation (`zb:pub:bots:exec_updated`)
    loop {
        let mut pubsub = match client.get_async_pubsub().await {
            Ok(p) => p,
            Err(e) => {
                error!("❌ [transporter] PubSub connect failed: {}. Retrying...", e);
                tokio::time::sleep(Duration::from_secs(2)).await;
                continue;
            }
        };
        let _ = pubsub.subscribe(CH_BOTS_EXEC_UPDATED).await;

        let mut stream = pubsub.on_message();
        while let Some(msg) = stream.next().await {
            if msg.get_channel_name() == CH_BOTS_EXEC_UPDATED {
                cred_cache.clear();
            }
        }
        warn!("⚠️ [transporter] PubSub disconnected. Reconnecting...");
        tokio::time::sleep(Duration::from_secs(2)).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rounds_step_and_tick_size_down_cleanly() {
        assert_eq!(format_step_str(525.486075, 0.1), "525.4");
        assert_eq!(format_step_str(0.095159, 0.0001), "0.0951");
        assert_eq!(format_step_str(12.999, 1.0), "12");
    }
}
