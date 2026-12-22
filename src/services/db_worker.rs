use crate::crypto::hmac_sha256_hex;
use crate::wire::{
    encode_bin, key_bot_wallet, key_live_trades, key_live_trades_by_sym, xack_ids, xgroup_ensure,
    xread_group_bytes, LiveTrade, SignalEvent, SignalTarget, STREAM_DB_EVENTS,
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use dashmap::DashMap;
use futures_util::{SinkExt, StreamExt};
use mongodb::bson::{doc, DateTime as BsonDateTime, Document};
use mongodb::options::IndexOptions;
use mongodb::{Client as MongoClient, Collection, IndexModel};
use redis::AsyncCommands;
use serde::Deserialize;
use sqlx::postgres::PgPoolOptions;
use sqlx::PgPool;
use std::collections::HashMap;
use std::env;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::net::TcpListener;
use tokio::sync::mpsc;
use tokio_tungstenite::accept_hdr_async;
use tokio_tungstenite::tungstenite::handshake::server::{ErrorResponse, Request, Response};
use tokio_tungstenite::tungstenite::http::StatusCode;
use tokio_tungstenite::tungstenite::protocol::Message;
use tracing::{error, info, warn};
use uuid::Uuid;

#[derive(Clone, Default)]
struct WsHub {
    clients: Arc<DashMap<String, Vec<mpsc::Sender<String>>>>,
}

impl WsHub {
    fn register(&self, user_id: &str) -> mpsc::Receiver<String> {
        let (tx, rx) = mpsc::channel::<String>(64);
        self.clients
            .entry(user_id.to_string())
            .or_default()
            .push(tx);
        rx
    }

    /// Non-blocking fan-out to all active sockets for `user_id`.
    /// Drops slow/closed receivers so a stalled browser NEVER stalls DB commits.
    fn publish_to_user(&self, user_id: &str, payload: String) {
        if user_id.is_empty() {
            return;
        }
        if let Some(mut entry) = self.clients.get_mut(user_id) {
            entry.retain(|tx| match tx.try_send(payload.clone()) {
                Ok(()) => true,
                Err(mpsc::error::TrySendError::Full(_)) => true,
                Err(mpsc::error::TrySendError::Closed(_)) => false,
            });
            if entry.is_empty() {
                drop(entry);
                self.clients.remove(user_id);
            }
        }
    }
}

fn ws_signing_secret() -> Option<String> {
    env::var("CREDENTIALS_ENCRYPTION_KEY")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .or_else(|| {
            env::var("NEXTAUTH_SECRET")
                .ok()
                .filter(|s| !s.trim().is_empty())
        })
}

/// Verifies `<userId_b64url>.<exp_unix_sec>.<hmac_sha256_hex>` signed by Next.js `/api/ws-token`.
fn verify_ws_token(token: &str) -> Option<String> {
    let secret = ws_signing_secret()?;
    let mut parts = token.split('.');
    let uid_b64 = parts.next()?;
    let exp_str = parts.next()?;
    let sig_hex = parts.next()?;
    if parts.next().is_some() {
        return None;
    }
    let exp: i64 = exp_str.parse().ok()?;
    let now = chrono::Utc::now().timestamp();
    if exp < now {
        return None;
    }
    let expected = hmac_sha256_hex(&secret, &format!("{}.{}", uid_b64, exp_str));
    if expected.len() != sig_hex.len()
        || !expected
            .bytes()
            .zip(sig_hex.bytes())
            .all(|(a, b)| a.eq_ignore_ascii_case(&b))
    {
        return None;
    }
    let uid_bytes = URL_SAFE_NO_PAD.decode(uid_b64).ok()?;
    let uid = String::from_utf8(uid_bytes).ok()?;
    if uid.trim().is_empty() {
        return None;
    }
    Some(uid)
}

fn extract_query_param(query: &str, key: &str) -> Option<String> {
    for pair in query.split('&') {
        let mut kv = pair.splitn(2, '=');
        if let (Some(k), Some(v)) = (kv.next(), kv.next()) {
            if k == key && !v.is_empty() {
                return Some(v.to_string());
            }
        }
    }
    None
}

fn spawn_ws_hub(hub: WsHub) {
    let bind_addr = env::var("DB_WS_BIND").unwrap_or_else(|_| "0.0.0.0:8787".to_string());
    tokio::spawn(async move {
        let listener = match TcpListener::bind(&bind_addr).await {
            Ok(l) => {
                info!("🌐 [db_worker] Real-time WebSocket hub listening on ws://{}", bind_addr);
                l
            }
            Err(e) => {
                warn!("⚠️ [db_worker] Could not bind WS hub on {}: {} (continuing DB-only)", bind_addr, e);
                return;
            }
        };

        loop {
            let Ok((stream, _peer)) = listener.accept().await else {
                continue;
            };
            let hub_clone = hub.clone();
            tokio::spawn(async move {
                let mut authed_uid: Option<String> = None;
                let ws_res = accept_hdr_async(stream, |req: &Request, resp: Response| {
                    let token = req
                        .uri()
                        .query()
                        .and_then(|q| extract_query_param(q, "token"));
                    if let Some(uid) = token.as_deref().and_then(verify_ws_token) {
                        authed_uid = Some(uid);
                        Ok(resp)
                    } else {
                        let mut err = ErrorResponse::new(Some("Unauthorized".to_string()));
                        *err.status_mut() = StatusCode::UNAUTHORIZED;
                        Err(err)
                    }
                })
                .await;

                let (Ok(ws_stream), Some(user_id)) = (ws_res, authed_uid) else {
                    return;
                };

                let (mut ws_tx, mut ws_rx) = ws_stream.split();
                let mut rx = hub_clone.register(&user_id);

                let hello = serde_json::json!({
                    "type": "CONNECTED",
                    "userId": &user_id,
                    "ts": chrono::Utc::now().timestamp()
                });
                let _ = ws_tx.send(Message::Text(hello.to_string().into())).await;

                let mut ping_iv = tokio::time::interval(Duration::from_secs(30));
                ping_iv.tick().await;

                loop {
                    tokio::select! {
                        maybe_out = rx.recv() => {
                            let Some(msg) = maybe_out else { break; };
                            if ws_tx.send(Message::Text(msg.into())).await.is_err() {
                                break;
                            }
                        }
                        _ = ping_iv.tick() => {
                            if ws_tx.send(Message::Ping(vec![].into())).await.is_err() {
                                break;
                            }
                        }
                        maybe_in = ws_rx.next() => {
                            match maybe_in {
                                Some(Ok(Message::Ping(p))) => {
                                    let _ = ws_tx.send(Message::Pong(p)).await;
                                }
                                Some(Ok(Message::Close(_))) | Some(Err(_)) | None => break,
                                _ => {}
                            }
                        }
                    }
                }
            });
        }
    });
}

fn extract_mongo_db_name(uri: &str) -> String {
    if let Ok(explicit) = env::var("MONGODB_DB") {
        if !explicit.trim().is_empty() {
            return explicit.trim().to_string();
        }
    }
    if let Some(after_scheme) = uri.split("://").nth(1) {
        if let Some(path_part) = after_scheme.split('/').nth(1) {
            let db = path_part.split('?').next().unwrap_or("").trim();
            if !db.is_empty() {
                return db.to_string();
            }
        }
    }
    "zadmarketplace".to_string()
}

async fn flush_bot_logs(
    coll: &Collection<Document>,
    pending: &mut HashMap<String, Vec<Document>>,
) {
    if pending.is_empty() {
        return;
    }
    let drained: Vec<(String, Vec<Document>)> = pending.drain().collect();
    let now_bson = BsonDateTime::now();
    for (bot_id, batch) in drained {
        if batch.is_empty() {
            continue;
        }
        if let Err(e) = coll
            .update_one(
                doc! { "_id": &bot_id },
                doc! {
                    "$push": {
                        "logs": {
                            "$each": batch,
                            "$slice": -1000
                        }
                    },
                    "$set": { "updatedAt": now_bson }
                },
            )
            .upsert(true)
            .await
        {
            warn!("⚠️ [db_worker] Failed to flush bot_logs for {}: {}", bot_id, e);
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(tag = "type")]
enum DbEventEnvelope {
    #[serde(rename = "SIGNAL_EMITTED")]
    SignalEmitted { signal: SignalEvent },
    #[serde(rename = "TRADE_CREATED")]
    TradeCreated {
        trade_id: String,
        bot_id: String,
        user_id: String,
        cred_id: Option<String>,
        exchange: String,
        symbol: String,
        side: String,
        entry_price: f64,
        notional_usdt: f64,
        opened_at: i64,
    },
    #[serde(rename = "TRADE_OPENED")]
    TradeOpened {
        trade_id: String,
        entry_price: f64,
        qty: f64,
        fee_usdt: f64,
        opened_at: i64,
        #[serde(default)]
        meta: Option<serde_json::Value>,
    },
    #[serde(rename = "TRADE_AVERAGED")]
    TradeAveraged {
        trade_id: String,
        entry_price: f64,
        qty: f64,
        remaining_qty: f64,
        notional_usdt: f64,
        fee_usdt: f64,
        #[serde(default)]
        meta: Option<serde_json::Value>,
    },
    #[serde(rename = "TRADE_META_UPDATED")]
    TradeMetaUpdated {
        trade_id: String,
        meta: serde_json::Value,
    },
    #[serde(rename = "TRADE_CLOSED")]
    TradeClosed {
        trade_id: String,
        exit_price: f64,
        realized_pnl_usdt: f64,
        realized_pnl_pct: f64,
        fee_usdt: f64,
        exit_reason: String,
        closed_at: i64,
        #[serde(default)]
        exit_latency_ms: Option<i64>,
    },
    #[serde(rename = "TRADE_FAILED")]
    TradeFailed {
        trade_id: String,
        reason: String,
        closed_at: i64,
    },
    #[serde(rename = "ORDER_CREATED")]
    OrderCreated {
        trade_id: String,
        bot_id: String,
        user_id: String,
        cred_id: Option<String>,
        exchange: String,
        symbol: String,
        side: String,
        order_type: String,
        leg: String,
        client_order_id: String,
        price: f64,
        qty: f64,
        created_at: i64,
    },
    #[serde(rename = "ORDER_SUBMITTED")]
    OrderSubmitted {
        client_order_id: String,
        exchange_order_id: String,
        updated_at: i64,
    },
    #[serde(rename = "ORDER_UPDATED")]
    OrderUpdated {
        client_order_id: String,
        exchange_order_id: String,
        status: String,
        executed_qty: f64,
        avg_price: f64,
        fee_usdt: f64,
        updated_at: i64,
    },
    #[serde(rename = "BOT_LOG")]
    BotLog {
        bot_id: String,
        ts: i64,
        stage: String,
        level: String,
        #[serde(default)]
        sym: String,
        msg: String,
    },
    #[serde(rename = "BALANCE_UPDATED")]
    BalanceUpdated {
        integration_id: String,
        user_id: String,
        exchange: String,
        balances: HashMap<String, f64>,
        updated_at: i64,
    },
    #[serde(rename = "SETUP_ARMED")]
    SetupArmed {
        bot_id: String,
        user_id: String,
        symbol: String,
        setup_price: f64,
        entry_workflow_id: String,
        armed_at: i64,
        expires_at: i64,
    },
    #[serde(rename = "SETUP_EXPIRED")]
    SetupExpired {
        bot_id: String,
        user_id: String,
        symbol: String,
        #[serde(default)]
        reason: String,
    },
    #[serde(rename = "BOT_STATUS_CHANGED")]
    BotStatusChanged {
        bot_id: String,
        user_id: String,
        status: String,
        #[serde(default)]
        reason: Option<String>,
    },
    #[serde(rename = "INTEGRATION_STATUS_CHANGED")]
    IntegrationStatusChanged {
        integration_id: String,
        user_id: String,
        exchange: String,
        status: String,
        #[serde(default)]
        reason: Option<String>,
    },
}

async fn ensure_tables(pool: &PgPool) {
    let stmts = [
        r#"
        CREATE TABLE IF NOT EXISTS signals (
            id UUID PRIMARY KEY,
            dedup_key TEXT NOT NULL UNIQUE,
            workflow_id TEXT NOT NULL,
            workflow_version INT NOT NULL DEFAULT 1,
            owner_id TEXT NOT NULL,
            exchange TEXT NOT NULL DEFAULT 'binance',
            symbol TEXT NOT NULL,
            side TEXT NOT NULL,
            price DOUBLE PRECISION NOT NULL,
            suggested_sl DOUBLE PRECISION,
            suggested_tps JSONB NOT NULL DEFAULT '[]'::jsonb,
            indicators JSONB NOT NULL DEFAULT '{}'::jsonb,
            emitted_at BIGINT NOT NULL
        )
        "#,
        r#"
        CREATE TABLE IF NOT EXISTS trades (
            id UUID PRIMARY KEY,
            bot_id UUID NOT NULL,
            user_id TEXT NOT NULL,
            credential_id UUID,
            exchange TEXT NOT NULL DEFAULT 'binance',
            symbol TEXT NOT NULL,
            side TEXT NOT NULL,
            status TEXT NOT NULL DEFAULT 'PENDING',
            entry_price DOUBLE PRECISION NOT NULL DEFAULT 0,
            exit_price DOUBLE PRECISION,
            qty DOUBLE PRECISION NOT NULL DEFAULT 0,
            remaining_qty DOUBLE PRECISION NOT NULL DEFAULT 0,
            notional_usdt DOUBLE PRECISION NOT NULL DEFAULT 0,
            realized_pnl_usdt DOUBLE PRECISION NOT NULL DEFAULT 0,
            realized_pnl_pct DOUBLE PRECISION NOT NULL DEFAULT 0,
            fee_usdt DOUBLE PRECISION NOT NULL DEFAULT 0,
            exit_reason TEXT,
            meta JSONB NOT NULL DEFAULT '{}'::jsonb,
            opened_at BIGINT NOT NULL,
            closed_at BIGINT
        )
        "#,
        r#"
        CREATE TABLE IF NOT EXISTS orders (
            id UUID PRIMARY KEY,
            trade_id UUID NOT NULL,
            bot_id UUID NOT NULL,
            user_id TEXT NOT NULL,
            credential_id UUID,
            exchange TEXT NOT NULL DEFAULT 'binance',
            symbol TEXT NOT NULL,
            side TEXT NOT NULL,
            order_type TEXT NOT NULL,
            leg TEXT NOT NULL DEFAULT 'ENTRY',
            client_order_id TEXT NOT NULL UNIQUE,
            exchange_order_id TEXT,
            status TEXT NOT NULL DEFAULT 'PENDING',
            price DOUBLE PRECISION NOT NULL DEFAULT 0,
            qty DOUBLE PRECISION NOT NULL DEFAULT 0,
            executed_qty DOUBLE PRECISION NOT NULL DEFAULT 0,
            avg_price DOUBLE PRECISION NOT NULL DEFAULT 0,
            fee_usdt DOUBLE PRECISION NOT NULL DEFAULT 0,
            error_msg TEXT,
            created_at BIGINT NOT NULL,
            updated_at BIGINT NOT NULL
        )
        "#,
        "CREATE INDEX IF NOT EXISTS idx_trades_bot_status ON trades (bot_id, status)",
        "CREATE INDEX IF NOT EXISTS idx_orders_trade ON orders (trade_id)",
        "CREATE INDEX IF NOT EXISTS idx_orders_bot_time ON orders (bot_id, created_at DESC)",
    ];
    for sql in stmts {
        if let Err(e) = sqlx::query(sql).execute(pool).await {
            warn!("⚠️ [db_worker] Schema init warning: {}", e);
        }
    }
}

#[derive(sqlx::FromRow)]
struct OpenTradeRow {
    id: Uuid,
    bot_id: Uuid,
    user_id: String,
    credential_id: Option<Uuid>,
    exchange: String,
    symbol: String,
    side: String,
    entry_price: f64,
    qty: f64,
    remaining_qty: f64,
    notional_usdt: f64,
    fee_usdt: f64,
    meta: serde_json::Value,
    opened_at: i64,
}

#[derive(Debug, Default, Deserialize)]
struct PersistedTradeMeta {
    #[serde(default)]
    stop_loss_price: Option<f64>,
    #[serde(default)]
    take_profits: Vec<SignalTarget>,
    #[serde(default)]
    tp_filled_levels: Vec<u8>,
    #[serde(default)]
    trailing_activated: bool,
    #[serde(default)]
    trailing_floor_price: Option<f64>,
    #[serde(default)]
    peak_price: Option<f64>,
    #[serde(default)]
    ttl_deadline: Option<i64>,
}

/// On boot, `db_worker` hydrates any `OPEN` trades from PostgreSQL into Redis
/// so `executor` survives restarts without EVER touching PostgreSQL.
async fn hydrate_open_trades_to_redis(
    pool: &PgPool,
    redis_conn: &mut redis::aio::ConnectionManager,
) {
    let rows: Vec<OpenTradeRow> = match sqlx::query_as(
        r#"
        SELECT id, bot_id, user_id, credential_id, exchange, symbol, side,
               entry_price, qty, remaining_qty, notional_usdt, fee_usdt, meta, opened_at
        FROM trades
        WHERE status = 'OPEN'
        "#,
    )
    .fetch_all(pool)
    .await
    {
        Ok(r) => r,
        Err(e) => {
            warn!("⚠️ [db_worker] Open trades hydration skipped: {}", e);
            return;
        }
    };

    let mut count = 0usize;
    for r in rows {
        let tid = r.id.to_string();
        let bid = r.bot_id.to_string();
        let exists: bool = redis_conn
            .hexists(key_live_trades(&bid), &tid)
            .await
            .unwrap_or(false);
        if exists {
            continue;
        }
        let parsed_meta: PersistedTradeMeta =
            serde_json::from_value(r.meta.clone()).unwrap_or_default();
        let lt = LiveTrade {
            trade_id: tid.clone(),
            bot_id: bid.clone(),
            user_id: r.user_id,
            cred_id: r.credential_id.map(|c| c.to_string()).unwrap_or_default(),
            exchange: r.exchange,
            symbol: r.symbol.clone(),
            side: r.side,
            status: "OPEN".to_string(),
            entry_order_type: "MARKET".to_string(),
            entry_client_order_id: String::new(),
            entry_price: r.entry_price,
            gross_qty: r.qty,
            net_qty: r.qty,
            remaining_qty: r.remaining_qty,
            notional_usdt: r.notional_usdt,
            fee_usdt: r.fee_usdt,
            stop_loss_price: parsed_meta.stop_loss_price,
            take_profits: parsed_meta.take_profits,
            tp_filled_levels: parsed_meta.tp_filled_levels,
            trailing_activated: parsed_meta.trailing_activated,
            trailing_floor_price: parsed_meta.trailing_floor_price,
            peak_price: parsed_meta.peak_price.unwrap_or(r.entry_price).max(r.entry_price),
            opened_at: r.opened_at,
            ttl_deadline: parsed_meta.ttl_deadline,
        };
        if let Ok(bytes) = encode_bin(&lt) {
            let _: redis::RedisResult<()> = redis_conn.hset(key_live_trades(&bid), &tid, bytes).await;
            let _: redis::RedisResult<()> = redis_conn
                .sadd(key_live_trades_by_sym(&r.symbol), format!("{}:{}", bid, tid))
                .await;
            let _: redis::RedisResult<()> = redis::cmd("HINCRBYFLOAT")
                .arg(key_bot_wallet(&bid))
                .arg("used_usdt")
                .arg(r.notional_usdt)
                .query_async(redis_conn)
                .await;
            let _: redis::RedisResult<()> = redis::cmd("HINCRBY")
                .arg(key_bot_wallet(&bid))
                .arg(format!("open:{}", r.symbol.to_uppercase()))
                .arg(1)
                .query_async(redis_conn)
                .await;
            count += 1;
        }
    }
    if count > 0 {
        info!("♻️ [db_worker] Hydrated {} OPEN trade(s) from PostgreSQL into Redis", count);
    }
}

async fn persist_signal(pool: &PgPool, sig: &SignalEvent) {
    let id = Uuid::parse_str(&sig.signal_id).unwrap_or_else(|_| Uuid::new_v4());
    let tps_json = serde_json::to_value(&sig.suggested_tps).unwrap_or(serde_json::json!([]));
    let ind_map: HashMap<&str, f64> = sig.indicators.iter().map(|(k, v)| (k.as_str(), *v)).collect();
    let ind_json = serde_json::to_value(&ind_map).unwrap_or(serde_json::json!({}));

    if let Err(e) = sqlx::query(
        r#"
        INSERT INTO signals (
            id, dedup_key, workflow_id, workflow_version, owner_id,
            exchange, symbol, side, price, suggested_sl,
            suggested_tps, indicators, emitted_at
        )
        VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)
        ON CONFLICT (dedup_key) DO NOTHING
        "#,
    )
    .bind(id)
    .bind(&sig.dedup_key)
    .bind(&sig.workflow_id)
    .bind(sig.workflow_version as i32)
    .bind(&sig.owner_id)
    .bind(&sig.exchange)
    .bind(&sig.symbol)
    .bind(&sig.side)
    .bind(sig.price)
    .bind(sig.suggested_sl)
    .bind(tps_json)
    .bind(ind_json)
    .bind(sig.emitted_at)
    .execute(pool)
    .await
    {
        error!("❌ [db_worker] Failed to insert signal {}: {}", sig.signal_id, e);
    }
}

pub async fn run() {
    let redis_url = env::var("REDIS_URL").unwrap_or_else(|_| "redis://127.0.0.1:6379/0".to_string());
    let db_url = env::var("DATABASE_URL").unwrap_or_default();

    let client = redis::Client::open(redis_url.as_str()).expect("Invalid REDIS_URL");
    let mut conn = client
        .get_connection_manager()
        .await
        .expect("Failed to connect Redis");

    let pg_pool = if !db_url.trim().is_empty() {
        match PgPoolOptions::new()
            .max_connections(5)
            .acquire_timeout(Duration::from_secs(5))
            .connect(&db_url)
            .await
        {
            Ok(pool) => {
                ensure_tables(&pool).await;
                hydrate_open_trades_to_redis(&pool, &mut conn).await;
                info!("✅ [db_worker] Connected to PostgreSQL & ensured tables");
                Some(pool)
            }
            Err(e) => {
                warn!("⚠️ [db_worker] PostgreSQL deferred: {}", e);
                None
            }
        }
    } else {
        warn!("⚠️ [db_worker] DATABASE_URL not set; running in log-only mode");
        None
    };

    let mongo_uri = env::var("MONGODB_URI").unwrap_or_default();
    let (bot_logs_coll, trading_wallets_coll): (
        Option<Collection<Document>>,
        Option<Collection<Document>>,
    ) = if !mongo_uri.trim().is_empty() {
        match MongoClient::with_uri_str(&mongo_uri).await {
            Ok(mc) => {
                let db_name = extract_mongo_db_name(&mongo_uri);
                let db = mc.database(&db_name);
                let logs_coll = db.collection::<Document>("bot_logs");
                let ttl_idx = IndexModel::builder()
                    .keys(doc! { "updatedAt": 1 })
                    .options(
                        IndexOptions::builder()
                            .expire_after(Duration::from_secs(30 * 86400))
                            .build(),
                    )
                    .build();
                let _ = logs_coll.create_index(ttl_idx).await;

                let wallets_coll = db.collection::<Document>("trading_wallets");
                let uniq_idx = IndexModel::builder()
                    .keys(doc! { "integrationId": 1 })
                    .options(IndexOptions::builder().unique(true).build())
                    .build();
                let user_idx = IndexModel::builder().keys(doc! { "userId": 1 }).build();
                let _ = wallets_coll.create_index(uniq_idx).await;
                let _ = wallets_coll.create_index(user_idx).await;

                info!("✅ [db_worker] Connected to MongoDB `{}` (`bot_logs` + `trading_wallets`)", db_name);
                (Some(logs_coll), Some(wallets_coll))
            }
            Err(e) => {
                warn!("⚠️ [db_worker] MongoDB deferred: {}", e);
                (None, None)
            }
        }
    } else {
        warn!("⚠️ [db_worker] MONGODB_URI not set; bot_logs & trading_wallets persistence disabled");
        (None, None)
    };

    // Real-time authenticated WebSocket hub (non-blocking bounded fan-out per user)
    let ws_hub = WsHub::default();
    spawn_ws_hub(ws_hub.clone());

    // Lightweight ownership & routing caches so every WS event carries full routing context
    // without any extra DB queries.
    let mut bot_owners: HashMap<String, String> = HashMap::new();
    // trade_id -> (user_id, bot_id, symbol)
    let mut trade_ctx: HashMap<String, (String, String, String)> = HashMap::new();
    // client_order_id -> (user_id, trade_id, bot_id, symbol)
    let mut order_ctx: HashMap<String, (String, String, String, String)> = HashMap::new();
    if let Some(pool) = &pg_pool {
        if let Ok(rows) = sqlx::query_as::<_, (Uuid, String)>("SELECT id, user_id FROM bots")
            .fetch_all(pool)
            .await
        {
            for (bid, uid) in rows {
                bot_owners.insert(bid.to_string(), uid);
            }
        }
        if let Ok(rows) = sqlx::query_as::<_, (Uuid, Uuid, String, String)>(
            "SELECT id, bot_id, user_id, symbol FROM trades WHERE status IN ('PENDING','OPEN')",
        )
        .fetch_all(pool)
        .await
        {
            for (tid, bid, uid, sym) in rows {
                trade_ctx.insert(tid.to_string(), (uid, bid.to_string(), sym));
            }
        }
    }

    let mut pending_logs: HashMap<String, Vec<Document>> = HashMap::new();
    let mut pending_log_count: usize = 0;
    let mut last_log_flush = Instant::now();
    let mut log_seq: u64 = 0;

    const DB_GROUP: &str = "db_workers";
    const DB_CONSUMER: &str = "db_worker_1";
    xgroup_ensure(&mut conn, STREAM_DB_EVENTS, DB_GROUP).await;
    let mut draining_pending = true;

    info!("⚡ [ZADBOLT db_worker] Consuming durable Redis Stream {} (group={})", STREAM_DB_EVENTS, DB_GROUP);
    loop {
        let block_ms: usize = if draining_pending {
            0
        } else if pending_log_count > 0 {
            1000
        } else {
            5000
        };
        let start_id = if draining_pending { "0" } else { ">" };
        match xread_group_bytes(
            &mut conn,
            STREAM_DB_EVENTS,
            DB_GROUP,
            DB_CONSUMER,
            "payload",
            start_id,
            100,
            block_ms,
        )
        .await
        {
            Ok(entries) if !entries.is_empty() => {
                let mut acked_ids: Vec<String> = Vec::with_capacity(entries.len());
                for (entry_id, raw_bytes) in entries {
                    let Ok(payload) = String::from_utf8(raw_bytes) else {
                        acked_ids.push(entry_id);
                        continue;
                    };
                match serde_json::from_str::<DbEventEnvelope>(&payload) {
                    Ok(DbEventEnvelope::SetupArmed {
                        bot_id,
                        user_id,
                        symbol,
                        setup_price,
                        entry_workflow_id,
                        armed_at,
                        expires_at,
                    }) => {
                        let ws_msg = serde_json::json!({
                            "type": "SETUP_ARMED",
                            "botId": bot_id,
                            "symbol": symbol,
                            "setupPrice": setup_price,
                            "entryWorkflowId": entry_workflow_id,
                            "armedAt": armed_at,
                            "expiresAt": expires_at,
                        });
                        ws_hub.publish_to_user(&user_id, ws_msg.to_string());
                    }
                    Ok(DbEventEnvelope::SetupExpired {
                        bot_id,
                        user_id,
                        symbol,
                        reason,
                    }) => {
                        let ws_msg = serde_json::json!({
                            "type": "SETUP_EXPIRED",
                            "botId": bot_id,
                            "symbol": symbol,
                            "reason": reason,
                        });
                        ws_hub.publish_to_user(&user_id, ws_msg.to_string());
                    }
                    Ok(DbEventEnvelope::BotStatusChanged {
                        bot_id,
                        user_id,
                        status,
                        reason,
                    }) => {
                        let ws_msg = serde_json::json!({
                            "type": "BOT_STATUS_CHANGED",
                            "botId": bot_id,
                            "status": status,
                            "reason": reason,
                            "ts": chrono::Utc::now().timestamp(),
                        });
                        ws_hub.publish_to_user(&user_id, ws_msg.to_string());
                    }
                    Ok(DbEventEnvelope::IntegrationStatusChanged {
                        integration_id,
                        user_id,
                        exchange,
                        status,
                        reason,
                    }) => {
                        let ws_msg = serde_json::json!({
                            "type": "INTEGRATION_STATUS_CHANGED",
                            "integrationId": integration_id,
                            "exchange": exchange,
                            "status": status,
                            "reason": reason,
                            "ts": chrono::Utc::now().timestamp(),
                        });
                        ws_hub.publish_to_user(&user_id, ws_msg.to_string());
                    }
                    Ok(DbEventEnvelope::BalanceUpdated {
                        integration_id,
                        user_id,
                        exchange,
                        balances,
                        updated_at,
                    }) => {
                        if let Some(coll) = &trading_wallets_coll {
                            let mut bal_doc = Document::new();
                            for (asset, qty) in &balances {
                                bal_doc.insert(asset, *qty);
                            }
                            if let Err(e) = coll
                                .update_one(
                                    doc! { "integrationId": &integration_id },
                                    doc! {
                                        "$set": {
                                            "integrationId": &integration_id,
                                            "userId": &user_id,
                                            "exchange": &exchange,
                                            "balances": bal_doc,
                                            "updatedAt": updated_at,
                                            "updatedAtDate": BsonDateTime::now(),
                                        }
                                    },
                                )
                                .upsert(true)
                                .await
                            {
                                warn!("⚠️ [db_worker] Failed to upsert trading_wallet {}: {}", integration_id, e);
                            }
                        }
                        let ws_msg = serde_json::json!({
                            "type": "BALANCE_UPDATED",
                            "integrationId": integration_id,
                            "exchange": exchange,
                            "balances": balances,
                            "updatedAt": updated_at,
                        });
                        ws_hub.publish_to_user(&user_id, ws_msg.to_string());
                    }
                    Ok(DbEventEnvelope::BotLog {
                        bot_id,
                        ts,
                        stage,
                        level,
                        sym,
                        msg,
                    }) => {
                        log_seq = log_seq.wrapping_add(1);
                        let log_id = format!("{}-{}", chrono::Utc::now().timestamp_millis(), log_seq);
                        if !bot_id.is_empty() {
                            if let Some(uid) = bot_owners.get(&bot_id) {
                                let ws_msg = serde_json::json!({
                                    "type": "BOT_LOG",
                                    "botId": &bot_id,
                                    "log": {
                                        "id": &log_id,
                                        "ts": ts,
                                        "stage": &stage,
                                        "level": &level,
                                        "sym": &sym,
                                        "msg": &msg,
                                    }
                                });
                                ws_hub.publish_to_user(uid, ws_msg.to_string());
                            }
                        }
                        if bot_logs_coll.is_some() && !bot_id.is_empty() {
                            pending_logs.entry(bot_id).or_default().push(doc! {
                                "id": log_id,
                                "ts": ts,
                                "stage": stage,
                                "level": level,
                                "sym": sym,
                                "msg": msg,
                            });
                            pending_log_count += 1;
                            if pending_log_count >= 25 || last_log_flush.elapsed() >= Duration::from_millis(500) {
                                if let Some(coll) = &bot_logs_coll {
                                    flush_bot_logs(coll, &mut pending_logs).await;
                                }
                                pending_log_count = 0;
                                last_log_flush = Instant::now();
                            }
                        }
                    }
                    other => if let Some(pool) = &pg_pool {
                        match other {
                        Ok(DbEventEnvelope::BotLog { .. })
                        | Ok(DbEventEnvelope::BalanceUpdated { .. })
                        | Ok(DbEventEnvelope::SetupArmed { .. })
                        | Ok(DbEventEnvelope::SetupExpired { .. })
                        | Ok(DbEventEnvelope::BotStatusChanged { .. })
                        | Ok(DbEventEnvelope::IntegrationStatusChanged { .. }) => {}
                        Ok(DbEventEnvelope::SignalEmitted { signal }) => {
                            persist_signal(pool, &signal).await;
                            let ind_map: HashMap<&str, f64> = signal
                                .indicators
                                .iter()
                                .map(|(k, v)| (k.as_str(), *v))
                                .collect();
                            let ws_msg = serde_json::json!({
                                "type": "SIGNAL_EMITTED",
                                "signal": {
                                    "id": &signal.signal_id,
                                    "dedupKey": &signal.dedup_key,
                                    "workflowId": &signal.workflow_id,
                                    "workflowVersion": signal.workflow_version,
                                    "exchange": &signal.exchange,
                                    "symbol": &signal.symbol,
                                    "side": &signal.side,
                                    "price": signal.price,
                                    "suggestedSl": signal.suggested_sl,
                                    "suggestedTps": &signal.suggested_tps,
                                    "indicators": ind_map,
                                    "emittedAt": signal.emitted_at,
                                }
                            });
                            ws_hub.publish_to_user(&signal.owner_id, ws_msg.to_string());
                        }
                        Ok(DbEventEnvelope::TradeCreated {
                            trade_id,
                            bot_id,
                            user_id,
                            cred_id,
                            exchange,
                            symbol,
                            side,
                            entry_price,
                            notional_usdt,
                            opened_at,
                        }) => {
                            bot_owners.insert(bot_id.clone(), user_id.clone());
                            trade_ctx.insert(
                                trade_id.clone(),
                                (user_id.clone(), bot_id.clone(), symbol.clone()),
                            );
                            if let (Ok(tid), Ok(bid)) = (Uuid::parse_str(&trade_id), Uuid::parse_str(&bot_id)) {
                                let cid = cred_id.as_deref().and_then(|s| Uuid::parse_str(s).ok());
                                let _ = sqlx::query(
                                    r#"
                                    INSERT INTO trades (
                                        id, bot_id, user_id, credential_id, exchange, symbol, side,
                                        status, entry_price, notional_usdt, opened_at
                                    )
                                    VALUES ($1,$2,$3,$4,$5,$6,$7,'PENDING',$8,$9,$10)
                                    ON CONFLICT (id) DO NOTHING
                                    "#,
                                )
                                .bind(tid)
                                .bind(bid)
                                .bind(&user_id)
                                .bind(cid)
                                .bind(&exchange)
                                .bind(&symbol)
                                .bind(&side)
                                .bind(entry_price)
                                .bind(notional_usdt)
                                .bind(opened_at)
                                .execute(pool)
                                .await;
                                let ws_msg = serde_json::json!({
                                    "type": "TRADE_CREATED",
                                    "tradeId": &trade_id,
                                    "botId": &bot_id,
                                    "credentialId": &cred_id,
                                    "exchange": &exchange,
                                    "symbol": &symbol,
                                    "side": &side,
                                    "status": "PENDING",
                                    "entryPrice": entry_price,
                                    "notionalUsdt": notional_usdt,
                                    "openedAt": opened_at,
                                });
                                ws_hub.publish_to_user(&user_id, ws_msg.to_string());
                            }
                        }
                        Ok(DbEventEnvelope::TradeOpened {
                            trade_id,
                            entry_price,
                            qty,
                            fee_usdt,
                            opened_at,
                            meta,
                        }) => {
                            if let Ok(tid) = Uuid::parse_str(&trade_id) {
                                let meta_val = meta.unwrap_or_else(|| serde_json::json!({}));
                                let _ = sqlx::query(
                                    "UPDATE trades SET status='OPEN', entry_price=$2, qty=$3, remaining_qty=$3, fee_usdt=$4, opened_at=$5, meta=$6 WHERE id=$1",
                                )
                                .bind(tid)
                                .bind(entry_price)
                                .bind(qty)
                                .bind(fee_usdt)
                                .bind(opened_at)
                                .bind(&meta_val)
                                .execute(pool)
                                .await;
                                if let Some((uid, bid, sym)) = trade_ctx.get(&trade_id) {
                                    let ws_msg = serde_json::json!({
                                        "type": "TRADE_OPENED",
                                        "tradeId": &trade_id,
                                        "botId": bid,
                                        "symbol": sym,
                                        "entryPrice": entry_price,
                                        "qty": qty,
                                        "remainingQty": qty,
                                        "feeUsdt": fee_usdt,
                                        "openedAt": opened_at,
                                        "meta": &meta_val,
                                    });
                                    ws_hub.publish_to_user(uid, ws_msg.to_string());
                                }
                            }
                        }
                        Ok(DbEventEnvelope::TradeAveraged {
                            trade_id,
                            entry_price,
                            qty,
                            remaining_qty,
                            notional_usdt,
                            fee_usdt,
                            meta,
                        }) => {
                            if let Ok(tid) = Uuid::parse_str(&trade_id) {
                                let meta_val = meta.unwrap_or_else(|| serde_json::json!({}));
                                let _ = sqlx::query(
                                    r#"
                                    UPDATE trades
                                    SET entry_price = $2, qty = $3, remaining_qty = $4,
                                        notional_usdt = $5, fee_usdt = $6, meta = $7
                                    WHERE id = $1
                                    "#,
                                )
                                .bind(tid)
                                .bind(entry_price)
                                .bind(qty)
                                .bind(remaining_qty)
                                .bind(notional_usdt)
                                .bind(fee_usdt)
                                .bind(&meta_val)
                                .execute(pool)
                                .await;
                                if let Some((uid, bid, sym)) = trade_ctx.get(&trade_id) {
                                    let ws_msg = serde_json::json!({
                                        "type": "TRADE_AVERAGED",
                                        "tradeId": &trade_id,
                                        "botId": bid,
                                        "symbol": sym,
                                        "entryPrice": entry_price,
                                        "qty": qty,
                                        "remainingQty": remaining_qty,
                                        "notionalUsdt": notional_usdt,
                                        "feeUsdt": fee_usdt,
                                        "meta": &meta_val,
                                    });
                                    ws_hub.publish_to_user(uid, ws_msg.to_string());
                                }
                            }
                        }
                        Ok(DbEventEnvelope::TradeMetaUpdated { trade_id, meta }) => {
                            if let Ok(tid) = Uuid::parse_str(&trade_id) {
                                let _ = sqlx::query(
                                    "UPDATE trades SET meta = COALESCE(meta, '{}'::jsonb) || $2 WHERE id = $1",
                                )
                                    .bind(tid)
                                    .bind(&meta)
                                    .execute(pool)
                                    .await;
                                if let Some((uid, bid, sym)) = trade_ctx.get(&trade_id) {
                                    let ws_msg = serde_json::json!({
                                        "type": "TRADE_META_UPDATED",
                                        "tradeId": &trade_id,
                                        "botId": bid,
                                        "symbol": sym,
                                        "meta": &meta,
                                    });
                                    ws_hub.publish_to_user(uid, ws_msg.to_string());
                                }
                            }
                        }
                        Ok(DbEventEnvelope::TradeClosed {
                            trade_id,
                            exit_price,
                            realized_pnl_usdt,
                            realized_pnl_pct,
                            fee_usdt,
                            exit_reason,
                            closed_at,
                            exit_latency_ms,
                        }) => {
                            if let Ok(tid) = Uuid::parse_str(&trade_id) {
                                let _ = sqlx::query(
                                    "UPDATE trades SET status='CLOSED', exit_price=$2, remaining_qty=0, realized_pnl_usdt=$3, realized_pnl_pct=$4, fee_usdt=$5, exit_reason=$6, closed_at=$7, meta=COALESCE(meta, '{}'::jsonb) || CASE WHEN $8::bigint IS NOT NULL THEN jsonb_build_object('exitLatencyMs', $8::bigint) ELSE '{}'::jsonb END WHERE id=$1",
                                )
                                .bind(tid)
                                .bind(exit_price)
                                .bind(realized_pnl_usdt)
                                .bind(realized_pnl_pct)
                                .bind(fee_usdt)
                                .bind(&exit_reason)
                                .bind(closed_at)
                                .bind(exit_latency_ms)
                                .execute(pool)
                                .await;
                                if let Some((uid, bid, sym)) = trade_ctx.remove(&trade_id) {
                                    let ws_msg = serde_json::json!({
                                        "type": "TRADE_CLOSED",
                                        "tradeId": &trade_id,
                                        "botId": &bid,
                                        "symbol": &sym,
                                        "exitPrice": exit_price,
                                        "realizedPnlUsdt": realized_pnl_usdt,
                                        "realizedPnlPct": realized_pnl_pct,
                                        "feeUsdt": fee_usdt,
                                        "exitReason": &exit_reason,
                                        "closedAt": closed_at,
                                    });
                                    ws_hub.publish_to_user(&uid, ws_msg.to_string());
                                }
                            }
                        }
                        Ok(DbEventEnvelope::TradeFailed {
                            trade_id,
                            reason,
                            closed_at,
                        }) => {
                            if let Ok(tid) = Uuid::parse_str(&trade_id) {
                                let _ = sqlx::query(
                                    "UPDATE trades SET status='FAILED', exit_reason=$2, closed_at=$3 WHERE id=$1",
                                )
                                .bind(tid)
                                .bind(&reason)
                                .bind(closed_at)
                                .execute(pool)
                                .await;
                                if let Some((uid, bid, sym)) = trade_ctx.remove(&trade_id) {
                                    let ws_msg = serde_json::json!({
                                        "type": "TRADE_FAILED",
                                        "tradeId": &trade_id,
                                        "botId": &bid,
                                        "symbol": &sym,
                                        "reason": &reason,
                                        "closedAt": closed_at,
                                    });
                                    ws_hub.publish_to_user(&uid, ws_msg.to_string());
                                }
                            }
                        }
                        Ok(DbEventEnvelope::OrderCreated {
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
                            price,
                            qty,
                            created_at,
                        }) => {
                            bot_owners.insert(bot_id.clone(), user_id.clone());
                            trade_ctx.insert(
                                trade_id.clone(),
                                (user_id.clone(), bot_id.clone(), symbol.clone()),
                            );
                            order_ctx.insert(
                                client_order_id.clone(),
                                (user_id.clone(), trade_id.clone(), bot_id.clone(), symbol.clone()),
                            );
                            if let (Ok(tid), Ok(bid)) = (Uuid::parse_str(&trade_id), Uuid::parse_str(&bot_id)) {
                                let cid = cred_id.as_deref().and_then(|s| Uuid::parse_str(s).ok());
                                let oid = Uuid::new_v4();
                                let _ = sqlx::query(
                                    r#"
                                    INSERT INTO orders (
                                        id, trade_id, bot_id, user_id, credential_id, exchange,
                                        symbol, side, order_type, leg, client_order_id, status,
                                        price, qty, created_at, updated_at
                                    )
                                    VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,'PENDING',$12,$13,$14,$14)
                                    ON CONFLICT (client_order_id) DO NOTHING
                                    "#,
                                )
                                .bind(oid)
                                .bind(tid)
                                .bind(bid)
                                .bind(&user_id)
                                .bind(cid)
                                .bind(&exchange)
                                .bind(&symbol)
                                .bind(&side)
                                .bind(&order_type)
                                .bind(&leg)
                                .bind(&client_order_id)
                                .bind(price)
                                .bind(qty)
                                .bind(created_at)
                                .execute(pool)
                                .await;
                                let ws_msg = serde_json::json!({
                                    "type": "ORDER_CREATED",
                                    "id": oid.to_string(),
                                    "tradeId": &trade_id,
                                    "botId": &bot_id,
                                    "clientOrderId": &client_order_id,
                                    "symbol": &symbol,
                                    "side": &side,
                                    "orderType": &order_type,
                                    "leg": &leg,
                                    "status": "PENDING",
                                    "price": price,
                                    "qty": qty,
                                    "createdAt": created_at,
                                });
                                ws_hub.publish_to_user(&user_id, ws_msg.to_string());
                            }
                        }
                        Ok(DbEventEnvelope::OrderSubmitted {
                            client_order_id,
                            exchange_order_id,
                            updated_at,
                        }) => {
                            let _ = sqlx::query(
                                "UPDATE orders SET exchange_order_id=$2, status=CASE WHEN status='PENDING' THEN 'NEW' ELSE status END, updated_at=$3 WHERE client_order_id=$1",
                            )
                            .bind(&client_order_id)
                            .bind(&exchange_order_id)
                            .bind(updated_at)
                            .execute(pool)
                            .await;
                            if let Some((uid, tid, bid, sym)) = order_ctx.get(&client_order_id) {
                                let ws_msg = serde_json::json!({
                                    "type": "ORDER_SUBMITTED",
                                    "tradeId": tid,
                                    "botId": bid,
                                    "symbol": sym,
                                    "clientOrderId": &client_order_id,
                                    "exchangeOrderId": &exchange_order_id,
                                    "status": "NEW",
                                    "updatedAt": updated_at,
                                });
                                ws_hub.publish_to_user(uid, ws_msg.to_string());
                            }
                        }
                        Ok(DbEventEnvelope::OrderUpdated {
                            client_order_id,
                            exchange_order_id,
                            status,
                            executed_qty,
                            avg_price,
                            fee_usdt,
                            updated_at,
                        }) => {
                            let _ = sqlx::query(
                                "UPDATE orders SET exchange_order_id=COALESCE(NULLIF($2,''), exchange_order_id), status=$3, executed_qty=$4, avg_price=$5, fee_usdt=$6, updated_at=$7 WHERE client_order_id=$1",
                            )
                            .bind(&client_order_id)
                            .bind(&exchange_order_id)
                            .bind(&status)
                            .bind(executed_qty)
                            .bind(avg_price)
                            .bind(fee_usdt)
                            .bind(updated_at)
                            .execute(pool)
                            .await;
                            let is_terminal = matches!(
                                status.as_str(),
                                "FILLED" | "CANCELED" | "EXPIRED" | "REJECTED"
                            );
                            let ctx_opt = if is_terminal {
                                order_ctx.remove(&client_order_id)
                            } else {
                                order_ctx.get(&client_order_id).cloned()
                            };
                            if let Some((uid, tid, bid, sym)) = ctx_opt {
                                let ws_msg = serde_json::json!({
                                    "type": "ORDER_UPDATED",
                                    "tradeId": &tid,
                                    "botId": &bid,
                                    "symbol": &sym,
                                    "clientOrderId": &client_order_id,
                                    "exchangeOrderId": &exchange_order_id,
                                    "status": &status,
                                    "executedQty": executed_qty,
                                    "avgPrice": avg_price,
                                    "feeUsdt": fee_usdt,
                                    "updatedAt": updated_at,
                                });
                                ws_hub.publish_to_user(&uid, ws_msg.to_string());
                            }
                        }
                        Err(e) => warn!("⚠️ [db_worker] Ignored unknown event: {}", e),
                        }
                    }
                }
                acked_ids.push(entry_id);
                }
                if pending_log_count > 0 {
                    if let Some(coll) = &bot_logs_coll {
                        flush_bot_logs(coll, &mut pending_logs).await;
                    }
                    pending_log_count = 0;
                    last_log_flush = Instant::now();
                }
                xack_ids(&mut conn, STREAM_DB_EVENTS, DB_GROUP, &acked_ids).await;
            }
            Ok(_) => {
                if draining_pending {
                    draining_pending = false;
                }
                if pending_log_count > 0 {
                    if let Some(coll) = &bot_logs_coll {
                        flush_bot_logs(coll, &mut pending_logs).await;
                    }
                    pending_log_count = 0;
                    last_log_flush = Instant::now();
                }
            }
            Err(e) => {
                warn!("⚠️ [db_worker] Redis XREADGROUP error: {}", e);
                xgroup_ensure(&mut conn, STREAM_DB_EVENTS, DB_GROUP).await;
                tokio::time::sleep(Duration::from_secs(2)).await;
            }
        }
    }
}
