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
        #[serde(default)]
        watcher_workflow_id: Option<String>,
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
    #[serde(rename = "TELEGRAM_ALERT")]
    TelegramAlert {
        user_id: String,
        #[serde(default)]
        workflow_id: String,
        #[serde(default)]
        symbol: String,
        message: String,
        #[serde(default)]
        cooldown_key: Option<String>,
    },
    #[serde(rename = "SETUP_EXPIRED")]
    SetupExpired {
        bot_id: String,
        user_id: String,
        symbol: String,
        #[serde(default)]
        reason: String,
    },
    #[serde(rename = "SNAPSHOT_COMMITTED")]
    SnapshotCommitted {
        snapshot_id: i64,
        tx_hash: String,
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
    #[serde(rename = "CREDIT_USAGE")]
    CreditUsage {
        idempotency_key: String,
        user_id: String,
        event_type: String,
        delta_micro_usd: i64,
        #[serde(default)]
        ref_id: Option<String>,
        #[serde(default)]
        meta: serde_json::Value,
        ts: i64,
    },
    #[serde(rename = "VAULT_ACCOUNT_CREATED")]
    VaultAccountCreated {
        master_wallet: String,
        trader_account: String,
        #[serde(default)]
        tx_hash: String,
        ts: i64,
    },
    #[serde(rename = "VAULT_TRANSACTION")]
    VaultTransaction {
        tx_type: String,
        trader_account: String,
        #[serde(default)]
        wallet_address: String,
        #[serde(default)]
        destination_address: String,
        asset: String,
        amount: f64,
        tx_hash: String,
        #[serde(default)]
        block_number: Option<u64>,
        #[serde(default)]
        status: Option<String>,
        ts: i64,
    },
    #[serde(rename = "WS_USER_EVENT")]
    WsUserEvent {
        user_id: String,
        payload: serde_json::Value,
    },
    #[serde(rename = "BUILDER_EARNING")]
    BuilderEarning {
        idempotency_key: String,
        builder_id: String,
        buyer_user_id: String,
        source_event: String,
        gross_micro_usd: i64,
        net_micro_usd: i64,
        share_bps: i64,
        #[serde(default)]
        ref_id: Option<String>,
        ts: i64,
    },
    #[serde(rename = "MARKETPLACE_PURCHASE")]
    MarketplacePurchase {
        user_id: String,
        listing_id: String,
        #[serde(default)]
        bundle_id: String,
        #[serde(default)]
        included_listing_ids: Vec<String>,
        #[serde(default)]
        builder_id: String,
        #[serde(default)]
        pricing_model: String,
        #[serde(default)]
        version: i64,
        #[serde(default)]
        price_usdt: f64,
        #[serde(default)]
        order_ref: String,
        #[serde(default)]
        tx_hash: String,
        ts: i64,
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
        r#"
        CREATE TABLE IF NOT EXISTS credit_accounts (
            user_id TEXT PRIMARY KEY,
            trader_account TEXT,
            credits_micro_usd BIGINT NOT NULL DEFAULT 0,
            auto_refill_enabled BOOLEAN NOT NULL DEFAULT FALSE,
            auto_refill_threshold_micro_usd BIGINT NOT NULL DEFAULT 1000000,
            auto_refill_amount_micro_usd BIGINT NOT NULL DEFAULT 5000000,
            updated_at BIGINT NOT NULL
        )
        "#,
        r#"
        CREATE TABLE IF NOT EXISTS credit_ledger (
            id UUID PRIMARY KEY,
            idempotency_key TEXT NOT NULL UNIQUE,
            user_id TEXT NOT NULL,
            event_type TEXT NOT NULL,
            delta_micro_usd BIGINT NOT NULL,
            balance_after_micro_usd BIGINT NOT NULL,
            ref_id TEXT,
            meta JSONB NOT NULL DEFAULT '{}'::jsonb,
            created_at BIGINT NOT NULL
        )
        "#,
        "CREATE INDEX IF NOT EXISTS idx_credit_ledger_user_time ON credit_ledger (user_id, created_at DESC)",
        r#"
        CREATE TABLE IF NOT EXISTS credit_snapshots (
            snapshot_id BIGINT PRIMARY KEY,
            merkle_root TEXT NOT NULL,
            total_credits_micro_usd BIGINT NOT NULL,
            user_count INT NOT NULL DEFAULT 0,
            tx_hash TEXT,
            leaves JSONB NOT NULL DEFAULT '[]'::jsonb,
            created_at BIGINT NOT NULL
        )
        "#,
        r#"
        CREATE TABLE IF NOT EXISTS builder_earnings (
            builder_id TEXT PRIMARY KEY,
            available_micro_usd BIGINT NOT NULL DEFAULT 0,
            lifetime_micro_usd BIGINT NOT NULL DEFAULT 0,
            claimed_micro_usd BIGINT NOT NULL DEFAULT 0,
            updated_at BIGINT NOT NULL
        )
        "#,
        r#"
        CREATE TABLE IF NOT EXISTS builder_earnings_ledger (
            id UUID PRIMARY KEY,
            idempotency_key TEXT NOT NULL UNIQUE,
            builder_id TEXT NOT NULL,
            buyer_user_id TEXT NOT NULL,
            source_event TEXT NOT NULL,
            gross_micro_usd BIGINT NOT NULL,
            net_micro_usd BIGINT NOT NULL,
            share_bps INT NOT NULL,
            ref_id TEXT,
            created_at BIGINT NOT NULL
        )
        "#,
        "CREATE INDEX IF NOT EXISTS idx_builder_earnings_ledger_builder ON builder_earnings_ledger (builder_id, created_at DESC)",
    ];
    for sql in stmts {
        if let Err(e) = sqlx::query(sql).execute(pool).await {
            warn!("⚠️ [db_worker] Schema init warning: {}", e);
        }
    }
}

/// Self-healing hydration: mirrors authoritative PostgreSQL `credit_accounts` into Redis `zb:credits`.
async fn hydrate_credits_to_redis(pool: &PgPool, redis_conn: &mut redis::aio::ConnectionManager) {
    if let Ok(rows) = sqlx::query_as::<_, (String, i64)>(
        "SELECT user_id, credits_micro_usd FROM credit_accounts",
    )
    .fetch_all(pool)
    .await
    {
        let mut count = 0usize;
        for (uid, bal) in rows {
            let _: redis::RedisResult<()> = redis::cmd("HSET")
                .arg(crate::wire::KEY_CREDITS)
                .arg(&uid)
                .arg(bal)
                .query_async(redis_conn)
                .await;
            count += 1;
        }
        if count > 0 {
            info!("💳 [db_worker] Hydrated {} credit account(s) from PostgreSQL -> Redis {}", count, crate::wire::KEY_CREDITS);
        }
    }
}

/// Hydrates Admin `billing_config` (`_id: "global"`) from MongoDB -> Redis `zb:billing:config`
/// on boot so a cold/restarted Redis immediately restores Admin rates without manual re-save.
/// If MongoDB has no `billing_config` document yet, does nothing (stays strictly fail-closed).
async fn hydrate_billing_config_to_redis(redis_conn: &mut redis::aio::ConnectionManager) {
    let Ok(mongo_uri) = env::var("MONGODB_URI") else { return };
    let Ok(mut opts) = mongodb::options::ClientOptions::parse(&mongo_uri).await else { return };
    let db_name = opts
        .default_database
        .clone()
        .or_else(|| env::var("MONGODB_DB").ok())
        .unwrap_or_else(|| "zadbots".to_string());
    opts.app_name = Some("zb_db_worker_billing_cfg".to_string());
    let Ok(mc) = mongodb::Client::with_options(opts) else { return };
    let coll = mc.database(&db_name).collection::<Document>("billing_config");
    let Ok(Some(doc)) = coll.find_one(doc! { "_id": "global" }).await else { return };
    let Ok(json_val) = mongodb::bson::from_document::<serde_json::Value>(doc) else { return };
    let Ok(serialized) = serde_json::to_string(&json_val) else { return };
    let _: redis::RedisResult<()> = redis::cmd("SET")
        .arg(crate::wire::KEY_BILLING_CONFIG)
        .arg(&serialized)
        .query_async(redis_conn)
        .await;
    let _: redis::RedisResult<()> = redis::cmd("PUBLISH")
        .arg(crate::wire::CH_BILLING_CONFIG_UPDATED)
        .arg(&serialized)
        .query_async(redis_conn)
        .await;
    info!(
        "💳 [db_worker] Hydrated Admin billing_config from MongoDB -> Redis {}",
        crate::wire::KEY_BILLING_CONFIG
    );
}

/// Append-only, idempotent PostgreSQL credit ledger commit.
/// Returns `Some(new_balance_micro_usd)` if newly applied, or `None` if duplicate idempotency_key.
async fn apply_credit_ledger_entry(
    pool: &PgPool,
    idempotency_key: &str,
    user_id: &str,
    event_type: &str,
    delta_micro_usd: i64,
    ref_id: Option<&str>,
    meta: &serde_json::Value,
    ts: i64,
) -> Option<i64> {
    let Ok(mut tx) = pool.begin().await else {
        return None;
    };
    let exists: Option<(Uuid,)> = sqlx::query_as(
        "SELECT id FROM credit_ledger WHERE idempotency_key = $1",
    )
    .bind(idempotency_key)
    .fetch_optional(&mut *tx)
    .await
    .ok()
    .flatten();
    if exists.is_some() {
        let _ = tx.rollback().await;
        return None;
    }

    let _ = sqlx::query(
        r#"
        INSERT INTO credit_accounts (user_id, credits_micro_usd, updated_at)
        VALUES ($1, 0, $2)
        ON CONFLICT (user_id) DO NOTHING
        "#,
    )
    .bind(user_id)
    .bind(ts)
    .execute(&mut *tx)
    .await;

    let new_bal: i64 = match sqlx::query_as::<_, (i64,)>(
        r#"
        UPDATE credit_accounts
        SET credits_micro_usd = GREATEST(0, credits_micro_usd + $2), updated_at = $3
        WHERE user_id = $1
        RETURNING credits_micro_usd
        "#,
    )
    .bind(user_id)
    .bind(delta_micro_usd)
    .bind(ts)
    .fetch_one(&mut *tx)
    .await
    {
        Ok((b,)) => b,
        Err(e) => {
            warn!("⚠️ [db_worker] Failed to update credit_accounts for {}: {}", user_id, e);
            let _ = tx.rollback().await;
            return None;
        }
    };

    let ledger_id = Uuid::new_v4();
    if let Err(e) = sqlx::query(
        r#"
        INSERT INTO credit_ledger
            (id, idempotency_key, user_id, event_type, delta_micro_usd, balance_after_micro_usd, ref_id, meta, created_at)
        VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
        "#,
    )
    .bind(ledger_id)
    .bind(idempotency_key)
    .bind(user_id)
    .bind(event_type)
    .bind(delta_micro_usd)
    .bind(new_bal)
    .bind(ref_id)
    .bind(meta)
    .bind(ts)
    .execute(&mut *tx)
    .await
    {
        warn!("⚠️ [db_worker] Failed to insert credit_ledger {}: {}", idempotency_key, e);
        let _ = tx.rollback().await;
        return None;
    }

    if tx.commit().await.is_ok() {
        Some(new_bal)
    } else {
        None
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
    let (bot_logs_coll, trading_wallets_coll, listings_coll, snapshots_coll): (
        Option<Collection<Document>>,
        Option<Collection<Document>>,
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

                let mkt_coll = db.collection::<Document>("marketplace_listings");
                let snap_coll = db.collection::<Document>("credit_snapshots");

                info!("✅ [db_worker] Connected to MongoDB `{}` (`bot_logs` + `trading_wallets` + `marketplace_listings` + `credit_snapshots`)", db_name);
                (Some(logs_coll), Some(wallets_coll), Some(mkt_coll), Some(snap_coll))
            }
            Err(e) => {
                warn!("⚠️ [db_worker] MongoDB deferred: {}", e);
                (None, None, None, None)
            }
        }
    } else {
        warn!("⚠️ [db_worker] MONGODB_URI not set; bot_logs & trading_wallets persistence disabled");
        (None, None, None, None)
    };

    let livestats_debounce: Arc<tokio::sync::Mutex<HashMap<String, std::time::Instant>>> =
        Arc::new(tokio::sync::Mutex::new(HashMap::new()));

    let tg_dispatcher = NotificationPublisher::new(&redis_url).await;

    // Spawn Admin-configurable Merkle Credit Snapshot worker
    if let Some(ref pg_pool) = pg_pool {
        spawn_credit_snapshot_worker(
            pg_pool.clone(),
            snapshots_coll.clone(),
            redis_url.clone(),
        );
    }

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
        // Ensure PostgreSQL partial indexes exist so hot queries (ACTIVE bots, OPEN/PENDING trades & orders)
        // stay sub-millisecond regardless of how many ARCHIVED bots or CLOSED historical trades accumulate.
        for ddl in [
            "CREATE INDEX IF NOT EXISTS idx_bots_active_partial ON bots (user_id, id) WHERE status = 'ACTIVE'",
            "CREATE INDEX IF NOT EXISTS idx_trades_open_partial ON trades (user_id, bot_id, opened_at DESC) WHERE status IN ('OPEN', 'PENDING')",
            "CREATE INDEX IF NOT EXISTS idx_orders_open_partial ON orders (bot_id, trade_id, created_at DESC) WHERE status IN ('PENDING', 'NEW', 'PARTIALLY_FILLED')",
        ] {
            if let Err(e) = sqlx::query(ddl).execute(pool).await {
                warn!("⚠️ [db_worker] Partial index ensure warning: {}", e);
            }
        }
        if let Ok(rows) = sqlx::query_as::<_, (Uuid, String)>(
            "SELECT id, user_id FROM bots WHERE status <> 'ARCHIVED'",
        )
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
    let mut last_mem_prune = Instant::now();
    let mut log_seq: u64 = 0;

    if let Some(pool) = &pg_pool {
        hydrate_credits_to_redis(pool, &mut conn).await;
    }
    hydrate_billing_config_to_redis(&mut conn).await;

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
                    Ok(DbEventEnvelope::TelegramAlert {
                        user_id,
                        workflow_id,
                        symbol,
                        message,
                        cooldown_key,
                    }) => {
                        if !user_id.trim().is_empty() && !message.trim().is_empty() {
                            tg_dispatcher.notify(
                                &user_id,
                                "signals",
                                cooldown_key.or_else(|| Some(format!("wf_tg:{}:{}", workflow_id, symbol))),
                                30,
                                message,
                            );
                        }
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
                        let now_sec = chrono::Utc::now().timestamp();
                        if let Some(reason_str) = reason.as_deref().filter(|r| r.starts_with("GLOBAL_STOP_LOSS")) {
                            if let Some(pool) = &pg_pool {
                                if let Ok(bid_uuid) = Uuid::parse_str(&bot_id) {
                                    let _ = sqlx::query(
                                        "UPDATE bots SET status = $1, updated_at = $2 WHERE id = $3",
                                    )
                                    .bind(&status)
                                    .bind(now_sec)
                                    .bind(bid_uuid)
                                    .execute(pool)
                                    .await;
                                }
                            }
                            let _: redis::RedisResult<()> = redis::cmd("PUBLISH")
                                .arg(crate::wire::CH_WORKFLOWS_UPDATED)
                                .arg("*")
                                .query_async(&mut conn)
                                .await;
                            let parts: Vec<&str> = reason_str.split(':').collect();
                            let pnl_str = parts.get(1).copied().unwrap_or("0");
                            let lim_str = parts.get(2).copied().unwrap_or("0");
                            let mode_str = parts.get(3).copied().unwrap_or("PAUSE_ONLY");
                            tg_dispatcher.notify(
                                &user_id,
                                "botAlerts",
                                Some(format!("global_sl:{}", bot_id)),
                                60,
                                format!(
                                    "🛑 <b>Global Stop-Loss Triggered</b>\n\nBot: <code>{}</code>\nNet PnL: <b>${} USDT</b> (Limit: -${} USDT)\nAction: <b>{}</b>\n\nBot has been paused automatically.",
                                    bot_id, pnl_str, lim_str,
                                    if mode_str == "CLOSE_AND_PAUSE" { "Emergency Close All & Pause" } else { "Paused New Buys" }
                                ),
                            );
                        }
                        let ws_msg = serde_json::json!({
                            "type": "BOT_STATUS_CHANGED",
                            "botId": bot_id,
                            "status": status,
                            "reason": reason,
                            "ts": now_sec,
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
                        | Ok(DbEventEnvelope::TelegramAlert { .. })
                        | Ok(DbEventEnvelope::SetupExpired { .. })
                        | Ok(DbEventEnvelope::BotStatusChanged { .. })
                        | Ok(DbEventEnvelope::IntegrationStatusChanged { .. }) => {}
                        Ok(DbEventEnvelope::VaultAccountCreated {
                            master_wallet,
                            trader_account,
                            tx_hash,
                            ts,
                        }) => {
                            if let Ok(mongo_uri) = env::var("MONGODB_URI") {
                                if let Ok(mut opts) = mongodb::options::ClientOptions::parse(&mongo_uri).await {
                                    let db_name = opts
                                        .default_database
                                        .clone()
                                        .or_else(|| env::var("MONGODB_DB").ok())
                                        .unwrap_or_else(|| "zadbots".to_string());
                                    opts.app_name = Some("zb_db_worker_vault".to_string());
                                    if let Ok(mc) = mongodb::Client::with_options(opts) {
                                        let mdb = mc.database(&db_name);
                                        let users = mdb.collection::<Document>("users");
                                        let mw_re = mongodb::bson::Regex {
                                            pattern: format!("^{}$", master_wallet),
                                            options: "i".to_string(),
                                        };
                                        let _ = users
                                            .update_one(
                                                doc! { "masterWallet": &mw_re },
                                                doc! { "$set": { "traderAccount": &trader_account, "updatedAt": ts } },
                                            )
                                            .await;
                                        let _ = sqlx::query(
                                            "UPDATE credit_accounts SET trader_account = $1, updated_at = $2 WHERE trader_account IS NULL AND user_id IN (SELECT user_id FROM credit_accounts LIMIT 0)",
                                        )
                                        .bind(&trader_account)
                                        .bind(ts)
                                        .execute(pool)
                                        .await;
                                        info!(
                                            "🏦 [db_worker] Synced Vault {} -> masterWallet {} (tx={})",
                                            trader_account, master_wallet, tx_hash
                                        );
                                    }
                                }
                            }
                        }
                        Ok(DbEventEnvelope::VaultTransaction {
                            tx_type,
                            trader_account,
                            wallet_address,
                            destination_address,
                            asset,
                            amount,
                            tx_hash,
                            block_number,
                            status,
                            ts,
                        }) => {
                            if let Ok(mongo_uri) = env::var("MONGODB_URI") {
                                if let Ok(mut opts) = mongodb::options::ClientOptions::parse(&mongo_uri).await {
                                    let db_name = opts
                                        .default_database
                                        .clone()
                                        .or_else(|| env::var("MONGODB_DB").ok())
                                        .unwrap_or_else(|| "zadbots".to_string());
                                    opts.app_name = Some("zb_db_worker_tx".to_string());
                                    if let Ok(mc) = mongodb::Client::with_options(opts) {
                                        let mdb = mc.database(&db_name);
                                        let wallets = mdb.collection::<Document>("wallets");
                                        let acct_re = mongodb::bson::Regex {
                                            pattern: format!("^{}$", trader_account),
                                            options: "i".to_string(),
                                        };
                                        let user_oid = wallets
                                            .find_one(doc! {
                                                "$or": [
                                                    { "smart_contract": &acct_re },
                                                    { "trader_contract": &acct_re }
                                                ]
                                            })
                                            .await
                                            .ok()
                                            .flatten()
                                            .and_then(|d| d.get("userId").cloned());

                                        let txs = mdb.collection::<Document>("transactions");
                                        let status_str = status.unwrap_or_else(|| "COMPLETED".to_string());
                                        let mut set_doc = doc! {
                                            "walletAddress": if wallet_address.is_empty() { &trader_account } else { &wallet_address },
                                            "traderAccount": &trader_account,
                                            "type": &tx_type,
                                            "category": "USER",
                                            "amount": amount,
                                            "netAmount": amount,
                                            "asset": &asset,
                                            "status": &status_str,
                                            "destinationAddress": &destination_address,
                                            "networkHash": &tx_hash,
                                            "updatedAt": ts,
                                        };
                                        let user_id_str = user_oid.as_ref().and_then(|b| match b {
                                            mongodb::bson::Bson::ObjectId(oid) => Some(oid.to_hex()),
                                            mongodb::bson::Bson::String(s) => Some(s.clone()),
                                            _ => None,
                                        });
                                        if let Some(uid) = user_oid {
                                            set_doc.insert("userId", uid);
                                        }
                                        if let Some(bn) = block_number {
                                            set_doc.insert("blockNumber", bn as i64);
                                        }
                                        let upsert_res = txs
                                            .update_one(
                                                doc! { "networkHash": &tx_hash, "type": &tx_type },
                                                doc! {
                                                    "$set": set_doc,
                                                    "$setOnInsert": { "createdAt": ts }
                                                },
                                            )
                                            .upsert(true)
                                            .await;
                                        info!(
                                            "💰 [db_worker] Recorded {} {} {} for vault {} (tx={})",
                                            tx_type, amount, asset, trader_account, tx_hash
                                        );
                                        // Push real-time WebSocket notification only for genuinely new inserts (never on reboot rescan)
                                        // Skip CREDIT_TOPUP here since CREDIT_UPDATED already notifies the user
                                        if let Ok(res) = upsert_res {
                                            if res.upserted_id.is_some() && !tx_type.eq_ignore_ascii_case("CREDIT_TOPUP") {
                                                if let Some(uid) = user_id_str {
                                                    let ws_msg = serde_json::json!({
                                                        "type": "VAULT_TRANSACTION",
                                                        "txType": &tx_type,
                                                        "asset": &asset,
                                                        "amount": amount,
                                                        "txHash": &tx_hash,
                                                        "traderAccount": &trader_account,
                                                        "destinationAddress": &destination_address,
                                                        "status": &status_str,
                                                        "ts": ts,
                                                    });
                                                    ws_hub.publish_to_user(&uid, ws_msg.to_string());
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                        Ok(DbEventEnvelope::WsUserEvent { user_id, payload }) => {
                            ws_hub.publish_to_user(&user_id, payload.to_string());
                        }
                        Ok(DbEventEnvelope::MarketplacePurchase {
                            user_id,
                            listing_id,
                            bundle_id,
                            included_listing_ids,
                            builder_id,
                            pricing_model,
                            version,
                            price_usdt,
                            order_ref,
                            tx_hash,
                            ts,
                        }) => {
                            let target_ids: Vec<String> = if !included_listing_ids.is_empty() {
                                included_listing_ids
                            } else if !listing_id.trim().is_empty() {
                                vec![listing_id.clone()]
                            } else {
                                Vec::new()
                            };
                            if !user_id.trim().is_empty() && !target_ids.is_empty() {
                                let expires_at: Option<i64> = if pricing_model.eq_ignore_ascii_case("PASS_30D") {
                                    Some(ts + 30 * 86_400)
                                } else {
                                    None
                                };
                                if let Ok(mongo_uri) = env::var("MONGODB_URI") {
                                    if let Ok(mut opts) = mongodb::options::ClientOptions::parse(&mongo_uri).await {
                                        let db_name = opts
                                            .default_database
                                            .clone()
                                            .or_else(|| env::var("MONGODB_DB").ok())
                                            .unwrap_or_else(|| "zadbots".to_string());
                                        opts.app_name = Some("zb_db_worker_mkt".to_string());
                                        if let Ok(mc) = mongodb::Client::with_options(opts) {
                                            let mdb = mc.database(&db_name);
                                            let passes = mdb.collection::<Document>("marketplace_passes");
                                            let listings = mdb.collection::<Document>("marketplace_listings");
                                            for (idx, lid) in target_ids.iter().enumerate() {
                                                let mut set_doc = doc! {
                                                    "userId": &user_id,
                                                    "listingId": lid,
                                                    "sourceBundleId": &bundle_id,
                                                    "builderId": &builder_id,
                                                    "version": version.max(1),
                                                    "pricingModel": &pricing_model,
                                                    "status": "ACTIVE",
                                                    "orderRef": &order_ref,
                                                    "txHash": &tx_hash,
                                                    "pricePaidUsdt": if idx == 0 { price_usdt } else { 0.0 },
                                                    "updatedAt": ts,
                                                };
                                                if let Some(exp) = expires_at {
                                                    set_doc.insert("expiresAt", exp);
                                                } else {
                                                    set_doc.insert("expiresAt", mongodb::bson::Bson::Null);
                                                }
                                                let _ = passes
                                                    .update_one(
                                                        doc! { "userId": &user_id, "listingId": lid },
                                                        doc! {
                                                            "$set": set_doc,
                                                            "$setOnInsert": { "unlockedAt": ts }
                                                        },
                                                    )
                                                    .upsert(true)
                                                    .await;
                                                let _ = listings
                                                    .update_one(
                                                        doc! { "listingId": lid },
                                                        doc! { "$inc": { "unlockCount": 1, "clones": 1 } },
                                                    )
                                                    .await;
                                            }
                                            if !bundle_id.is_empty() {
                                                let bundles = mdb.collection::<Document>("marketplace_bundles");
                                                let _ = bundles
                                                    .update_one(
                                                        doc! { "bundleId": &bundle_id },
                                                        doc! { "$inc": { "unlockCount": 1 } },
                                                    )
                                                    .await;
                                            }
                                        }
                                    }
                                }
                                info!(
                                    "🛒 [db_worker] Granted Marketplace Pass(es) {:?} (bundle={}) for user={} (${:.2}, tx={})",
                                    target_ids, bundle_id, user_id, price_usdt, tx_hash
                                );
                                let buyer_ws = serde_json::json!({
                                    "type": "MARKETPLACE_UNLOCKED",
                                    "listingId": &listing_id,
                                    "bundleId": &bundle_id,
                                    "pricingModel": &pricing_model,
                                    "expiresAt": expires_at,
                                    "priceUsdt": price_usdt,
                                    "txHash": &tx_hash,
                                    "ts": ts,
                                });
                                ws_hub.publish_to_user(&user_id, buyer_ws.to_string());
                                if !builder_id.is_empty() && builder_id != user_id {
                                    let builder_ws = serde_json::json!({
                                        "type": "MARKETPLACE_SALE",
                                        "listingId": &listing_id,
                                        "bundleId": &bundle_id,
                                        "priceUsdt": price_usdt,
                                        "txHash": &tx_hash,
                                        "ts": ts,
                                    });
                                    ws_hub.publish_to_user(&builder_id, builder_ws.to_string());
                                    if price_usdt > 0.0 {
                                        let builder_net = price_usdt * 0.70;
                                        tg_dispatcher.notify(
                                            &builder_id,
                                            "builderSales",
                                            None,
                                            0,
                                            format!(
                                                "💰 <b>New Marketplace Sale!</b>\n\nGross: <b>${:.2} USDT</b>\nYour Share (70%): <b>+${:.2} USDT</b>\nPlan: <code>{}</code>",
                                                price_usdt, builder_net, pricing_model
                                            ),
                                        );
                                    }
                                }
                            }
                        }
                        Ok(DbEventEnvelope::BuilderEarning {
                            idempotency_key,
                            builder_id,
                            buyer_user_id,
                            source_event,
                            gross_micro_usd,
                            net_micro_usd,
                            share_bps,
                            ref_id,
                            ts,
                        }) => {
                            if net_micro_usd > 0 && !builder_id.trim().is_empty() {
                                if let Ok(mut tx) = pool.begin().await {
                                    let dup: Option<(Uuid,)> = sqlx::query_as(
                                        "SELECT id FROM builder_earnings_ledger WHERE idempotency_key = $1",
                                    )
                                    .bind(&idempotency_key)
                                    .fetch_optional(&mut *tx)
                                    .await
                                    .ok()
                                    .flatten();
                                    if dup.is_none() {
                                        let _ = sqlx::query(
                                            "INSERT INTO builder_earnings (builder_id, available_micro_usd, lifetime_micro_usd, claimed_micro_usd, updated_at) VALUES ($1, $2, $2, 0, $3) ON CONFLICT (builder_id) DO UPDATE SET available_micro_usd = builder_earnings.available_micro_usd + EXCLUDED.available_micro_usd, lifetime_micro_usd = builder_earnings.lifetime_micro_usd + EXCLUDED.lifetime_micro_usd, updated_at = EXCLUDED.updated_at",
                                        )
                                        .bind(&builder_id)
                                        .bind(net_micro_usd)
                                        .bind(ts)
                                        .execute(&mut *tx)
                                        .await;
                                        let _ = sqlx::query(
                                            "INSERT INTO builder_earnings_ledger (id, idempotency_key, builder_id, buyer_user_id, source_event, gross_micro_usd, net_micro_usd, share_bps, ref_id, created_at) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)",
                                        )
                                        .bind(Uuid::new_v4())
                                        .bind(&idempotency_key)
                                        .bind(&builder_id)
                                        .bind(&buyer_user_id)
                                        .bind(&source_event)
                                        .bind(gross_micro_usd)
                                        .bind(net_micro_usd)
                                        .bind(share_bps as i32)
                                        .bind(ref_id.as_deref())
                                        .bind(ts)
                                        .execute(&mut *tx)
                                        .await;
                                        let _ = tx.commit().await;
                                    } else {
                                        let _ = tx.rollback().await;
                                    }
                                }
                            }
                        }
                        Ok(DbEventEnvelope::CreditUsage {
                            idempotency_key,
                            user_id,
                            event_type,
                            delta_micro_usd,
                            ref_id,
                            meta,
                            ts,
                        }) => {
                            if let Some(new_bal) = apply_credit_ledger_entry(
                                pool,
                                &idempotency_key,
                                &user_id,
                                &event_type,
                                delta_micro_usd,
                                ref_id.as_deref(),
                                &meta,
                                ts,
                            )
                            .await
                            {
                                let _: redis::RedisResult<()> = redis::cmd("HSET")
                                    .arg(crate::wire::KEY_CREDITS)
                                    .arg(&user_id)
                                    .arg(new_bal)
                                    .query_async(&mut conn)
                                    .await;
                                let ws_msg = serde_json::json!({
                                    "type": "CREDIT_UPDATED",
                                    "creditsMicroUsd": new_bal,
                                    "deltaMicroUsd": delta_micro_usd,
                                    "eventType": event_type,
                                });
                                ws_hub.publish_to_user(&user_id, ws_msg.to_string());

                                // Reset low-credit alert cooldown immediately on any credit top-up
                                if delta_micro_usd > 0 {
                                    tg_dispatcher.reset_low_credits(&user_id);
                                }

                                // Automatic Credit Refill trigger when a debit drops balance below user's threshold
                                if delta_micro_usd < 0 {
                                    tg_dispatcher.check_low_credits(&user_id, new_bal);
                                    let cfg_row: Option<(Option<String>, bool, i64, i64)> = sqlx::query_as(
                                        "SELECT trader_account, auto_refill_enabled, auto_refill_threshold_micro_usd, auto_refill_amount_micro_usd FROM credit_accounts WHERE user_id = $1 LIMIT 1",
                                    )
                                    .bind(&user_id)
                                    .fetch_optional(pool)
                                    .await
                                    .ok()
                                    .flatten();

                                    if let Some((Some(trader_acct), true, thr_micro, amt_micro)) = cfg_row {
                                        let acct_clean = trader_acct.trim();
                                        if !acct_clean.is_empty() && new_bal < thr_micro && amt_micro >= 1_000_000 {
                                            let lock_key = format!("zb:credits:refill_lock:{}", user_id);
                                            let locked: redis::RedisResult<Option<String>> = redis::cmd("SET")
                                                .arg(&lock_key)
                                                .arg("1")
                                                .arg("EX")
                                                .arg(60)
                                                .arg("NX")
                                                .query_async(&mut conn)
                                                .await;
                                            if matches!(locked, Ok(Some(_))) {
                                                let usdt = env::var("USDT_CONTRACT")
                                                    .or_else(|_| env::var("BSC_USDT_ADDRESS"))
                                                    .unwrap_or_else(|_| "0x55d398326f99059fF775485246999027B3197955".to_string());
                                                let amt_usd = (amt_micro as f64) / 1_000_000.0;
                                                let order_ref = format!("autorefill_{}_{}", user_id, ts);
                                                // Leave `recipient` empty so `vault_relayer` resolves live ZADParams.treasury() on-chain
                                                let task = serde_json::json!({
                                                    "id": format!("task_refill_{}_{}", user_id, ts),
                                                    "taskType": "CHECKOUT_PAY",
                                                    "payload": {
                                                        "userId": &user_id,
                                                        "traderAccount": acct_clean,
                                                        "tokenAddress": usdt,
                                                        "recipient": "",
                                                        "amount": format!("{:.6}", amt_usd),
                                                        "feePlan": "CREDIT_TOPUP",
                                                        "orderRef": order_ref
                                                    }
                                                });
                                                crate::wire::xadd_json(&mut conn, "stream:onchain:tasks", 10_000, &task.to_string()).await;
                                                info!(
                                                    "🔄 [db_worker] Auto-Refill triggered for user={} | bal={} < thr={} | adding ${:.2}",
                                                    user_id, new_bal, thr_micro, amt_usd
                                                );
                                            }
                                        }
                                    }
                                }
                            }
                        }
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
                            watcher_workflow_id,
                            opened_at,
                        }) => {
                            bot_owners.insert(bot_id.clone(), user_id.clone());
                            trade_ctx.insert(
                                trade_id.clone(),
                                (user_id.clone(), bot_id.clone(), symbol.clone()),
                            );
                            if let (Ok(tid), Ok(bid)) = (Uuid::parse_str(&trade_id), Uuid::parse_str(&bot_id)) {
                                let cid = cred_id.as_deref().and_then(|s| Uuid::parse_str(s).ok());
                                let meta_json = match watcher_workflow_id.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                                    Some(wf_id) => serde_json::json!({ "watcherWorkflowId": wf_id }),
                                    None => serde_json::json!({}),
                                };
                                let _ = sqlx::query(
                                    r#"
                                    INSERT INTO trades (
                                        id, bot_id, user_id, credential_id, exchange, symbol, side,
                                        status, entry_price, notional_usdt, meta, opened_at
                                    )
                                    VALUES ($1,$2,$3,$4,$5,$6,$7,'PENDING',$8,$9,$10,$11)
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
                                .bind(&meta_json)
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
                                    "meta": &meta_json,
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
                                    "UPDATE trades SET status='OPEN', entry_price=$2, qty=$3, remaining_qty=$3, fee_usdt=$4, opened_at=$5, meta=COALESCE(meta, '{}'::jsonb) || $6 WHERE id=$1",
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
                                    let notional = entry_price * qty;
                                    tg_dispatcher.notify(
                                        uid,
                                        "tradeFills",
                                        None,
                                        0,
                                        format!(
                                            "🟢 <b>Position Opened — {}</b>\n\nEntry: <code>{:.6}</code>\nSize: <b>${:.2}</b> (<code>{:.5} {}</code>)\nFee: <code>${:.4}</code>",
                                            sym, entry_price, notional, qty, sym, fee_usdt
                                        ),
                                    );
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
                                        notional_usdt = $5, fee_usdt = $6, meta = COALESCE(meta, '{}'::jsonb) || $7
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
                                    let notional = entry_price * qty;
                                    tg_dispatcher.notify(
                                        uid,
                                        "tradeFills",
                                        None,
                                        0,
                                        format!(
                                            "🟢 <b>Position Opened — {}</b>\n\nEntry: <code>{:.6}</code>\nSize: <b>${:.2}</b> (<code>{:.5} {}</code>)\nFee: <code>${:.4}</code>",
                                            sym, entry_price, notional, qty, sym, fee_usdt
                                        ),
                                    );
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

                                    // Event-driven Marketplace `liveStats` refresh (debounced 60s, non-blocking)
                                    if let Some(ref mkt_coll) = listings_coll {
                                        spawn_refresh_listing_livestats(
                                            pool.clone(),
                                            mkt_coll.clone(),
                                            bid.clone(),
                                            livestats_debounce.clone(),
                                        );
                                    }

                                    let emoji = if realized_pnl_usdt >= 0.0 { "🚀" } else { "🔻" };
                                    let sign = if realized_pnl_usdt >= 0.0 { "+" } else { "" };
                                    tg_dispatcher.notify(
                                        &uid,
                                        "tradeFills",
                                        None,
                                        0,
                                        format!(
                                            "{} <b>Position Closed — {}</b>\n\nExit: <code>{:.6}</code> ({})\nNet PnL: <b>{}${:.2} ({}{:.2}%)</b>\nFee: <code>${:.4}</code>",
                                            emoji, sym, exit_price, exit_reason, sign, realized_pnl_usdt, sign, realized_pnl_pct, fee_usdt
                                        ),
                                    );
                                }
                            }
                        }
                        Ok(DbEventEnvelope::TradeFailed {
                            trade_id,
                            reason,
                            closed_at,
                        }) => {
                            if let Ok(tid) = Uuid::parse_str(&trade_id) {
                                // Never keep unexecuted zero-qty FAILED/CANCELED trade rows in Postgres;
                                // explicitly remove child orders first (in case the live DB FK lacks ON DELETE CASCADE),
                                // then remove the transient PENDING trade row. If DELETE fails for any reason,
                                // fall back to marking the trade CANCELED so it never stays stuck in PENDING.
                                if let Err(e) = sqlx::query(
                                    "DELETE FROM orders WHERE trade_id=$1 AND EXISTS (SELECT 1 FROM trades WHERE id=$1 AND status='PENDING' AND qty=0)",
                                )
                                .bind(tid)
                                .execute(pool)
                                .await
                                {
                                    warn!("⚠️ [db_worker] Failed to delete orders for pending trade {}: {}", trade_id, e);
                                }
                                if let Err(e) = sqlx::query(
                                    "DELETE FROM trades WHERE id=$1 AND status='PENDING' AND qty=0",
                                )
                                .bind(tid)
                                .execute(pool)
                                .await
                                {
                                    warn!("⚠️ [db_worker] Failed to delete pending trade {} ({}); falling back to CANCELED", trade_id, e);
                                    if let Err(e2) = sqlx::query(
                                        "UPDATE trades SET status='CANCELED', exit_reason=$2, closed_at=$3 WHERE id=$1 AND status='PENDING'",
                                    )
                                    .bind(tid)
                                    .bind(&reason)
                                    .bind(closed_at)
                                    .execute(pool)
                                    .await
                                    {
                                        warn!("⚠️ [db_worker] Fallback CANCELED update also failed for {}: {}", trade_id, e2);
                                    }
                                }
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
                                    tg_dispatcher.notify(
                                        &uid,
                                        "errorsWarnings",
                                        Some(format!("err:{}:{}", bid, sym)),
                                        120,
                                        format!(
                                            "⚠️ <b>Order Rejected — {}</b>\n\nReason: <code>{}</code>",
                                            sym, reason
                                        ),
                                    );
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
                        Ok(DbEventEnvelope::SnapshotCommitted {
                            snapshot_id,
                            tx_hash,
                        }) => {
                            let _ = sqlx::query(
                                "UPDATE credit_snapshots SET tx_hash = $2 WHERE snapshot_id = $1",
                            )
                            .bind(snapshot_id)
                            .bind(&tx_hash)
                            .execute(pool)
                            .await;
                            if let Some(ref sc) = snapshots_coll {
                                let _ = sc
                                    .update_one(
                                        doc! { "snapshotId": snapshot_id },
                                        doc! { "$set": { "txHash": &tx_hash } },
                                    )
                                    .await;
                            }
                            info!("🌳 [db_worker] Merkle Credit Snapshot #{} confirmed on-chain: {}", snapshot_id, tx_hash);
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

        // Periodic 15-minute memory hygiene: prune deleted bots from `bot_owners`
        // and expired timestamps from `livestats_debounce` (runs under both busy and idle load).
        if last_mem_prune.elapsed() >= Duration::from_secs(900) {
            last_mem_prune = Instant::now();
            if let Some(pool) = &pg_pool {
                if let Ok(rows) = sqlx::query_as::<_, (Uuid,)>(
                    "SELECT id FROM bots WHERE status <> 'ARCHIVED'",
                )
                .fetch_all(pool)
                .await
                {
                    let live: std::collections::HashSet<String> =
                        rows.into_iter().map(|(id,)| id.to_string()).collect();
                    bot_owners.retain(|bid, _| live.contains(bid));
                }
            }
            let mut guard = livestats_debounce.lock().await;
            guard.retain(|_, ts| ts.elapsed() < Duration::from_secs(300));
        }
    }
}

/// Event-driven Marketplace `liveStats` updater (triggered on live `TRADE_CLOSED`, debounced 60s per listing).
fn spawn_refresh_listing_livestats(
    pool: PgPool,
    listings_coll: Collection<Document>,
    bot_id: String,
    debounce: Arc<tokio::sync::Mutex<HashMap<String, Instant>>>,
) {
    tokio::spawn(async move {
        let Ok(bid) = Uuid::parse_str(&bot_id) else { return };
        let Ok(Some((exchange, setup_id, entry_id, exec_id))) = sqlx::query_as::<
            _,
            (String, Option<String>, Option<String>, Option<String>),
        >(
            "SELECT exchange, setup_workflow_id, entry_workflow_id, execution_workflow_id FROM bots WHERE id = $1",
        )
        .bind(bid)
        .fetch_optional(&pool)
        .await
        else {
            return;
        };

        // Strictly exclude Demo paper trades from Marketplace liveStats
        if exchange.eq_ignore_ascii_case("demo") {
            return;
        }

        let wf_ids: Vec<String> = [setup_id, entry_id, exec_id]
            .into_iter()
            .flatten()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
        if wf_ids.is_empty() {
            return;
        }

        let mut listing_ids: Vec<String> = Vec::new();
        for w in &wf_ids {
            if let Some(rest) = w.strip_prefix("mkt:") {
                if let Some(lid) = rest.split(':').next() {
                    if !lid.is_empty() {
                        listing_ids.push(lid.to_string());
                    }
                }
            }
        }

        let filter = doc! {
            "status": "ACTIVE",
            "$or": [
                { "listingId": { "$in": &listing_ids } },
                { "templateId": { "$in": &wf_ids } },
                { "setupTemplateId": { "$in": &wf_ids } },
                { "entryTemplateId": { "$in": &wf_ids } },
                { "executionTemplateId": { "$in": &wf_ids } },
            ]
        };

        let Ok(mut cursor) = listings_coll.find(filter).await else { return };
        let mut matched: Vec<(String, String, Vec<String>)> = Vec::new();
        while let Some(Ok(doc)) = cursor.next().await {
            let Ok(lid) = doc.get_str("listingId").map(|s| s.to_string()) else { continue };
            let Ok(owner_id) = doc.get_str("ownerId").map(|s| s.to_string()) else { continue };
            let mut cands = vec![
                format!("mkt:{}:setup", lid),
                format!("mkt:{}:entry", lid),
                format!("mkt:{}:exec", lid),
            ];
            for field in ["templateId", "setupTemplateId", "entryTemplateId", "executionTemplateId"] {
                if let Ok(v) = doc.get_str(field) {
                    let s = v.trim();
                    if !s.is_empty() && !s.starts_with("bundle:") {
                        cands.push(s.to_string());
                    }
                }
            }
            matched.push((lid, owner_id, cands));
        }

        for (lid, owner_id, cands) in matched {
            {
                let mut guard = debounce.lock().await;
                guard.retain(|_, ts| ts.elapsed() < Duration::from_secs(300));
                if let Some(last) = guard.get(&lid) {
                    if last.elapsed() < Duration::from_secs(60) {
                        continue;
                    }
                }
                guard.insert(lid.clone(), Instant::now());
            }

            let row = sqlx::query_as::<_, (i64, i64, f64, f64, f64)>(
                r#"
                SELECT
                  COUNT(*)::BIGINT AS total,
                  COUNT(*) FILTER (WHERE t.realized_pnl_usdt > 0)::BIGINT AS wins,
                  COALESCE(SUM(t.realized_pnl_usdt) FILTER (WHERE t.realized_pnl_usdt > 0), 0)::DOUBLE PRECISION AS gross_win,
                  COALESCE(SUM(ABS(t.realized_pnl_usdt)) FILTER (WHERE t.realized_pnl_usdt < 0), 0)::DOUBLE PRECISION AS gross_loss,
                  COALESCE(SUM(t.realized_pnl_usdt), 0)::DOUBLE PRECISION AS net_pnl
                FROM trades t
                INNER JOIN bots b ON b.id = t.bot_id
                WHERE t.user_id = $1
                  AND t.status = 'CLOSED'
                  AND LOWER(t.exchange) <> 'demo'
                  AND (b.setup_workflow_id = ANY($2) OR b.entry_workflow_id = ANY($2) OR b.execution_workflow_id = ANY($2))
                "#,
            )
            .bind(&owner_id)
            .bind(&cands)
            .fetch_optional(&pool)
            .await
            .ok()
            .flatten();

            let active_row = sqlx::query_as::<_, (i64, f64)>(
                r#"
                SELECT
                  COUNT(*)::BIGINT AS active_bots,
                  COALESCE(SUM(COALESCE((config->>'maxCapitalUsdt')::DOUBLE PRECISION, 500)), 0)::DOUBLE PRECISION AS funded
                FROM bots
                WHERE user_id = $1
                  AND status = 'ACTIVE'
                  AND LOWER(exchange) <> 'demo'
                  AND (setup_workflow_id = ANY($2) OR entry_workflow_id = ANY($2) OR execution_workflow_id = ANY($2))
                "#,
            )
            .bind(&owner_id)
            .bind(&cands)
            .fetch_optional(&pool)
            .await
            .ok()
            .flatten();

            if let Some((total, wins, gross_win, gross_loss, net_pnl)) = row {
                let (active_bots, funded) = active_row.unwrap_or((0, 0.0));
                let wr = if total > 0 {
                    ((wins as f64 / total as f64) * 10000.0).round() / 100.0
                } else {
                    0.0
                };
                let pf = if gross_loss > 0.0 {
                    ((gross_win / gross_loss) * 100.0).round() / 100.0
                } else if gross_win > 0.0 {
                    9.99
                } else {
                    0.0
                };
                let now_sec = chrono::Utc::now().timestamp();
                let _ = listings_coll
                    .update_one(
                        doc! { "listingId": &lid },
                        doc! {
                            "$set": {
                                "liveStats": {
                                    "trades": total,
                                    "winRatePct": wr,
                                    "profitFactor": pf,
                                    "netPnlUsdt": (net_pnl * 100.0).round() / 100.0,
                                    "activeBots": active_bots,
                                    "fundedUsdt": (funded * 100.0).round() / 100.0,
                                    "verifiedAt": now_sec,
                                }
                            }
                        },
                    )
                    .await;
            }
        }
    });
}

fn keccak256_bytes(data: &[u8]) -> [u8; 32] {
    use sha3::{Digest, Keccak256};
    let mut h = Keccak256::new();
    h.update(data);
    let out = h.finalize();
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&out);
    arr
}

fn compute_merkle_root(leaves: &[[u8; 32]]) -> String {
    if leaves.is_empty() {
        return format!("0x{}", hex::encode([0u8; 32]));
    }
    let mut level: Vec<[u8; 32]> = leaves.to_vec();
    while level.len() > 1 {
        let mut next = Vec::with_capacity((level.len() + 1) / 2);
        let mut i = 0;
        while i < level.len() {
            let left = level[i];
            let right = if i + 1 < level.len() { level[i + 1] } else { left };
            let mut buf = [0u8; 64];
            if left <= right {
                buf[..32].copy_from_slice(&left);
                buf[32..].copy_from_slice(&right);
            } else {
                buf[..32].copy_from_slice(&right);
                buf[32..].copy_from_slice(&left);
            }
            next.push(keccak256_bytes(&buf));
            i += 2;
        }
        level = next;
    }
    format!("0x{}", hex::encode(level[0]))
}

/// Admin-configurable Merkle Credit Snapshot worker:
/// Reads `creditSnapshotEnabled` & `creditSnapshotIntervalHours` from `zb:billing:config`
/// and also honors manual triggers via `zb:credits:snapshot:trigger`.
fn spawn_credit_snapshot_worker(
    pool: PgPool,
    snapshots_coll: Option<Collection<Document>>,
    trading_redis_url: String,
) {
    tokio::spawn(async move {
        let app_redis_url = env::var("APP_REDIS_URL")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| trading_redis_url.clone());

        let Ok(trading_client) = redis::Client::open(trading_redis_url.as_str()) else { return };
        let Ok(mut trading_conn) = trading_client.get_connection_manager().await else { return };
        let mut app_conn = if app_redis_url == trading_redis_url {
            trading_conn.clone()
        } else {
            let Ok(ac) = redis::Client::open(app_redis_url.as_str()) else { return };
            let Ok(am) = ac.get_connection_manager().await else { return };
            am
        };

        info!("🌳 [db_worker] Merkle Credit Snapshot worker started (Admin-configurable cadence)");

        loop {
            tokio::time::sleep(Duration::from_secs(30)).await;

            // Check manual trigger from Admin panel (GET + DEL for universal Redis compatibility)
            let manual_trigger: Option<String> = match redis::cmd("GET")
                .arg("zb:credits:snapshot:trigger")
                .query_async::<Option<String>>(&mut app_conn)
                .await
            {
                Ok(val) => {
                    if val.is_some() {
                        let _: redis::RedisResult<()> = redis::cmd("DEL")
                            .arg("zb:credits:snapshot:trigger")
                            .query_async(&mut app_conn)
                            .await;
                    }
                    val
                }
                Err(_) => None,
            };

            // Read Admin-configured schedule from `zb:billing:config`
            let mut enabled = true;
            let mut interval_hours: i64 = 24;
            if let Ok(Some(raw_cfg)) = redis::cmd("GET")
                .arg("zb:billing:config")
                .query_async::<Option<String>>(&mut trading_conn)
                .await
            {
                if let Ok(v) = serde_json::from_str::<serde_json::Value>(&raw_cfg) {
                    if let Some(en) = v.get("creditSnapshotEnabled").and_then(|x| x.as_bool()) {
                        enabled = en;
                    }
                    if let Some(hrs) = v.get("creditSnapshotIntervalHours").and_then(|x| x.as_i64()) {
                        interval_hours = hrs.clamp(1, 720);
                    }
                }
            }

            if manual_trigger.is_none() && !enabled {
                continue;
            }

            let now_sec = chrono::Utc::now().timestamp();
            let last_meta = sqlx::query_as::<_, (i64, i64)>(
                "SELECT COALESCE(MAX(snapshot_id), 0)::BIGINT, COALESCE(MAX(created_at), 0)::BIGINT FROM credit_snapshots",
            )
            .fetch_optional(&pool)
            .await
            .ok()
            .flatten()
            .unwrap_or((0, 0));

            let (last_id, last_ts) = last_meta;
            let due = last_ts == 0 || (now_sec - last_ts) >= (interval_hours * 3600);
            if manual_trigger.is_none() && !due {
                continue;
            }

            let Ok(accounts) = sqlx::query_as::<_, (String, i64)>(
                "SELECT user_id, balance_micro_usd FROM credit_accounts WHERE balance_micro_usd > 0 ORDER BY user_id ASC",
            )
            .fetch_all(&pool)
            .await
            else {
                continue;
            };

            let mut total_micro: i64 = 0;
            let mut leaf_hashes: Vec<[u8; 32]> = Vec::with_capacity(accounts.len());
            let mut leaf_docs: Vec<serde_json::Value> = Vec::with_capacity(accounts.len());

            for (uid, bal) in &accounts {
                total_micro = total_micro.saturating_add(*bal);
                let preimage = format!("{}:{}", uid, bal);
                let h = keccak256_bytes(preimage.as_bytes());
                leaf_hashes.push(h);
                leaf_docs.push(serde_json::json!({
                    "userId": uid,
                    "balanceMicroUsd": bal,
                    "leaf": format!("0x{}", hex::encode(h)),
                }));
            }

            let merkle_root = compute_merkle_root(&leaf_hashes);
            let next_id = last_id + 1;
            let user_count = accounts.len() as i32;
            let leaves_json = serde_json::Value::Array(leaf_docs);

            if let Err(e) = sqlx::query(
                "INSERT INTO credit_snapshots (snapshot_id, merkle_root, total_credits_micro_usd, user_count, tx_hash, leaves, created_at) VALUES ($1, $2, $3, $4, NULL, $5, $6)",
            )
            .bind(next_id)
            .bind(&merkle_root)
            .bind(total_micro)
            .bind(user_count)
            .bind(&leaves_json)
            .bind(now_sec)
            .execute(&pool)
            .await
            {
                warn!("⚠️ [db_worker] Failed to insert credit_snapshot #{}: {}", next_id, e);
                continue;
            }

            if let Some(ref sc) = snapshots_coll {
                let _ = sc
                    .insert_one(doc! {
                        "snapshotId": next_id,
                        "merkleRoot": &merkle_root,
                        "totalCreditsMicroUsd": total_micro,
                        "userCount": user_count,
                        "txHash": mongodb::bson::Bson::Null,
                        "createdAt": now_sec,
                    })
                    .await;
            }

            // Enqueue COMMIT_SNAPSHOT to London `vault_relayer` on `APP_REDIS_URL`
            let task = serde_json::json!({
                "id": format!("snap_{}_{}", next_id, now_sec),
                "taskType": "COMMIT_SNAPSHOT",
                "payload": {
                    "snapshotId": next_id,
                    "merkleRoot": &merkle_root,
                    "totalCreditsMicroUsd": total_micro.to_string(),
                }
            });
            crate::wire::xadd_json(&mut app_conn, "stream:onchain:tasks", 10_000, &task.to_string()).await;

            info!(
                "🌳 [db_worker] Created Merkle Credit Snapshot #{} | users={} | total=${:.2} | root={}",
                next_id,
                user_count,
                (total_micro as f64) / 1_000_000.0,
                merkle_root
            );
        }
    });
}

/// Thin fire-and-forget publisher onto `stream:notifications` (`APP_REDIS_URL`).
/// Keeps `db_worker` 100% free of outbound HTTP calls; `notifications_worker` fans out to Telegram / Email / etc.
#[derive(Clone)]
struct NotificationPublisher {
    conn: Option<redis::aio::ConnectionManager>,
}

impl NotificationPublisher {
    async fn new(trading_redis_url: &str) -> Self {
        let app_url = env::var("APP_REDIS_URL")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| trading_redis_url.to_string());
        let conn = match redis::Client::open(app_url.as_str()) {
            Ok(c) => c.get_connection_manager().await.ok(),
            Err(_) => None,
        };
        Self { conn }
    }

    fn notify(
        &self,
        user_id: &str,
        category: &'static str,
        dedup_key: Option<String>,
        cooldown_secs: u64,
        html_msg: String,
    ) {
        let Some(mut conn) = self.conn.clone() else { return };
        let payload = serde_json::json!({
            "user_id": user_id,
            "category": category,
            "html": html_msg,
            "dedup_key": dedup_key,
            "cooldown_secs": cooldown_secs,
        })
        .to_string();
        tokio::spawn(async move {
            crate::wire::xadd_json(&mut conn, "stream:notifications", 10_000, &payload).await;
        });
    }

    fn check_low_credits(&self, user_id: &str, balance_micro_usd: i64) {
        let Some(mut conn) = self.conn.clone() else { return };
        let uid = user_id.to_string();
        tokio::spawn(async move {
            // Fast Redis cache check: skip pushing to `stream:notifications` when balance is healthy
            let cached_thr: Option<String> = redis::cmd("HGET")
                .arg("zb:alerts:low_credit_thr")
                .arg(&uid)
                .query_async(&mut conn)
                .await
                .ok()
                .flatten();
            let threshold_credits: i64 = cached_thr
                .and_then(|s| s.parse::<i64>().ok())
                .unwrap_or(500);
            let credits_rem = balance_micro_usd / 1000;
            if threshold_credits <= 0 || credits_rem > threshold_credits {
                return;
            }
            let dedup_key = if credits_rem <= 0 {
                format!("zero_credit:{}", uid)
            } else {
                format!("low_credit:{}", uid)
            };
            let payload = serde_json::json!({
                "user_id": uid,
                "category": "lowCredits",
                "balance_micro_usd": balance_micro_usd,
                "dedup_key": dedup_key,
                "cooldown_secs": 3600,
            })
            .to_string();
            crate::wire::xadd_json(&mut conn, "stream:notifications", 10_000, &payload).await;
        });
    }

    fn reset_low_credits(&self, user_id: &str) {
        let Some(mut conn) = self.conn.clone() else { return };
        let k_low = format!("zb:notif:cd:tg:low_credit:{}", user_id);
        let k_zero = format!("zb:notif:cd:tg:zero_credit:{}", user_id);
        tokio::spawn(async move {
            let _: redis::RedisResult<()> = redis::cmd("DEL")
                .arg(&k_low)
                .arg(&k_zero)
                .query_async(&mut conn)
                .await;
        });
    }
}
