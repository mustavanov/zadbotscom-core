use crate::wire::{
    load_billing_config, xack_ids, xadd_json, xgroup_ensure, xread_group_bytes, BillingConfig,
    CH_BILLING_CONFIG_UPDATED, KEY_CREDITS, STREAM_DB_EVENTS, STREAM_DB_MAXLEN,
    STREAM_USAGE_EVENTS,
};
use futures_util::StreamExt;
use serde::Deserialize;
use std::env;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::RwLock;
use tracing::{info, warn};

const GROUP_USAGE_TRACKER: &str = "usage_trackers";

/// Dedicated Pure-Redis Usage Tracker (runs in Tokyo alongside Redis — ZERO Postgres/MongoDB).
///
/// Strict Fail-Closed Admin Config:
/// - ZERO hardcoded fee defaults or thresholds; all rates & caps come from Redis `zb:billing:config`.
/// - Platform ONLY charges `% of trade size` on execution (`exec_fee_bps`).
/// - Builders NEVER charge `%` — builders only charge fixed Pay-As-You-Go credits per run
///   (strictly capped at `cfg.max_builder_fee_per_run_micro_usd`), routed into the separate
///   `builder_earnings` ledger (never mixed into non-withdrawable Usage Credits).
#[derive(Debug, Deserialize)]
#[serde(tag = "kind")]
enum UsageEvent {
    #[serde(rename = "WATCHER_SIGNAL")]
    WatcherSignal {
        idempotency_key: String,
        user_id: String,
        #[serde(default)]
        builder_id: Option<String>,
        #[serde(default)]
        builder_fee_micro_usd: i64,
        workflow_id: String,
        symbol: String,
        #[serde(default)]
        side: String,
        #[serde(default)]
        signal_id: String,
        #[serde(default)]
        is_demo: bool,
        ts: i64,
    },
    #[serde(rename = "ENTRY_SIGNAL")]
    EntrySignal {
        idempotency_key: String,
        user_id: String,
        #[serde(default)]
        builder_id: Option<String>,
        #[serde(default)]
        builder_fee_micro_usd: i64,
        bot_id: String,
        workflow_id: String,
        symbol: String,
        #[serde(default)]
        is_demo: bool,
        ts: i64,
    },
    #[serde(rename = "TRADE_ENTRY_FILLED")]
    TradeEntryFilled {
        idempotency_key: String,
        user_id: String,
        #[serde(default)]
        builder_id: Option<String>,
        #[serde(default)]
        builder_fee_micro_usd: i64,
        bot_id: String,
        trade_id: String,
        symbol: String,
        notional_usdt: f64,
        #[serde(default)]
        is_demo: bool,
        ts: i64,
    },
    #[serde(rename = "DIRECT_LEDGER")]
    DirectLedger {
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
}

/// Applies delta to Redis `zb:credits` on localhost (clamped >= 0) and forwards the authoritative
/// `CREDIT_USAGE` ledger entry to London `db_worker` via `zb:xstream:db:events`.
async fn apply_credit_and_forward(
    conn: &mut redis::aio::ConnectionManager,
    idempotency_key: &str,
    user_id: &str,
    event_type: &str,
    delta_micro_usd: i64,
    ref_id: Option<&str>,
    meta: &serde_json::Value,
    ts: i64,
) {
    if user_id.trim().is_empty() || delta_micro_usd == 0 {
        return;
    }

    let updated: redis::RedisResult<i64> = redis::cmd("HINCRBY")
        .arg(KEY_CREDITS)
        .arg(user_id)
        .arg(delta_micro_usd)
        .query_async(conn)
        .await;
    if let Ok(val) = updated {
        if val < 0 {
            let _: redis::RedisResult<()> = redis::cmd("HSET")
                .arg(KEY_CREDITS)
                .arg(user_id)
                .arg(0i64)
                .query_async(conn)
                .await;
        }
    }

    let db_ev = serde_json::json!({
        "type": "CREDIT_USAGE",
        "idempotency_key": idempotency_key,
        "user_id": user_id,
        "event_type": event_type,
        "delta_micro_usd": delta_micro_usd,
        "ref_id": ref_id,
        "meta": meta,
        "ts": ts
    });
    xadd_json(conn, STREAM_DB_EVENTS, STREAM_DB_MAXLEN, &db_ev.to_string()).await;
}

fn clamp_builder_fee(raw_micro: i64, cfg: &BillingConfig) -> i64 {
    let cap = cfg.max_builder_fee_per_run_micro_usd.max(0);
    if cap <= 0 {
        return 0;
    }
    raw_micro.clamp(0, cap)
}

async fn resolve_payg_builder_meta(
    conn: &mut redis::aio::ConnectionManager,
    workflow_id: &str,
    existing_builder: Option<String>,
    existing_fee: i64,
) -> (Option<String>, i64) {
    if existing_fee > 0 && existing_builder.is_some() {
        return (existing_builder, existing_fee);
    }
    if !workflow_id.starts_with("mkt:") {
        return (existing_builder, existing_fee);
    }
    let raw: Option<String> = redis::cmd("HGET")
        .arg("zb:marketplace:payg")
        .arg(workflow_id)
        .query_async(conn)
        .await
        .ok()
        .flatten();
    if let Some(s) = raw {
        if let Ok(v) = serde_json::from_str::<serde_json::Value>(&s) {
            let cid = v["builder_id"].as_str().map(|x| x.to_string());
            let fee = v["builder_fee_micro_usd"].as_i64().unwrap_or(0);
            if cid.is_some() && fee > 0 {
                return (cid, fee);
            }
        }
    }
    (existing_builder, existing_fee)
}

async fn process_usage_event(
    raw: &str,
    conn: &mut redis::aio::ConnectionManager,
    cfg_opt: Option<&BillingConfig>,
) {
    let Ok(ev) = serde_json::from_str::<UsageEvent>(raw) else {
        warn!("⚠️ [usage_tracker] Malformed usage event: {}", raw);
        return;
    };

    // DIRECT_LEDGER (e.g. confirmed on-chain TOPUP) always processes even if admin metering config is unset
    if let UsageEvent::DirectLedger {
        idempotency_key,
        user_id,
        event_type,
        delta_micro_usd,
        ref_id,
        meta,
        ts,
    } = ev
    {
        apply_credit_and_forward(
            conn,
            &idempotency_key,
            &user_id,
            &event_type,
            delta_micro_usd,
            ref_id.as_deref(),
            &meta,
            ts,
        )
        .await;
        return;
    }

    let Some(cfg) = cfg_opt else {
        warn!("⛔ [usage_tracker] Billing config not set in Admin (zb:billing:config) — skipping usage event");
        return;
    };

    let (idem_key, user_id, event_type, delta_micro, builder_id, builder_fee_micro, ref_id, meta, ts) =
        match ev {
            UsageEvent::WatcherSignal {
                idempotency_key,
                user_id,
                builder_id,
                builder_fee_micro_usd,
                workflow_id,
                symbol,
                side,
                signal_id,
                is_demo,
                ts,
            } => {
                let (resolved_builder, resolved_fee) =
                    resolve_payg_builder_meta(conn, &workflow_id, builder_id, builder_fee_micro_usd).await;
                let plat = if is_demo {
                    cfg.demo_signal_cost_micro_usd.max(0)
                } else {
                    cfg.signal_cost_micro_usd.max(0)
                };
                let is_self_run = resolved_builder.as_deref() == Some(user_id.as_str());
                let cfee = if is_self_run || is_demo { 0 } else { clamp_builder_fee(resolved_fee, cfg) };
                let total_debit = -(plat + cfee);
                let m = serde_json::json!({
                    "symbol": symbol,
                    "side": side,
                    "signalId": signal_id,
                    "isDemo": is_demo,
                    "platformMicroUsd": plat,
                    "builderFeeMicroUsd": cfee
                });
                (
                    idempotency_key,
                    user_id,
                    "WATCHER_SIGNAL".to_string(),
                    total_debit,
                    resolved_builder,
                    cfee,
                    Some(workflow_id),
                    m,
                    ts,
                )
            }
            UsageEvent::EntrySignal {
                idempotency_key,
                user_id,
                builder_id,
                builder_fee_micro_usd,
                bot_id,
                workflow_id,
                symbol,
                is_demo,
                ts,
            } => {
                let (resolved_builder, resolved_fee) =
                    resolve_payg_builder_meta(conn, &workflow_id, builder_id, builder_fee_micro_usd).await;
                let plat = if is_demo {
                    cfg.demo_entry_signal_cost_micro_usd.max(0)
                } else {
                    cfg.entry_signal_cost_micro_usd.max(0)
                };
                let is_self_run = resolved_builder.as_deref() == Some(user_id.as_str());
                let cfee = if is_self_run || is_demo { 0 } else { clamp_builder_fee(resolved_fee, cfg) };
                let total_debit = -(plat + cfee);
                let m = serde_json::json!({
                    "symbol": symbol,
                    "botId": bot_id,
                    "workflowId": workflow_id,
                    "isDemo": is_demo,
                    "platformMicroUsd": plat,
                    "builderFeeMicroUsd": cfee
                });
                (
                    idempotency_key,
                    user_id,
                    "ENTRY_SIGNAL".to_string(),
                    total_debit,
                    resolved_builder,
                    cfee,
                    Some(bot_id),
                    m,
                    ts,
                )
            }
            UsageEvent::TradeEntryFilled {
                idempotency_key,
                user_id,
                builder_id,
                builder_fee_micro_usd,
                bot_id,
                trade_id,
                symbol,
                notional_usdt,
                is_demo,
                ts,
            } => {
                // Execution is NEVER charged on Demo bots
                if is_demo {
                    return;
                }
                // Only ZADBOTS charges tiered % of trade size (uncapped); builders charge fixed credits per run
                let exec_pct = cfg.resolve_exec_fee_pct(notional_usdt);
                let plat = cfg.estimate_exec_cost_micro_usd(notional_usdt);
                let cfee = clamp_builder_fee(builder_fee_micro_usd, cfg);
                let total_debit = -(plat + cfee);
                let m = serde_json::json!({
                    "tradeId": trade_id,
                    "symbol": symbol,
                    "notionalUsdt": notional_usdt,
                    "execFeePct": exec_pct,
                    "platformMicroUsd": plat,
                    "builderFeeMicroUsd": cfee
                });
                (
                    idempotency_key,
                    user_id,
                    "EXECUTION_TRADE".to_string(),
                    total_debit,
                    builder_id,
                    cfee,
                    Some(bot_id),
                    m,
                    ts,
                )
            }
            UsageEvent::DirectLedger { .. } => unreachable!(),
        };

    if delta_micro == 0 {
        return;
    }

    apply_credit_and_forward(
        conn,
        &idem_key,
        &user_id,
        &event_type,
        delta_micro,
        ref_id.as_deref(),
        &meta,
        ts,
    )
    .await;

    // Route Pay-As-You-Go builder earnings into the SEPARATE `builder_earnings` ledger in Postgres
    // (never mixed into non-withdrawable Usage Credits).
    let share_bps = cfg.builder_share_bps.clamp(0, 10_000);
    if builder_fee_micro > 0 && share_bps > 0 {
        if let Some(cid) = builder_id
            .as_deref()
            .filter(|c| !c.trim().is_empty() && *c != user_id)
        {
            let builder_net = (builder_fee_micro * share_bps) / 10_000;
            if builder_net > 0 {
                let earning_ev = serde_json::json!({
                    "type": "BUILDER_EARNING",
                    "idempotency_key": format!("builder_earn:{}", idem_key),
                    "builder_id": cid,
                    "buyer_user_id": &user_id,
                    "source_event": &event_type,
                    "gross_micro_usd": builder_fee_micro,
                    "net_micro_usd": builder_net,
                    "share_bps": share_bps,
                    "ref_id": ref_id.as_deref(),
                    "ts": ts
                });
                xadd_json(conn, STREAM_DB_EVENTS, STREAM_DB_MAXLEN, &earning_ev.to_string()).await;
            }
        }
    }
}

pub async fn run() {
    let redis_url = env::var("REDIS_URL").unwrap_or_else(|_| "redis://127.0.0.1:6379/0".to_string());
    let client = redis::Client::open(redis_url.as_str()).expect("Invalid REDIS_URL");
    let mut conn = client
        .get_connection_manager()
        .await
        .expect("Failed to connect Redis in usage_tracker");

    let live_cfg: Arc<RwLock<Option<BillingConfig>>> =
        Arc::new(RwLock::new(load_billing_config(&mut conn).await));
    {
        if let Some(c) = live_cfg.read().await.as_ref() {
            info!(
                "💳 [ZADBOLT usage_tracker] Ready | setup_sig={}u$ | entry_sig={}u$ | exec_tiers={} | builder_cap={}u$ ({} bps) | enforce={}",
                c.signal_cost_micro_usd,
                c.entry_signal_cost_micro_usd,
                c.exec_fee_tiers.len(),
                c.max_builder_fee_per_run_micro_usd,
                c.builder_share_bps,
                c.enforce_credits
            );
        } else {
            warn!("⛔ [ZADBOLT usage_tracker] zb:billing:config is NOT set in Admin — fail-closed until published!");
        }
    }

    // Hot-reload BillingConfig on Admin updates
    let cfg_sub = live_cfg.clone();
    let redis_url_sub = redis_url.clone();
    tokio::spawn(async move {
        loop {
            if let Ok(c) = redis::Client::open(redis_url_sub.as_str()) {
                if let Ok(mut ps) = c.get_async_pubsub().await {
                    if ps.subscribe(CH_BILLING_CONFIG_UPDATED).await.is_ok() {
                        let mut stream = ps.on_message();
                        while let Some(msg) = stream.next().await {
                            if let Ok(raw) = msg.get_payload::<String>() {
                                if let Ok(parsed) = serde_json::from_str::<BillingConfig>(&raw) {
                                    *cfg_sub.write().await = Some(parsed.clone());
                                    info!(
                                        "🔄 [usage_tracker] Hot-reloaded BillingConfig | setup_sig={}u$ | exec_tiers={} | enforce={}",
                                        parsed.signal_cost_micro_usd, parsed.exec_fee_tiers.len(), parsed.enforce_credits
                                    );
                                }
                            }
                        }
                    }
                }
            }
            tokio::time::sleep(Duration::from_secs(2)).await;
        }
    });

    xgroup_ensure(&mut conn, STREAM_USAGE_EVENTS, GROUP_USAGE_TRACKER).await;
    let consumer = "usage_tracker_1";
    let mut draining_pending = true;

    loop {
        let start_id = if draining_pending { "0" } else { ">" };
        let block_ms = if draining_pending { 0 } else { 3000 };
        match xread_group_bytes(
            &mut conn,
            STREAM_USAGE_EVENTS,
            GROUP_USAGE_TRACKER,
            consumer,
            "payload",
            start_id,
            50,
            block_ms,
        )
        .await
        {
            Ok(entries) if !entries.is_empty() => {
                let cfg_snap = live_cfg.read().await.clone();
                let mut acked = Vec::with_capacity(entries.len());
                for (id, raw) in entries {
                    if let Ok(s) = String::from_utf8(raw) {
                        process_usage_event(&s, &mut conn, cfg_snap.as_ref()).await;
                    }
                    acked.push(id);
                }
                xack_ids(&mut conn, STREAM_USAGE_EVENTS, GROUP_USAGE_TRACKER, &acked).await;
            }
            Ok(_) => {
                if draining_pending {
                    draining_pending = false;
                }
            }
            Err(e) => {
                warn!("⚠️ [usage_tracker] XREADGROUP error: {}", e);
                xgroup_ensure(&mut conn, STREAM_USAGE_EVENTS, GROUP_USAGE_TRACKER).await;
                tokio::time::sleep(Duration::from_secs(2)).await;
            }
        }
    }
}
