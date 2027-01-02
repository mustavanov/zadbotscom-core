use crate::services::scanner::{evaluate_watcher, normalize_symbol, SymbolState};
use crate::wire::{
    decode_bin, encode_bin, key_funnel_active, load_billing_config, ArmedSetup, BotSignalIntent,
    EntryBotBinding, FastDepthTick, KlineClosedEvent, PriceTick, SignalEvent, TimeframeFrame,
    TimeframeId, CH_BILLING_CONFIG_UPDATED, CH_BOTS_ENTRY_UPDATED, CH_EXECUTION_INTENTS,
    CH_FAST_DEPTH, CH_FUNNEL_SETUP, CH_INDEX_UPDATES, CH_KLINES_CLOSED, CH_PRICE_UPDATES,
    CH_SIGNALS, KEY_BOTS_ENTRY, KEY_CREDITS, KEY_WORKFLOWS_ENTRY_COMPILED, STREAM_DB_EVENTS,
    STREAM_DB_MAXLEN, STREAM_USAGE_EVENTS, STREAM_USAGE_MAXLEN, WIRE_VERSION, xadd_json,
};
use crate::workflow::ir::{CompiledTrigger, CompiledWatcher, MultiEntryMode};
use dashmap::DashMap;
use futures_util::StreamExt;
use redis::AsyncCommands;
use std::collections::{HashMap, HashSet};
use std::env;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tracing::{debug, error, info, warn};
use uuid::Uuid;

/// Minimum interval between live-price tick evaluations for the same symbol.
/// Latest price is always stored immediately; throttling only gates repeated
/// tick-mode Entry Watcher scans so high-frequency pairs (BTC/SOL/ETH) don't burn CPU.
const TICK_EVAL_THROTTLE_MS: u128 = 250;
/// Short in-memory cache TTL for positive credit checks & bot-at-capacity checks.
const CREDIT_OK_CACHE_SECS: u64 = 5;
const CAPACITY_CACHE_SECS: u64 = 2;

static LIVE_BILLING_READY: AtomicBool = AtomicBool::new(false);
static LIVE_ENFORCE_CREDITS: AtomicBool = AtomicBool::new(true);

/// Dedicated Stage-2 Entry Scanner (`Setup -> Entry -> Execution` and `Setup -> Entry` Signals-Only).
///
/// Pure-Redis hot engine (ZERO Postgres, ZERO MongoDB, ZERO HTTP):
/// - NEVER scans all 180+ symbols blindly.
/// - Watches ONLY symbols currently armed in `zb:funnel:active:<bot_id>` by `scanner.rs`.
/// - Injects `armed.setup_price` (`setup.price`) into `SymbolState` so Entry Watchers can wait
///   for pullbacks, breakouts, or indicator confirmations relative to the Setup signal.
/// - Consumes (`HDEL`) the armed setup the instant an Entry Signal fires (one entry per setup).
/// - Auto-expires stale setups after `binding.setup_ttl_secs`.
async fn load_entry_bindings(
    redis_conn: &mut redis::aio::ConnectionManager,
) -> HashMap<String, EntryBotBinding> {
    let mut out = HashMap::new();
    if let Ok(raw) = redis::cmd("HGETALL")
        .arg(KEY_BOTS_ENTRY)
        .query_async::<HashMap<String, Vec<u8>>>(redis_conn)
        .await
    {
        for (bot_id, bytes) in raw {
            if let Ok(binding) = decode_bin::<EntryBotBinding>(&bytes) {
                out.insert(bot_id, binding);
            }
        }
    }
    out
}

async fn load_entry_workflows(
    redis_conn: &mut redis::aio::ConnectionManager,
) -> HashMap<String, Arc<CompiledWatcher>> {
    let mut out = HashMap::new();
    if let Ok(raw) = redis::cmd("HGETALL")
        .arg(KEY_WORKFLOWS_ENTRY_COMPILED)
        .query_async::<HashMap<String, Vec<u8>>>(redis_conn)
        .await
    {
        for (wf_id, bytes) in raw {
            if let Ok(wf) = decode_bin::<CompiledWatcher>(&bytes) {
                out.insert(wf_id, Arc::new(wf));
            }
        }
    }
    out
}

/// Hydrate any already-armed setups from Redis `zb:funnel:active:<bot_id>` on startup or reload.
async fn hydrate_armed_setups(
    redis_conn: &mut redis::aio::ConnectionManager,
    bindings: &HashMap<String, EntryBotBinding>,
    armed: &mut HashMap<(String, String), ArmedSetup>,
    armed_by_symbol: &mut HashMap<String, HashSet<String>>,
) {
    let now_ms = chrono::Utc::now().timestamp_millis();
    for (bot_id, binding) in bindings {
        if let Ok(raw) = redis::cmd("HGETALL")
            .arg(key_funnel_active(bot_id))
            .query_async::<HashMap<String, Vec<u8>>>(redis_conn)
            .await
        {
            for (sym_raw, bytes) in raw {
                if let Ok(setup) = decode_bin::<ArmedSetup>(&bytes) {
                    let age_ms = now_ms - setup.armed_at_ms;
                    if age_ms > binding.setup_ttl_secs * 1000 {
                        let _: redis::RedisResult<()> = redis::cmd("HDEL")
                            .arg(key_funnel_active(bot_id))
                            .arg(&sym_raw)
                            .query_async(redis_conn)
                            .await;
                        continue;
                    }
                    let sym = normalize_symbol(&setup.symbol);
                    armed.insert((bot_id.clone(), sym.clone()), setup);
                    armed_by_symbol
                        .entry(sym)
                        .or_default()
                        .insert(bot_id.clone());
                }
            }
        }
    }
}

fn remove_armed_mem(
    bot_id: &str,
    sym: &str,
    armed: &mut HashMap<(String, String), ArmedSetup>,
    armed_by_symbol: &mut HashMap<String, HashSet<String>>,
) {
    armed.remove(&(bot_id.to_string(), sym.to_string()));
    if let Some(set) = armed_by_symbol.get_mut(sym) {
        set.remove(bot_id);
        if set.is_empty() {
            armed_by_symbol.remove(sym);
        }
    }
}

async fn emit_entry_signal(
    mut sig: SignalEvent,
    binding: &EntryBotBinding,
    armed_setup: &ArmedSetup,
    redis_conn: &mut redis::aio::ConnectionManager,
) {
    sig.bot_id = Some(binding.bot_id.clone());
    // Inherit Setup SL/TPs if the Entry Watcher didn't override them
    if sig.suggested_sl.is_none() {
        sig.suggested_sl = armed_setup.suggested_sl;
    }
    if sig.suggested_tps.is_empty() && !armed_setup.suggested_tps.is_empty() {
        sig.suggested_tps = armed_setup.suggested_tps.clone();
    }

    // 1. Broadcast Entry Signal on `CH_SIGNALS`
    match encode_bin(&sig) {
        Ok(bytes) => {
            if let Err(e) = redis_conn.publish::<_, _, ()>(CH_SIGNALS, bytes).await {
                error!("❌ [entry_scanner] Failed to publish CH_SIGNALS: {}", e);
            } else {
                debug!(
                    "🎯 [entry_scanner] ENTRY SIGNAL {} {} @ {:.6} (setup={:.6}) | bot={} wf={} exec={}",
                    sig.side,
                    sig.symbol,
                    sig.price,
                    armed_setup.setup_price,
                    binding.bot_id,
                    sig.workflow_id,
                    binding.has_execution
                );
            }
        }
        Err(e) => error!("❌ [entry_scanner] Failed to encode SignalEvent: {}", e),
    }

    // 2. Durable async PostgreSQL persistence via `db_worker` Redis Stream
    if let Ok(db_payload) = serde_json::to_string(&serde_json::json!({
        "type": "SIGNAL_EMITTED",
        "signal": sig
    })) {
        xadd_json(redis_conn, STREAM_DB_EVENTS, STREAM_DB_MAXLEN, &db_payload).await;
    }

    // 3. Dispatch to `executor` ONLY if this bot has an Execution workflow attached
    if binding.has_execution {
        let intent = BotSignalIntent {
            v: WIRE_VERSION,
            intent_id: Uuid::new_v4().to_string(),
            bot_id: binding.bot_id.clone(),
            user_id: binding.user_id.clone(),
            watcher_workflow_id: sig.workflow_id.clone(),
            exchange: binding.exchange.clone(),
            symbol: sig.symbol.clone(),
            side: sig.side.clone(),
            size_multiplier: sig.size_multiplier.max(0.1),
            merge_position: sig.merge_position,
            signal_price: sig.price,
            suggested_sl: sig.suggested_sl,
            suggested_tps: sig.suggested_tps.clone(),
            ts_ms: chrono::Utc::now().timestamp_millis(),
            max_safe_notional_usdt: sig.max_safe_notional_usdt,
        };
        if let Ok(ibytes) = encode_bin(&intent) {
            let _: redis::RedisResult<()> = redis_conn
                .publish(CH_EXECUTION_INTENTS, ibytes)
                .await;
        }
    }
    crate::wire::emit_bot_log(
        redis_conn,
        &binding.bot_id,
        "ENTRY",
        "SUCCESS",
        &sig.symbol,
        format!(
            "Entry triggered {} @ {:.6} ({:.2}x{})",
            sig.side,
            sig.price,
            sig.size_multiplier.max(0.1),
            if sig.merge_position { " · DCA merge" } else { "" }
        ),
    )
    .await;
}

#[allow(clippy::too_many_arguments)]
async fn evaluate_armed_for_symbol(
    sym: &str,
    trigger_kind: TriggerEventKind,
    state: &mut SymbolState,
    bindings: &HashMap<String, EntryBotBinding>,
    entry_wfs: &HashMap<String, Arc<CompiledWatcher>>,
    armed: &mut HashMap<(String, String), ArmedSetup>,
    armed_by_symbol: &mut HashMap<String, HashSet<String>>,
    cooldowns: &DashMap<(String, String, String), i64>,
    signal_latch: &DashMap<(String, String, String, String), bool>,
    credit_ok_cache: &mut HashMap<String, Instant>,
    cap_blocked_cache: &mut HashMap<(String, String), Instant>,
    signals_emitted_counter: &mut u64,
    redis_conn: &mut redis::aio::ConnectionManager,
) {
    let Some(bot_ids) = armed_by_symbol.get(sym).cloned() else {
        return;
    };

    let now_ms = chrono::Utc::now().timestamp_millis();
    let now_sec = now_ms / 1000;
    let now_inst = Instant::now();

    for bot_id in bot_ids {
        let Some(binding) = bindings.get(&bot_id) else {
            remove_armed_mem(&bot_id, sym, armed, armed_by_symbol);
            continue;
        };
        let entry_wf_ids = binding.all_entry_workflow_ids();
        if entry_wf_ids.is_empty() {
            continue;
        }

        // Fast-path check before touching ArmedSetup or SymbolState:
        // verify expiry & check if ANY attached Entry Watcher matches `trigger_kind`.
        let (setup_armed_at_ms, setup_price) = match armed.get(&(bot_id.clone(), sym.to_string())) {
            Some(s) => (s.armed_at_ms, s.setup_price),
            None => continue,
        };

        // Compute the longest Watch Expiry TTL across attached Entry Watchers so we don't expire
        // an armed setup before all attached Entry Watchers have had their full window.
        let mut max_ttl_secs = binding.setup_ttl_secs;
        let mut any_trigger_matches = false;
        for ewf_id in &entry_wf_ids {
            if let Some(wf) = entry_wfs.get(ewf_id) {
                if let CompiledTrigger::WatchSignal { ttl_secs, .. } = &wf.trigger {
                    if *ttl_secs > max_ttl_secs {
                        max_ttl_secs = *ttl_secs;
                    }
                }
                if !any_trigger_matches && wf.symbols.matches(sym) {
                    any_trigger_matches = matches!(
                        (trigger_kind, &wf.trigger),
                        (TriggerEventKind::Tick, CompiledTrigger::WatchSignal { check_tf: None, .. })
                            | (TriggerEventKind::Tick, CompiledTrigger::PriceTick { .. })
                            | (TriggerEventKind::CandleClose(_), CompiledTrigger::WatchSignal { check_tf: Some(_), .. })
                            | (TriggerEventKind::CandleClose(_), CompiledTrigger::CandleClose { .. })
                            | (TriggerEventKind::IndexFrame(_), CompiledTrigger::WatchSignal { .. })
                            | (TriggerEventKind::IndexFrame(_), CompiledTrigger::CandleClose { .. })
                            | (TriggerEventKind::IndexFrame(_), CompiledTrigger::PriceTick { .. })
                    );
                }
            }
        }
        if now_ms - setup_armed_at_ms > max_ttl_secs * 1000 {
            remove_armed_mem(&bot_id, sym, armed, armed_by_symbol);
            let _: redis::RedisResult<()> = redis::cmd("HDEL")
                .arg(key_funnel_active(&bot_id))
                .arg(sym)
                .query_async(redis_conn)
                .await;
            debug!(
                "⌛ [entry_scanner] Expired armed setup {} for bot={} (age={}s > ttl={}s)",
                sym,
                bot_id,
                (now_ms - setup_armed_at_ms) / 1000,
                max_ttl_secs
            );
            let exp_ev = serde_json::json!({
                "type": "SETUP_EXPIRED",
                "bot_id": &bot_id,
                "user_id": &binding.user_id,
                "symbol": sym,
                "reason": "EXPIRED",
            });
            xadd_json(redis_conn, STREAM_DB_EVENTS, STREAM_DB_MAXLEN, &exp_ev.to_string()).await;
            continue;
        }
        if !any_trigger_matches {
            continue;
        }

        // Inject `watch.price` + `watch.entry1..N` in-place (ZERO SymbolState::clone()!)
        state.setup_price = Some(setup_price);
        state.watch_entries.clear();
        if let Some(s) = armed.get(&(bot_id.clone(), sym.to_string())) {
            state.watch_entries.extend(s.entries.iter().map(|e| e.entry_price));
        }

        let mut setup_consumed = false;
        for entry_wf_id in &entry_wf_ids {
            if setup_consumed {
                break;
            }
            let Some(wf) = entry_wfs.get(entry_wf_id) else {
                continue;
            };
            if !wf.symbols.matches(sym) {
                continue;
            }

            // Per-template Watch Expiry TTL & Multi-Entry Mode from `WatchSignalTrigger`
            let (effective_ttl_secs, multi_entry_mode) = match &wf.trigger {
                CompiledTrigger::WatchSignal {
                    ttl_secs,
                    multi_entry_mode,
                    ..
                } => (*ttl_secs, *multi_entry_mode),
                _ => (binding.setup_ttl_secs, MultiEntryMode::SingleEntry),
            };
            if now_ms - setup_armed_at_ms > effective_ttl_secs * 1000 {
                continue;
            }

            // Check trigger compatibility (supports WatchSignal Tick / CandleClose + legacy triggers)
            let trigger_tf = match (trigger_kind, &wf.trigger) {
                (TriggerEventKind::Tick, CompiledTrigger::WatchSignal { check_tf: None, .. }) => None,
                (
                    TriggerEventKind::CandleClose(tf),
                    CompiledTrigger::WatchSignal {
                        check_tf: Some(wtf),
                        ..
                    },
                ) if tf == *wtf => Some(tf),
                (
                    TriggerEventKind::IndexFrame(tf),
                    CompiledTrigger::WatchSignal {
                        check_tf: Some(wtf),
                        ..
                    },
                ) if tf == *wtf => Some(tf),
                (TriggerEventKind::IndexFrame(tf), CompiledTrigger::WatchSignal { check_tf: None, .. }) => {
                    Some(tf)
                }
                (TriggerEventKind::Tick, CompiledTrigger::PriceTick { .. }) => None,
                (TriggerEventKind::CandleClose(tf), CompiledTrigger::CandleClose { tf: wtf })
                    if tf == *wtf =>
                {
                    Some(tf)
                }
                (TriggerEventKind::IndexFrame(tf), CompiledTrigger::CandleClose { tf: wtf })
                    if tf == *wtf =>
                {
                    Some(tf)
                }
                (TriggerEventKind::IndexFrame(tf), CompiledTrigger::PriceTick { .. }) => Some(tf),
                _ => continue,
            };

            let signals = evaluate_watcher(
                wf,
                sym,
                state,
                trigger_tf,
                now_sec,
                cooldowns,
                signal_latch,
            );

            if !signals.is_empty() {
                // Fail-closed if Admin has not published zb:billing:config
                if !LIVE_BILLING_READY.load(Ordering::Relaxed) {
                    warn!("⛔ [entry_scanner] Blocked entry signal for {} — zb:billing:config not set in Admin", sym);
                    continue;
                }
                // Hard credit gate for Entry Scanner (no credits = no run), with 5s positive cache
                if LIVE_ENFORCE_CREDITS.load(Ordering::Relaxed) && !binding.user_id.is_empty() {
                    let cached_ok = credit_ok_cache
                        .get(&binding.user_id)
                        .map(|t| now_inst.duration_since(*t) < Duration::from_secs(CREDIT_OK_CACHE_SECS))
                        .unwrap_or(false);
                    if !cached_ok {
                        let bal_micro: i64 = redis_conn
                            .hget(KEY_CREDITS, &binding.user_id)
                            .await
                            .unwrap_or(0);
                        if bal_micro <= 0 {
                            if crate::wire::emit_insufficient_credits_log(
                                redis_conn,
                                &bot_id,
                                "ENTRY",
                                sym,
                                "Insufficient credits — entry signal skipped. Top up credits in Billing.",
                            )
                            .await
                            {
                                warn!(
                                    "💳 [entry_scanner] Bot {} skipped {} — insufficient credits ({} micro-USD)",
                                    bot_id, sym, bal_micro
                                );
                            }
                            continue;
                        }
                        credit_ok_cache.insert(binding.user_id.clone(), now_inst);
                    }
                }
                if multi_entry_mode == MultiEntryMode::SingleEntry {
                    if let Some(first_sig) = signals.into_iter().next() {
                        let cap_key = (bot_id.clone(), sym.to_string());
                        if !first_sig.merge_position {
                            if let Some(ts) = cap_blocked_cache.get(&cap_key) {
                                if now_inst.duration_since(*ts) < Duration::from_secs(CAPACITY_CACHE_SECS) {
                                    continue;
                                }
                            }
                        }
                        if crate::wire::is_exec_bot_at_capacity(
                            redis_conn,
                            &bot_id,
                            sym,
                            first_sig.merge_position,
                        )
                        .await
                        {
                            if !first_sig.merge_position {
                                cap_blocked_cache.insert(cap_key, now_inst);
                            }
                            continue;
                        }
                        // Consume setup immediately so 1 Watch -> 1 Buy Signal
                        setup_consumed = true;
                        let setup_snapshot = armed.get(&(bot_id.clone(), sym.to_string())).cloned();
                        remove_armed_mem(&bot_id, sym, armed, armed_by_symbol);
                        let _: redis::RedisResult<()> = redis::cmd("HDEL")
                            .arg(key_funnel_active(&bot_id))
                            .arg(sym)
                            .query_async(redis_conn)
                            .await;
                        let trig_ev = serde_json::json!({
                            "type": "SETUP_EXPIRED",
                            "bot_id": &bot_id,
                            "user_id": &binding.user_id,
                            "symbol": sym,
                            "reason": "TRIGGERED",
                        });
                        xadd_json(redis_conn, STREAM_DB_EVENTS, STREAM_DB_MAXLEN, &trig_ev.to_string()).await;
                        let usage_ev = serde_json::json!({
                            "kind": "ENTRY_SIGNAL",
                            "idempotency_key": format!("entry:{}:{}", bot_id, first_sig.signal_id),
                            "user_id": &binding.user_id,
                            "bot_id": &bot_id,
                            "workflow_id": entry_wf_id,
                            "symbol": sym,
                            "is_demo": binding.exchange.eq_ignore_ascii_case("demo"),
                            "ts": now_sec
                        });
                        xadd_json(redis_conn, STREAM_USAGE_EVENTS, STREAM_USAGE_MAXLEN, &usage_ev.to_string()).await;
                        if let Some(setup_snap) = setup_snapshot {
                            emit_entry_signal(first_sig, binding, &setup_snap, redis_conn).await;
                            *signals_emitted_counter += 1;
                        }
                    }
                } else {
                    // Multi-Entry / Grid / DCA mode: keep symbol armed until TTL expires
                    let Some(setup_snap) = armed.get(&(bot_id.clone(), sym.to_string())).cloned() else {
                        continue;
                    };
                    for sig in signals {
                        let cap_key = (bot_id.clone(), sym.to_string());
                        if !sig.merge_position {
                            if let Some(ts) = cap_blocked_cache.get(&cap_key) {
                                if now_inst.duration_since(*ts) < Duration::from_secs(CAPACITY_CACHE_SECS) {
                                    continue;
                                }
                            }
                        }
                        if crate::wire::is_exec_bot_at_capacity(
                            redis_conn,
                            &bot_id,
                            sym,
                            sig.merge_position,
                        )
                        .await
                        {
                            if !sig.merge_position {
                                cap_blocked_cache.insert(cap_key, now_inst);
                            }
                            continue;
                        }
                        let usage_ev = serde_json::json!({
                            "kind": "ENTRY_SIGNAL",
                            "idempotency_key": format!("entry:{}:{}", bot_id, sig.signal_id),
                            "user_id": &binding.user_id,
                            "bot_id": &bot_id,
                            "workflow_id": entry_wf_id,
                            "symbol": sym,
                            "is_demo": binding.exchange.eq_ignore_ascii_case("demo"),
                            "ts": now_sec
                        });
                        xadd_json(redis_conn, STREAM_USAGE_EVENTS, STREAM_USAGE_MAXLEN, &usage_ev.to_string()).await;
                        emit_entry_signal(sig, binding, &setup_snap, redis_conn).await;
                        *signals_emitted_counter += 1;
                    }
                }
            }
        }

        state.setup_price = None;
        state.watch_entries.clear();
    }
}

#[derive(Debug, Clone, Copy)]
enum TriggerEventKind {
    Tick,
    CandleClose(TimeframeId),
    IndexFrame(TimeframeId),
}

pub async fn run() {
    let redis_url = env::var("REDIS_URL").unwrap_or_else(|_| "redis://127.0.0.1:6379/".to_string());
    info!("🎯 [entry_scanner] Starting Dedicated Entry Watcher Engine...");

    let client = match redis::Client::open(redis_url.as_str()) {
        Ok(c) => c,
        Err(e) => {
            error!("❌ [entry_scanner] Invalid REDIS_URL: {}", e);
            return;
        }
    };

    let mut cmd_conn = match client.get_connection_manager().await {
        Ok(c) => c,
        Err(e) => {
            error!("❌ [entry_scanner] Redis connection error: {}", e);
            return;
        }
    };

    let mut bindings = load_entry_bindings(&mut cmd_conn).await;
    let mut entry_wfs = load_entry_workflows(&mut cmd_conn).await;
    let mut armed: HashMap<(String, String), ArmedSetup> = HashMap::new();
    let mut armed_by_symbol: HashMap<String, HashSet<String>> = HashMap::new();
    hydrate_armed_setups(&mut cmd_conn, &bindings, &mut armed, &mut armed_by_symbol).await;

    info!(
        "⚡ [entry_scanner] Loaded {} entry bot binding(s), {} entry workflow(s), {} armed setup(s)",
        bindings.len(),
        entry_wfs.len(),
        armed.len()
    );

    let mut market_state: HashMap<String, SymbolState> = HashMap::new();
    let cooldowns: DashMap<(String, String, String), i64> = DashMap::new();
    let signal_latch: DashMap<(String, String, String, String), bool> = DashMap::new();
    let mut last_tick_eval: HashMap<String, Instant> = HashMap::new();
    let mut credit_ok_cache: HashMap<String, Instant> = HashMap::new();
    let mut cap_blocked_cache: HashMap<(String, String), Instant> = HashMap::new();
    let mut hb_armed_events: u64 = 0;
    let mut hb_signals_emitted: u64 = 0;
    let mut hb_ticks_evaluated: u64 = 0;
    let mut hb_ticks_throttled: u64 = 0;

    if let Some(init_bill) = load_billing_config(&mut cmd_conn).await {
        LIVE_ENFORCE_CREDITS.store(init_bill.enforce_credits, Ordering::Relaxed);
        LIVE_BILLING_READY.store(true, Ordering::Relaxed);
        info!("💳 [entry_scanner] Credit enforcement: {}", init_bill.enforce_credits);
    } else {
        LIVE_BILLING_READY.store(false, Ordering::Relaxed);
        warn!("⛔ [entry_scanner] zb:billing:config not set in Admin — fail-closed until published!");
    }

    // Resilient reconnect loop with dedicated Priority Control/Funnel PubSub + Market Data PubSub
    // (`biased;` select guarantees CH_FUNNEL_SETUP & reloads never queue behind market ticks!)
    loop {
        let mut ctrl_pubsub = match client.get_async_pubsub().await {
            Ok(p) => p,
            Err(e) => {
                error!("❌ [entry_scanner] Control PubSub connect failed: {}. Retrying in 2s...", e);
                tokio::time::sleep(std::time::Duration::from_secs(2)).await;
                continue;
            }
        };
        let mut mkt_pubsub = match client.get_async_pubsub().await {
            Ok(p) => p,
            Err(e) => {
                error!("❌ [entry_scanner] Market PubSub connect failed: {}. Retrying in 2s...", e);
                tokio::time::sleep(std::time::Duration::from_secs(2)).await;
                continue;
            }
        };

        let mut sub_ok = true;
        for ch in [
            CH_BOTS_ENTRY_UPDATED,
            CH_BILLING_CONFIG_UPDATED,
            CH_FUNNEL_SETUP,
        ] {
            if let Err(e) = ctrl_pubsub.subscribe(ch).await {
                error!("❌ [entry_scanner] Subscribe {} failed: {}", ch, e);
                sub_ok = false;
                break;
            }
        }
        if sub_ok {
            for ch in [
                CH_PRICE_UPDATES,
                CH_FAST_DEPTH,
                CH_KLINES_CLOSED,
                CH_INDEX_UPDATES,
            ] {
                if let Err(e) = mkt_pubsub.subscribe(ch).await {
                    error!("❌ [entry_scanner] Subscribe {} failed: {}", ch, e);
                    sub_ok = false;
                    break;
                }
            }
        }
        if !sub_ok {
            tokio::time::sleep(std::time::Duration::from_secs(2)).await;
            continue;
        }
        info!("📡 [entry_scanner] Subscribed (split control/funnel + market data)");

        let mut ctrl_stream = ctrl_pubsub.on_message();
        let mut mkt_stream = mkt_pubsub.on_message();
        let mut expiry_interval = tokio::time::interval(std::time::Duration::from_secs(30));
        let mut hb_tick_count: u64 = 0;

        loop {
            let msg = tokio::select! {
                biased;
                maybe_ctrl = ctrl_stream.next() => match maybe_ctrl {
                    Some(m) => m,
                    None => {
                        warn!("⚠️ [entry_scanner] Control PubSub stream ended; reconnecting...");
                        break;
                    }
                },
                _ = expiry_interval.tick() => {
                    let now_ms = chrono::Utc::now().timestamp_millis();
                    let expired: Vec<(String, String)> = armed
                        .iter()
                        .filter_map(|((bot_id, sym), setup)| {
                            let ttl = bindings.get(bot_id).map(|b| b.setup_ttl_secs).unwrap_or(3600);
                            if now_ms - setup.armed_at_ms > ttl * 1000 {
                                Some((bot_id.clone(), sym.clone()))
                            } else {
                                None
                            }
                        })
                        .collect();
                    for (bot_id, sym) in expired {
                        remove_armed_mem(&bot_id, &sym, &mut armed, &mut armed_by_symbol);
                        let _: redis::RedisResult<()> = redis::cmd("HDEL")
                            .arg(key_funnel_active(&bot_id))
                            .arg(&sym)
                            .query_async(&mut cmd_conn)
                            .await;
                    }
                    // Prune stale throttle/cache maps
                    let now_inst = Instant::now();
                    credit_ok_cache.retain(|_, t| now_inst.duration_since(*t) < Duration::from_secs(CREDIT_OK_CACHE_SECS));
                    cap_blocked_cache.retain(|_, t| now_inst.duration_since(*t) < Duration::from_secs(CAPACITY_CACHE_SECS));
                    hb_tick_count += 1;
                    if hb_tick_count % 2 == 0 {
                        info!(
                            "💓 [entry_scanner] 60s stats | bots={} armed={} syms={} | armed_ev={} signals={} ticks_eval={} ticks_throttled={}",
                            bindings.len(),
                            armed.len(),
                            armed_by_symbol.len(),
                            hb_armed_events,
                            hb_signals_emitted,
                            hb_ticks_evaluated,
                            hb_ticks_throttled,
                        );
                        hb_armed_events = 0;
                        hb_signals_emitted = 0;
                        hb_ticks_evaluated = 0;
                        hb_ticks_throttled = 0;
                    }
                    continue;
                }
                maybe_mkt = mkt_stream.next() => match maybe_mkt {
                    Some(m) => m,
                    None => {
                        warn!("⚠️ [entry_scanner] Market PubSub stream ended; reconnecting...");
                        break;
                    }
                },
            };
            let ch = msg.get_channel_name();
            let payload = msg.get_payload_bytes();

            match ch {
                    CH_BOTS_ENTRY_UPDATED => {
                        bindings = load_entry_bindings(&mut cmd_conn).await;
                        entry_wfs = load_entry_workflows(&mut cmd_conn).await;
                        // Prune armed setups for bots that are no longer active
                        let stale_keys: Vec<(String, String)> = armed
                            .keys()
                            .filter(|(bid, _)| !bindings.contains_key(bid))
                            .cloned()
                            .collect();
                        for (bid, sym) in stale_keys {
                            remove_armed_mem(&bid, &sym, &mut armed, &mut armed_by_symbol);
                        }
                        // Prune cooldowns & signal latches for removed/inactive entry workflows
                        let now_sec = chrono::Utc::now().timestamp();
                        cooldowns.retain(|(wf_id, _, _), &mut last_sec| {
                            entry_wfs.contains_key(wf_id) && (now_sec - last_sec) < 86_400
                        });
                        signal_latch.retain(|(_, wf_id, _, _), _| entry_wfs.contains_key(wf_id));
                        hydrate_armed_setups(&mut cmd_conn, &bindings, &mut armed, &mut armed_by_symbol).await;
                        info!(
                            "🔄 [entry_scanner] Reloaded {} binding(s), {} entry workflow(s), {} armed setup(s)",
                            bindings.len(),
                            entry_wfs.len(),
                            armed.len()
                        );
                    }
                    CH_BILLING_CONFIG_UPDATED => {
                        if let Some(cfg) = load_billing_config(&mut cmd_conn).await {
                            LIVE_ENFORCE_CREDITS.store(cfg.enforce_credits, Ordering::Relaxed);
                            LIVE_BILLING_READY.store(true, Ordering::Relaxed);
                            info!("🔄 [entry_scanner] Hot-reloaded credit enforcement: {}", cfg.enforce_credits);
                        } else {
                            LIVE_BILLING_READY.store(false, Ordering::Relaxed);
                            warn!("⛔ [entry_scanner] zb:billing:config cleared — fail-closed!");
                        }
                    }
                    CH_FUNNEL_SETUP => {
                        if let Ok(setup) = decode_bin::<ArmedSetup>(payload) {
                            if let Some(binding) = bindings.get(&setup.bot_id) {
                                let sym = normalize_symbol(&setup.symbol);
                                // Reset latch for all attached entry workflows + symbol so a fresh Setup can fire cleanly
                                let ex = setup.exchange.to_lowercase();
                                for ewf_id in binding.all_entry_workflow_ids() {
                                    signal_latch.remove(&(
                                        ex.clone(),
                                        ewf_id.clone(),
                                        sym.clone(),
                                        "BUY".to_string(),
                                    ));
                                    signal_latch.remove(&(
                                        ex.clone(),
                                        ewf_id,
                                        sym.clone(),
                                        "SELL".to_string(),
                                    ));
                                }
                                hb_armed_events += 1;
                                debug!(
                                    "🔫 [entry_scanner] Armed {} @ {:.6} for bot={} (entry_wf={})",
                                    sym,
                                    setup.setup_price,
                                    setup.bot_id,
                                    binding.entry_workflow_id
                                );
                                let armed_ev = serde_json::json!({
                                    "type": "SETUP_ARMED",
                                    "bot_id": &setup.bot_id,
                                    "user_id": &binding.user_id,
                                    "symbol": &sym,
                                    "setup_price": setup.setup_price,
                                    "entry_workflow_id": &binding.entry_workflow_id,
                                    "armed_at": setup.armed_at_ms / 1000,
                                    "expires_at": (setup.armed_at_ms / 1000) + binding.setup_ttl_secs,
                                });
                                xadd_json(
                                    &mut cmd_conn,
                                    STREAM_DB_EVENTS,
                                    STREAM_DB_MAXLEN,
                                    &armed_ev.to_string(),
                                )
                                .await;
                                armed.insert((setup.bot_id.clone(), sym.clone()), setup);
                                armed_by_symbol
                                    .entry(sym.clone())
                                    .or_default()
                                    .insert(binding.bot_id.clone());

                                // Evaluate immediately if we already have a live market snapshot for `sym`
                                if let Some(st) = market_state.get_mut(&sym) {
                                    evaluate_armed_for_symbol(
                                        &sym,
                                        TriggerEventKind::Tick,
                                        st,
                                        &bindings,
                                        &entry_wfs,
                                        &mut armed,
                                        &mut armed_by_symbol,
                                        &cooldowns,
                                        &signal_latch,
                                        &mut credit_ok_cache,
                                        &mut cap_blocked_cache,
                                        &mut hb_signals_emitted,
                                        &mut cmd_conn,
                                    )
                                    .await;
                                }
                            }
                        }
                    }
                    CH_PRICE_UPDATES => {
                        if let Ok(tick) = decode_bin::<PriceTick>(payload) {
                            let sym = normalize_symbol(&tick.symbol);
                            let st = market_state.entry(sym.clone()).or_default();
                            st.exchange = tick.exchange.clone();
                            st.price = Some(tick);
                            if armed_by_symbol.contains_key(&sym) {
                                let now_inst = Instant::now();
                                let throttled = last_tick_eval
                                    .get(&sym)
                                    .map(|prev| now_inst.duration_since(*prev).as_millis() < TICK_EVAL_THROTTLE_MS)
                                    .unwrap_or(false);
                                if throttled {
                                    hb_ticks_throttled += 1;
                                } else {
                                    last_tick_eval.insert(sym.clone(), now_inst);
                                    hb_ticks_evaluated += 1;
                                    evaluate_armed_for_symbol(
                                        &sym,
                                        TriggerEventKind::Tick,
                                        st,
                                        &bindings,
                                        &entry_wfs,
                                        &mut armed,
                                        &mut armed_by_symbol,
                                        &cooldowns,
                                        &signal_latch,
                                        &mut credit_ok_cache,
                                        &mut cap_blocked_cache,
                                        &mut hb_signals_emitted,
                                        &mut cmd_conn,
                                    )
                                    .await;
                                }
                            }
                        }
                    }
                    CH_FAST_DEPTH => {
                        if let Ok(depth) = decode_bin::<FastDepthTick>(payload) {
                            let sym = normalize_symbol(&depth.symbol);
                            let st = market_state.entry(sym.clone()).or_default();
                            st.exchange = depth.exchange.clone();
                            st.depth = Some(depth);
                        }
                    }
                    CH_KLINES_CLOSED => {
                        if let Ok(ev) = decode_bin::<KlineClosedEvent>(payload) {
                            let sym = normalize_symbol(&ev.symbol);
                            let st = market_state.entry(sym.clone()).or_default();
                            st.exchange = ev.exchange.clone();
                            st.klines.insert(ev.tf, ev.bar);
                            if armed_by_symbol.contains_key(&sym) {
                                evaluate_armed_for_symbol(
                                    &sym,
                                    TriggerEventKind::CandleClose(ev.tf),
                                    st,
                                    &bindings,
                                    &entry_wfs,
                                    &mut armed,
                                    &mut armed_by_symbol,
                                    &cooldowns,
                                    &signal_latch,
                                    &mut credit_ok_cache,
                                    &mut cap_blocked_cache,
                                    &mut hb_signals_emitted,
                                    &mut cmd_conn,
                                )
                                .await;
                            }
                        }
                    }
                    CH_INDEX_UPDATES => {
                        if let Ok(frame) = decode_bin::<TimeframeFrame>(payload) {
                            let sym = normalize_symbol(&frame.symbol);
                            let tf = frame.tf;
                            let st = market_state.entry(sym.clone()).or_default();
                            st.exchange = frame.exchange.clone();
                            if let Some(prev) = st.current_frames.insert(tf, frame) {
                                st.prev_frames.insert(tf, prev);
                            }
                            if armed_by_symbol.contains_key(&sym) {
                                evaluate_armed_for_symbol(
                                    &sym,
                                    TriggerEventKind::IndexFrame(tf),
                                    st,
                                    &bindings,
                                    &entry_wfs,
                                    &mut armed,
                                    &mut armed_by_symbol,
                                    &cooldowns,
                                    &signal_latch,
                                    &mut credit_ok_cache,
                                    &mut cap_blocked_cache,
                                    &mut hb_signals_emitted,
                                    &mut cmd_conn,
                                )
                                .await;
                            }
                        }
                    }
                    _ => {}
            }
        }

        tokio::time::sleep(std::time::Duration::from_secs(2)).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::IndicatorsSchemaView;
    use crate::workflow::ir::{compile_watcher_workflow, RawWorkflowGraph};

    #[test]
    fn armed_setup_triggers_entry_on_pullback_from_setup_price() {
        let schema = IndicatorsSchemaView::default();
        // Entry Watcher: trigger on live price tick, require price <= setup.price - 0.5%
        let raw_json = serde_json::json!({
            "nodes": [
                { "id": "1", "name": "Live Price", "type": "zadbolt.trigger.priceTick", "parameters": {} },
                {
                    "id": "2",
                    "name": "Pullback Filter",
                    "type": "zadbolt.logic.filter",
                    "parameters": {
                        "combinator": "ALL",
                        "conditions": [
                            { "field": "price", "operator": "<=", "value": "{{ setup.price }} - 0.5%" }
                        ]
                    }
                },
                { "id": "3", "name": "Emit Entry", "type": "zadbolt.signal.emit", "parameters": { "side": "BUY" } }
            ],
            "connections": {
                "Live Price": { "main": [[{ "node": "Pullback Filter", "type": "main", "index": 0 }]] },
                "Pullback Filter": { "main": [[{ "node": "Emit Entry", "type": "main", "index": 0 }]] }
            }
        });
        let graph: RawWorkflowGraph = serde_json::from_value(raw_json).unwrap();
        let wf = compile_watcher_workflow("wf_entry_1", 1, "u1", "Pullback Entry", &graph, &schema)
            .unwrap();

        let cooldowns = DashMap::new();
        let latch = DashMap::new();

        // Setup armed at $100.00 -> target entry <= $99.50
        let mut st = SymbolState {
            exchange: "binance".to_string(),
            setup_price: Some(100.0),
            price: Some(PriceTick {
                v: WIRE_VERSION,
                exchange: "binance".to_string(),
                symbol: "BTC".to_string(),
                bid: 99.79,
                ask: 99.81,
                ts_ms: 1_000,
            }),
            ..Default::default()
        };

        // At $99.80 (-0.2%), entry should NOT trigger yet
        let sigs1 = evaluate_watcher(&wf, "BTC", &st, None, 10, &cooldowns, &latch);
        assert!(sigs1.is_empty());

        // Price drops to $99.40 (-0.6% <= -0.5% from setup.price) -> Entry Signal fires!
        st.price = Some(PriceTick {
            v: WIRE_VERSION,
            exchange: "binance".to_string(),
            symbol: "BTC".to_string(),
            bid: 99.39,
            ask: 99.41,
            ts_ms: 2_000,
        });
        let sigs2 = evaluate_watcher(&wf, "BTC", &st, None, 11, &cooldowns, &latch);
        assert_eq!(sigs2.len(), 1);
        assert_eq!(sigs2[0].side, "BUY");
        assert!((sigs2[0].price - 99.40).abs() < 1e-6);
    }

    #[test]
    fn grid_levels_emits_buy_with_next_grid_tp_and_rearms() {
        let schema = IndicatorsSchemaView::default();
        // Arithmetic 5-level grid from 92 to 100: levels = [92, 94, 96, 98, 100]
        let raw_json = serde_json::json!({
            "nodes": [
                { "id": "1", "name": "Watch Trigger", "type": "zadbolt.trigger.watchSignal", "parameters": { "checkMode": "TICK", "watchTtlMinutes": 60, "multiEntryMode": "MULTI_ENTRY" } },
                { "id": "2", "name": "Grid Levels", "type": "zadbolt.entry.grid", "parameters": { "lowerExpr": "{{ watch.price }} - 8%", "upperExpr": "{{ watch.price }}", "gridCount": 5, "spacingMode": "ARITHMETIC", "stopLossExpr": "-10%", "rearmOnRise": true } }
            ],
            "connections": {
                "Watch Trigger": { "main": [[{ "node": "Grid Levels", "type": "main", "index": 0 }]] }
            }
        });
        let graph: RawWorkflowGraph = serde_json::from_value(raw_json).unwrap();
        let wf = compile_watcher_workflow("wf_grid_1", 1, "u1", "Grid Entry", &graph, &schema).unwrap();
        let cooldowns = DashMap::new();
        let latch = DashMap::new();

        let mut st = SymbolState {
            exchange: "binance".to_string(),
            setup_price: Some(100.0),
            price: Some(PriceTick { v: WIRE_VERSION, exchange: "binance".to_string(), symbol: "SOL".to_string(), bid: 97.99, ask: 98.01, ts_ms: 1_000 }),
            ..Default::default()
        };
        // Price hits level 3 ($98.00) -> emits Buy with TP = $100.00 (level 4)
        let s1 = evaluate_watcher(&wf, "SOL", &st, None, 10, &cooldowns, &latch);
        assert_eq!(s1.len(), 1);
        assert!((s1[0].suggested_tps[0].price - 100.0).abs() < 1e-6);

        // Price bounces to $100.10 -> re-arms level 3, no new buy
        st.price.as_mut().unwrap().bid = 100.09;
        st.price.as_mut().unwrap().ask = 100.11;
        assert!(evaluate_watcher(&wf, "SOL", &st, None, 11, &cooldowns, &latch).is_empty());

        // Price dips back to $97.90 -> level 3 fires again!
        st.price.as_mut().unwrap().bid = 97.89;
        st.price.as_mut().unwrap().ask = 97.91;
        let s2 = evaluate_watcher(&wf, "SOL", &st, None, 12, &cooldowns, &latch);
        assert_eq!(s2.len(), 1);
    }

    #[test]
    fn dca_ladder_emits_rungs_with_size_multipliers() {
        let schema = IndicatorsSchemaView::default();
        let raw_json = serde_json::json!({
            "nodes": [
                { "id": "1", "name": "Watch Trigger", "type": "zadbolt.trigger.watchSignal", "parameters": { "checkMode": "TICK", "watchTtlMinutes": 60, "multiEntryMode": "MULTI_ENTRY" } },
                { "id": "2", "name": "DCA Ladder", "type": "zadbolt.entry.dca", "parameters": {
                    "rungs": [
                        { "triggerExpr": "{{ watch.price }} - 2%", "sizeMultiplier": 1.0, "stopLossExpr": "-8%", "tpExpr": "+2%" },
                        { "triggerExpr": "{{ watch.price }} - 5%", "sizeMultiplier": 2.0, "stopLossExpr": "-8%", "tpExpr": "+4%" }
                    ]
                } }
            ],
            "connections": {
                "Watch Trigger": { "main": [[{ "node": "DCA Ladder", "type": "main", "index": 0 }]] }
            }
        });
        let graph: RawWorkflowGraph = serde_json::from_value(raw_json).unwrap();
        let wf = compile_watcher_workflow("wf_dca_1", 1, "u1", "DCA Entry", &graph, &schema).unwrap();
        let cooldowns = DashMap::new();
        let latch = DashMap::new();

        let mut st = SymbolState {
            exchange: "binance".to_string(),
            setup_price: Some(100.0),
            price: Some(PriceTick { v: WIRE_VERSION, exchange: "binance".to_string(), symbol: "ETH".to_string(), bid: 97.9, ask: 98.1, ts_ms: 1_000 }),
            ..Default::default()
        };
        // Rung 1 (-2% = $98) triggers with 1.0x
        let r1 = evaluate_watcher(&wf, "ETH", &st, None, 10, &cooldowns, &latch);
        assert_eq!(r1.len(), 1);
        assert!((r1[0].size_multiplier - 1.0).abs() < 1e-6);

        // Rung 2 (-5% = $95) triggers with 2.0x (Rung 1 does NOT re-fire)
        st.price.as_mut().unwrap().bid = 94.9;
        st.price.as_mut().unwrap().ask = 95.1;
        let r2 = evaluate_watcher(&wf, "ETH", &st, None, 11, &cooldowns, &latch);
        assert_eq!(r2.len(), 1);
        assert!((r2[0].size_multiplier - 2.0).abs() < 1e-6);
    }
}
