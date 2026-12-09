use crate::watcher::fast_depth::compute_fast_depth_tick;
use crate::wire::{
    encode_bin, key_fast_depth, key_price, AssetsSchema, KlineBar, KlineClosedEvent, PriceTick,
    TimeframeId, CH_ASSETS_UPDATED, CH_FAST_DEPTH, CH_KLINES_1M_PREFIX, CH_PRICE_UPDATES,
    KEY_ASSETS_SCHEMA, WIRE_VERSION,
};
use chrono::Utc;
use dashmap::DashMap;
use futures_util::{SinkExt, StreamExt};
use std::collections::HashMap;
use std::env;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::{mpsc, watch};
use tokio_tungstenite::connect_async;
use tokio_tungstenite::tungstenite::Message;
use tracing::{debug, error, info, warn};

/// Max symbols per Binance combined WebSocket connection (50 symbols × 3 streams = 150 streams),
/// matching proven shard sizing and staying well under Binance's 1,024-stream limit.
const MAX_SYMBOLS_PER_SHARD: usize = 50;
const SUBSCRIBE_CHUNK_SIZE: usize = 100;
const SUBSCRIBE_CHUNK_DELAY_MS: u64 = 300;
const SHARD_STAGGER_MS: u64 = 500;
const WS_PING_INTERVAL_SECS: u64 = 20;
const WS_SILENT_TIMEOUT_SECS: u64 = 45;
const REDIS_BATCH_LIMIT: usize = 256;

enum RedisWrite {
    Price { key: String, bytes: Vec<u8> },
    FastDepth { key: String, bytes: Vec<u8> },
    Kline { channel: String, bytes: Vec<u8> },
}

async fn run_redis_writer(
    shard_id: usize,
    client: redis::Client,
    mut rx: mpsc::Receiver<RedisWrite>,
) {
    let mut conn = match client.get_connection_manager().await {
        Ok(c) => c,
        Err(e) => {
            error!(
                "❌ [watcher_binance#{}] Redis writer connect failed: {}",
                shard_id, e
            );
            return;
        }
    };

    while let Some(first) = rx.recv().await {
        let mut pipe = redis::pipe();
        let mut batch_count = 0usize;

        let enqueue = |item: RedisWrite, p: &mut redis::Pipeline| match item {
            RedisWrite::Price { key, bytes } => {
                p.set(&key, bytes.clone());
                p.publish(CH_PRICE_UPDATES, bytes);
            }
            RedisWrite::FastDepth { key, bytes } => {
                p.set(&key, bytes.clone());
                p.publish(CH_FAST_DEPTH, bytes);
            }
            RedisWrite::Kline { channel, bytes } => {
                p.publish(channel, bytes);
            }
        };

        enqueue(first, &mut pipe);
        batch_count += 1;

        while batch_count < REDIS_BATCH_LIMIT {
            match rx.try_recv() {
                Ok(next_item) => {
                    enqueue(next_item, &mut pipe);
                    batch_count += 1;
                }
                Err(_) => break,
            }
        }

        if let Err(e) = pipe.query_async::<()>(&mut conn).await {
            warn!(
                "⚠️ [watcher_binance#{}] Redis pipeline flush error (batch={}): {}",
                shard_id, batch_count, e
            );
        }
    }
}

fn normalize_symbols(raw: &[String]) -> Vec<String> {
    let mut out: Vec<String> = raw
        .iter()
        .map(|s| s.trim().to_lowercase())
        .filter(|s| !s.is_empty())
        .collect();
    out.sort();
    out.dedup();
    out
}

fn env_fallback_symbols() -> Vec<String> {
    let symbols_env =
        env::var("WATCH_SYMBOLS").unwrap_or_else(|_| "BTC,ETH,BNB,SOL,XRP".to_string());
    let raw: Vec<String> = symbols_env.split(',').map(|s| s.to_string()).collect();
    normalize_symbols(&raw)
}

async fn run_ws_shard(
    shard_id: usize,
    startup_delay_ms: u64,
    symbols: Vec<String>,
    client: redis::Client,
    price_counter: Arc<AtomicU64>,
    depth_counter: Arc<AtomicU64>,
    kline_counter: Arc<AtomicU64>,
    latest_prices: Arc<DashMap<String, f64>>,
) {
    if symbols.is_empty() {
        return;
    }
    if startup_delay_ms > 0 {
        tokio::time::sleep(Duration::from_millis(startup_delay_ms)).await;
    }

    let mut streams: Vec<String> = Vec::with_capacity(symbols.len() * 3);
    for s in &symbols {
        streams.push(format!("{}usdt@bookTicker", s));
        streams.push(format!("{}usdt@depth20", s));
        streams.push(format!("{}usdt@kline_1m", s));
    }
    // Short bootstrap URL (avoids multi-KB query strings), then SUBSCRIBE remaining streams in chunks of 100
    let bootstrap_stream = streams[0].clone();
    let ws_url = format!(
        "wss://stream.binance.com:9443/stream?streams={}",
        bootstrap_stream
    );
    let subscribe_streams: Vec<String> = streams[1..].to_vec();

    let (redis_tx, redis_rx) = mpsc::channel::<RedisWrite>(8192);
    let _writer_handle = tokio::spawn(run_redis_writer(shard_id, client.clone(), redis_rx));

    let mut last_depth_ms: HashMap<String, i64> = HashMap::new();
    let kline_channel = format!("{}binance", CH_KLINES_1M_PREFIX);
    let mut backoff_secs: u64 = 1;

    loop {
        match connect_async(&ws_url).await {
            Ok((ws_stream, _)) => {
                let connected_at = Instant::now();
                let mut last_rx = Instant::now();
                let (mut write, mut read) = ws_stream.split();

                // Subscribe remaining streams in chunks of 100 with 300ms spacing (< 5 incoming msgs/sec)
                let mut sub_ok = true;
                for (i, chunk) in subscribe_streams.chunks(SUBSCRIBE_CHUNK_SIZE).enumerate() {
                    let sub_msg = serde_json::json!({
                        "method": "SUBSCRIBE",
                        "params": chunk,
                        "id": i + 1
                    });
                    if let Err(e) = write.send(Message::Text(sub_msg.to_string())).await {
                        warn!(
                            "⚠️ [watcher_binance#{}] SUBSCRIBE chunk {} failed: {}",
                            shard_id,
                            i + 1,
                            e
                        );
                        sub_ok = false;
                        break;
                    }
                    if subscribe_streams.len() > SUBSCRIBE_CHUNK_SIZE {
                        tokio::time::sleep(Duration::from_millis(SUBSCRIBE_CHUNK_DELAY_MS)).await;
                    }
                }
                if !sub_ok {
                    tokio::time::sleep(Duration::from_secs(backoff_secs)).await;
                    backoff_secs = (backoff_secs * 2).min(5);
                    continue;
                }

                info!(
                    "✅ [watcher_binance#{}] Connected ({} symbols / {} streams)",
                    shard_id,
                    symbols.len(),
                    streams.len()
                );
                let mut ping_interval =
                    tokio::time::interval(Duration::from_secs(WS_PING_INTERVAL_SECS));
                ping_interval.tick().await; // consume immediate tick

                loop {
                    tokio::select! {
                        _ = ping_interval.tick() => {
                            if last_rx.elapsed() > Duration::from_secs(WS_SILENT_TIMEOUT_SECS) {
                                warn!(
                                    "⚠️ [watcher_binance#{}] No WS traffic for {}s (uptime={}s). Reconnecting...",
                                    shard_id,
                                    last_rx.elapsed().as_secs(),
                                    connected_at.elapsed().as_secs()
                                );
                                break;
                            }
                            if let Err(e) = write.send(Message::Ping(Vec::new())).await {
                                warn!(
                                    "⚠️ [watcher_binance#{}] Proactive Ping failed after {}s: {}",
                                    shard_id,
                                    connected_at.elapsed().as_secs(),
                                    e
                                );
                                break;
                            }
                        }
                        msg_opt = read.next() => {
                            let Some(msg) = msg_opt else {
                                warn!(
                                    "⚠️ [watcher_binance#{}] WS stream closed by peer after {}s",
                                    shard_id,
                                    connected_at.elapsed().as_secs()
                                );
                                break;
                            };
                            last_rx = Instant::now();
                            let txt = match msg {
                                Ok(Message::Text(t)) => t,
                                Ok(Message::Ping(payload)) => {
                                    if let Err(e) = write.send(Message::Pong(payload)).await {
                                        warn!(
                                            "⚠️ [watcher_binance#{}] Pong send failed after {}s: {}",
                                            shard_id,
                                            connected_at.elapsed().as_secs(),
                                            e
                                        );
                                        break;
                                    }
                                    continue;
                                }
                                Ok(Message::Pong(_)) => continue,
                                Ok(Message::Close(frame)) => {
                                    warn!(
                                        "⚠️ [watcher_binance#{}] WS Close frame after {}s: {:?}",
                                        shard_id,
                                        connected_at.elapsed().as_secs(),
                                        frame
                                    );
                                    break;
                                }
                                Err(e) => {
                                    warn!(
                                        "⚠️ [watcher_binance#{}] WS read error after {}s: {}",
                                        shard_id,
                                        connected_at.elapsed().as_secs(),
                                        e
                                    );
                                    break;
                                }
                                _ => continue,
                            };

                            let Ok(v) = serde_json::from_str::<serde_json::Value>(&txt) else {
                                continue;
                            };
                            if let Some(err_obj) = v.get("error") {
                                warn!("⚠️ [watcher_binance#{}] Binance SUBSCRIBE error: {}", shard_id, err_obj);
                                continue;
                            }
                            let stream_name = v["stream"].as_str().unwrap_or("");
                            let data = &v["data"];

                            if stream_name.ends_with("@bookTicker") {
                                let sym = stream_name
                                    .split("usdt@")
                                    .next()
                                    .unwrap_or("")
                                    .to_uppercase();
                                let bid = data["b"]
                                    .as_str()
                                    .and_then(|s| s.parse::<f64>().ok())
                                    .unwrap_or(0.0);
                                let ask = data["a"]
                                    .as_str()
                                    .and_then(|s| s.parse::<f64>().ok())
                                    .unwrap_or(0.0);
                                if bid > 0.0 && ask > 0.0 {
                                    latest_prices.insert(sym.clone(), (bid + ask) * 0.5);
                                    price_counter.fetch_add(1, Ordering::Relaxed);
                                    let tick = PriceTick {
                                        v: WIRE_VERSION,
                                        exchange: "binance".to_string(),
                                        symbol: sym.clone(),
                                        ts_ms: Utc::now().timestamp_millis(),
                                        bid,
                                        ask,
                                    };
                                    if let Ok(bytes) = encode_bin(&tick) {
                                        let _ = redis_tx.try_send(RedisWrite::Price {
                                            key: key_price("binance", &sym),
                                            bytes,
                                        });
                                    }
                                }
                            } else if stream_name.contains("@depth20") {
                                let sym = stream_name
                                    .split("usdt@")
                                    .next()
                                    .unwrap_or("")
                                    .to_uppercase();
                                let now_ms = Utc::now().timestamp_millis();
                                if now_ms - *last_depth_ms.get(&sym).unwrap_or(&0) < 500 {
                                    continue;
                                }
                                let parse_side =
                                    |arr: Option<&Vec<serde_json::Value>>| -> Vec<(f64, f64)> {
                                        arr.map(|list| {
                                            list.iter()
                                                .filter_map(|lvl| {
                                                    let a = lvl.as_array()?;
                                                    let p = a.first()?.as_str()?.parse::<f64>().ok()?;
                                                    let q = a.get(1)?.as_str()?.parse::<f64>().ok()?;
                                                    Some((p, q))
                                                })
                                                .collect()
                                        })
                                        .unwrap_or_default()
                                    };
                                let bids = parse_side(data["bids"].as_array());
                                let asks = parse_side(data["asks"].as_array());
                                if let Some(ft) = compute_fast_depth_tick("binance", &sym, &bids, &asks) {
                                    last_depth_ms.insert(sym.clone(), now_ms);
                                    depth_counter.fetch_add(1, Ordering::Relaxed);
                                    if let Ok(bytes) = encode_bin(&ft) {
                                        let _ = redis_tx.try_send(RedisWrite::FastDepth {
                                            key: key_fast_depth("binance", &sym),
                                            bytes,
                                        });
                                    }
                                }
                            } else if stream_name.ends_with("@kline_1m") {
                                let k = &data["k"];
                                let is_closed = k["x"].as_bool().unwrap_or(false);
                                if !is_closed {
                                    continue;
                                }
                                let sym = stream_name
                                    .split("usdt@")
                                    .next()
                                    .unwrap_or("")
                                    .to_uppercase();
                                let parse_f = |field: &str| {
                                    k[field]
                                        .as_str()
                                        .and_then(|s| s.parse::<f64>().ok())
                                        .unwrap_or(0.0)
                                };
                                let total_vol = parse_f("v");
                                let taker_buy = parse_f("V");
                                let bar = KlineBar {
                                    period: k["t"].as_i64().unwrap_or(0) / 1000,
                                    open: parse_f("o"),
                                    high: parse_f("h"),
                                    low: parse_f("l"),
                                    close: parse_f("c"),
                                    volume: total_vol,
                                    taker_buy_vol: taker_buy,
                                    taker_sell_vol: (total_vol - taker_buy).max(0.0),
                                };
                                let ev = KlineClosedEvent {
                                    v: WIRE_VERSION,
                                    exchange: "binance".to_string(),
                                    symbol: sym.clone(),
                                    tf: TimeframeId::M1,
                                    bar,
                                    is_closed: true,
                                };
                                if let Ok(bytes) = encode_bin(&ev) {
                                    let _ = redis_tx
                                        .send(RedisWrite::Kline {
                                            channel: kline_channel.clone(),
                                            bytes,
                                        })
                                        .await;
                                    kline_counter.fetch_add(1, Ordering::Relaxed);
                                    debug!(
                                        "🕯️ [watcher_binance] 1m CLOSED binance:{} | close={:.4} vol={:.2} (buy={:.2} sell={:.2})",
                                        sym, bar.close, bar.volume, bar.taker_buy_vol, bar.taker_sell_vol
                                    );
                                }
                            }
                        }
                    }
                }

                if connected_at.elapsed() >= Duration::from_secs(10) {
                    backoff_secs = 1;
                }
                warn!(
                    "⚠️ [watcher_binance#{}] Reconnecting in {}s...",
                    shard_id, backoff_secs
                );
            }
            Err(e) => {
                error!(
                    "❌ [watcher_binance#{}] WS connect failed: {}. Retrying in {}s...",
                    shard_id, e, backoff_secs
                );
            }
        }
        tokio::time::sleep(Duration::from_secs(backoff_secs)).await;
        backoff_secs = (backoff_secs * 2).min(5);
    }
}

pub async fn run() {
    let redis_url = env::var("REDIS_URL").unwrap_or_else(|_| "redis://127.0.0.1:6379/0".to_string());
    let heartbeat_secs: u64 = env::var("HEARTBEAT_SECS")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(30)
        .max(5);

    let client = redis::Client::open(redis_url.as_str()).expect("Invalid REDIS_URL");
    let mut cmd_conn = client
        .get_connection_manager()
        .await
        .expect("Failed to connect Redis");

    // 1. Load initial Binance symbols from Redis `zb:assets:schema`, falling back to `WATCH_SYMBOLS`
    let initial_symbols: Vec<String> = match redis::cmd("GET")
        .arg(KEY_ASSETS_SCHEMA)
        .query_async::<Option<String>>(&mut cmd_conn)
        .await
    {
        Ok(Some(raw)) => match serde_json::from_str::<AssetsSchema>(&raw) {
            Ok(schema) => {
                let syms = schema
                    .by_exchange
                    .get("binance")
                    .map(|v| normalize_symbols(v))
                    .unwrap_or_default();
                info!(
                    "✅ [watcher_binance] Loaded {} Binance symbols from Redis {} (v{})",
                    syms.len(),
                    KEY_ASSETS_SCHEMA,
                    schema.schema_version
                );
                syms
            }
            Err(e) => {
                warn!("⚠️ [watcher_binance] Invalid {} JSON ({}), using env fallback", KEY_ASSETS_SCHEMA, e);
                env_fallback_symbols()
            }
        },
        _ => {
            let syms = env_fallback_symbols();
            info!(
                "ℹ️ [watcher_binance] No {} in Redis yet — using {} env symbols",
                KEY_ASSETS_SCHEMA,
                syms.len()
            );
            syms
        }
    };

    let (sym_tx, mut sym_rx) = watch::channel(initial_symbols);

    // 2. Background Pub/Sub listener for live asset hot-reloads from `zadbolt/admin`
    {
        let sub_client = client.clone();
        tokio::spawn(async move {
            loop {
                let mut pubsub = match sub_client.get_async_pubsub().await {
                    Ok(p) => p,
                    Err(e) => {
                        error!("❌ [watcher_binance] Assets PubSub error: {}. Retrying in 2s...", e);
                        tokio::time::sleep(tokio::time::Duration::from_secs(2)).await;
                        continue;
                    }
                };
                if let Err(e) = pubsub.subscribe(CH_ASSETS_UPDATED).await {
                    error!("❌ [watcher_binance] Subscribe {} failed: {}", CH_ASSETS_UPDATED, e);
                    tokio::time::sleep(tokio::time::Duration::from_secs(2)).await;
                    continue;
                }
                info!("✅ [watcher_binance] Listening for asset hot-reloads on {}", CH_ASSETS_UPDATED);
                let mut stream = pubsub.on_message();
                while let Some(msg) = stream.next().await {
                    if let Ok(raw) = msg.get_payload::<String>() {
                        if let Ok(schema) = serde_json::from_str::<AssetsSchema>(&raw) {
                            let next_syms = schema
                                .by_exchange
                                .get("binance")
                                .map(|v| normalize_symbols(v))
                                .unwrap_or_default();
                            info!(
                                "♻️ [watcher_binance] Hot-reloading assets v{} ({} Binance symbols)",
                                schema.schema_version,
                                next_syms.len()
                            );
                            let _ = sym_tx.send(next_syms);
                        }
                    }
                }
                tokio::time::sleep(tokio::time::Duration::from_secs(2)).await;
            }
        });
    }

    let price_counter = Arc::new(AtomicU64::new(0));
    let depth_counter = Arc::new(AtomicU64::new(0));
    let kline_counter = Arc::new(AtomicU64::new(0));
    let latest_prices: Arc<DashMap<String, f64>> = Arc::new(DashMap::new());

    // 3. Periodic heartbeat summary
    {
        let p_cnt = price_counter.clone();
        let d_cnt = depth_counter.clone();
        let k_cnt = kline_counter.clone();
        let lp = latest_prices.clone();
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(tokio::time::Duration::from_secs(heartbeat_secs));
            ticker.tick().await;
            loop {
                ticker.tick().await;
                let p = p_cnt.swap(0, Ordering::Relaxed);
                let d = d_cnt.swap(0, Ordering::Relaxed);
                let k = k_cnt.swap(0, Ordering::Relaxed);
                let total_sym = lp.len();
                let mut snaps: Vec<(String, f64)> = lp
                    .iter()
                    .map(|e| (e.key().clone(), *e.value()))
                    .collect();
                snaps.sort_by(|a, b| a.0.cmp(&b.0));
                let sample = if snaps.is_empty() {
                    "no ticks yet".to_string()
                } else {
                    let preview: Vec<String> = snaps
                        .iter()
                        .take(6)
                        .map(|(s, px)| format!("{}={:.4}", s, px))
                        .collect();
                    if snaps.len() > 6 {
                        format!("{} (+{} more)", preview.join(" "), snaps.len() - 6)
                    } else {
                        preview.join(" ")
                    }
                };
                info!(
                    "💓 [watcher_binance] Heartbeat ({}s) | symbols={} | prices={} ({}/s) | fast_depth={} | klines_1m={} | {}",
                    heartbeat_secs,
                    total_sym,
                    p,
                    p / heartbeat_secs,
                    d,
                    k,
                    sample
                );
            }
        });
    }

    // 4. Supervisor loop: spawns sharded WS tasks and cleanly respawns on asset hot-reload
    let mut shard_handles: Vec<tokio::task::JoinHandle<()>> = Vec::new();
    loop {
        for h in shard_handles.drain(..) {
            h.abort();
        }
        latest_prices.clear();

        let active_syms = sym_rx.borrow_and_update().clone();
        if active_syms.is_empty() {
            info!("ℹ️ [watcher_binance] 0 Binance symbols published — standing by for zadbolt/admin publish");
        } else {
            let shards: Vec<Vec<String>> = active_syms
                .chunks(MAX_SYMBOLS_PER_SHARD)
                .map(|c| c.to_vec())
                .collect();
            info!(
                "⚡ [ZADBOLT watcher_binance] Tracking {} symbols across {} WS shard(s) | heartbeat={}s",
                active_syms.len(),
                shards.len(),
                heartbeat_secs
            );
            for (idx, chunk) in shards.into_iter().enumerate() {
                shard_handles.push(tokio::spawn(run_ws_shard(
                    idx + 1,
                    (idx as u64) * SHARD_STAGGER_MS,
                    chunk,
                    client.clone(),
                    price_counter.clone(),
                    depth_counter.clone(),
                    kline_counter.clone(),
                    latest_prices.clone(),
                )));
            }
        }

        if sym_rx.changed().await.is_err() {
            break;
        }
    }
}
