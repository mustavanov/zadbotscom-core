use crate::wire::{encode_bin, SymbolFilter, KEY_EXCHANGE_FILTERS_BINANCE};
use reqwest::Client;
use serde_json::Value;
use std::env;
use std::time::Duration;
use tracing::{error, info, warn};

fn binance_rest_base() -> String {
    env::var("BINANCE_REST_BASE").unwrap_or_else(|_| "https://api.binance.com".to_string())
}

/// Public-only sync of Binance Spot `/api/v3/exchangeInfo` precision rules
/// (`tickSize`, `stepSize`, `minQty`, `minNotional`) into Redis `zb:exchange:filters:binance`.
/// Zero API keys, zero PostgreSQL, zero MongoDB.
pub async fn sync_binance_once(redis_conn: &mut redis::aio::ConnectionManager) -> usize {
    let client = Client::new();
    let url = format!("{}/api/v3/exchangeInfo", binance_rest_base());
    let resp = match client.get(&url).send().await {
        Ok(r) => r,
        Err(e) => {
            warn!("⚠️ [filters_sync] Binance exchangeInfo fetch failed: {}", e);
            return 0;
        }
    };
    let json: Value = match resp.json().await {
        Ok(j) => j,
        Err(e) => {
            warn!("⚠️ [filters_sync] Binance exchangeInfo JSON parse failed: {}", e);
            return 0;
        }
    };
    let Some(symbols) = json.get("symbols").and_then(|v| v.as_array()) else {
        return 0;
    };

    let mut count = 0usize;
    for s in symbols {
        let sym = s.get("symbol").and_then(|v| v.as_str()).unwrap_or("");
        if !sym.ends_with("USDT") {
            continue;
        }
        let mut tick_size = 0.0001f64;
        let mut step_size = 0.0001f64;
        let mut min_qty = 0.0f64;
        let mut min_notional = 5.0f64;

        if let Some(filters) = s.get("filters").and_then(|v| v.as_array()) {
            for f in filters {
                match f.get("filterType").and_then(|v| v.as_str()).unwrap_or("") {
                    "PRICE_FILTER" => {
                        if let Some(ts) = f
                            .get("tickSize")
                            .and_then(|v| v.as_str())
                            .and_then(|x| x.parse::<f64>().ok())
                        {
                            if ts > 0.0 {
                                tick_size = ts;
                            }
                        }
                    }
                    "LOT_SIZE" => {
                        if let Some(ss) = f
                            .get("stepSize")
                            .and_then(|v| v.as_str())
                            .and_then(|x| x.parse::<f64>().ok())
                        {
                            if ss > 0.0 {
                                step_size = ss;
                            }
                        }
                        if let Some(mq) = f
                            .get("minQty")
                            .and_then(|v| v.as_str())
                            .and_then(|x| x.parse::<f64>().ok())
                        {
                            min_qty = mq;
                        }
                    }
                    "NOTIONAL" | "MIN_NOTIONAL" => {
                        if let Some(mn) = f
                            .get("minNotional")
                            .and_then(|v| v.as_str())
                            .and_then(|x| x.parse::<f64>().ok())
                        {
                            if mn > 0.0 {
                                min_notional = mn;
                            }
                        }
                    }
                    _ => {}
                }
            }
        }

        let sf = SymbolFilter {
            symbol: sym.to_string(),
            tick_size,
            step_size,
            min_qty,
            min_notional,
        };
        if let Ok(bytes) = encode_bin(&sf) {
            let _: redis::RedisResult<()> = redis::cmd("HSET")
                .arg(KEY_EXCHANGE_FILTERS_BINANCE)
                .arg(sym)
                .arg(bytes)
                .query_async(redis_conn)
                .await;
            count += 1;
        }
    }

    info!(
        "✅ [filters_sync] Synced {} Binance USDT filters into {}",
        count, KEY_EXCHANGE_FILTERS_BINANCE
    );
    count
}

pub async fn run() {
    let redis_url = env::var("REDIS_URL").unwrap_or_else(|_| "redis://127.0.0.1:6379/0".to_string());
    let interval_secs: u64 = env::var("FILTERS_SYNC_INTERVAL_SECS")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(3600)
        .max(60);

    info!(
        "⚡ [ZADBOLT filters_sync] Starting public exchange filters worker (interval={}s)",
        interval_secs
    );

    let client = match redis::Client::open(redis_url.as_str()) {
        Ok(c) => c,
        Err(e) => {
            error!("❌ [filters_sync] Invalid REDIS_URL: {}", e);
            return;
        }
    };
    let mut conn = match client.get_connection_manager().await {
        Ok(c) => c,
        Err(e) => {
            error!("❌ [filters_sync] Redis connect failed: {}", e);
            return;
        }
    };

    let run_once = env::args().any(|a| a == "--once");
    sync_binance_once(&mut conn).await;
    if run_once {
        return;
    }

    let mut iv = tokio::time::interval(Duration::from_secs(interval_secs));
    iv.tick().await;
    loop {
        iv.tick().await;
        sync_binance_once(&mut conn).await;
    }
}
