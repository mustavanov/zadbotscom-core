use std::env;
use std::time::Duration;
use tracing::{info, warn};

pub async fn run() {
    let redis_url = env::var("REDIS_URL").unwrap_or_else(|_| "redis://127.0.0.1:6379/0".to_string());
    let has_binance = !env::var("BINANCE_API_KEY")
        .unwrap_or_default()
        .trim()
        .is_empty();
    let has_mexc = !env::var("MEXC_API_KEY")
        .unwrap_or_default()
        .trim()
        .is_empty();

    info!(
        "⚡ [ZADBOLT account_watcher] Ready | Redis={} | Binance={} | MEXC={}",
        redis_url, has_binance, has_mexc
    );

    let mut backoff_sec = 5u64;
    loop {
        if !has_binance && !has_mexc {
            tokio::time::sleep(Duration::from_secs(30)).await;
            continue;
        }
        warn!(
            "ℹ️ [account_watcher] Private exchange streams standby (next health check in {}s)",
            backoff_sec
        );
        tokio::time::sleep(Duration::from_secs(backoff_sec)).await;
        backoff_sec = (backoff_sec * 2).min(60);
    }
}
