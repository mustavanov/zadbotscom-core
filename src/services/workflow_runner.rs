use crate::wire::{
    decode_bin, IndicatorsSchemaView, TimeframeFrame, CH_INDEX_UPDATES, CH_SCHEMA_UPDATED,
    KEY_INDICATORS_SCHEMA, WIRE_VERSION,
};
use futures_util::StreamExt;
use std::env;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use tracing::{debug, error, info, warn};

pub async fn run() {
    let redis_url = env::var("REDIS_URL").unwrap_or_else(|_| "redis://127.0.0.1:6379/0".to_string());
    let heartbeat_secs: u64 = env::var("HEARTBEAT_SECS")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(30)
        .max(5);

    let schema_view = Arc::new(RwLock::new(IndicatorsSchemaView::default()));
    let frames_in = Arc::new(AtomicU64::new(0));

    // Periodic heartbeat summary
    {
        let sv = schema_view.clone();
        let f_cnt = frames_in.clone();
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(tokio::time::Duration::from_secs(heartbeat_secs));
            ticker.tick().await;
            loop {
                ticker.tick().await;
                let frames = f_cnt.swap(0, Ordering::Relaxed);
                let (ver, slots) = sv
                    .read()
                    .map(|g| (g.schema_version, g.slot_map.len()))
                    .unwrap_or((0, 0));
                info!(
                    "💓 [workflow_runner] Heartbeat ({}s) | schema=v{} ({} slots) | idx_frames_in={}",
                    heartbeat_secs, ver, slots, frames
                );
            }
        });
    }

    let client = redis::Client::open(redis_url.as_str()).expect("Invalid REDIS_URL");
    let mut cmd_conn = client
        .get_connection_manager()
        .await
        .expect("Failed to connect Redis");

    if let Ok(Some(raw)) = redis::cmd("GET")
        .arg(KEY_INDICATORS_SCHEMA)
        .query_async::<Option<String>>(&mut cmd_conn)
        .await
    {
        if let Ok(sv) = serde_json::from_str::<IndicatorsSchemaView>(&raw) {
            info!(
                "✅ [workflow_runner] Loaded schema v{} ({} indicator slots)",
                sv.schema_version,
                sv.slot_map.len()
            );
            if let Ok(mut w) = schema_view.write() {
                *w = sv;
            }
        }
    }

    loop {
        let mut pubsub = match client.get_async_pubsub().await {
            Ok(p) => p,
            Err(e) => {
                error!(
                    "❌ [workflow_runner] PubSub error: {}. Retrying in 2s...",
                    e
                );
                tokio::time::sleep(tokio::time::Duration::from_secs(2)).await;
                continue;
            }
        };

        let _ = pubsub.subscribe(CH_INDEX_UPDATES).await;
        let _ = pubsub.subscribe(CH_SCHEMA_UPDATED).await;
        info!(
            "⚡ [ZADBOLT workflow_runner] Listening on {} + {} | heartbeat={}s",
            CH_INDEX_UPDATES, CH_SCHEMA_UPDATED, heartbeat_secs
        );

        let mut stream = pubsub.on_message();
        while let Some(msg) = stream.next().await {
            let ch = msg.get_channel_name();
            if ch == CH_SCHEMA_UPDATED {
                if let Ok(raw) = msg.get_payload::<String>() {
                    if let Ok(sv) = serde_json::from_str::<IndicatorsSchemaView>(&raw) {
                        info!(
                            "♻️ [workflow_runner] Hot-reloaded schema v{} ({} slots)",
                            sv.schema_version,
                            sv.slot_map.len()
                        );
                        if let Ok(mut w) = schema_view.write() {
                            *w = sv;
                        }
                    }
                }
                continue;
            }

            if ch == CH_INDEX_UPDATES {
                let bytes: Vec<u8> = match msg.get_payload() {
                    Ok(b) => b,
                    Err(_) => continue,
                };
                let frame: TimeframeFrame = match decode_bin::<TimeframeFrame>(&bytes) {
                    Ok(f) if f.v == WIRE_VERSION => f,
                    _ => continue,
                };
                frames_in.fetch_add(1, Ordering::Relaxed);
                let valid_count = frame.values.iter().filter(|v| !v.is_nan()).count();
                debug!(
                    "📊 [workflow_runner] Frame {}:{} {} v{} | close={:.4} | ready={}/{} slots ({} B)",
                    frame.exchange,
                    frame.symbol,
                    frame.tf.as_str(),
                    frame.schema_version,
                    frame.close_price,
                    valid_count,
                    frame.values.len(),
                    bytes.len()
                );
            }
        }

        warn!("⚠️ [workflow_runner] PubSub disconnected. Reconnecting in 2s...");
        tokio::time::sleep(tokio::time::Duration::from_secs(2)).await;
    }
}
