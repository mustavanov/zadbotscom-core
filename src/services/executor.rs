use crate::executor::UserActorPool;
use crate::wire::{decode_bin, ExecutionIntent, CH_EXECUTION_INTENTS, WIRE_VERSION};
use futures_util::StreamExt;
use std::env;
use tracing::{error, info, warn};

pub async fn run() {
    let redis_url = env::var("REDIS_URL").unwrap_or_else(|_| "redis://127.0.0.1:6379/0".to_string());
    let actors = UserActorPool::new();
    let client = redis::Client::open(redis_url.as_str()).expect("Invalid REDIS_URL");

    loop {
        let mut pubsub = match client.get_async_pubsub().await {
            Ok(p) => p,
            Err(e) => {
                error!(
                    "❌ [executor] PubSub connect failed: {}. Retrying in 2s...",
                    e
                );
                tokio::time::sleep(tokio::time::Duration::from_secs(2)).await;
                continue;
            }
        };

        let _ = pubsub.subscribe(CH_EXECUTION_INTENTS).await;
        info!(
            "⚡ [ZADBOLT executor] Per-user actor pool ready on {}",
            CH_EXECUTION_INTENTS
        );

        let mut stream = pubsub.on_message();
        while let Some(msg) = stream.next().await {
            let bytes: Vec<u8> = match msg.get_payload() {
                Ok(b) => b,
                Err(_) => continue,
            };
            if let Ok(intent) = decode_bin::<ExecutionIntent>(&bytes) {
                if intent.v == WIRE_VERSION {
                    actors.dispatch(intent).await;
                }
            }
        }

        warn!("⚠️ [executor] PubSub disconnected. Reconnecting in 2s...");
        tokio::time::sleep(tokio::time::Duration::from_secs(2)).await;
    }
}
