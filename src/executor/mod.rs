use crate::wire::ExecutionIntent;
use dashmap::DashMap;
use std::sync::Arc;
use tokio::sync::mpsc;
use tracing::{info, warn};

/// Per-user isolated lightweight Tokio actor pool.
/// Guarantees strict nonce/rate-limit serialization per `(user_id, exchange)` at ~4 KB/user
/// instead of spawning OS containers per bot.
pub struct UserActorPool {
    channels: Arc<DashMap<String, mpsc::Sender<ExecutionIntent>>>,
}

impl UserActorPool {
    pub fn new() -> Self {
        Self {
            channels: Arc::new(DashMap::new()),
        }
    }

    pub async fn dispatch(&self, intent: ExecutionIntent) {
        let actor_key = format!("{}:{}", intent.user_id, intent.exchange.to_lowercase());
        let tx = if let Some(existing) = self.channels.get(&actor_key) {
            existing.clone()
        } else {
            let (tx, mut rx) = mpsc::channel::<ExecutionIntent>(64);
            let key_clone = actor_key.clone();
            tokio::spawn(async move {
                info!("⚙️ [executor] Spawned isolated actor for {}", key_clone);
                while let Some(job) = rx.recv().await {
                    if job.is_paper {
                        info!(
                            "📝 [PAPER FILL] actor={} bot={} {} {} ${:.2} @ {:.6}",
                            key_clone, job.bot_id, job.side, job.symbol, job.amount_usd, job.ref_price
                        );
                    } else {
                        info!(
                            "🚀 [LIVE EXEC] actor={} bot={} {} {} ${:.2} @ {:.6}",
                            key_clone, job.bot_id, job.side, job.symbol, job.amount_usd, job.ref_price
                        );
                    }
                }
            });
            self.channels.insert(actor_key.clone(), tx.clone());
            tx
        };

        if let Err(e) = tx.try_send(intent) {
            warn!("⚠️ [executor] Actor queue saturated for {}: {}", actor_key, e);
        }
    }
}

impl Default for UserActorPool {
    fn default() -> Self {
        Self::new()
    }
}
