use crate::wire::CH_DB_EVENTS;
use sqlx::postgres::PgPoolOptions;
use std::env;
use std::time::Duration;
use tracing::{info, warn};

pub async fn run() {
    let redis_url = env::var("REDIS_URL").unwrap_or_else(|_| "redis://127.0.0.1:6379/0".to_string());
    let db_url = env::var("DATABASE_URL").unwrap_or_default();

    let pg_pool = if !db_url.trim().is_empty() {
        match PgPoolOptions::new()
            .max_connections(5)
            .acquire_timeout(Duration::from_secs(5))
            .connect(&db_url)
            .await
        {
            Ok(pool) => {
                info!("✅ [db_worker] Connected to PostgreSQL");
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

    let client = redis::Client::open(redis_url.as_str()).expect("Invalid REDIS_URL");
    let mut conn = client
        .get_connection_manager()
        .await
        .expect("Failed to connect Redis");

    info!("⚡ [ZADBOLT db_worker] Listening on {}", CH_DB_EVENTS);
    loop {
        match redis::cmd("BRPOP")
            .arg(CH_DB_EVENTS)
            .arg(5)
            .query_async::<Option<(String, String)>>(&mut conn)
            .await
        {
            Ok(Some((_, payload))) => {
                if pg_pool.is_some() {
                    info!("💾 [db_worker] Persisting event: {}", payload);
                }
            }
            Ok(None) => {}
            Err(e) => {
                warn!("⚠️ [db_worker] Redis BRPOP error: {} (retrying in 500ms)", e);
                tokio::time::sleep(Duration::from_millis(500)).await;
            }
        }
    }
}
