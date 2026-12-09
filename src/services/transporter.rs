use std::env;
use std::time::Duration;
use tracing::info;

pub async fn run() {
    let redis_url = env::var("REDIS_URL").unwrap_or_else(|_| "redis://127.0.0.1:6379/0".to_string());
    info!("⚡ [ZADBOLT transporter] Ready on {}", redis_url);

    let client = redis::Client::open(redis_url.as_str()).expect("Invalid REDIS_URL");
    let mut conn = client
        .get_connection_manager()
        .await
        .expect("Failed to connect Redis");

    loop {
        let item: Option<(String, String)> = redis::cmd("BRPOP")
            .arg("zb:queue:transporter")
            .arg(5)
            .query_async(&mut conn)
            .await
            .unwrap_or(None);

        if let Some((_, payload)) = item {
            info!("🚚 [transporter] Received transfer command: {}", payload);
        } else {
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
    }
}
