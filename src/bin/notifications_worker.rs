use dotenvy::dotenv;
use tracing::Level;
use tracing_subscriber::FmtSubscriber;

#[tokio::main]
async fn main() {
    let subscriber = FmtSubscriber::builder().with_max_level(Level::INFO).finish();
    let _ = tracing::subscriber::set_global_default(subscriber);
    dotenv().ok();
    core_engine::init_tls();
    core_engine::services::notifications_worker::run().await;
}
