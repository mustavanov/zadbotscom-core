use dotenvy::dotenv;
use std::collections::HashSet;
use std::env;
use tracing::{info, warn, Level};
use tracing_subscriber::FmtSubscriber;

/// Unified all-in-one runner for ZADBOLT Core Engine.
/// Runs `watcher_binance`, `workflow_runner`, `executor`, `account_watcher`,
/// `transporter`, and `db_worker` inside one Tokio runtime.
///
/// Filter services optionally via CLI (`--only watcher_binance,workflow_runner,executor`)
/// or env (`ZADBOLT_SERVICES=watcher_binance,workflow_runner,executor`).
#[tokio::main]
async fn main() {
    let subscriber = FmtSubscriber::builder().with_max_level(Level::INFO).finish();
    let _ = tracing::subscriber::set_global_default(subscriber);
    dotenv().ok();

    let all = [
        "watcher_binance",
        "workflow_runner",
        "executor",
        "account_watcher",
        "transporter",
        "db_worker",
    ];
    let selected = parse_selected_services(&all);

    info!(
        "🚀 [ZADBOLT core] Unified runner booting services: {:?}",
        selected
    );

    let mut handles = Vec::new();
    if selected.contains("watcher_binance") {
        handles.push(tokio::spawn(async {
            core_engine::services::watcher_binance::run().await;
        }));
    }
    if selected.contains("workflow_runner") {
        handles.push(tokio::spawn(async {
            core_engine::services::workflow_runner::run().await;
        }));
    }
    if selected.contains("executor") {
        handles.push(tokio::spawn(async {
            core_engine::services::executor::run().await;
        }));
    }
    if selected.contains("account_watcher") {
        handles.push(tokio::spawn(async {
            core_engine::services::account_watcher::run().await;
        }));
    }
    if selected.contains("transporter") {
        handles.push(tokio::spawn(async {
            core_engine::services::transporter::run().await;
        }));
    }
    if selected.contains("db_worker") {
        handles.push(tokio::spawn(async {
            core_engine::services::db_worker::run().await;
        }));
    }

    if handles.is_empty() {
        warn!("⚠️ [ZADBOLT core] No valid services selected. Valid: {:?}", all);
        return;
    }

    tokio::select! {
        _ = tokio::signal::ctrl_c() => {
            info!("🛑 [ZADBOLT core] Ctrl+C received — shutting down all services");
            for h in handles {
                h.abort();
            }
        }
    }
}

fn parse_selected_services(defaults: &[&str]) -> HashSet<String> {
    let args: Vec<String> = env::args().collect();
    let cli_val = args
        .windows(2)
        .find(|w| w[0] == "--only")
        .map(|w| w[1].clone());

    let raw = cli_val.or_else(|| env::var("ZADBOLT_SERVICES").ok());
    match raw {
        Some(list) if !list.trim().is_empty() => list
            .split(',')
            .map(|s| s.trim().to_lowercase())
            .filter(|s| !s.is_empty())
            .collect(),
        _ => defaults.iter().map(|s| s.to_string()).collect(),
    }
}
