use dotenvy::dotenv;
use std::collections::HashSet;
use std::env;
use tracing::{info, warn, Level};
use tracing_subscriber::FmtSubscriber;

/// Unified all-in-one runner for ZADBOLT Core Engine.
/// Runs `watcher_binance`, `workflow_parser`, `scanner`, `executor`,
/// `account_watcher`, `transporter`, and `db_worker` inside one Tokio runtime.
///
/// Filter services optionally via CLI (`--only watcher_binance,workflow_parser,scanner`)
/// or env (`ZADBOLT_SERVICES=watcher_binance,workflow_parser,scanner`).
#[tokio::main]
async fn main() {
    let subscriber = FmtSubscriber::builder().with_max_level(Level::INFO).finish();
    let _ = tracing::subscriber::set_global_default(subscriber);
    dotenv().ok();
    core_engine::init_tls();

    let all = [
        "watcher_binance",
        "filters_sync",
        "workflow_parser",
        "scanner",
        "entry_scanner",
        "executor",
        "account_watcher",
        "transporter",
        "db_worker",
        "usage_tracker",
        "vault_relayer",
        "notifications_worker",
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
    if selected.contains("filters_sync") {
        handles.push(tokio::spawn(async {
            core_engine::services::filters_sync::run().await;
        }));
    }
    if selected.contains("workflow_parser") {
        handles.push(tokio::spawn(async {
            core_engine::services::workflow_parser::run().await;
        }));
    }
    if selected.contains("scanner") {
        handles.push(tokio::spawn(async {
            core_engine::services::scanner::run().await;
        }));
    }
    if selected.contains("entry_scanner") {
        handles.push(tokio::spawn(async {
            core_engine::services::entry_scanner::run().await;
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
    if selected.contains("usage_tracker") {
        handles.push(tokio::spawn(async {
            core_engine::services::usage_tracker::run().await;
        }));
    }
    if selected.contains("vault_relayer") {
        handles.push(tokio::spawn(async {
            core_engine::services::vault_relayer::run().await;
        }));
    }
    if selected.contains("notifications_worker") {
        handles.push(tokio::spawn(async {
            core_engine::services::notifications_worker::run().await;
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
