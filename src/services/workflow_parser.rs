use crate::crypto::CredentialEnvelope;
use crate::wire::{
    encode_bin, key_bot_wallet, key_cred_envelope, EntryBotBinding, IndicatorsSchemaView,
    WatcherRoute, CH_BOTS_ENTRY_UPDATED, CH_BOTS_EXEC_UPDATED, CH_EXCHANGES_UPDATED,
    CH_SCHEMA_UPDATED, CH_WORKFLOWS_COMPILED, CH_WORKFLOWS_UPDATED, KEY_BOTS_ENTRY, KEY_BOTS_EXEC,
    KEY_BOTS_ROUTES, KEY_EXCHANGES_SCHEMA, KEY_INDICATORS_SCHEMA, KEY_WORKFLOWS_COMPILED,
    KEY_WORKFLOWS_ENTRY_COMPILED,
};
use crate::workflow::exec_ir::{compile_execution_workflow, CompiledBotExec};
use crate::workflow::ir::{compile_watcher_workflow, RawWorkflowGraph};
use futures_util::{StreamExt, TryStreamExt};
use mongodb::bson::{doc, Document};
use mongodb::Client as MongoClient;
use sqlx::postgres::PgPoolOptions;
use sqlx::PgPool;
use std::collections::{HashMap, HashSet};
use std::env;
use std::sync::{Arc, RwLock};
use std::time::Duration;
use tracing::{error, info, warn};

fn extract_db_name(uri: &str) -> String {
    if let Ok(explicit) = env::var("MONGODB_DB") {
        if !explicit.trim().is_empty() {
            return explicit.trim().to_string();
        }
    }
    if let Some(after_scheme) = uri.split("://").nth(1) {
        if let Some(path_part) = after_scheme.split('/').nth(1) {
            let db = path_part.split('?').next().unwrap_or("").trim();
            if !db.is_empty() {
                return db.to_string();
            }
        }
    }
    "zadmarketplace".to_string()
}

async fn ensure_bots_table(pool: &PgPool) {
    let sql = r#"
        CREATE TABLE IF NOT EXISTS bots (
            id UUID PRIMARY KEY,
            user_id TEXT NOT NULL,
            name TEXT NOT NULL,
            exchange TEXT NOT NULL DEFAULT 'binance',
            status TEXT NOT NULL DEFAULT 'PAUSED',
            setup_workflow_id TEXT,
            entry_workflow_id TEXT,
            execution_workflow_id TEXT,
            config JSONB NOT NULL DEFAULT '{}'::jsonb,
            created_at BIGINT NOT NULL,
            updated_at BIGINT NOT NULL
        )
    "#;
    if let Err(e) = sqlx::query(sql).execute(pool).await {
        warn!("⚠️ [workflow_parser] Failed to ensure bots table: {}", e);
    }
}

async fn fetch_active_watcher_ids(pool: &PgPool) -> Result<HashSet<String>, sqlx::Error> {
    // Full-market `scanner` runs:
    //  1) All active `setup_workflow_id`s + `config->'setupWorkflowIds'` array entries
    //  2) Standalone `entry_workflow_id`s / `config->'entryWorkflowIds'` that do NOT have any preceding setup watcher.
    // Funnel `entry_workflow_id`s (where at least one setup watcher IS set) are owned exclusively
    // by the dedicated `entry_scanner` binary via `zb:workflows:entry:compiled`.
    let rows: Vec<(String,)> = sqlx::query_as(
        r#"
        SELECT DISTINCT wf_id FROM (
            SELECT setup_workflow_id AS wf_id
            FROM bots
            WHERE status = 'ACTIVE' AND setup_workflow_id IS NOT NULL AND setup_workflow_id <> ''
            UNION
            SELECT elem AS wf_id
            FROM bots,
                 LATERAL jsonb_array_elements_text(
                     CASE WHEN jsonb_typeof(config->'setupWorkflowIds') = 'array'
                          THEN config->'setupWorkflowIds'
                          ELSE '[]'::jsonb END
                 ) AS elem
            WHERE status = 'ACTIVE' AND elem <> ''
            UNION
            SELECT entry_workflow_id AS wf_id
            FROM bots
            WHERE status = 'ACTIVE'
              AND (setup_workflow_id IS NULL OR setup_workflow_id = '')
              AND (
                  jsonb_typeof(config->'setupWorkflowIds') IS DISTINCT FROM 'array'
                  OR jsonb_array_length(config->'setupWorkflowIds') = 0
              )
              AND entry_workflow_id IS NOT NULL AND entry_workflow_id <> ''
            UNION
            SELECT elem AS wf_id
            FROM bots,
                 LATERAL jsonb_array_elements_text(
                     CASE WHEN jsonb_typeof(config->'entryWorkflowIds') = 'array'
                          THEN config->'entryWorkflowIds'
                          ELSE '[]'::jsonb END
                 ) AS elem
            WHERE status = 'ACTIVE'
              AND (setup_workflow_id IS NULL OR setup_workflow_id = '')
              AND (
                  jsonb_typeof(config->'setupWorkflowIds') IS DISTINCT FROM 'array'
                  OR jsonb_array_length(config->'setupWorkflowIds') = 0
              )
              AND elem <> ''
        ) AS active_wfs
        "#,
    )
    .fetch_all(pool)
    .await?;
    Ok(rows.into_iter().map(|(id,)| id).collect())
}

async fn is_watcher_active(pool: &PgPool, wf_id: &str) -> Result<bool, sqlx::Error> {
    let (exists,): (bool,) = sqlx::query_as(
        r#"
        SELECT EXISTS(
            SELECT 1 FROM bots
            WHERE status = 'ACTIVE'
              AND (
                  setup_workflow_id = $1
                  OR entry_workflow_id = $1
                  OR (jsonb_typeof(config->'setupWorkflowIds') = 'array' AND (config->'setupWorkflowIds') ? $1)
                  OR (jsonb_typeof(config->'entryWorkflowIds') = 'array' AND (config->'entryWorkflowIds') ? $1)
              )
        )
        "#,
    )
    .bind(wf_id)
    .fetch_one(pool)
    .await?;
    Ok(exists)
}

fn extract_bot_wf_ids(
    config: &serde_json::Value,
    key: &str,
    fallback: Option<&str>,
    max_len: usize,
) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    if let Some(arr) = config.get(key).and_then(|v| v.as_array()) {
        for item in arr {
            if let Some(s) = item.as_str().map(str::trim).filter(|s| !s.is_empty()) {
                if seen.insert(s.to_string()) && out.len() < max_len {
                    out.push(s.to_string());
                }
            }
        }
    }
    if out.is_empty() {
        if let Some(s) = fallback.map(str::trim).filter(|s| !s.is_empty()) {
            out.push(s.to_string());
        }
    }
    out
}

fn parse_bot_schedule(
    config: &serde_json::Value,
) -> Option<crate::workflow::exec_ir::BotScheduleConfig> {
    let sched = config.get("schedule")?;
    let enabled = sched.get("enabled").and_then(|v| v.as_bool()).unwrap_or(false);
    if !enabled {
        return None;
    }
    let start_minute_utc = sched
        .get("startMinuteUtc")
        .and_then(|v| v.as_u64())
        .unwrap_or(480)
        .min(1439) as u16;
    let end_minute_utc = sched
        .get("endMinuteUtc")
        .and_then(|v| v.as_u64())
        .unwrap_or(1200)
        .min(1439) as u16;
    let mut days_mask: u8 = 0;
    if let Some(arr) = sched.get("daysOfWeek").and_then(|v| v.as_array()) {
        for d in arr {
            if let Some(n) = d.as_u64() {
                if n <= 6 {
                    days_mask |= 1u8 << (n as u8);
                }
            }
        }
    }
    if days_mask == 0 {
        days_mask = 0x7F;
    }
    Some(crate::workflow::exec_ir::BotScheduleConfig {
        enabled: true,
        start_minute_utc,
        end_minute_utc,
        days_mask,
    })
}

fn parse_global_stop_loss(
    config: &serde_json::Value,
    max_capital_cap_usdt: f64,
) -> Option<crate::workflow::exec_ir::GlobalStopLossConfig> {
    let gsl = config.get("globalStopLoss")?;
    let enabled = gsl.get("enabled").and_then(|v| v.as_bool()).unwrap_or(false);
    if !enabled {
        return None;
    }
    let mode = gsl.get("mode").and_then(|v| v.as_str()).unwrap_or("USDT");
    let raw_val = gsl
        .get("value")
        .and_then(|v| v.as_f64())
        .filter(|v| v.is_finite() && *v > 0.0)?;
    let max_loss_usdt = if mode.eq_ignore_ascii_case("PCT") {
        (max_capital_cap_usdt * raw_val.min(100.0) / 100.0).max(1.0)
    } else {
        raw_val
    };
    let action = match gsl.get("action").and_then(|v| v.as_str()).unwrap_or("PAUSE_ONLY") {
        s if s.eq_ignore_ascii_case("CLOSE_AND_PAUSE") => {
            crate::workflow::exec_ir::GlobalStopLossAction::CloseAndPause
        }
        _ => crate::workflow::exec_ir::GlobalStopLossAction::PauseOnly,
    };
    Some(crate::workflow::exec_ir::GlobalStopLossConfig {
        enabled: true,
        max_loss_usdt,
        action,
    })
}

async fn load_watchlists_map(
    mongo_coll: &mongodb::Collection<Document>,
) -> HashMap<String, Vec<String>> {
    let mut out = HashMap::new();
    let wl_coll = mongo_coll
        .client()
        .database(mongo_coll.namespace().db.as_str())
        .collection::<Document>("watchlists");
    if let Ok(mut cur) = wl_coll.find(doc! {}).await {
        while let Ok(Some(d)) = cur.try_next().await {
            if let Ok(id) = d.get_str("id") {
                let syms: Vec<String> = d
                    .get_array("symbols")
                    .map(|arr| {
                        arr.iter()
                            .filter_map(|v| v.as_str().map(|s| s.trim().to_uppercase()))
                            .filter(|s| !s.is_empty())
                            .collect()
                    })
                    .unwrap_or_default();
                out.insert(id.to_string(), syms);
            }
        }
    }
    out
}

/// Expands any node `parameters.watchlistId` into `parameters.symbols` from live MongoDB watchlists.
fn expand_watchlists_in_graph(
    wf_json: &mut serde_json::Value,
    watchlists: &HashMap<String, Vec<String>>,
) {
    if let Some(nodes) = wf_json.get_mut("nodes").and_then(|v| v.as_array_mut()) {
        for n in nodes {
            if let Some(params) = n.get_mut("parameters").and_then(|p| p.as_object_mut()) {
                let wl_id = params
                    .get("watchlistId")
                    .and_then(|v| v.as_str())
                    .map(|s| s.trim().to_string())
                    .unwrap_or_default();
                if !wl_id.is_empty() && wl_id != "__none__" {
                    if let Some(syms) = watchlists.get(&wl_id) {
                        if !syms.is_empty() {
                            params.insert(
                                "symbols".to_string(),
                                serde_json::Value::Array(
                                    syms.iter()
                                        .map(|s| serde_json::Value::String(s.clone()))
                                        .collect(),
                                ),
                            );
                        }
                    }
                }
            }
        }
    }
}

fn compile_doc_to_bincode(
    doc_val: &Document,
    schema: &IndicatorsSchemaView,
    watchlists: &HashMap<String, Vec<String>>,
) -> Result<(String, Vec<u8>), String> {
    let wf_id = doc_val
        .get_str("templateId")
        .map_err(|_| "Missing templateId".to_string())?
        .to_string();
    let owner_id = doc_val.get_str("ownerId").unwrap_or("unknown").to_string();
    let name = doc_val.get_str("name").unwrap_or("Untitled").to_string();
    let version = doc_val
        .get_i32("version")
        .map(|v| v.max(1) as u32)
        .or_else(|_| doc_val.get_i64("version").map(|v| v.max(1) as u32))
        .unwrap_or(1);

    let wf_bson = doc_val
        .get("publishedWorkflow")
        .filter(|b| !matches!(b, mongodb::bson::Bson::Null))
        .or_else(|| doc_val.get("workflow"))
        .ok_or_else(|| format!("Workflow '{}' missing workflow field", wf_id))?;
    let mut wf_json: serde_json::Value =
        mongodb::bson::from_bson(wf_bson.clone()).map_err(|e| e.to_string())?;
    expand_watchlists_in_graph(&mut wf_json, watchlists);
    let raw_graph: RawWorkflowGraph =
        serde_json::from_value(wf_json).map_err(|e| format!("Graph parse error: {}", e))?;

    let compiled = compile_watcher_workflow(&wf_id, version, &owner_id, &name, &raw_graph, schema)?;
    let bytes = encode_bin(&compiled).map_err(|e| format!("bincode error: {}", e))?;
    Ok((wf_id, bytes))
}

async fn prune_stale_redis_keys(
    redis_conn: &mut redis::aio::ConnectionManager,
    live_ids: &HashSet<String>,
) {
    if let Ok(existing_keys) = redis::cmd("HKEYS")
        .arg(KEY_WORKFLOWS_COMPILED)
        .query_async::<Vec<String>>(redis_conn)
        .await
    {
        for k in existing_keys {
            if !live_ids.contains(&k) {
                let _: redis::RedisResult<()> = redis::cmd("HDEL")
                    .arg(KEY_WORKFLOWS_COMPILED)
                    .arg(&k)
                    .query_async(redis_conn)
                    .await;
            }
        }
    }
}

async fn reconcile_all(
    mongo_coll: &mongodb::Collection<Document>,
    pg_pool: Option<&PgPool>,
    redis_conn: &mut redis::aio::ConnectionManager,
    schema: &IndicatorsSchemaView,
) -> (usize, usize) {
    // Gate compilation strictly on Watchers attached to at least one ACTIVE Bot in PostgreSQL
    let filter = if let Some(pool) = pg_pool {
        match fetch_active_watcher_ids(pool).await {
            Ok(active_ids) => {
                if active_ids.is_empty() {
                    let empty = HashSet::new();
                    prune_stale_redis_keys(redis_conn, &empty).await;
                    let _: redis::RedisResult<()> = redis::cmd("PUBLISH")
                        .arg(CH_WORKFLOWS_COMPILED)
                        .arg("*")
                        .query_async(redis_conn)
                        .await;
                    return (0, 0);
                }
                let list: Vec<String> = active_ids.into_iter().collect();
                doc! { "templateType": { "$in": ["SETUP", "ENTRY"] }, "templateId": { "$in": list } }
            }
            Err(e) => {
                error!("❌ [workflow_parser] PostgreSQL active-bots query error: {}", e);
                return (0, 0);
            }
        }
    } else {
        // If DATABASE_URL is not configured, do not compile unmanaged drafts
        let empty = HashSet::new();
        prune_stale_redis_keys(redis_conn, &empty).await;
        return (0, 0);
    };

    let mut cursor = match mongo_coll.find(filter).await {
        Ok(c) => c,
        Err(e) => {
            error!("❌ [workflow_parser] MongoDB find error: {}", e);
            return (0, 0);
        }
    };

    let watchlists = load_watchlists_map(mongo_coll).await;
    let mut live_ids: HashSet<String> = HashSet::new();
    let mut compiled_count = 0usize;
    let mut failed_count = 0usize;

    while let Ok(Some(doc_val)) = cursor.try_next().await {
        match compile_doc_to_bincode(&doc_val, schema, &watchlists) {
            Ok((wf_id, bytes)) => {
                let res: redis::RedisResult<()> = redis::cmd("HSET")
                    .arg(KEY_WORKFLOWS_COMPILED)
                    .arg(&wf_id)
                    .arg(bytes)
                    .query_async(redis_conn)
                    .await;
                if let Err(e) = res {
                    warn!("⚠️ [workflow_parser] HSET {} failed: {}", wf_id, e);
                } else {
                    live_ids.insert(wf_id);
                    compiled_count += 1;
                }
            }
            Err(reason) => {
                let id = doc_val.get_str("templateId").unwrap_or("?");
                warn!("⚠️ [workflow_parser] Skipping workflow '{}': {}", id, reason);
                failed_count += 1;
            }
        }
    }

    // Also compile any Black-Box Marketplace Setup Watchers (`mkt:<listingId>:setup`)
    if let Some(pool) = pg_pool {
        if let Ok(active_set) = fetch_active_watcher_ids(pool).await {
            for wid in active_set {
                if !wid.starts_with("mkt:") {
                    continue;
                }
                if let Some(mdoc) = load_marketplace_workflow_doc(mongo_coll, redis_conn, &wid).await {
                    match compile_doc_to_bincode(&mdoc, schema, &watchlists) {
                        Ok((wf_id, bytes)) => {
                            let res: redis::RedisResult<()> = redis::cmd("HSET")
                                .arg(KEY_WORKFLOWS_COMPILED)
                                .arg(&wf_id)
                                .arg(bytes)
                                .query_async(redis_conn)
                                .await;
                            if res.is_ok() {
                                live_ids.insert(wf_id);
                                compiled_count += 1;
                            }
                        }
                        Err(reason) => {
                            warn!("⚠️ [workflow_parser] Skipping marketplace watcher '{}': {}", wid, reason);
                            failed_count += 1;
                        }
                    }
                }
            }
        }
    }

    prune_stale_redis_keys(redis_conn, &live_ids).await;

    // Also compile active Execution bots, funnel routes, and encrypted credential envelopes
    sync_active_execution_bots(mongo_coll, pg_pool, redis_conn, schema).await;

    let _: redis::RedisResult<()> = redis::cmd("PUBLISH")
        .arg(CH_WORKFLOWS_COMPILED)
        .arg("*")
        .query_async(redis_conn)
        .await;

    (compiled_count, failed_count)
}

/// Loads a frozen Black-Box Marketplace workflow snapshot (`mkt:<listingId>:<setup|entry|exec>`)
/// from MongoDB `marketplace_listings` and returns a synthetic template document for compilation.
async fn load_marketplace_workflow_doc(
    mongo_coll: &mongodb::Collection<Document>,
    redis_conn: &mut redis::aio::ConnectionManager,
    mkt_wf_id: &str,
) -> Option<Document> {
    let rest = mkt_wf_id.strip_prefix("mkt:")?;
    let (listing_id, stage) = rest.split_once(':')?;
    if listing_id.is_empty() {
        return None;
    }
    let mkt_coll = mongo_coll
        .client()
        .database(mongo_coll.namespace().db.as_str())
        .collection::<Document>("marketplace_listings");
    let doc_val = mkt_coll
        .find_one(doc! { "listingId": listing_id })
        .await
        .ok()??;

    let (field_name, tpl_type) = match stage {
        "setup" => ("setupWorkflow", "SETUP"),
        "entry" => ("entryWorkflow", "ENTRY"),
        "exec" => ("executionWorkflow", "EXECUTION"),
        _ => return None,
    };

    let wf_bson = doc_val
        .get(field_name)
        .filter(|b| !matches!(b, mongodb::bson::Bson::Null))
        .or_else(|| doc_val.get("workflow").filter(|b| !matches!(b, mongodb::bson::Bson::Null)))?
        .clone();

    let version = doc_val
        .get_i32("version")
        .unwrap_or_else(|_| doc_val.get_i64("version").unwrap_or(1) as i32)
        .max(1);
    let owner_id = doc_val.get_str("ownerId").unwrap_or("").to_string();

    // Sync Pay-As-You-Go builder fee metadata to Redis `zb:marketplace:payg` for `usage_tracker`
    let pricing_model = doc_val.get_str("pricingModel").unwrap_or("FREE");
    let builder_fee_cr = doc_val
        .get_i64("builderFeeCredits")
        .or_else(|_| doc_val.get_i32("builderFeeCredits").map(|v| v as i64))
        .or_else(|_| doc_val.get_f64("builderFeeCredits").map(|v| v.round() as i64))
        .unwrap_or(0);
    if pricing_model.eq_ignore_ascii_case("PAYG") && builder_fee_cr > 0 && !owner_id.is_empty() {
        let meta_json = serde_json::json!({
            "builder_id": &owner_id,
            "builder_fee_micro_usd": builder_fee_cr.saturating_mul(1000),
            "listing_id": listing_id,
        })
        .to_string();
        let _: redis::RedisResult<()> = redis::cmd("HSET")
            .arg("zb:marketplace:payg")
            .arg(mkt_wf_id)
            .arg(meta_json)
            .query_async(redis_conn)
            .await;
    } else {
        let _: redis::RedisResult<()> = redis::cmd("HDEL")
            .arg("zb:marketplace:payg")
            .arg(mkt_wf_id)
            .query_async(redis_conn)
            .await;
    }

    Some(doc! {
        "templateId": mkt_wf_id,
        "templateType": tpl_type,
        "ownerId": owner_id,
        "version": version,
        "workflow": wf_bson,
    })
}

#[derive(sqlx::FromRow)]
struct ActiveBotRow {
    id: uuid::Uuid,
    user_id: String,
    exchange: String,
    credential_id: Option<uuid::Uuid>,
    setup_workflow_id: Option<String>,
    entry_workflow_id: Option<String>,
    execution_workflow_id: Option<String>,
    config: serde_json::Value,
}

async fn sync_active_execution_bots(
    mongo_coll: &mongodb::Collection<Document>,
    pg_pool: Option<&PgPool>,
    redis_conn: &mut redis::aio::ConnectionManager,
    schema: &IndicatorsSchemaView,
) {
    let Some(pool) = pg_pool else {
        return;
    };

    let raw_bots: Vec<ActiveBotRow> = match sqlx::query_as(
        r#"
        SELECT id, user_id, exchange, credential_id, setup_workflow_id, entry_workflow_id, execution_workflow_id, config
        FROM bots
        WHERE status = 'ACTIVE'
        "#,
    )
    .fetch_all(pool)
    .await
    {
        Ok(rows) => rows,
        Err(e) => {
            warn!("⚠️ [workflow_parser] Failed to query active execution bots: {}", e);
            return;
        }
    };

    // Enforce dynamic Exchange Allowlist (`zb:exchanges:schema` published from Admin /exchanges).
    // If the key is absent, allow all exchanges for graceful dev boot.
    let enabled_exchanges: Option<HashSet<String>> = redis::cmd("GET")
        .arg(KEY_EXCHANGES_SCHEMA)
        .query_async::<Option<String>>(redis_conn)
        .await
        .ok()
        .flatten()
        .and_then(|raw| serde_json::from_str::<serde_json::Value>(&raw).ok())
        .and_then(|v| {
            v.get("enabled").and_then(|arr| arr.as_array()).map(|a| {
                a.iter()
                    .filter_map(|x| x.as_str().map(|s| s.trim().to_lowercase()))
                    .collect::<HashSet<String>>()
            })
        });

    let bots: Vec<ActiveBotRow> = raw_bots
        .into_iter()
        .filter(|b| {
            let ex = b.exchange.trim().to_lowercase();
            // Built-in virtual Demo exchange is always allowed
            if ex == "demo" {
                return true;
            }
            if let Some(allowed) = &enabled_exchanges {
                if !allowed.contains(&ex) {
                    warn!(
                        "🛡️ [workflow_parser] Bot {} skipped — exchange '{}' is disabled in Admin allowlist",
                        b.id, ex
                    );
                    return false;
                }
            }
            true
        })
        .collect();

    // Zero-Trust Marketplace Pass Enforcement (with Zero-Harm Expiry):
    // Verify every `mkt:<listingId>:*` referenced by an active bot against MongoDB `marketplace_passes`
    // (or listing ownership). Bots with expired/revoked passes are blocked from opening NEW trades
    // (excluded from `routes` & `entry_bindings`) while existing open positions keep Execution SL/TP protection.
    let mut mkt_listing_ids: HashSet<String> = HashSet::new();
    let mut mkt_user_ids: HashSet<String> = HashSet::new();
    for b in &bots {
        for wf_opt in [
            b.setup_workflow_id.as_deref(),
            b.entry_workflow_id.as_deref(),
            b.execution_workflow_id.as_deref(),
        ] {
            if let Some(lid) = wf_opt
                .and_then(|s| s.trim().strip_prefix("mkt:"))
                .and_then(|rest| rest.split_once(':'))
                .map(|(lid, _)| lid.trim())
                .filter(|lid| !lid.is_empty())
            {
                mkt_listing_ids.insert(lid.to_string());
                mkt_user_ids.insert(b.user_id.clone());
            }
        }
    }

    let mut valid_mkt_access: HashSet<(String, String)> = HashSet::new();
    let mut demo_only_mkt_access: HashSet<(String, String)> = HashSet::new();
    if !mkt_listing_ids.is_empty() {
        let now_sec = chrono::Utc::now().timestamp();
        let lid_vec: Vec<String> = mkt_listing_ids.iter().cloned().collect();
        let uid_vec: Vec<String> = mkt_user_ids.iter().cloned().collect();

        // 1. Listing owners always retain access to their own published listings
        let listings_coll = mongo_coll.namespace().db.clone();
        let db = mongo_coll.client().database(&listings_coll);
        if let Ok(mut cur) = db
            .collection::<Document>("marketplace_listings")
            .find(doc! { "listingId": { "$in": &lid_vec } })
            .await
        {
            while let Some(Ok(d)) = cur.next().await {
                if let (Ok(lid), Ok(oid)) = (d.get_str("listingId"), d.get_str("ownerId")) {
                    valid_mkt_access.insert((oid.to_string(), lid.to_string()));
                }
            }
        }

        // 2. Active, non-expired buyer passes in `marketplace_passes`
        if let Ok(mut cur) = db
            .collection::<Document>("marketplace_passes")
            .find(doc! {
                "userId": { "$in": &uid_vec },
                "listingId": { "$in": &lid_vec },
                "status": "ACTIVE",
            })
            .await
        {
            while let Some(Ok(d)) = cur.next().await {
                let uid = match d.get_str("userId") {
                    Ok(s) => s.to_string(),
                    Err(_) => continue,
                };
                let lid = match d.get_str("listingId") {
                    Ok(s) => s.to_string(),
                    Err(_) => continue,
                };
                let exp_opt = d
                    .get_i64("expiresAt")
                    .ok()
                    .or_else(|| d.get_i32("expiresAt").ok().map(|v| v as i64))
                    .or_else(|| d.get_f64("expiresAt").ok().map(|v| v as i64));
                let not_expired = match exp_opt {
                    None => true,
                    Some(exp) if exp <= 0 => true,
                    Some(exp) => exp > now_sec,
                };
                if not_expired {
                    let is_demo_trial = d
                        .get_str("passType")
                        .map(|s| s.eq_ignore_ascii_case("DEMO_TRIAL"))
                        .unwrap_or(false);
                    if is_demo_trial {
                        demo_only_mkt_access.insert((uid, lid));
                    } else {
                        valid_mkt_access.insert((uid, lid));
                    }
                }
            }
        }
    }

    // 1. Build pre-compiled funnel routing table (`watcher_wf_id -> Vec<WatcherRoute>`)
    //    and dedicated `entry_scanner` bindings (`zb:bots:entry`).
    let default_setup_ttl_secs: i64 = env::var("ENTRY_SETUP_TTL_SECS")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(3600)
        .max(60);

    let mut routes: std::collections::HashMap<String, Vec<WatcherRoute>> =
        std::collections::HashMap::new();
    let mut entry_bindings: Vec<EntryBotBinding> = Vec::new();
    let mut entry_wf_ids: HashSet<String> = HashSet::new();
    let mut exec_wf_ids: HashSet<String> = HashSet::new();
    let mut active_cred_ids: HashSet<uuid::Uuid> = HashSet::new();
    let mut gsl_paused_bots: HashSet<String> = HashSet::new();

    for b in &bots {
        let bot_id = b.id.to_string();
        // Never resurrect a bot that `executor` just paused via Global Stop-Loss while `db_worker` is committing
        let gsl_tombstone: bool = redis::cmd("EXISTS")
            .arg(format!("zb:bot:gsl_paused:{}", bot_id))
            .query_async::<i64>(redis_conn)
            .await
            .unwrap_or(0)
            > 0;
        if gsl_tombstone {
            gsl_paused_bots.insert(bot_id);
            continue;
        }
        let setup_ids = extract_bot_wf_ids(
            &b.config,
            "setupWorkflowIds",
            b.setup_workflow_id.as_deref(),
            5,
        );
        let entry_ids = extract_bot_wf_ids(
            &b.config,
            "entryWorkflowIds",
            b.entry_workflow_id.as_deref(),
            3,
        );
        let exec = b.execution_workflow_id.as_deref().map(str::trim).filter(|s| !s.is_empty());

        if let Some(cid) = b.credential_id {
            active_cred_ids.insert(cid);
        }
        if let Some(ewf) = exec {
            exec_wf_ids.insert(ewf.to_string());
        }

        // Check marketplace pass entitlements for all `mkt:` workflows attached to this bot
        // (DEMO_TRIAL passes are strictly restricted to `exchange == "demo"` bots)
        let is_demo_bot = b.exchange.trim().eq_ignore_ascii_case("demo");
        let mut mkt_unauthorized = false;
        let all_wfs: Vec<&str> = setup_ids
            .iter()
            .map(|s| s.as_str())
            .chain(entry_ids.iter().map(|s| s.as_str()))
            .chain(exec.into_iter())
            .collect();
        for wf_str in all_wfs {
            if let Some(lid) = wf_str
                .strip_prefix("mkt:")
                .and_then(|rest| rest.split_once(':'))
                .map(|(lid, _)| lid.trim())
                .filter(|lid| !lid.is_empty())
            {
                let key = (b.user_id.clone(), lid.to_string());
                let allowed = valid_mkt_access.contains(&key)
                    || (is_demo_bot && demo_only_mkt_access.contains(&key));
                if !allowed {
                    warn!(
                        "🔒 [workflow_parser] Bot {} (user {}, exchange={}) blocked — Marketplace pass for '{}' is missing, expired, or demo-only",
                        bot_id, b.user_id, b.exchange, lid
                    );
                    mkt_unauthorized = true;
                    break;
                }
            }
        }
        if mkt_unauthorized {
            continue;
        }

        if !setup_ids.is_empty() && !entry_ids.is_empty() {
            // 3-stage (`Setup[1..5] -> Entry[1..3] -> Execution`) OR 2-stage Signals-Only (`Setup[1..5] -> Entry[1..3]`):
            // `scanner` runs all attached Setup Watchers -> arms `zb:funnel:active:<bot_id>`.
            // Dedicated `entry_scanner` watches ONLY armed symbols and evaluates all attached Entry Watchers.
            let primary_entry = entry_ids[0].clone();
            for s in &setup_ids {
                routes.entry(s.clone()).or_default().push(WatcherRoute::FunnelSetup {
                    bot_id: bot_id.clone(),
                    user_id: b.user_id.clone(),
                    exchange: b.exchange.clone(),
                    has_execution: exec.is_some(),
                    entry_workflow_id: primary_entry.clone(),
                });
            }
            for e in &entry_ids {
                entry_wf_ids.insert(e.clone());
            }
            entry_bindings.push(EntryBotBinding {
                bot_id,
                user_id: b.user_id.clone(),
                exchange: b.exchange.clone(),
                setup_workflow_id: setup_ids[0].clone(),
                entry_workflow_id: primary_entry,
                setup_workflow_ids: setup_ids,
                entry_workflow_ids: entry_ids,
                has_execution: exec.is_some(),
                setup_ttl_secs: default_setup_ttl_secs,
            });
        } else if setup_ids.is_empty() && !entry_ids.is_empty() && exec.is_some() {
            for e in &entry_ids {
                routes.entry(e.clone()).or_default().push(WatcherRoute::ExecuteBot {
                    bot_id: bot_id.clone(),
                    user_id: b.user_id.clone(),
                    exchange: b.exchange.clone(),
                    requires_setup_funnel: false,
                });
            }
        } else if !setup_ids.is_empty() && entry_ids.is_empty() && exec.is_some() {
            for s in &setup_ids {
                routes.entry(s.clone()).or_default().push(WatcherRoute::ExecuteBot {
                    bot_id: bot_id.clone(),
                    user_id: b.user_id.clone(),
                    exchange: b.exchange.clone(),
                    requires_setup_funnel: false,
                });
            }
        }
    }

    // 2. Sync encrypted integration envelopes from MongoDB `integrations` -> Redis (zero plaintext!)
    if !active_cred_ids.is_empty() {
        let cred_id_strs: Vec<String> = active_cred_ids.into_iter().map(|u| u.to_string()).collect();
        let integrations_coll = mongo_coll
            .client()
            .database(mongo_coll.namespace().db.as_str())
            .collection::<Document>("integrations");
        if let Ok(mut cur) = integrations_coll
            .find(doc! { "id": { "$in": cred_id_strs }, "status": "VERIFIED" })
            .await
        {
            while let Ok(Some(doc_val)) = cur.try_next().await {
                let cred_id_str = doc_val.get_str("id").unwrap_or("").to_string();
                let user_id = doc_val.get_str("userId").unwrap_or("").to_string();
                let exchange = doc_val.get_str("exchange").unwrap_or("BINANCE").to_string();
                let ciphertext = doc_val.get_str("ciphertext").unwrap_or("").to_string();
                let iv = doc_val.get_str("iv").unwrap_or("").to_string();
                let auth_tag = doc_val.get_str("authTag").unwrap_or("").to_string();
                let encrypted_dek = doc_val.get_str("encryptedDek").unwrap_or("").to_string();
                let key_version = doc_val.get_str("keyVersion").unwrap_or("v1").to_string();
                if cred_id_str.is_empty() || ciphertext.is_empty() {
                    continue;
                }
                let env_obj = CredentialEnvelope {
                    cred_id: cred_id_str.clone(),
                    user_id,
                    exchange,
                    ciphertext,
                    iv,
                    auth_tag,
                    encrypted_dek,
                    key_version,
                };
                if let Ok(bytes) = encode_bin(&env_obj) {
                    let _: redis::RedisResult<()> = redis::cmd("SET")
                        .arg(key_cred_envelope(&cred_id_str))
                        .arg(bytes)
                        .query_async(redis_conn)
                        .await;
                }
            }
        }
    }

    // 3. Load & compile Execution templates from MongoDB
    let mut compiled_execs: std::collections::HashMap<String, crate::workflow::exec_ir::CompiledExecution> =
        std::collections::HashMap::new();
    if !exec_wf_ids.is_empty() {
        let list: Vec<String> = exec_wf_ids.into_iter().collect();
        let mkt_exec_ids: Vec<String> = list.iter().filter(|id| id.starts_with("mkt:")).cloned().collect();
        if let Ok(mut cur) = mongo_coll
            .find(doc! { "templateType": "EXECUTION", "templateId": { "$in": list } })
            .await
        {
            while let Ok(Some(doc_val)) = cur.try_next().await {
                let wf_id = doc_val.get_str("templateId").unwrap_or("").to_string();
                let version = doc_val
                    .get_i32("version")
                    .map(|v| v.max(1) as u32)
                    .or_else(|_| doc_val.get_i64("version").map(|v| v.max(1) as u32))
                    .unwrap_or(1);
                if let Some(wf_bson) = doc_val
                    .get("publishedWorkflow")
                    .filter(|b| !matches!(b, mongodb::bson::Bson::Null))
                    .or_else(|| doc_val.get("workflow"))
                {
                    if let Ok(wf_json) = mongodb::bson::from_bson::<serde_json::Value>(wf_bson.clone()) {
                        if let Ok(raw_graph) = serde_json::from_value::<RawWorkflowGraph>(wf_json) {
                            match compile_execution_workflow(&wf_id, version, &raw_graph, schema) {
                                Ok(ce) => {
                                    compiled_execs.insert(wf_id, ce);
                                }
                                Err(err) => {
                                    warn!("⚠️ [workflow_parser] Failed to compile execution '{}': {}", wf_id, err);
                                }
                            }
                        }
                    }
                }
            }
        }
        for mid in mkt_exec_ids {
            if let Some(mdoc) = load_marketplace_workflow_doc(mongo_coll, redis_conn, &mid).await {
                let version = mdoc.get_i32("version").map(|v| v.max(1) as u32).unwrap_or(1);
                if let Some(wf_bson) = mdoc.get("workflow") {
                    if let Ok(wf_json) = mongodb::bson::from_bson::<serde_json::Value>(wf_bson.clone()) {
                        if let Ok(raw_graph) = serde_json::from_value::<RawWorkflowGraph>(wf_json) {
                            match compile_execution_workflow(&mid, version, &raw_graph, schema) {
                                Ok(ce) => {
                                    compiled_execs.insert(mid, ce);
                                }
                                Err(err) => {
                                    warn!("⚠️ [workflow_parser] Failed to compile marketplace execution '{}': {}", mid, err);
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    // 4. Write `zb:bots:exec` + initialize per-bot wallet caps + prune inactive bots
    let mut live_bot_ids: HashSet<String> = HashSet::new();
    for b in &bots {
        let bot_id = b.id.to_string();
        if gsl_paused_bots.contains(&bot_id) {
            continue;
        }
        let Some(ewf) = b.execution_workflow_id.as_deref().map(str::trim).filter(|s| !s.is_empty()) else {
            continue;
        };
        let Some(exec_ir) = compiled_execs.get(ewf) else {
            continue;
        };
        let max_capital_cap_usdt = b
            .config
            .get("maxCapitalUsdt")
            .and_then(|v| v.as_f64())
            .filter(|v| v.is_finite() && *v > 0.0)
            .unwrap_or(500.0);
        let sizing_mode = b
            .config
            .get("sizingMode")
            .and_then(|v| v.as_str())
            .unwrap_or("FIXED_USDT");
        let base_trade_size_usdt = if sizing_mode.eq_ignore_ascii_case("PCT_CAPITAL") {
            let pct = b
                .config
                .get("tradeSizePct")
                .and_then(|v| v.as_f64())
                .filter(|v| v.is_finite() && *v > 0.0 && *v <= 100.0)
                .unwrap_or(10.0);
            (max_capital_cap_usdt * pct / 100.0).max(1.0)
        } else {
            b.config
                .get("baseTradeSizeUsdt")
                .and_then(|v| v.as_f64())
                .filter(|v| v.is_finite() && *v > 0.0)
                .unwrap_or(50.0)
        };
        let max_open_trades = b
            .config
            .get("maxOpenTrades")
            .and_then(|v| v.as_u64())
            .unwrap_or(50)
            .clamp(1, 50) as u32;
        let setup_workflow_ids = extract_bot_wf_ids(
            &b.config,
            "setupWorkflowIds",
            b.setup_workflow_id.as_deref(),
            5,
        );
        let entry_workflow_ids = extract_bot_wf_ids(
            &b.config,
            "entryWorkflowIds",
            b.entry_workflow_id.as_deref(),
            3,
        );
        let schedule = parse_bot_schedule(&b.config);
        let global_stop_loss = parse_global_stop_loss(&b.config, max_capital_cap_usdt);

        let bundle = CompiledBotExec {
            bot_id: bot_id.clone(),
            user_id: b.user_id.clone(),
            cred_id: b.credential_id.map(|c| c.to_string()),
            exchange: b.exchange.clone(),
            setup_workflow_id: setup_workflow_ids.first().cloned().or_else(|| b.setup_workflow_id.clone()),
            entry_workflow_id: entry_workflow_ids.first().cloned().or_else(|| b.entry_workflow_id.clone()),
            setup_workflow_ids,
            entry_workflow_ids,
            max_capital_cap_usdt,
            base_trade_size_usdt,
            max_open_trades,
            schedule,
            global_stop_loss,
            execution: exec_ir.clone(),
        };
        if let Ok(bytes) = encode_bin(&bundle) {
            let _: redis::RedisResult<()> = redis::cmd("HSET")
                .arg(KEY_BOTS_EXEC)
                .arg(&bot_id)
                .arg(bytes)
                .query_async(redis_conn)
                .await;
            let _: redis::RedisResult<()> = redis::cmd("HSET")
                .arg(key_bot_wallet(&bot_id))
                .arg("max_capital_cap_usdt")
                .arg(max_capital_cap_usdt)
                .query_async(redis_conn)
                .await;
            live_bot_ids.insert(bot_id);
        }
    }

    // Prune inactive bots from `zb:bots:exec`
    if let Ok(existing_bots) = redis::cmd("HKEYS")
        .arg(KEY_BOTS_EXEC)
        .query_async::<Vec<String>>(redis_conn)
        .await
    {
        for bid in existing_bots {
            if !live_bot_ids.contains(&bid) {
                let _: redis::RedisResult<()> = redis::cmd("HDEL")
                    .arg(KEY_BOTS_EXEC)
                    .arg(&bid)
                    .query_async(redis_conn)
                    .await;
            }
        }
    }

    // 5. Compile funnel Entry Watchers into `zb:workflows:entry:compiled` and bindings into `zb:bots:entry`
    let watchlists_entry = load_watchlists_map(mongo_coll).await;
    let mut live_entry_wf_ids: HashSet<String> = HashSet::new();
    if !entry_wf_ids.is_empty() {
        let list: Vec<String> = entry_wf_ids.into_iter().collect();
        let mkt_entry_ids: Vec<String> = list.iter().filter(|id| id.starts_with("mkt:")).cloned().collect();
        if let Ok(mut cur) = mongo_coll
            .find(doc! { "templateType": "ENTRY", "templateId": { "$in": list } })
            .await
        {
            while let Ok(Some(doc_val)) = cur.try_next().await {
                match compile_doc_to_bincode(&doc_val, schema, &watchlists_entry) {
                    Ok((wf_id, bytes)) => {
                        let res: redis::RedisResult<()> = redis::cmd("HSET")
                            .arg(KEY_WORKFLOWS_ENTRY_COMPILED)
                            .arg(&wf_id)
                            .arg(bytes)
                            .query_async(redis_conn)
                            .await;
                        if res.is_ok() {
                            live_entry_wf_ids.insert(wf_id);
                        }
                    }
                    Err(reason) => {
                        let id = doc_val.get_str("templateId").unwrap_or("?");
                        warn!("⚠️ [workflow_parser] Skipping entry watcher '{}': {}", id, reason);
                    }
                }
            }
        }
        for mid in mkt_entry_ids {
            if let Some(mdoc) = load_marketplace_workflow_doc(mongo_coll, redis_conn, &mid).await {
                if let Ok((wf_id, bytes)) = compile_doc_to_bincode(&mdoc, schema, &watchlists_entry) {
                    let res: redis::RedisResult<()> = redis::cmd("HSET")
                        .arg(KEY_WORKFLOWS_ENTRY_COMPILED)
                        .arg(&wf_id)
                        .arg(bytes)
                        .query_async(redis_conn)
                        .await;
                    if res.is_ok() {
                        live_entry_wf_ids.insert(wf_id);
                    }
                }
            }
        }
    }
    if let Ok(existing_ewfs) = redis::cmd("HKEYS")
        .arg(KEY_WORKFLOWS_ENTRY_COMPILED)
        .query_async::<Vec<String>>(redis_conn)
        .await
    {
        for k in existing_ewfs {
            if !live_entry_wf_ids.contains(&k) {
                let _: redis::RedisResult<()> = redis::cmd("HDEL")
                    .arg(KEY_WORKFLOWS_ENTRY_COMPILED)
                    .arg(&k)
                    .query_async(redis_conn)
                    .await;
            }
        }
    }

    let _: redis::RedisResult<()> = redis::cmd("DEL").arg(KEY_BOTS_ENTRY).query_async(redis_conn).await;
    for binding in &entry_bindings {
        if let Ok(bytes) = encode_bin(binding) {
            let _: redis::RedisResult<()> = redis::cmd("HSET")
                .arg(KEY_BOTS_ENTRY)
                .arg(&binding.bot_id)
                .arg(bytes)
                .query_async(redis_conn)
                .await;
        }
    }
    let _: redis::RedisResult<()> = redis::cmd("PUBLISH")
        .arg(CH_BOTS_ENTRY_UPDATED)
        .arg("*")
        .query_async(redis_conn)
        .await;

    // 6. Write `zb:bots:routes` cleanly
    let _: redis::RedisResult<()> = redis::cmd("DEL").arg(KEY_BOTS_ROUTES).query_async(redis_conn).await;
    for (wf_id, rlist) in &routes {
        if let Ok(bytes) = encode_bin(rlist) {
            let _: redis::RedisResult<()> = redis::cmd("HSET")
                .arg(KEY_BOTS_ROUTES)
                .arg(wf_id)
                .arg(bytes)
                .query_async(redis_conn)
                .await;
        }
    }

    let _: redis::RedisResult<()> = redis::cmd("PUBLISH")
        .arg(CH_BOTS_EXEC_UPDATED)
        .arg("*")
        .query_async(redis_conn)
        .await;

    // 7. Collect active indicator keys + required timeframes, lazily auto-enable any dormant
    //    custom indicators in MongoDB (`zb_indicator_definitions`), and publish
    //    `zb:indicators:active_keys` for `strategist-engine`'s native 24h sweeper.
    let mut active_ind_keys: HashSet<String> = HashSet::new();
    let mut required_tfs: HashMap<String, HashSet<String>> = HashMap::new();
    let valid_tfs: HashSet<&str> = ["1m", "5m", "15m", "30m", "1h", "4h", "1d"].into_iter().collect();

    if let Ok(mut cur) = mongo_coll.find(doc! {}).await {
        while let Ok(Some(doc_val)) = cur.try_next().await {
            let wf_doc = doc_val
                .get_document("publishedWorkflow")
                .ok()
                .or_else(|| doc_val.get_document("workflow").ok());
            if let Some(wf) = wf_doc {
                if let Ok(nodes) = wf.get_array("nodes") {
                    let mut wf_default_tf = "15m".to_string();
                    for node_bson in nodes {
                        if let Some(nd) = node_bson.as_document() {
                            if let Some(c) = nd
                                .get_document("parameters")
                                .ok()
                                .or_else(|| nd.get_document("config").ok())
                                .or_else(|| nd.get_document("data").ok())
                            {
                                if let Ok(tf) = c.get_str("timeframe") {
                                    let t = tf.trim();
                                    if valid_tfs.contains(t) {
                                        wf_default_tf = t.to_string();
                                        break;
                                    }
                                }
                            }
                        }
                    }

                    for node_bson in nodes {
                        if let Some(nd) = node_bson.as_document() {
                            let cfg = nd
                                .get_document("parameters")
                                .ok()
                                .or_else(|| nd.get_document("config").ok())
                                .or_else(|| nd.get_document("data").ok());
                            if let Some(c) = cfg {
                                let node_tf = c
                                    .get_str("timeframe")
                                    .ok()
                                    .map(str::trim)
                                    .filter(|t| valid_tfs.contains(*t))
                                    .unwrap_or(wf_default_tf.as_str())
                                    .to_string();

                                if let Ok(k) = c
                                    .get_str("indicatorKey")
                                    .or_else(|_| c.get_str("indicator"))
                                {
                                    let clean = k.trim().to_lowercase();
                                    if !clean.is_empty() {
                                        active_ind_keys.insert(clean.clone());
                                        required_tfs.entry(clean).or_default().insert(node_tf.clone());
                                    }
                                }
                                if let Ok(tk) = c.get_str("trailIndicatorKey") {
                                    let trimmed = tk.trim().to_lowercase();
                                    let (tf_for_trail, clean) = match trimmed.split_once(':') {
                                        Some((tf_part, key_part)) if valid_tfs.contains(tf_part) => {
                                            (tf_part.to_string(), key_part.trim().to_string())
                                        }
                                        Some((_, key_part)) => (node_tf, key_part.trim().to_string()),
                                        None => (node_tf, trimmed),
                                    };
                                    if !clean.is_empty() {
                                        active_ind_keys.insert(clean.clone());
                                        required_tfs.entry(clean).or_default().insert(tf_for_trail);
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    // Lazy auto-enable any dormant (`enabled: false`) or timeframe-missing indicators required by workflows
    if !required_tfs.is_empty() {
        let ind_coll = mongo_coll
            .client()
            .database(mongo_coll.namespace().db.as_str())
            .collection::<Document>("zb_indicator_definitions");
        let req_keys: Vec<String> = required_tfs.keys().cloned().collect();
        let mut enabled_any = false;
        let now_unix = chrono::Utc::now().timestamp();

        if let Ok(mut icur) = ind_coll.find(doc! { "key": { "$in": &req_keys } }).await {
            while let Ok(Some(idoc)) = icur.try_next().await {
                let key = idoc.get_str("key").unwrap_or("").trim().to_lowercase();
                if key.is_empty() {
                    continue;
                }
                let is_enabled = idoc.get_bool("enabled").unwrap_or(true);
                let mut existing_tfs: Vec<String> = idoc
                    .get_array("timeframes")
                    .ok()
                    .map(|arr| {
                        arr.iter()
                            .filter_map(|v| v.as_str().map(|s| s.to_string()))
                            .collect()
                    })
                    .unwrap_or_default();

                let mut needs_update = !is_enabled;
                if let Some(req_set) = required_tfs.get(&key) {
                    for tf in req_set {
                        if !existing_tfs.iter().any(|x| x == tf) {
                            existing_tfs.push(tf.clone());
                            needs_update = true;
                        }
                    }
                }

                if needs_update {
                    if let Ok(oid) = idoc.get_object_id("_id") {
                        let _ = ind_coll
                            .update_one(
                                doc! { "_id": oid },
                                doc! {
                                    "$set": {
                                        "enabled": true,
                                        "timeframes": &existing_tfs,
                                        "lastUsedAt": now_unix,
                                        "updatedAt": now_unix,
                                    }
                                },
                            )
                            .await;
                        enabled_any = true;
                        info!(
                            "⚡ [workflow_parser] Lazy-enabled dormant indicator '{}' (tfs={:?})",
                            key, existing_tfs
                        );
                    }
                }
            }
        }

        if enabled_any {
            // Rebuild & broadcast `zb:indicators:schema` so `strategist-engine` hot-reloads immediately
            let mut wire_defs = Vec::new();
            let mut slot_map = serde_json::Map::new();
            let mut next_slot = 0usize;

            if let Ok(mut acur) = ind_coll.find(doc! { "enabled": true }).await {
                while let Ok(Some(adoc)) = acur.try_next().await {
                    let key = adoc.get_str("key").unwrap_or("").trim().to_string();
                    let tfs: Vec<String> = adoc
                        .get_array("timeframes")
                        .ok()
                        .map(|arr| {
                            arr.iter()
                                .filter_map(|v| v.as_str().map(|s| s.to_string()))
                                .collect()
                        })
                        .unwrap_or_default();
                    if key.is_empty() || tfs.is_empty() {
                        continue;
                    }
                    let id_str = adoc
                        .get_object_id("_id")
                        .map(|o| o.to_hex())
                        .unwrap_or_else(|_| key.clone());
                    let name = adoc.get_str("name").unwrap_or(&key).to_string();
                    let primitive = adoc.get_str("primitive").unwrap_or("").to_string();
                    let params_val: serde_json::Value = adoc
                        .get("params")
                        .and_then(|b| serde_json::to_value(b).ok())
                        .unwrap_or_else(|| serde_json::json!({}));
                    let rhai_script = adoc.get_str("rhaiScript").ok().map(|s| s.to_string());
                    let is_custom = adoc.get_bool("isCustom").unwrap_or(false);
                    let last_used_at = adoc.get_i64("lastUsedAt").ok();

                    slot_map.insert(key.to_lowercase(), serde_json::json!(next_slot));
                    next_slot += 1;
                    wire_defs.push(serde_json::json!({
                        "id": id_str,
                        "key": key,
                        "name": name,
                        "primitive": primitive,
                        "params": params_val,
                        "rhai_script": rhai_script,
                        "timeframes": tfs,
                        "enabled": true,
                        "is_custom": is_custom,
                        "last_used_at": last_used_at,
                    }));
                }
            }

            let prev_ver: u64 = redis::cmd("GET")
                .arg("zb:indicators:schema")
                .query_async::<Option<String>>(redis_conn)
                .await
                .ok()
                .flatten()
                .and_then(|raw| serde_json::from_str::<serde_json::Value>(&raw).ok())
                .and_then(|v| v.get("schema_version").and_then(|n| n.as_u64()))
                .unwrap_or(0);

            let payload = serde_json::json!({
                "schema_version": prev_ver + 1,
                "updated_at": now_unix,
                "definitions": wire_defs,
                "slot_map": slot_map,
            })
            .to_string();

            let mut spipe = redis::pipe();
            spipe.set("zb:indicators:schema", &payload);
            spipe.publish("zb:pub:indicators:schema_updated", &payload);
            let _: redis::RedisResult<()> = spipe.query_async(redis_conn).await;
            info!(
                "♻️ [workflow_parser] Broadcasted updated indicators schema v{} ({} active slots)",
                prev_ver + 1,
                next_slot
            );
        }
    }

    let mut ind_pipe = redis::pipe();
    ind_pipe.del("zb:indicators:active_keys");
    if !active_ind_keys.is_empty() {
        let keys_vec: Vec<String> = active_ind_keys.into_iter().collect();
        ind_pipe.sadd("zb:indicators:active_keys", keys_vec);
    }
    ind_pipe.set("zb:indicators:active_keys_ts", chrono::Utc::now().timestamp());
    let _: redis::RedisResult<()> = ind_pipe.query_async(redis_conn).await;
}

async fn deactivate_single(wf_id: &str, redis_conn: &mut redis::aio::ConnectionManager, reason: &str) {
    let _: redis::RedisResult<()> = redis::cmd("HDEL")
        .arg(KEY_WORKFLOWS_COMPILED)
        .arg(wf_id)
        .query_async(redis_conn)
        .await;
    let _: redis::RedisResult<()> = redis::cmd("PUBLISH")
        .arg(CH_WORKFLOWS_COMPILED)
        .arg(wf_id)
        .query_async(redis_conn)
        .await;
    info!(
        "⏸️ [workflow_parser] Deactivated workflow '{}' in Redis ({})",
        wf_id, reason
    );
}

async fn reconcile_single(
    wf_id: &str,
    mongo_coll: &mongodb::Collection<Document>,
    pg_pool: Option<&PgPool>,
    redis_conn: &mut redis::aio::ConnectionManager,
    schema: &IndicatorsSchemaView,
) {
    // Check PostgreSQL first: if no ACTIVE bot uses this watcher, remove it from Redis immediately
    match pg_pool {
        Some(pool) => match is_watcher_active(pool, wf_id).await {
            Ok(false) => {
                deactivate_single(wf_id, redis_conn, "no active bots").await;
                return;
            }
            Err(e) => {
                error!(
                    "❌ [workflow_parser] PostgreSQL active check failed for '{}': {}",
                    wf_id, e
                );
                return;
            }
            Ok(true) => {}
        },
        None => {
            deactivate_single(wf_id, redis_conn, "postgres unavailable").await;
            return;
        }
    }

    let watchlists = load_watchlists_map(mongo_coll).await;
    let found_doc = if wf_id.starts_with("mkt:") {
        Ok(load_marketplace_workflow_doc(mongo_coll, redis_conn, wf_id).await)
    } else {
        mongo_coll
            .find_one(doc! { "templateId": wf_id, "templateType": { "$in": ["SETUP", "ENTRY"] } })
            .await
    };
    match found_doc {
        Ok(Some(doc_val)) => match compile_doc_to_bincode(&doc_val, schema, &watchlists) {
            Ok((id, bytes)) => {
                let _: redis::RedisResult<()> = redis::cmd("HSET")
                    .arg(KEY_WORKFLOWS_COMPILED)
                    .arg(&id)
                    .arg(bytes)
                    .query_async(redis_conn)
                    .await;
                let _: redis::RedisResult<()> = redis::cmd("PUBLISH")
                    .arg(CH_WORKFLOWS_COMPILED)
                    .arg(&id)
                    .query_async(redis_conn)
                    .await;
                info!("♻️ [workflow_parser] Compiled & activated workflow '{}'", id);
            }
            Err(reason) => {
                warn!("⚠️ [workflow_parser] Compile failed for '{}': {}", wf_id, reason);
            }
        },
        Ok(None) => {
            deactivate_single(wf_id, redis_conn, "deleted from MongoDB").await;
        }
        Err(e) => {
            error!("❌ [workflow_parser] MongoDB lookup failed for '{}': {}", wf_id, e);
        }
    }
}

pub async fn run() {
    let redis_url = env::var("REDIS_URL").unwrap_or_else(|_| "redis://127.0.0.1:6379/0".to_string());
    let mongo_uri = env::var("MONGODB_URI")
        .unwrap_or_else(|_| "mongodb://127.0.0.1:27017/zadmarketplace".to_string());
    let db_url = env::var("DATABASE_URL").unwrap_or_default();
    let db_name = extract_db_name(&mongo_uri);
    let sync_secs: u64 = env::var("PARSER_SYNC_SECS")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(30)
        .max(5);

    let pg_pool = if !db_url.trim().is_empty() {
        match PgPoolOptions::new()
            .max_connections(5)
            .acquire_timeout(Duration::from_secs(5))
            .connect(&db_url)
            .await
        {
            Ok(pool) => {
                ensure_bots_table(&pool).await;
                info!("✅ [workflow_parser] Connected to PostgreSQL for active-bot gating");
                Some(pool)
            }
            Err(e) => {
                warn!("⚠️ [workflow_parser] PostgreSQL connection failed: {}", e);
                None
            }
        }
    } else {
        warn!("⚠️ [workflow_parser] DATABASE_URL not set; active-bot gating disabled");
        None
    };

    let mongo_client = match MongoClient::with_uri_str(&mongo_uri).await {
        Ok(c) => c,
        Err(e) => {
            error!("❌ [workflow_parser] Invalid MONGODB_URI: {}", e);
            return;
        }
    };
    let mongo_coll = mongo_client
        .database(&db_name)
        .collection::<Document>("workflow_templates");

    let redis_client = redis::Client::open(redis_url.as_str()).expect("Invalid REDIS_URL");
    let mut cmd_conn = redis_client
        .get_connection_manager()
        .await
        .expect("Failed to connect Redis");

    let schema_view = Arc::new(RwLock::new(IndicatorsSchemaView::default()));

    // Load initial live indicator schema from Redis
    if let Ok(Some(raw)) = redis::cmd("GET")
        .arg(KEY_INDICATORS_SCHEMA)
        .query_async::<Option<String>>(&mut cmd_conn)
        .await
    {
        if let Ok(sv) = serde_json::from_str::<IndicatorsSchemaView>(&raw) {
            info!(
                "✅ [workflow_parser] Loaded indicator schema v{} ({} slots)",
                sv.schema_version,
                sv.slot_map.len()
            );
            if let Ok(mut w) = schema_view.write() {
                *w = sv;
            }
        }
    }

    // Initial full reconcile on startup
    {
        let sv_snap = schema_view.read().map(|g| g.clone()).unwrap_or_default();
        let (ok, skipped) =
            reconcile_all(&mongo_coll, pg_pool.as_ref(), &mut cmd_conn, &sv_snap).await;
        info!(
            "🚀 [workflow_parser] Initial sync complete | db={} | active_compiled={} | skipped={}",
            db_name, ok, skipped
        );
    }

    // Periodic reconciliation task
    {
        let coll_bg = mongo_coll.clone();
        let pg_bg = pg_pool.clone();
        let mut conn_bg = cmd_conn.clone();
        let sv_bg = schema_view.clone();
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(Duration::from_secs(sync_secs));
            ticker.tick().await;
            loop {
                ticker.tick().await;
                let sv_snap = sv_bg.read().map(|g| g.clone()).unwrap_or_default();
                let (ok, skipped) =
                    reconcile_all(&coll_bg, pg_bg.as_ref(), &mut conn_bg, &sv_snap).await;
                info!(
                    "💓 [workflow_parser] Periodic sync ({}s) | active_compiled={} | skipped={}",
                    sync_secs, ok, skipped
                );
            }
        });
    }

    // Listen on Redis Pub/Sub for instant workflow/bot updates & schema hot-reloads
    loop {
        let mut pubsub = match redis_client.get_async_pubsub().await {
            Ok(p) => p,
            Err(e) => {
                error!("❌ [workflow_parser] PubSub error: {}. Retrying in 2s...", e);
                tokio::time::sleep(Duration::from_secs(2)).await;
                continue;
            }
        };

        let _ = pubsub.subscribe(CH_WORKFLOWS_UPDATED).await;
        let _ = pubsub.subscribe(CH_SCHEMA_UPDATED).await;
        let _ = pubsub.subscribe(CH_EXCHANGES_UPDATED).await;
        info!(
            "⚡ [workflow_parser] Listening on {} + {} + {} | sync={}s",
            CH_WORKFLOWS_UPDATED, CH_SCHEMA_UPDATED, CH_EXCHANGES_UPDATED, sync_secs
        );

        let mut stream = pubsub.on_message();
        while let Some(msg) = stream.next().await {
            let ch = msg.get_channel_name();
            if ch == CH_EXCHANGES_UPDATED {
                info!("🌐 [workflow_parser] Exchange allowlist updated — re-syncing active bots");
                let sv_snap = schema_view.read().map(|g| g.clone()).unwrap_or_default();
                reconcile_all(&mongo_coll, pg_pool.as_ref(), &mut cmd_conn, &sv_snap).await;
                continue;
            }
            if ch == CH_SCHEMA_UPDATED {
                if let Ok(raw) = msg.get_payload::<String>() {
                    if let Ok(sv) = serde_json::from_str::<IndicatorsSchemaView>(&raw) {
                        info!(
                            "♻️ [workflow_parser] Schema updated v{} ({} slots) — recompiling active workflows",
                            sv.schema_version,
                            sv.slot_map.len()
                        );
                        if let Ok(mut w) = schema_view.write() {
                            *w = sv.clone();
                        }
                        let (ok, skipped) =
                            reconcile_all(&mongo_coll, pg_pool.as_ref(), &mut cmd_conn, &sv).await;
                        info!(
                            "✅ [workflow_parser] Recompiled {} active workflows (skipped={})",
                            ok, skipped
                        );
                    }
                }
                continue;
            }

            if ch == CH_WORKFLOWS_UPDATED {
                if let Ok(wf_id) = msg.get_payload::<String>() {
                    let wf_id = wf_id.trim();
                    let sv_snap = schema_view.read().map(|g| g.clone()).unwrap_or_default();
                    if wf_id == "*" || wf_id.is_empty() {
                        let (ok, skipped) =
                            reconcile_all(&mongo_coll, pg_pool.as_ref(), &mut cmd_conn, &sv_snap)
                                .await;
                        info!(
                            "♻️ [workflow_parser] Full reload triggered | active_compiled={} | skipped={}",
                            ok, skipped
                        );
                    } else {
                        reconcile_single(
                            wf_id,
                            &mongo_coll,
                            pg_pool.as_ref(),
                            &mut cmd_conn,
                            &sv_snap,
                        )
                        .await;
                        sync_active_execution_bots(
                            &mongo_coll,
                            pg_pool.as_ref(),
                            &mut cmd_conn,
                            &sv_snap,
                        )
                        .await;
                    }
                }
            }
        }

        warn!("⚠️ [workflow_parser] PubSub disconnected. Reconnecting in 2s...");
        tokio::time::sleep(Duration::from_secs(2)).await;
    }
}
