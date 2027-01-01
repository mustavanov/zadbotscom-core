use crate::wire::{xack_ids, xgroup_ensure, xread_group_bytes};
use mongodb::{
    bson::{doc, Document},
    Client as MongoClient, Collection,
};
use serde::Deserialize;
use std::env;
use std::time::Duration;
use tracing::{error, info, warn};

pub const STREAM_NOTIFICATIONS: &str = "stream:notifications";
const GROUP_NOTIFICATIONS: &str = "cg:notifications";

/// Global Notification Event schema consumed from `stream:notifications` (`APP_REDIS_URL`).
/// Produced by `db_worker`, `vault_relayer`, `usage_tracker`, Next.js `app`, or `admin`.
#[derive(Debug, Deserialize)]
pub struct NotificationEvent {
    pub user_id: String,
    /// e.g. "tradeFills" | "errorsWarnings" | "lowCredits" | "builderSales" | "system"
    #[serde(default = "default_category")]
    pub category: String,
    #[serde(default)]
    pub title: String,
    #[serde(default)]
    pub html: String,
    /// Optional internal URL (e.g. `http://127.0.0.1:3000/api/og/pnl-card?...`) whose PNG bytes
    /// are fetched and uploaded directly via multipart `sendPhoto` (zero R2/S3 storage required).
    #[serde(default)]
    pub photo_url: Option<String>,
    #[serde(default)]
    pub dedup_key: Option<String>,
    #[serde(default)]
    pub cooldown_secs: u64,
    /// Optional current credit balance in micro-USD (used when `category == "lowCredits"` to check
    /// against the user's configured `lowCreditThresholdCredits`).
    #[serde(default)]
    pub balance_micro_usd: Option<i64>,
}

fn default_category() -> String {
    "system".to_string()
}

fn extract_mongo_db_name(uri: &str) -> String {
    let without_query = uri.split('?').next().unwrap_or(uri);
    if let Some(after_scheme) = without_query.split("://").nth(1) {
        if let Some(path) = after_scheme.split('/').nth(1) {
            if !path.trim().is_empty() {
                return path.trim().to_string();
            }
        }
    }
    env::var("MONGODB_DB").unwrap_or_else(|_| "zadmarketplace".to_string())
}

async fn fetch_user_doc(users: &Collection<Document>, user_id: &str) -> Option<Document> {
    if let Ok(oid) = mongodb::bson::oid::ObjectId::parse_str(user_id) {
        if let Ok(Some(d)) = users.find_one(doc! { "_id": oid }).await {
            return Some(d);
        }
    }
    users
        .find_one(doc! { "$or": [{ "userId": user_id }, { "email": user_id }] })
        .await
        .ok()
        .flatten()
}

/// Channel 1: Official ZADBOTS Telegram Bot (Personal DM only: chat_id > 0).
async fn dispatch_telegram(
    http: &reqwest::Client,
    bot_token: &str,
    user_doc: &Document,
    ev: &NotificationEvent,
    app_conn: &mut redis::aio::ConnectionManager,
) {
    let chat_id = user_doc
        .get_i64("telegramChatId")
        .or_else(|_| user_doc.get_i32("telegramChatId").map(|v| v as i64))
        .or_else(|_| user_doc.get_f64("telegramChatId").map(|v| v as i64))
        .unwrap_or(0);

    // HARD RULE: Personal 1-on-1 DM only (never broadcast to groups or channels)
    if chat_id <= 0 {
        if ev.category == "lowCredits" {
            let _: redis::RedisResult<()> = redis::cmd("HSET")
                .arg("zb:alerts:low_credit_thr")
                .arg(&ev.user_id)
                .arg(0)
                .query_async(app_conn)
                .await;
        }
        return;
    }

    let alerts_doc = user_doc.get_document("telegramAlerts").ok();

    // Respect per-category user alert toggle (except "system" which always delivers)
    if ev.category != "system" {
        if let Some(ad) = alerts_doc {
            if let Ok(enabled) = ad.get_bool(&ev.category) {
                if !enabled {
                    if ev.category == "lowCredits" {
                        let _: redis::RedisResult<()> = redis::cmd("HSET")
                            .arg("zb:alerts:low_credit_thr")
                            .arg(&ev.user_id)
                            .arg(0)
                            .query_async(app_conn)
                            .await;
                    }
                    return;
                }
            }
        }
    }

    // Special handling for `lowCredits` dynamic threshold check + Redis cache self-heal
    let mut final_html = ev.html.clone();
    if ev.category == "lowCredits" {
        let Some(bal_micro) = ev.balance_micro_usd else { return };
        let credits_rem = bal_micro / 1000;
        let threshold_credits = alerts_doc
            .and_then(|ad| {
                ad.get_i64("lowCreditThresholdCredits")
                    .or_else(|_| ad.get_i32("lowCreditThresholdCredits").map(|v| v as i64))
                    .or_else(|_| ad.get_f64("lowCreditThresholdCredits").map(|v| v as i64))
                    .ok()
            })
            .unwrap_or(500)
            .max(0);
        let _: redis::RedisResult<()> = redis::cmd("HSET")
            .arg("zb:alerts:low_credit_thr")
            .arg(&ev.user_id)
            .arg(threshold_credits)
            .query_async(app_conn)
            .await;
        if threshold_credits <= 0 || credits_rem > threshold_credits {
            return;
        }
        if final_html.is_empty() {
            if credits_rem <= 0 {
                final_html = "🚨 <b>Credits Depleted (0 Credits)</b>\n\nYour ZADBOTS Credit balance has reached <b>0</b>. Automated workflows may pause until you top up in <b>Billing</b>.".to_string();
            } else {
                final_html = format!(
                    "⚡ <b>Low Credits Alert</b>\n\nYour ZADBOTS balance is down to <b>{} Credits</b> (below your {} Credit threshold).\nTop up in <b>Billing</b> so your automated bots keep running uninterrupted.",
                    credits_rem,
                    threshold_credits
                );
            }
        }
    }

    // Per-channel Redis cooldown / dedup check (survives restarts & resets on credit top-up)
    if let Some(ref key) = ev.dedup_key {
        let cd_key = format!("zb:notif:cd:tg:{}", key);
        let cd = if ev.cooldown_secs > 0 { ev.cooldown_secs } else { 60 };
        let acquired: Option<String> = redis::cmd("SET")
            .arg(&cd_key)
            .arg("1")
            .arg("EX")
            .arg(cd)
            .arg("NX")
            .query_async(app_conn)
            .await
            .unwrap_or(Some("OK".to_string()));
        if acquired.is_none() {
            return;
        }
    }

    if final_html.trim().is_empty() {
        final_html = format!("<b>{}</b>", ev.title);
    }

    // If `photo_url` is provided (e.g. PnL Share Card PNG), fetch raw bytes and upload via `sendPhoto`
    if let Some(ref p_url) = ev.photo_url {
        if !p_url.trim().is_empty() {
            if let Ok(resp) = http.get(p_url).timeout(Duration::from_secs(6)).send().await {
                if resp.status().is_success() {
                    if let Ok(img_bytes) = resp.bytes().await {
                        let part = reqwest::multipart::Part::bytes(img_bytes.to_vec())
                            .file_name("zadbots-pnl.png")
                            .mime_str("image/png");
                        if let Ok(photo_part) = part {
                            let form = reqwest::multipart::Form::new()
                                .text("chat_id", chat_id.to_string())
                                .text("caption", final_html.clone())
                                .text("parse_mode", "HTML")
                                .part("photo", photo_part);
                            let url = format!("https://api.telegram.org/bot{}/sendPhoto", bot_token);
                            if let Ok(tg_res) = http.post(&url).multipart(form).timeout(Duration::from_secs(10)).send().await {
                                if tg_res.status().is_success() {
                                    return;
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    // Standard HTML text alert via `sendMessage`
    let url = format!("https://api.telegram.org/bot{}/sendMessage", bot_token);
    let body = serde_json::json!({
        "chat_id": chat_id,
        "text": final_html,
        "parse_mode": "HTML",
        "disable_web_page_preview": true,
    });
    if let Err(e) = http.post(&url).json(&body).timeout(Duration::from_secs(10)).send().await {
        warn!("⚠️ [notifications_worker] Telegram send failed for user={}: {}", ev.user_id, e.without_url());
    }
}

/// Always-on 1-connection Telegram `getUpdates` long-poller (personal DM only).
/// Automatically clears any previous webhook via `deleteWebhook` on boot so zero public
/// webhook endpoint or middleware exception is required in dev or production.
fn spawn_telegram_local_poller(
    bot_token: String,
    users_coll: Collection<Document>,
    app_redis_url: String,
) {
    tokio::spawn(async move {
        let http = reqwest::Client::new();
        let Ok(client) = redis::Client::open(app_redis_url.as_str()) else { return };
        let Ok(mut conn) = client.get_connection_manager().await else { return };

        // Ensure no stale webhook blocks `getUpdates` (409 Conflict)
        let del_url = format!("https://api.telegram.org/bot{}/deleteWebhook", bot_token);
        let _ = http.get(&del_url).timeout(Duration::from_secs(8)).send().await;

        info!("🔄 [notifications_worker] Telegram 1-connection long-poller active (no webhook required)");

        let mut offset: i64 = 0;
        loop {
            let url = format!(
                "https://api.telegram.org/bot{}/getUpdates?timeout=25&offset={}",
                bot_token, offset
            );
            let resp = match http.get(&url).timeout(Duration::from_secs(35)).send().await {
                Ok(r) => r,
                Err(_) => {
                    tokio::time::sleep(Duration::from_secs(3)).await;
                    continue;
                }
            };
            let Ok(json) = resp.json::<serde_json::Value>().await else {
                tokio::time::sleep(Duration::from_secs(2)).await;
                continue;
            };
            let Some(updates) = json["result"].as_array() else {
                tokio::time::sleep(Duration::from_secs(2)).await;
                continue;
            };
            for upd in updates {
                if let Some(uid) = upd["update_id"].as_i64() {
                    offset = uid + 1;
                }
                let Some(msg) = upd.get("message") else { continue };
                let chat_id = msg["chat"]["id"].as_i64().unwrap_or(0);
                let chat_type = msg["chat"]["type"].as_str().unwrap_or("");
                let text = msg["text"].as_str().unwrap_or("").trim();
                let username = msg["from"]["username"].as_str().map(|s| s.to_string());

                if chat_type != "private" || chat_id <= 0 {
                    continue;
                }
                if text.starts_with("/stop") || text.starts_with("/disconnect") {
                    let _ = users_coll
                        .update_many(
                            doc! { "telegramChatId": chat_id },
                            doc! { "$set": { "telegramChatId": mongodb::bson::Bson::Null, "telegramUsername": mongodb::bson::Bson::Null, "telegramConnectedAt": mongodb::bson::Bson::Null } },
                        )
                        .await;
                    let send_url = format!("https://api.telegram.org/bot{}/sendMessage", bot_token);
                    let _ = http
                        .post(&send_url)
                        .json(&serde_json::json!({
                            "chat_id": chat_id,
                            "text": "🔕 Disconnected from ZADBOTS alerts.",
                        }))
                        .send()
                        .await;
                    continue;
                }
                if text.starts_with("/start") {
                    let token = text.split_whitespace().nth(1).unwrap_or("").trim();
                    if token.is_empty() {
                        continue;
                    }
                    let key = format!("tg:link:{}", token);
                    let user_id: Option<String> = match redis::cmd("GET")
                        .arg(&key)
                        .query_async::<Option<String>>(&mut conn)
                        .await
                    {
                        Ok(val) => {
                            if val.is_some() {
                                let _: redis::RedisResult<()> =
                                    redis::cmd("DEL").arg(&key).query_async(&mut conn).await;
                            }
                            val
                        }
                        Err(e) => {
                            warn!("⚠️ [notifications_worker] Redis GET {} failed: {}", key, e);
                            None
                        }
                    };
                    let send_url = format!("https://api.telegram.org/bot{}/sendMessage", bot_token);
                    if let Some(uid) = user_id {
                        let now_sec = chrono::Utc::now().timestamp();
                        if let Ok(oid) = mongodb::bson::oid::ObjectId::parse_str(&uid) {
                            let _ = users_coll
                                .update_many(
                                    doc! { "telegramChatId": chat_id, "_id": { "$ne": oid } },
                                    doc! { "$set": { "telegramChatId": mongodb::bson::Bson::Null } },
                                )
                                .await;
                            let _ = users_coll
                                .update_one(
                                    doc! { "_id": oid },
                                    doc! { "$set": {
                                        "telegramChatId": chat_id,
                                        "telegramUsername": username.as_deref().map(mongodb::bson::Bson::from).unwrap_or(mongodb::bson::Bson::Null),
                                        "telegramConnectedAt": now_sec,
                                    } },
                                )
                                .await;
                            // Clear cached 0 threshold so low-credit alerts activate right away
                            let _: redis::RedisResult<()> = redis::cmd("HDEL")
                                .arg("zb:alerts:low_credit_thr")
                                .arg(&uid)
                                .query_async(&mut conn)
                                .await;
                            let _ = http
                                .post(&send_url)
                                .json(&serde_json::json!({
                                    "chat_id": chat_id,
                                    "text": "✅ <b>Connected to ZADBOTS!</b>\n\nPrivate alerts are now active for your account.",
                                    "parse_mode": "HTML",
                                }))
                                .send()
                                .await;
                            info!("✅ [notifications_worker] Linked Telegram DM chat_id={} -> user={}", chat_id, uid);
                        }
                    } else {
                        let _ = http
                            .post(&send_url)
                            .json(&serde_json::json!({
                                "chat_id": chat_id,
                                "text": "⚠️ Link expired. Click Connect Telegram in ZADBOTS Integrations for a new link.",
                            }))
                            .send()
                            .await;
                    }
                }
            }
        }
    });
}

pub async fn run() {
    let trading_redis_url =
        env::var("REDIS_URL").unwrap_or_else(|_| "redis://127.0.0.1:6379/0".to_string());
    let app_redis_url = env::var("APP_REDIS_URL")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| trading_redis_url.clone());

    let mongo_uri = env::var("MONGODB_URI").unwrap_or_default();
    let users_coll: Option<Collection<Document>> = if !mongo_uri.trim().is_empty() {
        match MongoClient::with_uri_str(&mongo_uri).await {
            Ok(mc) => {
                let db_name = extract_mongo_db_name(&mongo_uri);
                Some(mc.database(&db_name).collection::<Document>("users"))
            }
            Err(e) => {
                error!("❌ [notifications_worker] MongoDB connect failed: {}", e);
                None
            }
        }
    } else {
        warn!("⚠️ [notifications_worker] MONGODB_URI not set");
        None
    };

    let bot_token = env::var("TELEGRAM_BOT_TOKEN")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());

    if let (Some(tok), Some(u_coll)) = (&bot_token, &users_coll) {
        spawn_telegram_local_poller(tok.clone(), u_coll.clone(), app_redis_url.clone());
    }

    info!(
        "📨 [ZADBOLT notifications_worker] Ready | stream={} | telegram={}",
        STREAM_NOTIFICATIONS,
        bot_token.is_some()
    );

    let client = redis::Client::open(app_redis_url.as_str()).expect("Invalid APP_REDIS_URL");
    let mut conn = client
        .get_connection_manager()
        .await
        .expect("Failed to connect App Redis");

    xgroup_ensure(&mut conn, STREAM_NOTIFICATIONS, GROUP_NOTIFICATIONS).await;

    let http = reqwest::Client::new();
    let consumer = "notifications_worker_1";
    let mut draining_pending = true;

    loop {
        let start_id = if draining_pending { "0" } else { ">" };
        let block_ms = if draining_pending { 0 } else { 3000 };
        match xread_group_bytes(
            &mut conn,
            STREAM_NOTIFICATIONS,
            GROUP_NOTIFICATIONS,
            consumer,
            "payload",
            start_id,
            25,
            block_ms,
        )
        .await
        {
            Ok(entries) if !entries.is_empty() => {
                let mut acked = Vec::with_capacity(entries.len());
                for (entry_id, raw) in entries {
                    if let Ok(text) = String::from_utf8(raw) {
                        if let Ok(ev) = serde_json::from_str::<NotificationEvent>(&text) {
                            if let Some(ref u_coll) = users_coll {
                                let u_coll = u_coll.clone();
                                let http = http.clone();
                                let tok = bot_token.clone();
                                let mut app_c = conn.clone();
                                tokio::spawn(async move {
                                    let Some(user_doc) = fetch_user_doc(&u_coll, &ev.user_id).await else {
                                        return;
                                    };
                                    // Plug-in Channel Fan-Out (add Email, Discord, WebPush, Webhook here)
                                    if let Some(ref t) = tok {
                                        dispatch_telegram(&http, t, &user_doc, &ev, &mut app_c).await;
                                    }
                                });
                            }
                        }
                    }
                    acked.push(entry_id);
                }
                xack_ids(&mut conn, STREAM_NOTIFICATIONS, GROUP_NOTIFICATIONS, &acked).await;
            }
            Ok(_) => {
                if draining_pending {
                    draining_pending = false;
                }
            }
            Err(e) => {
                warn!("⚠️ [notifications_worker] XREADGROUP error: {}", e);
                xgroup_ensure(&mut conn, STREAM_NOTIFICATIONS, GROUP_NOTIFICATIONS).await;
                tokio::time::sleep(Duration::from_secs(2)).await;
            }
        }
    }
}
