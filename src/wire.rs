use serde::{Deserialize, Serialize};
use std::collections::HashMap;

/// Binary wire protocol version shared between `zadbolt/core-engine` and `zadbolt/strategist-engine`.
/// Identical standalone contract (no shared Cargo workspace coupling).
pub const WIRE_VERSION: u16 = 1;

pub const CH_PRICE_UPDATES: &str = "zb:pub:price";
pub const CH_FAST_DEPTH: &str = "zb:pub:fast";
pub const CH_TRADES_1S_PREFIX: &str = "zb:pub:trades:1s:";
pub const CH_KLINES_1M_PREFIX: &str = "zb:pub:klines:1m:";
pub const CH_KLINES_CLOSED: &str = "zb:pub:klines:closed";
pub const CH_INDEX_UPDATES: &str = "zb:pub:idx";
pub const CH_SCHEMA_UPDATED: &str = "zb:pub:indicators:schema_updated";
pub const CH_EXECUTION_INTENTS: &str = "zb:pub:exec:intents";
pub const STREAM_DB_EVENTS: &str = "zb:xstream:db:events";
pub const STREAM_TRANSPORTER_CMD: &str = "zb:xstream:transporter:cmd";
pub const STREAM_EXEC_FILLS: &str = "zb:xstream:exec:fills";
pub const STREAM_DB_MAXLEN: usize = 50_000;
pub const STREAM_EXEC_MAXLEN: usize = 20_000;
pub const KEY_INDICATORS_SCHEMA: &str = "zb:indicators:schema";
pub const CH_ASSETS_UPDATED: &str = "zb:pub:assets:schema_updated";
pub const KEY_ASSETS_SCHEMA: &str = "zb:assets:schema";
pub const CH_EXCHANGES_UPDATED: &str = "zb:pub:exchanges:updated";
pub const KEY_EXCHANGES_SCHEMA: &str = "zb:exchanges:schema";
pub const KEY_WORKFLOWS_COMPILED: &str = "zb:workflows:compiled";
pub const CH_WORKFLOWS_UPDATED: &str = "zb:pub:workflows:updated";
pub const CH_WORKFLOWS_COMPILED: &str = "zb:pub:workflows:compiled";
pub const CH_SIGNALS: &str = "zb:pub:signals";

// Execution, Transporter, Funnel & Account Watcher Channels/Keys
pub const KEY_BOTS_EXEC: &str = "zb:bots:exec";
pub const KEY_BOTS_ENTRY: &str = "zb:bots:entry";
pub const KEY_WORKFLOWS_ENTRY_COMPILED: &str = "zb:workflows:entry:compiled";
pub const KEY_BOTS_ROUTES: &str = "zb:bots:routes";
pub const KEY_EXCHANGE_FILTERS_BINANCE: &str = "zb:exchange:filters:binance";
pub const CH_BOTS_EXEC_UPDATED: &str = "zb:pub:bots:exec_updated";
pub const CH_BOTS_ENTRY_UPDATED: &str = "zb:pub:bots:entry_updated";
pub const CH_FUNNEL_SETUP: &str = "zb:pub:funnel:setup";
pub const CH_FORCE_CLOSE: &str = "zb:exec:force_close";
pub const CH_EXTERNAL_RECONCILE: &str = "zb:exec:external_reconcile";

/// Published by `account_watcher` when a non-ZADBOTS exchange balance drop or manual SELL occurs,
/// so `executor` can reconcile open Spot positions (`CLOSED_EXTERNALLY` or partial qty trim).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExternalReconcileEvent {
    pub cred_id: String,
    pub symbol: String,
    pub exchange_total_qty: f64,
    #[serde(default)]
    pub manual_sold_qty: f64,
    #[serde(default)]
    pub manual_fill_price: f64,
    #[serde(default)]
    pub manual_order_id: Option<String>,
    pub ts_ms: i64,
}

// Usage Credits Hot-Path Mirror, Usage Stream & Admin-Managed Fail-Closed Billing Config
pub const KEY_CREDITS: &str = "zb:credits";
pub const KEY_BILLING_CONFIG: &str = "zb:billing:config";
pub const CH_BILLING_CONFIG_UPDATED: &str = "zb:pub:billing:config_updated";
pub const STREAM_USAGE_EVENTS: &str = "zb:xstream:usage:events";
pub const STREAM_USAGE_MAXLEN: usize = 50_000;

/// Volume-tiered execution fee rule configured in Admin (always uncapped).
/// `max_notional_usd == 0.0` means unlimited upper bound (e.g. `$1,000+`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ExecFeeTier {
    pub min_notional_usd: f64,
    #[serde(default)]
    pub max_notional_usd: f64,
    pub fee_pct: f64,
}

/// Strict Admin-controlled billing configuration stored in Redis `zb:billing:config`.
/// ZERO hardcoded fallbacks — if missing in Redis, engines fail-closed for new signals/entries
/// (while open positions / exits are NEVER blocked).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BillingConfig {
    pub signal_cost_micro_usd: i64,
    #[serde(default)]
    pub entry_signal_cost_micro_usd: i64,
    #[serde(default)]
    pub demo_signal_cost_micro_usd: i64,
    #[serde(default)]
    pub demo_entry_signal_cost_micro_usd: i64,
    #[serde(default)]
    pub exec_fee_tiers: Vec<ExecFeeTier>,
    #[serde(default)]
    pub smart_setup_cost_micro_usd: i64,
    #[serde(default)]
    pub max_builder_fee_per_run_micro_usd: i64,
    #[serde(default)]
    pub builder_share_bps: i64,
    #[serde(default)]
    pub min_builder_payout_micro_usd: i64,
    pub enforce_credits: bool,
}

impl BillingConfig {
    /// Resolves the matching execution fee % for `notional_usdt` from Admin `exec_fee_tiers`.
    /// Returns `0.0` if no tier matches.
    pub fn resolve_exec_fee_pct(&self, notional_usdt: f64) -> f64 {
        let n = notional_usdt.max(0.0);
        for tier in &self.exec_fee_tiers {
            let above_min = n >= tier.min_notional_usd;
            let below_max = tier.max_notional_usd <= 0.0 || n < tier.max_notional_usd;
            if above_min && below_max {
                return tier.fee_pct.max(0.0);
            }
        }
        // Fallback to highest tier if notional equals/exceeds all defined bands
        self.exec_fee_tiers
            .iter()
            .max_by(|a, b| a.min_notional_usd.total_cmp(&b.min_notional_usd))
            .map(|t| t.fee_pct.max(0.0))
            .unwrap_or(0.0)
    }

    /// Computes uncapped execution entry cost in micro-USD from the matching Admin tier.
    pub fn estimate_exec_cost_micro_usd(&self, notional_usdt: f64) -> i64 {
        let pct = self.resolve_exec_fee_pct(notional_usdt);
        if pct <= 0.0 || notional_usdt <= 0.0 {
            return 0;
        }
        ((notional_usdt * (pct / 100.0)) * 1_000_000.0).round() as i64
    }
}

/// Loads live admin-configured billing rates from Redis `zb:billing:config`.
/// Returns `None` if not configured in Admin (fail-closed: no hardcoded fallbacks).
pub async fn load_billing_config(conn: &mut redis::aio::ConnectionManager) -> Option<BillingConfig> {
    let raw: Option<String> = redis::cmd("GET")
        .arg(KEY_BILLING_CONFIG)
        .query_async(conn)
        .await
        .ok()
        .flatten();
    raw.and_then(|s| serde_json::from_str::<BillingConfig>(&s).ok())
}

#[inline]
pub fn key_cred_envelope(cred_id: &str) -> String {
    format!("zb:creds:enc:{}", cred_id)
}

#[inline]
pub fn key_funnel_active(bot_id: &str) -> String {
    format!("zb:funnel:active:{}", bot_id)
}

#[inline]
pub fn key_bot_wallet(bot_id: &str) -> String {
    format!("zb:bot:wallet:{}", bot_id)
}

#[inline]
pub fn key_account_balance(cred_id: &str) -> String {
    format!("zb:account:balance:{}", cred_id)
}

#[inline]
pub fn key_live_trades(bot_id: &str) -> String {
    format!("zb:live:trades:{}", bot_id)
}

#[inline]
pub fn key_live_trades_by_sym(symbol: &str) -> String {
    format!("zb:live:trades:by_sym:{}", symbol.to_uppercase())
}

#[inline]
pub fn key_close_lock(trade_id: &str) -> String {
    format!("zb:lock:close:{}", trade_id)
}

#[inline]
pub fn key_price(exchange: &str, symbol: &str) -> String {
    format!("zb:price:{}:{}", exchange.to_lowercase(), symbol.to_uppercase())
}

#[inline]
pub fn key_fast_depth(exchange: &str, symbol: &str) -> String {
    format!("zb:fast:{}:{}", exchange.to_lowercase(), symbol.to_uppercase())
}

pub use zadbolt_workflow_ir::{IndicatorsSchemaView, TimeframeId};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PriceTick {
    pub v: u16,
    pub exchange: String,
    pub symbol: String,
    pub ts_ms: i64,
    pub bid: f64,
    pub ask: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FastDepthTick {
    pub v: u16,
    pub exchange: String,
    pub symbol: String,
    pub ts_ms: i64,
    pub obi: f64,
    pub spread_pct: f64,
    pub bid_depth_usd: f64,
    pub ask_depth_usd: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TradeBucket1s {
    pub v: u16,
    pub exchange: String,
    pub symbol: String,
    pub ts_sec: i64,
    pub last_price: f64,
    pub taker_buy_vol: f64,
    pub taker_sell_vol: f64,
}

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize)]
#[repr(C)]
pub struct KlineBar {
    pub period: i64,
    pub open: f64,
    pub high: f64,
    pub low: f64,
    pub close: f64,
    pub volume: f64,
    pub taker_buy_vol: f64,
    pub taker_sell_vol: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KlineClosedEvent {
    pub v: u16,
    pub exchange: String,
    pub symbol: String,
    pub tf: TimeframeId,
    pub bar: KlineBar,
    pub is_closed: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TimeframeFrame {
    pub v: u16,
    pub schema_version: u32,
    pub exchange: String,
    pub symbol: String,
    pub tf: TimeframeId,
    pub ts_sec: i64,
    pub close_price: f64,
    pub values: Vec<f64>,
}

/// Read-only view of `zb:indicators:schema` used by `workflow_runner` to map
/// `indicator_key -> slot_id` once at schema reload for O(1) `frame.values[slot_id]` lookups.


/// Compact execution intent dispatched from `workflow_runner` to `executor` actors.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExecutionIntent {
    pub v: u16,
    pub intent_id: String,
    pub user_id: String,
    pub bot_id: String,
    pub exchange: String,
    pub symbol: String,
    pub side: String, // "BUY" | "SELL"
    pub amount_usd: f64,
    pub ref_price: f64,
    pub is_paper: bool,
    pub ts_ms: i64,
}

/// Read-only view of the live AssetsSchema published by `zadbolt/admin` to Redis (`zb:assets:schema`).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AssetsSchema {
    #[serde(default)]
    pub schema_version: u32,
    #[serde(default)]
    pub updated_at: i64,
    #[serde(default)]
    pub by_exchange: HashMap<String, Vec<String>>,
    #[serde(default)]
    pub symbols: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignalTarget {
    pub level: u8,
    pub price: f64,
    pub alloc_pct: Option<f64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SignalKind {
    Watch,
    Buy,
    Alert,
}

impl Default for SignalKind {
    fn default() -> Self {
        Self::Buy
    }
}

/// Resolved entry zone suggested by a Trade Setup's `Emit Watch Signal` (unlimited per setup).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PlannedEntryZone {
    pub index: u16,
    pub entry_price: f64,
    pub suggested_sl: Option<f64>,
    pub suggested_tps: Vec<SignalTarget>,
    pub consumed: bool,
}

/// Live trading signal emitted by `scanner` or `entry_scanner` onto `CH_SIGNALS` (`bincode`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignalEvent {
    pub v: u16,
    pub signal_id: String,
    pub dedup_key: String,
    pub workflow_id: String,
    pub workflow_version: u32,
    pub owner_id: String,
    pub bot_id: Option<String>,
    pub exchange: String,
    pub symbol: String,
    pub side: String, // Deterministic "BUY"
    pub signal_kind: SignalKind,
    pub size_multiplier: f64,
    #[serde(default)]
    pub merge_position: bool,
    pub price: f64,
    pub suggested_sl: Option<f64>,
    pub suggested_tps: Vec<SignalTarget>,
    pub entry_zones: Vec<PlannedEntryZone>,
    pub indicators: Vec<(String, f64)>,
    #[serde(default)]
    pub alert_message: Option<String>,
    pub emitted_at: i64,
    /// Order-book ask-side liquidity snapshot (USD) at signal emission time (never alters signal).
    #[serde(default)]
    pub max_safe_notional_usdt: Option<f64>,
}

/// Exchange precision & notional filter cached from `/api/v3/exchangeInfo`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SymbolFilter {
    pub symbol: String,
    pub tick_size: f64,
    pub step_size: f64,
    pub min_qty: f64,
    pub min_notional: f64,
}

/// Pre-compiled routing instruction drawn by `workflow_parser` for every active Watcher workflow.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum WatcherRoute {
    /// Setup Watcher arms `symbol` with full Setup context in `zb:funnel:active:<bot_id>`
    /// for the dedicated `entry_scanner`.
    FunnelSetup {
        bot_id: String,
        #[serde(default)]
        user_id: String,
        #[serde(default)]
        exchange: String,
        #[serde(default)]
        has_execution: bool,
        entry_workflow_id: String,
    },
    /// Final Watcher stage dispatches directly to `executor` via `zb:pub:exec:intents`.
    ExecuteBot {
        bot_id: String,
        user_id: String,
        exchange: String,
        requires_setup_funnel: bool,
    },
}

/// Full Setup signal payload stored in Redis Hash `zb:funnel:active:<bot_id>` (`field = SYMBOL`)
/// and published on `zb:pub:funnel:setup` so `entry_scanner` can watch ONLY armed symbols
/// and reference `setup.price` / SL / TPs.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ArmedSetup {
    pub v: u16,
    pub bot_id: String,
    pub setup_workflow_id: String,
    pub exchange: String,
    pub symbol: String,
    pub side: String, // Deterministic "BUY"
    pub setup_price: f64,
    pub suggested_sl: Option<f64>,
    pub suggested_tps: Vec<SignalTarget>,
    /// Unlimited optional entry zones suggested by `Emit Watch Signal`.
    pub entries: Vec<PlannedEntryZone>,
    pub armed_at_ms: i64,
}

/// Active bot entry-stage binding written by `workflow_parser` into `zb:bots:entry` (`field = bot_id`).
/// Covers BOTH 3-stage bots (`Setup -> Entry -> Execution`) and 2-stage Signals-Only bots (`Setup -> Entry`).
/// Supports up to 5 Setup Watchers and up to 3 Entry Watchers per bot.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EntryBotBinding {
    pub bot_id: String,
    pub user_id: String,
    pub exchange: String,
    pub setup_workflow_id: String,
    pub entry_workflow_id: String,
    #[serde(default)]
    pub setup_workflow_ids: Vec<String>,
    #[serde(default)]
    pub entry_workflow_ids: Vec<String>,
    pub has_execution: bool,
    pub setup_ttl_secs: i64,
}

impl EntryBotBinding {
    pub fn all_entry_workflow_ids(&self) -> Vec<String> {
        if !self.entry_workflow_ids.is_empty() {
            self.entry_workflow_ids.clone()
        } else if !self.entry_workflow_id.trim().is_empty() {
            vec![self.entry_workflow_id.clone()]
        } else {
            Vec::new()
        }
    }
}

/// Signal-backed execution trigger dispatched from `scanner` to `executor` on `zb:pub:exec:intents`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BotSignalIntent {
    pub v: u16,
    pub intent_id: String,
    pub bot_id: String,
    pub user_id: String,
    pub watcher_workflow_id: String,
    pub exchange: String,
    pub symbol: String,
    pub side: String, // Deterministic "BUY"
    pub size_multiplier: f64,
    #[serde(default)]
    pub merge_position: bool,
    pub signal_price: f64,
    pub suggested_sl: Option<f64>,
    pub suggested_tps: Vec<SignalTarget>,
    pub ts_ms: i64,
    /// Order-book ask-side liquidity snapshot (USD) carried from scanner for dynamic sizing.
    #[serde(default)]
    pub max_safe_notional_usdt: Option<f64>,
}

/// Command dispatched from pure-Redis `executor` to `transporter` (the sole Exchange HTTP caller).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum TransporterCommand {
    PlaceOrder {
        v: u16,
        trade_id: String,
        bot_id: String,
        user_id: String,
        cred_id: String,
        exchange: String,
        symbol: String,
        side: String,       // "BUY" | "SELL"
        order_type: String, // "MARKET" | "LIMIT"
        leg: String,        // "ENTRY" | "TP" | "SL" | "TRAILING" | "TIME_STOP" | "INDICATOR_EXIT"
        client_order_id: String,
        qty: Option<f64>,
        quote_qty: Option<f64>,
        price: Option<f64>,
        ts_ms: i64,
    },
    CancelOrder {
        v: u16,
        trade_id: String,
        bot_id: String,
        user_id: String,
        cred_id: String,
        exchange: String,
        symbol: String,
        client_order_id: String,
    },
}

/// Real-time fill / cancel / reject event published by `account_watcher` (WS) or `transporter` (sync reject).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FillEvent {
    pub v: u16,
    pub cred_id: String,
    pub exchange: String,
    pub symbol: String,
    pub client_order_id: String,
    pub exchange_order_id: String,
    pub side: String,
    pub status: String, // "NEW" | "PARTIALLY_FILLED" | "FILLED" | "CANCELED" | "EXPIRED" | "REJECTED"
    pub executed_price: f64,
    pub gross_qty: f64,
    pub net_qty: f64,
    pub fee_usdt: f64,
    pub error_msg: Option<String>,
    pub ts_ms: i64,
}

/// Live trade state persisted in Redis `zb:live:trades:<bot_id>` (`bincode`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LiveTrade {
    pub trade_id: String,
    pub bot_id: String,
    pub user_id: String,
    pub cred_id: String,
    pub exchange: String,
    pub symbol: String,
    pub side: String,
    pub status: String, // "PENDING" | "OPEN" | "CLOSING"
    pub entry_order_type: String,
    pub entry_client_order_id: String,
    pub entry_price: f64,
    pub gross_qty: f64,
    pub net_qty: f64,
    pub remaining_qty: f64,
    pub notional_usdt: f64,
    pub fee_usdt: f64,
    pub stop_loss_price: Option<f64>,
    pub take_profits: Vec<SignalTarget>,
    pub tp_filled_levels: Vec<u8>,
    pub trailing_activated: bool,
    pub trailing_floor_price: Option<f64>,
    pub peak_price: f64,
    pub opened_at: i64,
    pub ttl_deadline: Option<i64>,
}

pub fn encode_bin<T: Serialize>(val: &T) -> Result<Vec<u8>, bincode::Error> {
    bincode::serialize(val)
}

pub fn decode_bin<'a, T: Deserialize<'a>>(bytes: &'a [u8]) -> Result<T, bincode::Error> {
    bincode::deserialize(bytes)
}

/// Append a JSON payload to a durable Redis Stream with approximate `MAXLEN ~`.
pub async fn xadd_json(
    redis_conn: &mut redis::aio::ConnectionManager,
    stream: &str,
    max_len: usize,
    payload: &str,
) {
    let _: redis::RedisResult<String> = redis::cmd("XADD")
        .arg(stream)
        .arg("MAXLEN")
        .arg("~")
        .arg(max_len)
        .arg("*")
        .arg("payload")
        .arg(payload)
        .query_async(redis_conn)
        .await;
}

/// Append a binary bincode payload to a durable Redis Stream with approximate `MAXLEN ~`.
pub async fn xadd_bin(
    redis_conn: &mut redis::aio::ConnectionManager,
    stream: &str,
    max_len: usize,
    bytes: &[u8],
) {
    let _: redis::RedisResult<String> = redis::cmd("XADD")
        .arg(stream)
        .arg("MAXLEN")
        .arg("~")
        .arg(max_len)
        .arg("*")
        .arg("data")
        .arg(bytes)
        .query_async(redis_conn)
        .await;
}

/// Ensure a Redis Stream consumer group exists (`MKSTREAM`, ignores `BUSYGROUP`).
pub async fn xgroup_ensure(
    redis_conn: &mut redis::aio::ConnectionManager,
    stream: &str,
    group: &str,
) {
    let _: redis::RedisResult<String> = redis::cmd("XGROUP")
        .arg("CREATE")
        .arg(stream)
        .arg(group)
        .arg("0")
        .arg("MKSTREAM")
        .query_async(redis_conn)
        .await;
}

/// Read up to `count` entries from a Redis Stream consumer group.
/// Pass `start_id = "0"` on startup to drain un-ACKed pending entries, then `">"` for new entries.
pub async fn xread_group_bytes(
    redis_conn: &mut redis::aio::ConnectionManager,
    stream: &str,
    group: &str,
    consumer: &str,
    field: &str,
    start_id: &str,
    count: usize,
    block_ms: usize,
) -> Result<Vec<(String, Vec<u8>)>, redis::RedisError> {
    let mut cmd = redis::cmd("XREADGROUP");
    cmd.arg("GROUP")
        .arg(group)
        .arg(consumer)
        .arg("COUNT")
        .arg(count);
    if block_ms > 0 {
        cmd.arg("BLOCK").arg(block_ms);
    }
    cmd.arg("STREAMS").arg(stream).arg(start_id);

    let reply: Option<redis::streams::StreamReadReply> = cmd.query_async(redis_conn).await?;
    let mut out = Vec::new();
    if let Some(sr) = reply {
        for key in sr.keys {
            for entry in key.ids {
                if let Some(redis::Value::BulkString(bytes)) = entry.map.get(field) {
                    out.push((entry.id, bytes.clone()));
                }
            }
        }
    }
    Ok(out)
}

/// Acknowledge processed Redis Stream entry IDs.
pub async fn xack_ids(
    redis_conn: &mut redis::aio::ConnectionManager,
    stream: &str,
    group: &str,
    ids: &[String],
) {
    if ids.is_empty() {
        return;
    }
    let mut cmd = redis::cmd("XACK");
    cmd.arg(stream).arg(group);
    for id in ids {
        cmd.arg(id);
    }
    let _: redis::RedisResult<usize> = cmd.query_async(redis_conn).await;
}

/// Fire-and-forget structured per-bot log pushed onto `STREAM_DB_EVENTS`.
/// `db_worker` batches these asynchronously into MongoDB `bot_logs` (capped at 1,000 logs/bot).
/// Zero DB calls in hot engines, zero Redis reads from Next.js.
pub async fn emit_bot_log(
    redis_conn: &mut redis::aio::ConnectionManager,
    bot_id: &str,
    stage: &str,
    level: &str,
    symbol: &str,
    msg: impl Into<String>,
) {
    if bot_id.is_empty() {
        return;
    }
    let payload = serde_json::json!({
        "type": "BOT_LOG",
        "bot_id": bot_id,
        "ts": chrono::Utc::now().timestamp(),
        "stage": stage,
        "level": level,
        "sym": symbol.to_uppercase(),
        "msg": msg.into(),
    });
    if let Ok(s) = serde_json::to_string(&payload) {
        xadd_json(redis_conn, STREAM_DB_EVENTS, STREAM_DB_MAXLEN, &s).await;
    }
}

/// Rate-limited (1 per 5 min per bot/stage) insufficient-credits WARN bot log.
/// Returns `true` if a new log was emitted, `false` if suppressed by cooldown.
pub async fn emit_insufficient_credits_log(
    redis_conn: &mut redis::aio::ConnectionManager,
    bot_id: &str,
    stage: &str,
    symbol: &str,
    msg: impl Into<String>,
) -> bool {
    if bot_id.is_empty() {
        return false;
    }
    let rl_key = format!("zb:ratelimit:nocredit:{}:{}", bot_id, stage);
    let acquired: Option<String> = redis::cmd("SET")
        .arg(&rl_key)
        .arg("1")
        .arg("EX")
        .arg(300)
        .arg("NX")
        .query_async(redis_conn)
        .await
        .ok()
        .flatten();
    if acquired.is_none() {
        return false;
    }
    emit_bot_log(redis_conn, bot_id, stage, "WARN", symbol, msg).await;
    true
}

/// Watcher Capacity Gate: checks whether an Execution bot has maxed out its `max_open_trades`
/// or exhausted its `max_capital_cap_usdt` in Redis so `scanner` / `entry_scanner` skip emitting
/// & billing signals that `executor` would immediately discard.
/// - Signals-Only bots (not present in `KEY_BOTS_EXEC`) always return `false`.
/// - `merge_position == true` (DCA) on an already-open symbol is allowed if capital remains.
pub async fn is_exec_bot_at_capacity(
    redis_conn: &mut redis::aio::ConnectionManager,
    bot_id: &str,
    symbol: &str,
    merge_position: bool,
) -> bool {
    if bot_id.trim().is_empty() {
        return false;
    }
    let raw_exec: Option<Vec<u8>> = redis::cmd("HGET")
        .arg(KEY_BOTS_EXEC)
        .arg(bot_id)
        .query_async(redis_conn)
        .await
        .ok()
        .flatten();
    let Some(bytes) = raw_exec else {
        // Signals-Only bot (no execution workflow attached)
        return false;
    };
    let Ok(bot) = decode_bin::<crate::workflow::exec_ir::CompiledBotExec>(&bytes) else {
        return false;
    };

    // 0. Check optional Bot Trading Schedule (skip emitting & billing signals outside active hours)
    if let Some(ref sched) = bot.schedule {
        if !sched.is_within_now_utc() {
            return true;
        }
    }

    let sym_up = symbol.to_uppercase();

    // 1. Check Execution workflow's Symbol Filter (never bill signals that Execution will ignore)
    match &bot.execution.signal_trigger.symbols {
        crate::workflow::exec_ir::ExecSymbolFilter::All => {}
        crate::workflow::exec_ir::ExecSymbolFilter::AllowList(list) => {
            if !list.iter().any(|s| s.eq_ignore_ascii_case(&sym_up)) {
                return true;
            }
        }
        crate::workflow::exec_ir::ExecSymbolFilter::BlackList(list) => {
            if list.iter().any(|s| s.eq_ignore_ascii_case(&sym_up)) {
                return true;
            }
        }
    }

    // 2. Check remaining capital cap in `zb:bot:wallet:<bot_id>`
    let wallet_raw: HashMap<String, String> = redis::cmd("HGETALL")
        .arg(key_bot_wallet(bot_id))
        .query_async(redis_conn)
        .await
        .unwrap_or_default();
    let used_usdt: f64 = wallet_raw
        .get("used_usdt")
        .and_then(|s| s.parse().ok())
        .unwrap_or(0.0);
    let reserved_usdt: f64 = wallet_raw
        .get("reserved_usdt")
        .and_then(|s| s.parse().ok())
        .unwrap_or(0.0);
    let min_order = bot.base_trade_size_usdt.max(10.0);
    let rem_cap = if bot.max_capital_cap_usdt > 0.0 {
        (bot.max_capital_cap_usdt - used_usdt - reserved_usdt).max(0.0)
    } else {
        f64::INFINITY
    };
    if bot.max_capital_cap_usdt > 0.0 && rem_cap < (min_order - 0.01) {
        return true;
    }

    // 3. Check synced exchange / Demo free USDT balance in `zb:acct:bal:<cred_id>`
    if let Some(ref cid) = bot.cred_id {
        if !cid.trim().is_empty() {
            let free_usdt_opt: Option<String> = redis::cmd("HGET")
                .arg(key_account_balance(cid))
                .arg("USDT")
                .query_async(redis_conn)
                .await
                .ok()
                .flatten();
            if let Some(free_usdt) = free_usdt_opt.and_then(|s| s.parse::<f64>().ok()) {
                if free_usdt < (min_order - 0.01) {
                    return true;
                }
            }
        }
    }

    // 4. Check global `max_open_trades` + per-token `max_concurrent_per_token` in `zb:live:trades:<bot_id>`
    let trades_raw: HashMap<String, Vec<u8>> = redis::cmd("HGETALL")
        .arg(key_live_trades(bot_id))
        .query_async(redis_conn)
        .await
        .unwrap_or_default();
    let mut active_count: u32 = 0;
    let mut sym_active_count: u32 = 0;
    for b in trades_raw.values() {
        if let Ok(t) = decode_bin::<LiveTrade>(b) {
            if t.status == "OPEN" || t.status == "PENDING" {
                active_count += 1;
                if t.symbol.eq_ignore_ascii_case(&sym_up) {
                    sym_active_count += 1;
                }
            }
        }
    }

    let is_dca_merge = merge_position && sym_active_count > 0;
    if !is_dca_merge {
        if bot.max_open_trades > 0 && active_count >= bot.max_open_trades {
            return true;
        }
        let max_per_tok = bot.execution.entry.max_concurrent_per_token;
        if max_per_tok > 0 && sym_active_count >= max_per_tok {
            return true;
        }
    }

    // 5. 3-second in-flight burst guard: prevents 30 symbols in the same second from slipping past
    //    `max_open_trades` or `max_capital_cap_usdt` before `executor.rs` finishes reserving capital.
    let slots_by_trades: i64 = if !is_dca_merge && bot.max_open_trades > 0 {
        (bot.max_open_trades.saturating_sub(active_count)) as i64
    } else {
        100
    };
    let slots_by_cap: i64 = if bot.max_capital_cap_usdt > 0.0 && min_order > 0.0 {
        (rem_cap / min_order).floor() as i64
    } else {
        100
    };
    let avail_slots = slots_by_trades.min(slots_by_cap).max(0);
    if avail_slots <= 0 {
        return true;
    }
    let burst_key = format!("zb:bot:inflight:{}", bot_id);
    let inflight: i64 = redis::cmd("INCR")
        .arg(&burst_key)
        .query_async(redis_conn)
        .await
        .unwrap_or(1);
    if inflight == 1 {
        let _: redis::RedisResult<()> = redis::cmd("EXPIRE")
            .arg(&burst_key)
            .arg(3)
            .query_async(redis_conn)
            .await;
    }
    if inflight > avail_slots {
        return true;
    }

    false
}
