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
pub const CH_DB_EVENTS: &str = "zb:stream:db:events";
pub const KEY_INDICATORS_SCHEMA: &str = "zb:indicators:schema";
pub const CH_ASSETS_UPDATED: &str = "zb:pub:assets:schema_updated";
pub const KEY_ASSETS_SCHEMA: &str = "zb:assets:schema";

#[inline]
pub fn key_price(exchange: &str, symbol: &str) -> String {
    format!("zb:price:{}:{}", exchange.to_lowercase(), symbol.to_uppercase())
}

#[inline]
pub fn key_fast_depth(exchange: &str, symbol: &str) -> String {
    format!("zb:fast:{}:{}", exchange.to_lowercase(), symbol.to_uppercase())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[repr(u8)]
pub enum TimeframeId {
    M1 = 1,
    M5 = 2,
    M15 = 3,
    M30 = 4,
    H1 = 5,
    H4 = 6,
    D1 = 7,
}

impl TimeframeId {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::M1 => "1m",
            Self::M5 => "5m",
            Self::M15 => "15m",
            Self::M30 => "30m",
            Self::H1 => "1h",
            Self::H4 => "4h",
            Self::D1 => "1d",
        }
    }
}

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
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct IndicatorsSchemaView {
    pub schema_version: u32,
    pub updated_at: i64,
    #[serde(default)]
    pub slot_map: HashMap<String, usize>,
}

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

pub fn encode_bin<T: Serialize>(val: &T) -> Result<Vec<u8>, bincode::Error> {
    bincode::serialize(val)
}

pub fn decode_bin<'a, T: Deserialize<'a>>(bytes: &'a [u8]) -> Result<T, bincode::Error> {
    bincode::deserialize(bytes)
}
