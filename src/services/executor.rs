use crate::wire::{
    decode_bin, encode_bin, key_account_balance, key_bot_wallet, key_close_lock, key_live_trades,
    key_live_trades_by_sym, xack_ids, xadd_bin, xadd_json, xgroup_ensure, xread_group_bytes,
    BotSignalIntent, ExternalReconcileEvent, FillEvent, KlineBar, KlineClosedEvent, LiveTrade,
    PriceTick, SignalTarget, SymbolFilter, TimeframeFrame, TimeframeId, TransporterCommand,
    CH_BOTS_EXEC_UPDATED, CH_EXECUTION_INTENTS, CH_EXTERNAL_RECONCILE, CH_FORCE_CLOSE,
    CH_INDEX_UPDATES, CH_KLINES_CLOSED, CH_PRICE_UPDATES,
    KEY_BOTS_EXEC, KEY_CREDITS, KEY_EXCHANGE_FILTERS_BINANCE, CH_BILLING_CONFIG_UPDATED,
    load_billing_config, BillingConfig, STREAM_DB_EVENTS, STREAM_DB_MAXLEN, STREAM_EXEC_FILLS,
    STREAM_EXEC_MAXLEN, STREAM_TRANSPORTER_CMD, STREAM_USAGE_EVENTS, STREAM_USAGE_MAXLEN,
    WIRE_VERSION,
};
use crate::workflow::exec_ir::{
    CandleTriggerLevel, CompiledBotExec, CompiledExitPlan, CompiledOrderSpec, CompiledTakeProfit,
    ExitCheckTiming, PositionMode, TrailingStopMode, TtlCondition,
};
use crate::workflow::ir::{Combinator, CompareOp, CompiledOperand, CompiledRule, MarketField, ValueRef};
use crate::workflow::math_ast::MathAst;
use dashmap::{DashMap, DashSet};
use futures_util::StreamExt;
use redis::AsyncCommands;
use std::collections::HashMap;
use std::env;
use std::sync::{Arc, OnceLock, RwLock as StdRwLock};
use std::time::Duration;
use tracing::{error, info, warn};

static LIVE_BILLING_CONFIG: OnceLock<StdRwLock<Option<BillingConfig>>> = OnceLock::new();

fn live_billing_lock() -> &'static StdRwLock<Option<BillingConfig>> {
    LIVE_BILLING_CONFIG.get_or_init(|| StdRwLock::new(None))
}

fn set_live_billing_config(cfg: Option<BillingConfig>) {
    if let Ok(mut g) = live_billing_lock().write() {
        *g = cfg;
    }
}

fn get_live_billing_config() -> Option<BillingConfig> {
    live_billing_lock().read().ok().and_then(|g| g.clone())
}

const KEY_CID_MAP: &str = "zb:cid:map";
/// Auto-cancel TTL (seconds) for slippage-capped GTC LIMIT orders used on Market BUY entries.
const PROTECTED_MARKET_TTL_SECS: u64 = 15;

/// Computes the slippage-capped GTC LIMIT ceiling price for Market BUY entries:
/// `max(anchor + 1 tick, anchor * (1 + max_slippage_pct / 100))`.
/// Prevents walking thin order books or chasing flash wicks while working on every CEX (GTC).
async fn compute_protected_market_buy_price(
    symbol: &str,
    anchor_price: f64,
    max_slippage_pct: f64,
    redis_conn: &mut redis::aio::ConnectionManager,
) -> f64 {
    let pair = format!("{}USDT", symbol.to_uppercase().trim_end_matches("USDT"));
    let tick_size = redis_conn
        .hget::<_, _, Option<Vec<u8>>>(KEY_EXCHANGE_FILTERS_BINANCE, &pair)
        .await
        .ok()
        .flatten()
        .and_then(|b| decode_bin::<SymbolFilter>(&b).ok())
        .map(|f| f.tick_size)
        .filter(|&t| t.is_finite() && t > 0.0)
        .unwrap_or(0.0001);

    let slip_pct = if max_slippage_pct.is_finite() && max_slippage_pct > 0.0 {
        max_slippage_pct
    } else {
        0.0
    };
    let by_slip = anchor_price * (1.0 + slip_pct / 100.0);
    let by_tick = anchor_price + tick_size;
    by_slip.max(by_tick)
}

/// Computes a slippage-protected marketable LIMIT SELL floor price:
/// `min(bid - buffer_ticks * tick_size, bid * (1 - max_slippage_pct / 100))`.
async fn compute_protected_sell_price(
    symbol: &str,
    bid_price: f64,
    max_slippage_pct: f64,
    buffer_ticks: u32,
    redis_conn: &mut redis::aio::ConnectionManager,
) -> f64 {
    let pair = format!("{}USDT", symbol.to_uppercase().trim_end_matches("USDT"));
    let tick_size = redis_conn
        .hget::<_, _, Option<Vec<u8>>>(KEY_EXCHANGE_FILTERS_BINANCE, &pair)
        .await
        .ok()
        .flatten()
        .and_then(|b| decode_bin::<SymbolFilter>(&b).ok())
        .map(|f| f.tick_size)
        .filter(|&t| t.is_finite() && t > 0.0)
        .unwrap_or(0.0001);

    let slip_pct = if max_slippage_pct.is_finite() && max_slippage_pct > 0.0 {
        max_slippage_pct
    } else {
        0.0
    };
    let by_slip = bid_price * (1.0 - slip_pct / 100.0);
    let by_ticks = bid_price - (tick_size * (buffer_ticks.max(1) as f64));
    by_slip.min(by_ticks).max(tick_size)
}

/// Atomic per-bot wallet reservation Lua script:
/// Checks:
///   1) bot used_usdt + reserved_usdt + size <= max_capital_cap_usdt
///   2) bot open:<SYMBOL> < max_concurrent_per_token
///   3) account free USDT >= size (safety floor, only if account balance has been synced)
/// If all pass, atomically increments reserved_usdt & open:<SYMBOL>.
const LUA_RESERVE_BOT_BUDGET: &str = r#"
local bot_key = KEYS[1]
local acc_key = KEYS[2]
local size = tonumber(ARGV[1])
local max_cap = tonumber(ARGV[2])
local sym_field = ARGV[3]
local max_conc = tonumber(ARGV[4])

local used = tonumber(redis.call('HGET', bot_key, 'used_usdt') or '0')
local reserved = tonumber(redis.call('HGET', bot_key, 'reserved_usdt') or '0')
local open_sym = tonumber(redis.call('HGET', bot_key, sym_field) or '0')

if (used + reserved + size) > (max_cap + 0.0001) then
  return {0, 'MAX_CAPITAL_CAP'}
end
if open_sym >= max_conc then
  return {0, 'MAX_CONCURRENT_TOKEN'}
end

local acc_usdt_raw = redis.call('HGET', acc_key, 'USDT')
if acc_usdt_raw then
  local acc_usdt = tonumber(acc_usdt_raw)
  if acc_usdt < size then
    return {0, 'INSUFFICIENT_ACCOUNT_USDT'}
  end
end

redis.call('HINCRBYFLOAT', bot_key, 'reserved_usdt', size)
redis.call('HINCRBY', bot_key, sym_field, 1)
return {1, 'OK'}
"#;

/// Atomic Redis Lua per-bot budget reservation for MERGE_AVERAGE DCA scale-ins
/// (enforces `max_capital_cap_usdt` and account floor without incrementing `open:<sym>`).
const LUA_RESERVE_DCA_BUDGET: &str = r#"
local bot_key = KEYS[1]
local acct_key = KEYS[2]
local size_usdt = tonumber(ARGV[1])
local cap_usdt = tonumber(ARGV[2])

local used = tonumber(redis.call('HGET', bot_key, 'used_usdt') or '0')
local reserved = tonumber(redis.call('HGET', bot_key, 'reserved_usdt') or '0')
if (used + reserved + size_usdt) > cap_usdt then
  return {0, 'BOT_CAPITAL_CAP_REACHED'}
end

local acct_free = redis.call('HGET', acct_key, 'USDT')
if acct_free and tonumber(acct_free) < size_usdt then
  return {0, 'EXCHANGE_USDT_INSUFFICIENT'}
end

redis.call('HINCRBYFLOAT', bot_key, 'reserved_usdt', size_usdt)
return {1, 'OK'}
"#;

/// Pure weighted-average position merge for `PositionMode::MergeAverage` DCA fills.
pub fn apply_blended_dca_fill(
    trade: &mut LiveTrade,
    fill_price: f64,
    gross_qty: f64,
    net_qty: f64,
    fee_usdt: f64,
) {
    if net_qty <= 0.0 || fill_price <= 0.0 {
        return;
    }
    let old_cost = trade.entry_price * trade.net_qty;
    let add_cost = fill_price * net_qty;
    let total_net = trade.net_qty + net_qty;
    if total_net > 0.0 {
        trade.entry_price = (old_cost + add_cost) / total_net;
    }
    trade.gross_qty += gross_qty;
    trade.net_qty = total_net;
    trade.remaining_qty += net_qty;
    trade.notional_usdt += add_cost;
    trade.fee_usdt += fee_usdt;
}

#[derive(Default, Clone)]
pub struct MarketSnap {
    price: f64,
    bid: f64,
    ask: f64,
    klines: HashMap<TimeframeId, KlineBar>,
    frames: HashMap<TimeframeId, TimeframeFrame>,
    prev_frames: HashMap<TimeframeId, TimeframeFrame>,
}

impl MarketSnap {
    fn spread_pct(&self) -> f64 {
        if self.bid > 0.0 && self.ask >= self.bid {
            ((self.ask - self.bid) / self.bid) * 100.0
        } else {
            0.0
        }
    }

    fn resolve_ref(&self, vref: &ValueRef, base_price: f64, prev: bool) -> Option<f64> {
        match vref {
            ValueRef::Market(mf) => match mf {
                MarketField::Price | MarketField::Close => Some(base_price),
                MarketField::Bid => Some(self.bid),
                MarketField::Ask => Some(self.ask),
                MarketField::SpreadPct => Some(self.spread_pct()),
                _ => None,
            },
            ValueRef::Indicator { tf, slot_idx } => {
                let map = if prev { &self.prev_frames } else { &self.frames };
                let f = map.get(tf)?;
                f.values.get(*slot_idx).copied().filter(|v| v.is_finite())
            }
        }
    }

    fn eval_math(&self, ast: &MathAst, base_price: f64) -> Option<f64> {
        ast.eval(base_price, &|vref| self.resolve_ref(vref, base_price, false))
    }

    fn resolve_operand(&self, op: &CompiledOperand, prev: bool) -> Option<f64> {
        match op {
            CompiledOperand::Number(n) => Some(*n),
            CompiledOperand::Text(s) => s.parse::<f64>().ok(),
            CompiledOperand::Ref(vref) => self.resolve_ref(vref, self.price, prev),
            CompiledOperand::Math(ast) => self.eval_math(ast, self.price),
        }
    }

    fn eval_rules(&self, combinator: Combinator, rules: &[CompiledRule]) -> bool {
        if rules.is_empty() {
            return true;
        }
        let check = |r: &CompiledRule| -> bool {
            let (Some(l), Some(rv)) = (
                self.resolve_operand(&r.left, false),
                self.resolve_operand(&r.right, false),
            ) else {
                return false;
            };
            match r.op {
                CompareOp::Gt => l > rv,
                CompareOp::Gte => l >= rv,
                CompareOp::Lt => l < rv,
                CompareOp::Lte => l <= rv,
                CompareOp::Eq => (l - rv).abs() < 1e-9,
                CompareOp::Neq => (l - rv).abs() >= 1e-9,
                CompareOp::CrossesAbove => {
                    let (Some(pl), Some(pr)) = (
                        self.resolve_operand(&r.left, true),
                        self.resolve_operand(&r.right, true),
                    ) else {
                        return false;
                    };
                    pl <= pr && l > rv
                }
                CompareOp::CrossesBelow => {
                    let (Some(pl), Some(pr)) = (
                        self.resolve_operand(&r.left, true),
                        self.resolve_operand(&r.right, true),
                    ) else {
                        return false;
                    };
                    pl >= pr && l < rv
                }
                _ => false,
            }
        };
        match combinator {
            Combinator::And => rules.iter().all(check),
            Combinator::Or => rules.iter().any(check),
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct ExitDecision {
    pub reason: String,
    pub leg: String,
    pub sell_qty: f64,
    pub tp_level: Option<u8>,
}

/// Pure, unit-testable Exit Engine state machine.
/// Priority order:
///   1. Hard Stop-Loss (always on live tick)
///   2. Time-Stop TTL (AlwaysExit or ExitIfUnderwater)
///   3. Target Sell / Trailing Stop (Fixed, Candles, IndicatorTrail) / Indicator Exit
pub fn evaluate_exit_decision(
    trade: &mut LiveTrade,
    plan: &CompiledExitPlan,
    snap: &MarketSnap,
    closed_tf: Option<TimeframeId>,
    now_sec: i64,
) -> Option<ExitDecision> {
    if trade.status != "OPEN" || trade.remaining_qty <= 0.0 || snap.price <= 0.0 {
        return None;
    }

    let price = snap.price;
    if price > trade.peak_price {
        trade.peak_price = price;
    }

    // 1. Hard Stop-Loss (highest safety priority — evaluated on every tick)
    if let Some(sl) = trade.stop_loss_price {
        if sl > 0.0 && price <= sl {
            return Some(ExitDecision {
                reason: format!("STOP_LOSS ({:.6} <= {:.6})", price, sl),
                leg: "SL".to_string(),
                sell_qty: trade.remaining_qty,
                tp_level: None,
            });
        }
    }

    // 2. Time-Stop (TTL)
    if let (Some(ts), Some(deadline)) = (&plan.time_stop, trade.ttl_deadline) {
        if now_sec >= deadline {
            let underwater = price < trade.entry_price;
            if ts.condition == TtlCondition::AlwaysExit || underwater {
                return Some(ExitDecision {
                    reason: if ts.condition == TtlCondition::ExitIfUnderwater {
                        "TIME_STOP_UNDERWATER".to_string()
                    } else {
                        "TIME_STOP_TTL".to_string()
                    },
                    leg: "TIME_STOP".to_string(),
                    sell_qty: trade.remaining_qty,
                    tp_level: None,
                });
            }
        }
    }

    // 3. Take-Profit / Trailing Stop / Indicator Exit
    match &plan.take_profit {
        CompiledTakeProfit::None => None,
        CompiledTakeProfit::TargetSell { .. } => {
            for tp in &trade.take_profits {
                if trade.tp_filled_levels.contains(&tp.level) {
                    continue;
                }
                if tp.price > 0.0 && price >= tp.price {
                    let alloc = tp.alloc_pct.unwrap_or(100.0).clamp(1.0, 100.0);
                    let qty = if alloc >= 99.9 {
                        trade.remaining_qty
                    } else {
                        (trade.net_qty * (alloc / 100.0)).min(trade.remaining_qty)
                    };
                    return Some(ExitDecision {
                        reason: format!("TP{} ({:.6} >= {:.6})", tp.level, price, tp.price),
                        leg: "TP".to_string(),
                        sell_qty: qty,
                        tp_level: Some(tp.level),
                    });
                }
            }
            None
        }
        CompiledTakeProfit::TrailingStop {
            mode,
            activation_step_pct,
            use_initial_stop,
            timing,
            candle_tf,
        } => {
            let gain_pct = if trade.entry_price > 0.0 {
                ((trade.peak_price - trade.entry_price) / trade.entry_price) * 100.0
            } else {
                0.0
            };

            if !trade.trailing_activated && gain_pct >= *activation_step_pct {
                trade.trailing_activated = true;
                if *use_initial_stop {
                    // Lock exact activation_step_pct floor on activation (no hardcoded multiplier)
                    let init_floor = trade.entry_price * (1.0 + *activation_step_pct / 100.0);
                    if trade.trailing_floor_price.map_or(true, |f| init_floor > f) {
                        trade.trailing_floor_price = Some(init_floor);
                    }
                }
            }

            if !trade.trailing_activated {
                return None;
            }

            // Update trailing floor monotonically upward
            match mode {
                TrailingStopMode::FixedStaircase { rungs_pct } => {
                    let mut highest_rung: Option<f64> = None;
                    for &r in rungs_pct {
                        if gain_pct >= r {
                            highest_rung = Some(r);
                        }
                    }
                    if let Some(r) = highest_rung {
                        // Lock floor at previous rung (or breakeven if first rung)
                        let idx = rungs_pct.iter().position(|&x| (x - r).abs() < 1e-9).unwrap_or(0);
                        let floor_pct = if idx > 0 { rungs_pct[idx - 1] } else { 0.0 };
                        let candidate = trade.entry_price * (1.0 + floor_pct / 100.0);
                        if trade.trailing_floor_price.map_or(true, |f| candidate > f) {
                            trade.trailing_floor_price = Some(candidate);
                        }
                    }
                }
                TrailingStopMode::CandlesStaircase {
                    tf,
                    trigger_level,
                    expansion_midpoint_pct,
                    ..
                } => {
                    if let Some(bar) = snap.klines.get(tf) {
                        let mut candidate = match trigger_level {
                            CandleTriggerLevel::Low => bar.low,
                            CandleTriggerLevel::Open => bar.open,
                            CandleTriggerLevel::Midpoint => (bar.open + bar.close) * 0.5,
                            CandleTriggerLevel::Close => bar.close,
                            CandleTriggerLevel::High => bar.high,
                        };
                        if *expansion_midpoint_pct > 0.0 && bar.close > bar.open && bar.open > 0.0 {
                            let body_pct = ((bar.close - bar.open) / bar.open) * 100.0;
                            if body_pct >= *expansion_midpoint_pct {
                                candidate = candidate.max((bar.open + bar.close) * 0.5);
                            }
                        }
                        if candidate > 0.0 && trade.trailing_floor_price.map_or(true, |f| candidate > f) {
                            trade.trailing_floor_price = Some(candidate);
                        }
                    }
                }
                TrailingStopMode::IndicatorTrail {
                    tf,
                    slot_idx,
                    is_atr,
                    offset_pct,
                    atr_multiplier,
                } => {
                    if let Some(frame) = snap.frames.get(tf) {
                        if let Some(&val) = frame.values.get(*slot_idx) {
                            if val.is_finite() && val > 0.0 {
                                let candidate = if *is_atr {
                                    trade.peak_price - (*atr_multiplier * val)
                                } else {
                                    val * (1.0 + offset_pct / 100.0)
                                };
                                if candidate > 0.0
                                    && trade.trailing_floor_price.map_or(true, |f| candidate > f)
                                {
                                    trade.trailing_floor_price = Some(candidate);
                                }
                            }
                        }
                    }
                }
            }

            let should_check_trigger = match timing {
                ExitCheckTiming::Tick => true,
                ExitCheckTiming::CandleClose => closed_tf == Some(*candle_tf),
            };
            if should_check_trigger {
                if let Some(floor) = trade.trailing_floor_price {
                    if price <= floor {
                        return Some(ExitDecision {
                            reason: format!("TRAILING_STOP ({:.6} <= {:.6})", price, floor),
                            leg: "TRAILING".to_string(),
                            sell_qty: trade.remaining_qty,
                            tp_level: None,
                        });
                    }
                }
            }
            None
        }
        CompiledTakeProfit::IndicatorExit {
            combinator,
            rules,
            only_if_in_profit,
            timing,
        } => {
            if rules.is_empty() {
                return None;
            }
            if *only_if_in_profit && price <= trade.entry_price {
                return None;
            }
            let should_check = match timing {
                ExitCheckTiming::Tick => true,
                ExitCheckTiming::CandleClose => closed_tf.is_some(),
            };
            if should_check && snap.eval_rules(*combinator, rules) {
                return Some(ExitDecision {
                    reason: "INDICATOR_EXIT".to_string(),
                    leg: "INDICATOR_EXIT".to_string(),
                    sell_qty: trade.remaining_qty,
                    tp_level: None,
                });
            }
            None
        }
    }
}

async fn load_all_bot_execs(
    redis_conn: &mut redis::aio::ConnectionManager,
    bots: &DashMap<String, CompiledBotExec>,
) {
    let raw_map: Result<HashMap<String, Vec<u8>>, _> = redis_conn.hgetall(KEY_BOTS_EXEC).await;
    if let Ok(map) = raw_map {
        let mut live = std::collections::HashSet::new();
        for (bot_id, bytes) in map {
            if let Ok(bundle) = decode_bin::<CompiledBotExec>(&bytes) {
                live.insert(bot_id.clone());
                bots.insert(bot_id, bundle);
            }
        }
        bots.retain(|k, _| live.contains(k));
        info!("⚡ [executor] Loaded {} active bot execution plan(s)", bots.len());
    }
}

fn trade_exit_meta(trade: &LiveTrade) -> serde_json::Value {
    serde_json::json!({
        "stop_loss_price": trade.stop_loss_price,
        "take_profits": trade.take_profits,
        "tp_filled_levels": trade.tp_filled_levels,
        "trailing_activated": trade.trailing_activated,
        "trailing_floor_price": trade.trailing_floor_price,
        "peak_price": trade.peak_price,
        "ttl_deadline": trade.ttl_deadline,
    })
}

async fn push_db_event(redis_conn: &mut redis::aio::ConnectionManager, val: serde_json::Value) {
    if let Ok(s) = serde_json::to_string(&val) {
        xadd_json(redis_conn, STREAM_DB_EVENTS, STREAM_DB_MAXLEN, &s).await;
    }
}

async fn handle_signal_intent(
    intent: BotSignalIntent,
    bots: &DashMap<String, CompiledBotExec>,
    market: &DashMap<String, MarketSnap>,
    redis_conn: &mut redis::aio::ConnectionManager,
) {
    let Some(bot_ref) = bots.get(&intent.bot_id) else {
        return;
    };
    let bot = bot_ref.clone();
    drop(bot_ref);

    let Some(cred_id) = bot.cred_id.clone() else {
        warn!("⚠️ [executor] Bot {} has no API credential linked; skipping entry", bot.bot_id);
        crate::wire::emit_bot_log(
            redis_conn,
            &bot.bot_id,
            "EXEC",
            "WARN",
            &intent.symbol,
            "Skipped entry — no Exchange API profile linked (Stage 04)",
        )
        .await;
        return;
    };

    if let Some(ref sched) = bot.schedule {
        if !sched.is_within_now_utc() {
            crate::wire::emit_bot_log(
                redis_conn,
                &bot.bot_id,
                "EXEC",
                "INFO",
                &intent.symbol,
                "Skipped BUY — outside active trading schedule",
            )
            .await;
            return;
        }
    }

    let trig = &bot.execution.signal_trigger;
    if trig.accepted_side != "ANY" && !trig.accepted_side.eq_ignore_ascii_case(&intent.side) {
        return;
    }
    if !trig.symbols.allows(&intent.symbol) {
        return;
    }

    let snap = market
        .get(&intent.symbol)
        .map(|s| s.clone())
        .unwrap_or_else(|| MarketSnap {
            price: intent.signal_price,
            bid: intent.signal_price,
            ask: intent.signal_price,
            ..Default::default()
        });

    let entry = &bot.execution.entry;
    // Fail-closed: if Admin has not published zb:billing:config, block NEW entries (exits are NEVER blocked)
    let Some(bill_cfg) = get_live_billing_config() else {
        warn!(
            "⛔ [executor] Bot {} skipped {} — zb:billing:config not configured in Admin",
            bot.bot_id, intent.symbol
        );
        return;
    };
    // Hard Usage Credits gate before opening a NEW position (open positions / exits are NEVER gated).
    let est_mult = if intent.size_multiplier.is_finite() && intent.size_multiplier > 0.0 {
        intent.size_multiplier
    } else {
        1.0
    };
    let est_notional = (bot.base_trade_size_usdt * est_mult).min(bot.max_capital_cap_usdt);
    let entry_cost = bill_cfg.estimate_exec_cost_micro_usd(est_notional);
    if bill_cfg.enforce_credits {
        let bal_micro: i64 = redis_conn
            .hget(KEY_CREDITS, &bot.user_id)
            .await
            .unwrap_or(0);
        if bal_micro < entry_cost.max(1) {
            if crate::wire::emit_insufficient_credits_log(
                redis_conn,
                &bot.bot_id,
                "EXEC",
                &intent.symbol,
                "Insufficient credits — trade entry skipped. Top up credits in Billing.",
            )
            .await
            {
                warn!(
                    "💳 [executor] Bot {} skipped {} — insufficient credits ({} micro-USD < {})",
                    bot.bot_id, intent.symbol, bal_micro, entry_cost.max(1)
                );
            }
            return;
        }
    }
    if snap.spread_pct() > entry.max_slippage_pct {
        warn!(
            "⚠️ [executor] Bot {} skipped {} — spread {:.3}% > max_slippage {:.3}%",
            bot.bot_id,
            intent.symbol,
            snap.spread_pct(),
            entry.max_slippage_pct
        );
        crate::wire::emit_bot_log(
            redis_conn,
            &bot.bot_id,
            "EXEC",
            "WARN",
            &intent.symbol,
            format!(
                "Skipped entry — spread {:.3}% > max slippage {:.3}%",
                snap.spread_pct(),
                entry.max_slippage_pct
            ),
        )
        .await;
        return;
    }

    let mult = if intent.size_multiplier.is_finite() && intent.size_multiplier > 0.0 {
        intent.size_multiplier
    } else {
        1.0
    };
    let allocated_now: f64 = redis_conn
        .hget::<_, _, Option<String>>(key_bot_wallet(&bot.bot_id), "allocated_usdt")
        .await
        .ok()
        .flatten()
        .and_then(|s| s.parse::<f64>().ok())
        .unwrap_or(0.0)
        .max(0.0);
    let remaining_budget = (bot.max_capital_cap_usdt - allocated_now).max(0.0);
    let liq_usd = intent
        .max_safe_notional_usdt
        .filter(|v| v.is_finite() && *v > 0.0);
    let liq_cap = liq_usd.map(|d| d * (entry.liquidity_cap_pct / 100.0));
    let base_target = match entry.sizing_mode {
        crate::workflow::exec_ir::EntrySizingMode::BotDefault => {
            (bot.base_trade_size_usdt * mult).min(bot.max_capital_cap_usdt)
        }
        crate::workflow::exec_ir::EntrySizingMode::PctOfBudget => {
            (bot.max_capital_cap_usdt * (entry.sizing_pct / 100.0) * mult)
                .min(bot.max_capital_cap_usdt)
        }
        crate::workflow::exec_ir::EntrySizingMode::LiquidityCapped => {
            let desired = (bot.base_trade_size_usdt * mult).min(bot.max_capital_cap_usdt);
            match liq_cap {
                Some(cap) => desired.min(cap),
                None => desired,
            }
        }
        crate::workflow::exec_ir::EntrySizingMode::MaxSafeLiquidity => match liq_cap {
            Some(cap) => remaining_budget.min(cap),
            None => (bot.base_trade_size_usdt * mult).min(remaining_budget),
        },
    };
    let min_sz = entry.min_trade_size_usdt.max(10.0);
    if base_target < min_sz {
        crate::wire::emit_bot_log(
            redis_conn,
            &bot.bot_id,
            "EXEC",
            "WARN",
            &intent.symbol,
            format!(
                "Skipped entry — dynamic size ${:.2} below min ${:.2} (order-book depth={:?})",
                base_target, min_sz, liq_usd
            ),
        )
        .await;
        return;
    }
    let size_usdt = base_target.min(bot.max_capital_cap_usdt);
    let sym_field = format!("open:{}", intent.symbol.to_uppercase());

    // MERGE_AVERAGE (Classic Blended DCA): honor Entry Workflow's `merge_position` when
    // `position_mode == FromSignal`, or allow Execution to force Independent / MergeAverage.
    let should_merge = match entry.position_mode {
        PositionMode::FromSignal => intent.merge_position,
        PositionMode::MergeAverage => true,
        PositionMode::Independent => false,
    };
    if should_merge {
        if let Ok(all_trades) = redis_conn
            .hgetall::<_, HashMap<String, Vec<u8>>>(key_live_trades(&bot.bot_id))
            .await
        {
            let existing_open = all_trades.values().find_map(|b| {
                let t = decode_bin::<LiveTrade>(b).ok()?;
                if t.status == "OPEN" && t.symbol.eq_ignore_ascii_case(&intent.symbol) {
                    Some(t)
                } else {
                    None
                }
            });
            if let Some(open_trade) = existing_open {
                let dca_script = redis::Script::new(LUA_RESERVE_DCA_BUDGET);
                let dres: Result<(i32, String), _> = dca_script
                    .key(key_bot_wallet(&bot.bot_id))
                    .key(key_account_balance(&cred_id))
                    .arg(size_usdt)
                    .arg(bot.max_capital_cap_usdt)
                    .invoke_async(redis_conn)
                    .await;
                match dres {
                    Ok((1, _)) => {}
                    Ok((_, reason)) => {
                        info!(
                            "🛡️ [executor] Bot {} skipped DCA merge on {} ({}) — {}",
                            bot.bot_id, intent.symbol, size_usdt, reason
                        );
                        return;
                    }
                    Err(e) => {
                        error!("❌ [executor] DCA Lua reservation error: {}", e);
                        return;
                    }
                }
                let short_id = open_trade.trade_id.replace('-', "");
                let now_ms = chrono::Utc::now().timestamp_millis();
                let dca_cid = format!("zb_{}_D{}", &short_id[..12], now_ms % 100_000);
                let (order_type, side, limit_price, qty_opt, quote_qty_opt) = match &entry.order {
                    CompiledOrderSpec::Market { side_override } => {
                        let s = side_override.clone().unwrap_or_else(|| "BUY".to_string());
                        if s.eq_ignore_ascii_case("BUY") {
                            let anchor = if intent.signal_price > 0.0 {
                                intent.signal_price
                            } else {
                                snap.price
                            };
                            let cap_px = compute_protected_market_buy_price(
                                &intent.symbol,
                                anchor,
                                entry.max_slippage_pct,
                                redis_conn,
                            )
                            .await;
                            let q = if cap_px > 0.0 { size_usdt / cap_px } else { 0.0 };
                            ("LIMIT".to_string(), s, Some(cap_px), Some(q), None)
                        } else {
                            ("MARKET".to_string(), s, None, None, Some(size_usdt))
                        }
                    }
                    CompiledOrderSpec::Limit {
                        side_override,
                        price_ast,
                        ..
                    } => {
                        let s = side_override.clone().unwrap_or_else(|| "BUY".to_string());
                        let px = snap
                            .eval_math(price_ast, intent.signal_price)
                            .unwrap_or(intent.signal_price);
                        let q = if px > 0.0 { size_usdt / px } else { 0.0 };
                        ("LIMIT".to_string(), s, Some(px), Some(q), None)
                    }
                };
                let _: redis::RedisResult<()> = redis_conn
                    .hset(
                        KEY_CID_MAP,
                        &dca_cid,
                        format!("{}:{}:DCA_ADD:{:.4}", bot.bot_id, open_trade.trade_id, size_usdt),
                    )
                    .await;
                push_db_event(
                    redis_conn,
                    serde_json::json!({
                        "type": "ORDER_CREATED",
                        "trade_id": open_trade.trade_id,
                        "bot_id": bot.bot_id,
                        "user_id": bot.user_id,
                        "cred_id": cred_id,
                        "exchange": bot.exchange,
                        "symbol": intent.symbol,
                        "side": side,
                        "order_type": order_type,
                        "leg": "DCA_ADD",
                        "client_order_id": dca_cid,
                        "price": limit_price.unwrap_or(intent.signal_price),
                        "qty": qty_opt.unwrap_or(0.0),
                        "created_at": now_ms / 1000
                    }),
                )
                .await;
                let cmd = TransporterCommand::PlaceOrder {
                    v: WIRE_VERSION,
                    trade_id: open_trade.trade_id.clone(),
                    bot_id: bot.bot_id.clone(),
                    user_id: bot.user_id.clone(),
                    cred_id,
                    exchange: bot.exchange.clone(),
                    symbol: intent.symbol.clone(),
                    side,
                    order_type,
                    leg: "DCA_ADD".to_string(),
                    client_order_id: dca_cid,
                    qty: qty_opt,
                    quote_qty: quote_qty_opt,
                    price: limit_price,
                    ts_ms: now_ms,
                };
                if let Ok(cbytes) = encode_bin(&cmd) {
                    xadd_bin(redis_conn, STREAM_TRANSPORTER_CMD, STREAM_EXEC_MAXLEN, &cbytes).await;
                    info!(
                        "➕ [executor] Dispatched MERGE_AVERAGE DCA buy | bot={} | {} ${:.2} -> trade={}",
                        bot.bot_id, intent.symbol, size_usdt, open_trade.trade_id
                    );
                }
                return;
            }
        }
    }

    // Enforce Bot-level global Max Open Trades cap before opening a new independent position
    if bot.max_open_trades > 0 {
        if let Ok(all_trades) = redis_conn
            .hgetall::<_, HashMap<String, Vec<u8>>>(key_live_trades(&bot.bot_id))
            .await
        {
            let active_count = all_trades
                .values()
                .filter_map(|b| decode_bin::<LiveTrade>(b).ok())
                .filter(|t| t.status == "OPEN" || t.status == "PENDING")
                .count() as u32;
            if active_count >= bot.max_open_trades {
                info!(
                    "🛡️ [executor] Bot {} skipped {} — max_open_trades reached ({}/{})",
                    bot.bot_id, intent.symbol, active_count, bot.max_open_trades
                );
                crate::wire::emit_bot_log(
                    redis_conn,
                    &bot.bot_id,
                    "EXEC",
                    "WARN",
                    &intent.symbol,
                    format!(
                        "Skipped entry — Max Open Trades cap reached ({}/{})",
                        active_count, bot.max_open_trades
                    ),
                )
                .await;
                return;
            }
        }
    }

    let script = redis::Script::new(LUA_RESERVE_BOT_BUDGET);
    let res: Result<(i32, String), _> = script
        .key(key_bot_wallet(&bot.bot_id))
        .key(key_account_balance(&cred_id))
        .arg(size_usdt)
        .arg(bot.max_capital_cap_usdt)
        .arg(&sym_field)
        .arg(entry.max_concurrent_per_token)
        .invoke_async(redis_conn)
        .await;

    match res {
        Ok((1, _)) => {}
        Ok((_, reason)) => {
            info!(
                "🛡️ [executor] Bot {} skipped {} ({}) — {}",
                bot.bot_id, intent.symbol, size_usdt, reason
            );
            return;
        }
        Err(e) => {
            error!("❌ [executor] Lua reservation error: {}", e);
            return;
        }
    }

    let trade_id = uuid::Uuid::new_v4().to_string();
    let short_id = trade_id.replace('-', "");
    let entry_cid = format!("zb_{}_E", &short_id[..16]);
    let now_sec = chrono::Utc::now().timestamp();

    let (order_type, side, limit_price, qty_opt, quote_qty_opt) = match &entry.order {
        CompiledOrderSpec::Market { side_override } => {
            let s = side_override.clone().unwrap_or_else(|| intent.side.clone());
            if s.eq_ignore_ascii_case("BUY") {
                let anchor = if intent.signal_price > 0.0 {
                    intent.signal_price
                } else {
                    snap.price
                };
                let cap_px = compute_protected_market_buy_price(
                    &intent.symbol,
                    anchor,
                    entry.max_slippage_pct,
                    redis_conn,
                )
                .await;
                let q = if cap_px > 0.0 { size_usdt / cap_px } else { 0.0 };
                crate::wire::emit_bot_log(
                    redis_conn,
                    &bot.bot_id,
                    "ORDER",
                    "INFO",
                    &intent.symbol,
                    format!(
                        "Protected Market BUY — GTC cap @ {:.6} (signal {:.6}, max slippage {:.2}%, TTL {}s)",
                        cap_px, anchor, entry.max_slippage_pct, PROTECTED_MARKET_TTL_SECS
                    ),
                )
                .await;
                ("LIMIT".to_string(), s, Some(cap_px), Some(q), None)
            } else {
                ("MARKET".to_string(), s, None, None, Some(size_usdt))
            }
        }
        CompiledOrderSpec::Limit {
            side_override,
            price_ast,
            ..
        } => {
            let s = side_override.clone().unwrap_or_else(|| intent.side.clone());
            let px = snap.eval_math(price_ast, intent.signal_price).unwrap_or(intent.signal_price);
            let q = if px > 0.0 { size_usdt / px } else { 0.0 };
            ("LIMIT".to_string(), s, Some(px), Some(q), None)
        }
    };

    // Pre-create PENDING trade in Redis BEFORE dispatching to transporter!
    let live_trade = LiveTrade {
        trade_id: trade_id.clone(),
        bot_id: bot.bot_id.clone(),
        user_id: bot.user_id.clone(),
        cred_id: cred_id.clone(),
        exchange: bot.exchange.clone(),
        symbol: intent.symbol.clone(),
        side: side.clone(),
        status: "PENDING".to_string(),
        entry_order_type: order_type.clone(),
        entry_client_order_id: entry_cid.clone(),
        entry_price: limit_price.unwrap_or(intent.signal_price),
        gross_qty: qty_opt.unwrap_or(0.0),
        net_qty: 0.0,
        remaining_qty: 0.0,
        notional_usdt: size_usdt,
        fee_usdt: 0.0,
        stop_loss_price: intent.suggested_sl,
        take_profits: intent.suggested_tps.clone(),
        tp_filled_levels: Vec::new(),
        trailing_activated: false,
        trailing_floor_price: None,
        peak_price: limit_price.unwrap_or(intent.signal_price),
        opened_at: now_sec,
        ttl_deadline: None,
    };

    let signal_ts_ms = if intent.ts_ms > 0 {
        intent.ts_ms
    } else {
        chrono::Utc::now().timestamp_millis()
    };
    if let Ok(tbytes) = encode_bin(&live_trade) {
        let _: redis::RedisResult<()> = redis_conn
            .hset(key_live_trades(&bot.bot_id), &trade_id, tbytes)
            .await;
        let _: redis::RedisResult<()> = redis_conn
            .hset(
                KEY_CID_MAP,
                &entry_cid,
                format!("{}:{}:ENTRY:{}", bot.bot_id, trade_id, signal_ts_ms),
            )
            .await;
    }

    // Persist initial PENDING trade + order via db_worker
    push_db_event(
        redis_conn,
        serde_json::json!({
            "type": "TRADE_CREATED",
            "trade_id": trade_id,
            "bot_id": bot.bot_id,
            "user_id": bot.user_id,
            "cred_id": cred_id,
            "exchange": bot.exchange,
            "symbol": intent.symbol,
            "side": side,
            "entry_price": live_trade.entry_price,
            "notional_usdt": size_usdt,
            "watcher_workflow_id": intent.watcher_workflow_id,
            "opened_at": now_sec
        }),
    )
    .await;
    push_db_event(
        redis_conn,
        serde_json::json!({
            "type": "ORDER_CREATED",
            "trade_id": trade_id,
            "bot_id": bot.bot_id,
            "user_id": bot.user_id,
            "cred_id": cred_id,
            "exchange": bot.exchange,
            "symbol": intent.symbol,
            "side": side,
            "order_type": order_type,
            "leg": "ENTRY",
            "client_order_id": entry_cid,
            "price": live_trade.entry_price,
            "qty": qty_opt.unwrap_or(0.0),
            "created_at": now_sec
        }),
    )
    .await;

    // Dispatch strictly to `transporter` (executor NEVER makes HTTP calls!)
    let cmd = TransporterCommand::PlaceOrder {
        v: WIRE_VERSION,
        trade_id,
        bot_id: bot.bot_id,
        user_id: bot.user_id,
        cred_id,
        exchange: bot.exchange,
        symbol: intent.symbol,
        side,
        order_type,
        leg: "ENTRY".to_string(),
        client_order_id: entry_cid,
        qty: qty_opt,
        quote_qty: quote_qty_opt,
        price: limit_price,
        ts_ms: chrono::Utc::now().timestamp_millis(),
    };
    if let Ok(cbytes) = encode_bin(&cmd) {
        xadd_bin(redis_conn, STREAM_TRANSPORTER_CMD, STREAM_EXEC_MAXLEN, &cbytes).await;
    }
}

async fn handle_fill_event(
    fill: FillEvent,
    bots: &DashMap<String, CompiledBotExec>,
    market: &DashMap<String, MarketSnap>,
    active_trade_symbols: &DashSet<String>,
    redis_conn: &mut redis::aio::ConnectionManager,
) {
    let mapping: Option<String> = redis_conn
        .hget(KEY_CID_MAP, &fill.client_order_id)
        .await
        .ok()
        .flatten();
    let Some(map_str) = mapping else {
        return;
    };
    let parts: Vec<&str> = map_str.split(':').collect();
    if parts.len() < 3 {
        return;
    }
    let (bot_id, trade_id, leg) = (parts[0], parts[1], parts[2]);

    let raw_trade: Option<Vec<u8>> = redis_conn
        .hget(key_live_trades(bot_id), trade_id)
        .await
        .ok()
        .flatten();
    let Some(tbytes) = raw_trade else {
        return;
    };
    let Ok(mut trade) = decode_bin::<LiveTrade>(&tbytes) else {
        return;
    };
    let now_sec = chrono::Utc::now().timestamp();
    let sym_field = format!("open:{}", trade.symbol.to_uppercase());

    if leg == "ENTRY" {
        let signal_ts_ms: i64 = parts.get(3).and_then(|s| s.parse().ok()).unwrap_or(0);
        let fill_ts_ms = if fill.ts_ms > 0 {
            fill.ts_ms
        } else {
            chrono::Utc::now().timestamp_millis()
        };
        let calc_latency_ms = |entry_order_type: &str| -> Option<i64> {
            if signal_ts_ms > 0 && fill_ts_ms >= signal_ts_ms {
                let diff = fill_ts_ms - signal_ts_ms;
                if entry_order_type.eq_ignore_ascii_case("MARKET") || diff <= 15_000 {
                    Some(diff)
                } else {
                    None
                }
            } else {
                None
            }
        };

        match fill.status.as_str() {
            "PARTIALLY_FILLED" => {
                // Already finalized (e.g. transporter REST FILLED arrived before WS partial) -> ignore
                if trade.status == "OPEN" {
                    return;
                }
                // Idempotent cumulative check: ignore duplicate or out-of-order partial fills
                if fill.net_qty <= trade.net_qty + 1e-12 {
                    return;
                }
                let prev_net = trade.net_qty;
                let slice_qty = (fill.net_qty - prev_net).max(0.0);
                trade.status = "PARTIAL".to_string();
                if fill.executed_price > 0.0 {
                    trade.entry_price = fill.executed_price;
                    trade.peak_price = fill.executed_price;
                }
                trade.gross_qty = if prev_net > 0.0 {
                    trade.gross_qty.max(fill.gross_qty)
                } else {
                    fill.gross_qty
                };
                trade.net_qty = fill.net_qty;
                trade.remaining_qty = fill.net_qty;
                trade.fee_usdt = trade.fee_usdt.max(fill.fee_usdt);

                if let Ok(nb) = encode_bin(&trade) {
                    let _: redis::RedisResult<()> = redis_conn
                        .hset(key_live_trades(bot_id), trade_id, nb)
                        .await;
                }

                let est_target = if trade.entry_price > 0.0 {
                    (trade.notional_usdt / trade.entry_price).max(trade.net_qty)
                } else {
                    trade.net_qty
                };
                let speed_suffix = calc_latency_ms(&trade.entry_order_type)
                    .map(|ms| format!(" · {}ms", ms))
                    .unwrap_or_default();
                info!(
                    "🧩 [executor] Partial fill | bot={} | {} +{:.6} ({:.6}/{:.6}) @ {:.6}{}",
                    bot_id, trade.symbol, slice_qty, trade.net_qty, est_target, trade.entry_price, speed_suffix
                );
                crate::wire::emit_bot_log(
                    redis_conn,
                    bot_id,
                    "FILL",
                    "INFO",
                    &trade.symbol,
                    format!(
                        "Partial fill — +{:.6} ({:.6} / {:.6}) @ {:.6}{}",
                        slice_qty, trade.net_qty, est_target, trade.entry_price, speed_suffix
                    ),
                )
                .await;
            }
            "FILLED" => {
                // Deduplicate: ignore duplicate FILLED from account_watcher vs transporter
                if trade.status == "OPEN" {
                    let _: redis::RedisResult<()> = redis_conn.hdel(KEY_CID_MAP, &fill.client_order_id).await;
                    return;
                }
                let had_partial = trade.status == "PARTIAL" && trade.net_qty > 0.0;
                trade.status = "OPEN".to_string();
                if fill.executed_price > 0.0 {
                    trade.entry_price = fill.executed_price;
                    trade.peak_price = fill.executed_price;
                }
                trade.gross_qty = if had_partial {
                    trade.gross_qty.max(fill.gross_qty)
                } else {
                    fill.gross_qty
                };
                trade.net_qty = trade.net_qty.max(fill.net_qty);
                trade.remaining_qty = trade.net_qty;
                trade.fee_usdt = trade.fee_usdt.max(fill.fee_usdt);
                trade.opened_at = now_sec;

                // Arm Exit Engine levels from confirmed fill price
                if let Some(bot) = bots.get(bot_id) {
                    if let Some(exit) = &bot.execution.exit {
                        let snap = market.get(&trade.symbol).map(|s| s.clone()).unwrap_or_default();
                        if let Some(sl_ast) = &exit.stop_loss_ast {
                            if let Some(sl_px) = snap.eval_math(sl_ast, trade.entry_price) {
                                if sl_px > 0.0 {
                                    trade.stop_loss_price = Some(sl_px);
                                }
                            }
                        }
                        if let Some(ts) = &exit.time_stop {
                            trade.ttl_deadline = Some(now_sec + ts.ttl_secs);
                        }
                        if let CompiledTakeProfit::TargetSell {
                            from_signal,
                            fallback_targets,
                        } = &exit.take_profit
                        {
                            if !*from_signal || trade.take_profits.is_empty() {
                                trade.take_profits = fallback_targets
                                    .iter()
                                    .filter_map(|t| {
                                        snap.eval_math(&t.ast, trade.entry_price).map(|px| {
                                            SignalTarget {
                                                level: t.level,
                                                price: px,
                                                alloc_pct: t.alloc_pct,
                                            }
                                        })
                                    })
                                    .collect();
                            }
                        }
                    }
                }

                // Move reserved_usdt -> used_usdt on bot wallet & delete cid mapping
                let _: redis::RedisResult<()> = redis::cmd("HINCRBYFLOAT")
                    .arg(key_bot_wallet(bot_id))
                    .arg("reserved_usdt")
                    .arg(-trade.notional_usdt)
                    .query_async(redis_conn)
                    .await;
                let _: redis::RedisResult<()> = redis::cmd("HINCRBYFLOAT")
                    .arg(key_bot_wallet(bot_id))
                    .arg("used_usdt")
                    .arg(trade.notional_usdt)
                    .query_async(redis_conn)
                    .await;
                let _: redis::RedisResult<()> = redis_conn.hdel(KEY_CID_MAP, &fill.client_order_id).await;

                if let Ok(nb) = encode_bin(&trade) {
                    let _: redis::RedisResult<()> = redis_conn
                        .hset(key_live_trades(bot_id), trade_id, nb)
                        .await;
                    let _: redis::RedisResult<()> = redis_conn
                        .sadd(
                            key_live_trades_by_sym(&trade.symbol),
                            format!("{}:{}", bot_id, trade_id),
                        )
                        .await;
                    active_trade_symbols.insert(
                        trade.symbol.to_uppercase().trim_end_matches("USDT").to_string(),
                    );
                }

                let entry_latency_ms = calc_latency_ms(&trade.entry_order_type);

                let mut open_meta = trade_exit_meta(&trade);
                if let (Some(ms), Some(obj)) = (entry_latency_ms, open_meta.as_object_mut()) {
                    obj.insert("entryLatencyMs".to_string(), serde_json::json!(ms));
                }

                push_db_event(
                    redis_conn,
                    serde_json::json!({
                        "type": "TRADE_OPENED",
                        "trade_id": trade.trade_id,
                        "entry_price": trade.entry_price,
                        "qty": trade.net_qty,
                        "fee_usdt": trade.fee_usdt,
                        "opened_at": trade.opened_at,
                        "meta": open_meta
                    }),
                )
                .await;
                // Emit raw usage event to dedicated `usage_tracker` service (% of trade notional; exits & Demo trades are ALWAYS free)
                if !trade.exchange.eq_ignore_ascii_case("demo") {
                    let usage_ev = serde_json::json!({
                        "kind": "TRADE_ENTRY_FILLED",
                        "idempotency_key": format!("trd:{}", trade.trade_id),
                        "user_id": &trade.user_id,
                        "bot_id": &trade.bot_id,
                        "trade_id": &trade.trade_id,
                        "symbol": &trade.symbol,
                        "notional_usdt": trade.notional_usdt,
                        "is_demo": false,
                        "ts": trade.opened_at
                    });
                    xadd_json(redis_conn, STREAM_USAGE_EVENTS, STREAM_USAGE_MAXLEN, &usage_ev.to_string()).await;
                }
                let tp_summary = if trade.take_profits.is_empty() {
                    "none".to_string()
                } else {
                    trade
                        .take_profits
                        .iter()
                        .map(|t| format!("TP{}={:.6}({:.0}%)", t.level, t.price, t.alloc_pct.unwrap_or(100.0)))
                        .collect::<Vec<_>>()
                        .join(", ")
                };
                let sl_summary = trade
                    .stop_loss_price
                    .map(|p| format!("{:.6}", p))
                    .unwrap_or_else(|| "none".to_string());
                let speed_suffix = entry_latency_ms
                    .map(|ms| format!(" · Filled in {}ms", ms))
                    .unwrap_or_default();
                info!(
                    "✅ [executor] Position OPEN | bot={} | {} qty={:.6} @ {:.6} | SL={} | TPs=[{}] | TTL={:?}{}",
                    bot_id, trade.symbol, trade.net_qty, trade.entry_price, sl_summary, tp_summary, trade.ttl_deadline, speed_suffix
                );
                crate::wire::emit_bot_log(
                    redis_conn,
                    bot_id,
                    "FILL",
                    "SUCCESS",
                    &trade.symbol,
                    format!(
                        "Position OPEN — filled {:.6} @ {:.6} (fee ${:.4}) · Armed TPs=[{}] SL={}{}",
                        trade.net_qty, trade.entry_price, trade.fee_usdt, tp_summary, sl_summary, speed_suffix
                    ),
                )
                .await;
            }
            "REJECTED" | "CANCELED" | "EXPIRED" => {
                // Already OPEN -> just clean up cid mapping
                if trade.status == "OPEN" && trade.net_qty > 0.0 {
                    let _: redis::RedisResult<()> = redis_conn.hdel(KEY_CID_MAP, &fill.client_order_id).await;
                    return;
                }
                // Partial-fill promotion: if part of the GTC LIMIT order filled before TTL cancel,
                // promote the partial fill into an OPEN position and arm Exit Engine once!
                if trade.status == "PARTIAL" && trade.net_qty > 0.0 {
                    let orig_reserved = trade.notional_usdt;
                    let filled_notional = (trade.entry_price * trade.net_qty).min(orig_reserved);
                    trade.status = "OPEN".to_string();
                    trade.remaining_qty = trade.net_qty;
                    trade.notional_usdt = filled_notional;
                    trade.opened_at = now_sec;

                    if let Some(bot) = bots.get(bot_id) {
                        if let Some(exit) = &bot.execution.exit {
                            let snap = market.get(&trade.symbol).map(|s| s.clone()).unwrap_or_default();
                            if let Some(sl_ast) = &exit.stop_loss_ast {
                                if let Some(sl_px) = snap.eval_math(sl_ast, trade.entry_price) {
                                    if sl_px > 0.0 {
                                        trade.stop_loss_price = Some(sl_px);
                                    }
                                }
                            }
                            if let Some(ts) = &exit.time_stop {
                                trade.ttl_deadline = Some(now_sec + ts.ttl_secs);
                            }
                            if let CompiledTakeProfit::TargetSell {
                                from_signal,
                                fallback_targets,
                            } = &exit.take_profit
                            {
                                if !*from_signal || trade.take_profits.is_empty() {
                                    trade.take_profits = fallback_targets
                                        .iter()
                                        .filter_map(|t| {
                                            snap.eval_math(&t.ast, trade.entry_price).map(|px| {
                                                SignalTarget {
                                                    level: t.level,
                                                    price: px,
                                                    alloc_pct: t.alloc_pct,
                                                }
                                            })
                                        })
                                        .collect();
                                }
                            }
                        }
                    }

                    let _: redis::RedisResult<()> = redis::cmd("HINCRBYFLOAT")
                        .arg(key_bot_wallet(bot_id))
                        .arg("reserved_usdt")
                        .arg(-orig_reserved)
                        .query_async(redis_conn)
                        .await;
                    let _: redis::RedisResult<()> = redis::cmd("HINCRBYFLOAT")
                        .arg(key_bot_wallet(bot_id))
                        .arg("used_usdt")
                        .arg(filled_notional)
                        .query_async(redis_conn)
                        .await;
                    let _: redis::RedisResult<()> = redis_conn.hdel(KEY_CID_MAP, &fill.client_order_id).await;

                    if let Ok(nb) = encode_bin(&trade) {
                        let _: redis::RedisResult<()> = redis_conn
                            .hset(key_live_trades(bot_id), trade_id, nb)
                            .await;
                        let _: redis::RedisResult<()> = redis_conn
                            .sadd(
                                key_live_trades_by_sym(&trade.symbol),
                                format!("{}:{}", bot_id, trade_id),
                            )
                            .await;
                        active_trade_symbols.insert(
                            trade.symbol.to_uppercase().trim_end_matches("USDT").to_string(),
                        );
                    }

                    push_db_event(
                        redis_conn,
                        serde_json::json!({
                            "type": "TRADE_OPENED",
                            "trade_id": trade.trade_id,
                            "entry_price": trade.entry_price,
                            "qty": trade.net_qty,
                            "fee_usdt": trade.fee_usdt,
                            "opened_at": trade.opened_at,
                            "meta": trade_exit_meta(&trade)
                        }),
                    )
                    .await;
                    info!(
                        "✅ [executor] Position OPEN (partial fill after {}) | bot={} | {} qty={:.6} @ {:.6}",
                        fill.status, bot_id, trade.symbol, trade.net_qty, trade.entry_price
                    );
                    crate::wire::emit_bot_log(
                        redis_conn,
                        bot_id,
                        "FILL",
                        "SUCCESS",
                        &trade.symbol,
                        format!(
                            "Position OPEN (partial after TTL) — filled {:.6} @ {:.6}",
                            trade.net_qty, trade.entry_price
                        ),
                    )
                    .await;
                    return;
                }

                let _: redis::RedisResult<()> = redis_conn.hdel(key_live_trades(bot_id), trade_id).await;
                let _: redis::RedisResult<()> = redis_conn.hdel(KEY_CID_MAP, &fill.client_order_id).await;
                let _: redis::RedisResult<()> = redis::cmd("HINCRBYFLOAT")
                    .arg(key_bot_wallet(bot_id))
                    .arg("reserved_usdt")
                    .arg(-trade.notional_usdt)
                    .query_async(redis_conn)
                    .await;
                let _: redis::RedisResult<()> = redis::cmd("HINCRBY")
                    .arg(key_bot_wallet(bot_id))
                    .arg(&sym_field)
                    .arg(-1)
                    .query_async(redis_conn)
                    .await;
                let ttl_cancel_key = format!("zb:lock:cancel:{}", fill.client_order_id);
                let was_ttl_cancel: bool = redis_conn.exists(&ttl_cancel_key).await.unwrap_or(false);
                let fail_reason = if was_ttl_cancel && fill.status == "CANCELED" {
                    "SLIPPAGE_TTL_EXPIRED".to_string()
                } else {
                    fill.error_msg.unwrap_or_else(|| fill.status.clone())
                };
                push_db_event(
                    redis_conn,
                    serde_json::json!({
                        "type": "TRADE_FAILED",
                        "trade_id": trade.trade_id,
                        "reason": fail_reason,
                        "closed_at": now_sec
                    }),
                )
                .await;
                crate::wire::emit_bot_log(
                    redis_conn,
                    bot_id,
                    "ORDER",
                    if was_ttl_cancel { "WARN" } else { "ERROR" },
                    &trade.symbol,
                    if was_ttl_cancel {
                        format!(
                            "Entry canceled after {}s TTL — price stayed above max slippage cap",
                            PROTECTED_MARKET_TTL_SECS
                        )
                    } else {
                        format!("Entry order {} — {}", fill.status, fail_reason)
                    },
                )
                .await;
            }
            _ => {}
        }
    } else if leg == "DCA_ADD" {
        let reserved_dca: f64 = parts.get(3).and_then(|s| s.parse().ok()).unwrap_or(0.0);
        match fill.status.as_str() {
            "FILLED" => {
                // Remove KEY_CID_MAP immediately so duplicate FILLED (WS + REST) never double-merges DCA
                let _: redis::RedisResult<()> =
                    redis_conn.hdel(KEY_CID_MAP, &fill.client_order_id).await;
                apply_blended_dca_fill(
                    &mut trade,
                    fill.executed_price,
                    fill.gross_qty,
                    fill.net_qty,
                    fill.fee_usdt,
                );
                // Re-arm Exit Engine SL/TPs relative to the new blended average entry price
                if let Some(bot) = bots.get(bot_id) {
                    if let Some(exit) = &bot.execution.exit {
                        let snap = market.get(&trade.symbol).map(|s| s.clone()).unwrap_or_default();
                        if let Some(sl_ast) = &exit.stop_loss_ast {
                            if let Some(sl_px) = snap.eval_math(sl_ast, trade.entry_price) {
                                if sl_px > 0.0 {
                                    trade.stop_loss_price = Some(sl_px);
                                }
                            }
                        }
                        if let CompiledTakeProfit::TargetSell {
                            fallback_targets, ..
                        } = &exit.take_profit
                        {
                            if !fallback_targets.is_empty() {
                                trade.take_profits = fallback_targets
                                    .iter()
                                    .filter_map(|t| {
                                        snap.eval_math(&t.ast, trade.entry_price).map(|px| {
                                            SignalTarget {
                                                level: t.level,
                                                price: px,
                                                alloc_pct: t.alloc_pct,
                                            }
                                        })
                                    })
                                    .collect();
                            }
                        }
                    }
                }
                if fill.status == "FILLED" && reserved_dca > 0.0 {
                    let _: redis::RedisResult<()> = redis::cmd("HINCRBYFLOAT")
                        .arg(key_bot_wallet(bot_id))
                        .arg("reserved_usdt")
                        .arg(-reserved_dca)
                        .query_async(redis_conn)
                        .await;
                    let _: redis::RedisResult<()> = redis::cmd("HINCRBYFLOAT")
                        .arg(key_bot_wallet(bot_id))
                        .arg("used_usdt")
                        .arg(reserved_dca)
                        .query_async(redis_conn)
                        .await;
                    let _: redis::RedisResult<()> =
                        redis_conn.hdel(KEY_CID_MAP, &fill.client_order_id).await;
                }
                if let Ok(tbytes) = encode_bin(&trade) {
                    let _: redis::RedisResult<()> = redis_conn
                        .hset(key_live_trades(bot_id), trade_id, tbytes)
                        .await;
                }
                push_db_event(
                    redis_conn,
                    serde_json::json!({
                        "type": "TRADE_AVERAGED",
                        "trade_id": trade.trade_id,
                        "entry_price": trade.entry_price,
                        "qty": trade.net_qty,
                        "remaining_qty": trade.remaining_qty,
                        "notional_usdt": trade.notional_usdt,
                        "fee_usdt": trade.fee_usdt,
                        "meta": trade_exit_meta(&trade),
                        "updated_at": now_sec
                    }),
                )
                .await;
                info!(
                    "📊 [executor] DCA MERGED | bot={} | {} new_avg={:.6} total_qty={:.6}",
                    bot_id, trade.symbol, trade.entry_price, trade.net_qty
                );
            }
            "REJECTED" | "CANCELED" | "EXPIRED" => {
                let _: redis::RedisResult<()> =
                    redis_conn.hdel(KEY_CID_MAP, &fill.client_order_id).await;
                if reserved_dca > 0.0 {
                    let _: redis::RedisResult<()> = redis::cmd("HINCRBYFLOAT")
                        .arg(key_bot_wallet(bot_id))
                        .arg("reserved_usdt")
                        .arg(-reserved_dca)
                        .query_async(redis_conn)
                        .await;
                }
            }
            _ => {}
        }
    } else if fill.status == "FILLED" {
        // Exit leg FILLED -> close trade and release per-bot capital
        let exit_px = if fill.executed_price > 0.0 {
            fill.executed_price
        } else {
            trade.entry_price
        };
        let sold_qty = fill.gross_qty.max(trade.remaining_qty);
        trade.fee_usdt += fill.fee_usdt;
        let gross_pnl = (exit_px - trade.entry_price) * sold_qty;
        let net_pnl = gross_pnl - trade.fee_usdt;
        let pnl_pct = if trade.notional_usdt > 0.0 {
            (net_pnl / trade.notional_usdt) * 100.0
        } else {
            0.0
        };

        let _: redis::RedisResult<()> = redis_conn.hdel(key_live_trades(bot_id), trade_id).await;
        let _: redis::RedisResult<()> = redis_conn
            .srem(
                key_live_trades_by_sym(&trade.symbol),
                format!("{}:{}", bot_id, trade_id),
            )
            .await;
        let _: redis::RedisResult<()> = redis_conn.hdel(KEY_CID_MAP, &fill.client_order_id).await;
        let _: redis::RedisResult<()> = redis::cmd("HINCRBYFLOAT")
            .arg(key_bot_wallet(bot_id))
            .arg("used_usdt")
            .arg(-trade.notional_usdt)
            .query_async(redis_conn)
            .await;
        let _: redis::RedisResult<()> = redis::cmd("HINCRBYFLOAT")
            .arg(key_bot_wallet(bot_id))
            .arg("realized_pnl_usdt")
            .arg(net_pnl)
            .query_async(redis_conn)
            .await;
        let _: redis::RedisResult<()> = redis::cmd("HINCRBY")
            .arg(key_bot_wallet(bot_id))
            .arg(&sym_field)
            .arg(-1)
            .query_async(redis_conn)
            .await;

        let trigger_ts_ms: i64 = parts.get(3).and_then(|s| s.parse().ok()).unwrap_or(0);
        let fill_ts_ms = if fill.ts_ms > 0 {
            fill.ts_ms
        } else {
            chrono::Utc::now().timestamp_millis()
        };
        let exit_latency_ms: Option<i64> = if trigger_ts_ms > 0 && fill_ts_ms >= trigger_ts_ms {
            Some(fill_ts_ms - trigger_ts_ms)
        } else {
            None
        };
        let speed_suffix = exit_latency_ms
            .map(|ms| format!(" · Filled in {}ms", ms))
            .unwrap_or_default();

        push_db_event(
            redis_conn,
            serde_json::json!({
                "type": "TRADE_CLOSED",
                "trade_id": trade.trade_id,
                "exit_price": exit_px,
                "realized_pnl_usdt": net_pnl,
                "realized_pnl_pct": pnl_pct,
                "fee_usdt": trade.fee_usdt,
                "exit_reason": leg,
                "closed_at": now_sec,
                "exit_latency_ms": exit_latency_ms
            }),
        )
        .await;
        info!(
            "🏁 [executor] Position CLOSED | bot={} | {} @ {:.6} | PnL={:+.2} USDT ({:+.2}%) | leg={}{}",
            bot_id, trade.symbol, exit_px, net_pnl, pnl_pct, leg, speed_suffix
        );
        crate::wire::emit_bot_log(
            redis_conn,
            bot_id,
            "EXIT",
            if net_pnl >= 0.0 { "SUCCESS" } else { "WARN" },
            &trade.symbol,
            format!(
                "Position CLOSED ({}) @ {:.6} | PnL {:+.2} USDT ({:+.2}%) | fee ${:.4}{}",
                leg, exit_px, net_pnl, pnl_pct, trade.fee_usdt, speed_suffix
            ),
        )
        .await;

        if let Some(bot_snap) = bots.get(bot_id).map(|b| b.clone()) {
            maybe_trigger_global_stop_loss(&bot_snap, bots, market, redis_conn, true).await;
        }
    } else if matches!(fill.status.as_str(), "REJECTED" | "CANCELED" | "EXPIRED") {
        let _: redis::RedisResult<()> = redis_conn.hdel(KEY_CID_MAP, &fill.client_order_id).await;
        let err_lc = fill
            .error_msg
            .as_deref()
            .unwrap_or("")
            .to_lowercase();
        if err_lc.contains("insufficient balance") || err_lc.contains("-2010") {
            let fallback_px = if fill.executed_price > 0.0 {
                fill.executed_price
            } else {
                trade.entry_price
            };
            close_trade_externally(
                bot_id,
                trade_id,
                &mut trade,
                fallback_px,
                "exchange reported insufficient balance on exit",
                redis_conn,
            )
            .await;
        } else {
            // Transient rejection/cancel -> revert to OPEN so exit engine can retry cleanly
            trade.status = "OPEN".to_string();
            if let Ok(nb) = encode_bin(&trade) {
                let _: redis::RedisResult<()> = redis_conn
                    .hset(key_live_trades(bot_id), trade_id, nb)
                    .await;
            }
            warn!(
                "⚠️ [executor] Exit {} for bot={} {} ({}) — reverted to OPEN for retry",
                fill.status,
                bot_id,
                trade.symbol,
                fill.error_msg.as_deref().unwrap_or(&fill.status)
            );
        }
    }
}

/// Cleanly closes a Spot position that was sold or moved externally on the exchange,
/// releasing `used_usdt` and `open:<symbol>` so the bot never gets stuck.
async fn close_trade_externally(
    bot_id: &str,
    trade_id: &str,
    trade: &mut LiveTrade,
    exit_px: f64,
    detail: &str,
    redis_conn: &mut redis::aio::ConnectionManager,
) {
    let now_sec = chrono::Utc::now().timestamp();
    let final_px = if exit_px > 0.0 { exit_px } else { trade.entry_price };
    let qty = trade.remaining_qty.max(trade.net_qty);
    let gross_pnl = (final_px - trade.entry_price) * qty;
    let net_pnl = gross_pnl - trade.fee_usdt;
    let pnl_pct = if trade.notional_usdt > 0.0 {
        (net_pnl / trade.notional_usdt) * 100.0
    } else {
        0.0
    };
    let sym_field = format!("open:{}", trade.symbol);

    let _: redis::RedisResult<()> = redis_conn.hdel(key_live_trades(bot_id), trade_id).await;
    let _: redis::RedisResult<()> = redis_conn
        .srem(
            key_live_trades_by_sym(&trade.symbol),
            format!("{}:{}", bot_id, trade_id),
        )
        .await;
    let _: redis::RedisResult<()> = redis::cmd("HINCRBYFLOAT")
        .arg(key_bot_wallet(bot_id))
        .arg("used_usdt")
        .arg(-trade.notional_usdt)
        .query_async(redis_conn)
        .await;
    let _: redis::RedisResult<()> = redis::cmd("HINCRBYFLOAT")
        .arg(key_bot_wallet(bot_id))
        .arg("realized_pnl_usdt")
        .arg(net_pnl)
        .query_async(redis_conn)
        .await;
    let _: redis::RedisResult<()> = redis::cmd("HINCRBY")
        .arg(key_bot_wallet(bot_id))
        .arg(&sym_field)
        .arg(-1)
        .query_async(redis_conn)
        .await;

    push_db_event(
        redis_conn,
        serde_json::json!({
            "type": "TRADE_CLOSED",
            "trade_id": trade.trade_id,
            "exit_price": final_px,
            "realized_pnl_usdt": net_pnl,
            "realized_pnl_pct": pnl_pct,
            "fee_usdt": trade.fee_usdt,
            "exit_reason": "CLOSED_EXTERNALLY",
            "closed_at": now_sec
        }),
    )
    .await;

    warn!(
        "🔄 [executor] Position CLOSED_EXTERNALLY | bot={} | {} @ {:.6} | PnL={:+.2} USDT ({:+.2}%) | {}",
        bot_id, trade.symbol, final_px, net_pnl, pnl_pct, detail
    );
    crate::wire::emit_bot_log(
        redis_conn,
        bot_id,
        "EXIT",
        "WARN",
        &trade.symbol,
        format!(
            "Position closed externally on exchange ({}) @ {:.6} · est. PnL {:+.2} USDT ({:+.2}%)",
            detail, final_px, net_pnl, pnl_pct
        ),
    )
    .await;
}

/// Reconciles open Spot trades for `(cred_id, symbol)` after a real-time exchange balance drop
/// or manual SELL. Uses Exact-Qty match first (within 2%), then FIFO (oldest open trade first).
async fn handle_external_reconcile(
    payload: &[u8],
    market: &DashMap<String, MarketSnap>,
    active_trade_symbols: &DashSet<String>,
    redis_conn: &mut redis::aio::ConnectionManager,
) {
    let Ok(ev) = serde_json::from_slice::<ExternalReconcileEvent>(payload) else {
        return;
    };
    let sym = ev.symbol.to_uppercase();
    if sym.is_empty() || ev.cred_id.is_empty() {
        return;
    }

    let members: Vec<String> = redis_conn
        .smembers(key_live_trades_by_sym(&sym))
        .await
        .unwrap_or_default();
    if members.is_empty() {
        active_trade_symbols.remove(&sym);
        return;
    }

    let mut open_trades: Vec<(String, String, LiveTrade)> = Vec::new();
    for m in &members {
        let Some((bot_id, trade_id)) = m.split_once(':') else { continue };
        let Ok(Some(raw)) = redis_conn
            .hget::<_, _, Option<Vec<u8>>>(key_live_trades(bot_id), trade_id)
            .await
        else {
            continue;
        };
        let Ok(t) = decode_bin::<LiveTrade>(&raw) else { continue };
        if t.status == "OPEN" && t.cred_id == ev.cred_id && t.remaining_qty > 0.0 {
            open_trades.push((bot_id.to_string(), trade_id.to_string(), t));
        }
    }
    if open_trades.is_empty() {
        return;
    }

    let total_bot_qty: f64 = open_trades.iter().map(|(_, _, t)| t.remaining_qty).sum();
    // Exchange still covers all open bot positions (with 0.5% fee-dust tolerance) -> do nothing
    if ev.exchange_total_qty >= total_bot_qty * 0.995 {
        return;
    }

    let mkt_px = market
        .get(&sym)
        .map(|s| if s.bid > 0.0 { s.bid } else { s.price })
        .filter(|p| *p > 0.0)
        .unwrap_or(0.0);
    let ref_px = if ev.manual_fill_price > 0.0 {
        ev.manual_fill_price
    } else {
        mkt_px
    };

    let detail = if let Some(ref oid) = ev.manual_order_id {
        if !oid.is_empty() {
            format!("manual exchange order #{}", oid)
        } else {
            "external balance change".to_string()
        }
    } else {
        "external balance change".to_string()
    };

    // Dust threshold: below $1.00 notional or <= 1e-8 qty
    let is_dust = |qty: f64, px: f64| -> bool {
        qty <= 1e-8 || (px > 0.0 && qty * px < 1.0)
    };

    // Case 1: Exchange holds dust / zero -> close ALL open trades for this cred_id + symbol
    if is_dust(ev.exchange_total_qty, ref_px) {
        for (bot_id, trade_id, mut trade) in open_trades {
            let px = if ref_px > 0.0 { ref_px } else { trade.entry_price };
            close_trade_externally(&bot_id, &trade_id, &mut trade, px, &detail, redis_conn).await;
        }
        return;
    }

    // Case 2: Partial shortfall across 1+ bots -> Exact-Qty match first, then FIFO (oldest first)
    let mut shortfall = (total_bot_qty - ev.exchange_total_qty).max(0.0);

    // 2a. Exact-Qty match (within 2% tolerance) if triggered by a manual SELL fill
    if ev.manual_sold_qty > 0.0 {
        if let Some(pos) = open_trades.iter().position(|(_, _, t)| {
            t.remaining_qty > 0.0
                && (t.remaining_qty - ev.manual_sold_qty).abs() / t.remaining_qty <= 0.02
        }) {
            let (bot_id, trade_id, mut trade) = open_trades.remove(pos);
            let px = if ref_px > 0.0 { ref_px } else { trade.entry_price };
            shortfall = (shortfall - trade.remaining_qty).max(0.0);
            close_trade_externally(&bot_id, &trade_id, &mut trade, px, &detail, redis_conn).await;
        }
    }

    // 2b. FIFO (oldest opened_at first) for any remaining shortfall
    open_trades.sort_by_key(|(_, _, t)| t.opened_at);
    let now_sec = chrono::Utc::now().timestamp();
    for (bot_id, trade_id, mut trade) in open_trades {
        if shortfall <= 1e-8 {
            break;
        }
        let px = if ref_px > 0.0 { ref_px } else { trade.entry_price };
        let after_qty = (trade.remaining_qty - shortfall).max(0.0);
        if shortfall >= trade.remaining_qty * 0.98 || is_dust(after_qty, px) {
            shortfall = (shortfall - trade.remaining_qty).max(0.0);
            close_trade_externally(&bot_id, &trade_id, &mut trade, px, &detail, redis_conn).await;
        } else {
            let prev_qty = trade.remaining_qty;
            trade.remaining_qty = after_qty;
            if let Ok(nb) = encode_bin(&trade) {
                let _: redis::RedisResult<()> = redis_conn
                    .hset(key_live_trades(&bot_id), &trade_id, nb)
                    .await;
            }
            push_db_event(
                redis_conn,
                serde_json::json!({
                    "type": "TRADE_UPDATED",
                    "trade_id": trade.trade_id,
                    "entry_price": trade.entry_price,
                    "qty": trade.net_qty,
                    "remaining_qty": trade.remaining_qty,
                    "notional_usdt": trade.notional_usdt,
                    "fee_usdt": trade.fee_usdt,
                    "meta": trade_exit_meta(&trade),
                    "updated_at": now_sec
                }),
            )
            .await;
            crate::wire::emit_bot_log(
                redis_conn,
                &bot_id,
                "EXIT",
                "WARN",
                &trade.symbol,
                format!(
                    "Adjusted open qty from {:.6} to {:.6} {} due to external exchange balance change",
                    prev_qty, after_qty, trade.symbol
                ),
            )
            .await;
            shortfall = 0.0;
        }
    }
}

/// In-memory per-symbol open-trade cache (2s TTL + instant invalidation on any fill/exit/force-close/rearm).
/// Eliminates per-tick Redis `SMEMBERS` + `HGET` RTT during high-frequency price updates while staying 100% drift-proof.
type OpenTradesCache = DashMap<String, (std::time::Instant, Vec<LiveTrade>)>;

async fn check_open_trades_for_symbol(
    sym: &str,
    closed_tf: Option<TimeframeId>,
    bots: &DashMap<String, CompiledBotExec>,
    market: &DashMap<String, MarketSnap>,
    active_trade_symbols: &DashSet<String>,
    open_trades_cache: &OpenTradesCache,
    redis_conn: &mut redis::aio::ConnectionManager,
) {
    // O(1) zero-Redis fast path: skip on 1,700+ ticks/sec when no trade is open on `sym`.
    if !active_trade_symbols.contains(sym) {
        return;
    }

    let cached_trades: Option<Vec<LiveTrade>> = open_trades_cache.get(sym).and_then(|entry| {
        if entry.0.elapsed() < Duration::from_secs(2) {
            Some(entry.1.clone())
        } else {
            None
        }
    });

    let trades_for_sym: Vec<LiveTrade> = if let Some(list) = cached_trades {
        list
    } else {
        let members: Vec<String> = redis_conn
            .smembers(key_live_trades_by_sym(sym))
            .await
            .unwrap_or_default();
        if members.is_empty() {
            active_trade_symbols.remove(sym);
            open_trades_cache.remove(sym);
            return;
        }
        let mut loaded = Vec::with_capacity(members.len());
        for m in members {
            let Some((b_id, t_id)) = m.split_once(':') else {
                continue;
            };
            if let Ok(Some(bytes)) = redis_conn
                .hget::<_, _, Option<Vec<u8>>>(key_live_trades(b_id), t_id)
                .await
            {
                if let Ok(t) = decode_bin::<LiveTrade>(&bytes) {
                    loaded.push(t);
                }
            }
        }
        if loaded.is_empty() {
            active_trade_symbols.remove(sym);
            open_trades_cache.remove(sym);
            return;
        }
        open_trades_cache.insert(sym.to_string(), (std::time::Instant::now(), loaded.clone()));
        loaded
    };

    let Some(snap_ref) = market.get(sym) else {
        return;
    };
    let snap = snap_ref.clone();
    drop(snap_ref);
    let now_sec = chrono::Utc::now().timestamp();
    let mut cache_dirty = false;

    for mut trade in trades_for_sym {
        let bot_id_owned = trade.bot_id.clone();
        let trade_id_owned = trade.trade_id.clone();
        let bot_id = bot_id_owned.as_str();
        let trade_id = trade_id_owned.as_str();
        let Some(bot_ref) = bots.get(bot_id) else {
            continue;
        };
        let has_global_sl = bot_ref
            .global_stop_loss
            .as_ref()
            .is_some_and(|g| g.enabled && g.max_loss_usdt > 0.0);
        let bot_for_gsl = if has_global_sl && snap.price < trade.entry_price {
            Some(bot_ref.clone())
        } else {
            None
        };
        let Some(exit_plan) = bot_ref.execution.exit.clone() else {
            drop(bot_ref);
            if let Some(b) = bot_for_gsl {
                maybe_trigger_global_stop_loss(&b, bots, market, redis_conn, false).await;
            }
            continue;
        };
        drop(bot_ref);

        if let Some(b) = bot_for_gsl {
            maybe_trigger_global_stop_loss(&b, bots, market, redis_conn, false).await;
        }

        let prev_trailing_active = trade.trailing_activated;
        let prev_floor = trade.trailing_floor_price;
        let prev_peak = trade.peak_price;
        let decision = evaluate_exit_decision(&mut trade, &exit_plan, &snap, closed_tf, now_sec);

        if let Some(dec) = decision {
            cache_dirty = true;
            // Atomic Redis lock so duplicate ticks can NEVER double-sell
            let acquired: Option<String> = redis::cmd("SET")
                .arg(key_close_lock(trade_id))
                .arg("1")
                .arg("NX")
                .arg("EX")
                .arg(30)
                .query_async(redis_conn)
                .await
                .ok()
                .flatten();
            if acquired.is_none() {
                continue;
            }

            // Clamp sell qty to real account free base balance; if exchange balance is dust/zero, reconcile externally
            let free_base: Option<f64> = redis_conn
                .hget(key_account_balance(&trade.cred_id), &trade.symbol)
                .await
                .ok()
                .flatten();
            if let Some(fb) = free_base {
                if fb <= 1e-8 || (snap.price > 0.0 && fb * snap.price < 1.0) {
                    close_trade_externally(
                        bot_id,
                        trade_id,
                        &mut trade,
                        if snap.bid > 0.0 { snap.bid } else { snap.price },
                        "zero/dust balance on exchange at exit trigger",
                        redis_conn,
                    )
                    .await;
                    continue;
                }
            }
            let safe_qty = match free_base {
                Some(fb) if fb > 0.0 => dec.sell_qty.min(fb),
                _ => dec.sell_qty,
            };

            trade.status = "CLOSING".to_string();
            if let Some(lvl) = dec.tp_level {
                trade.tp_filled_levels.push(lvl);
            }
            if let Ok(nb) = encode_bin(&trade) {
                let _: redis::RedisResult<()> = redis_conn
                    .hset(key_live_trades(bot_id), trade_id, nb)
                    .await;
            }

            let short_id = trade_id.replace('-', "");
            let exit_cid = format!("zb_{}_X", &short_id[..16]);
            let trigger_ts_ms = chrono::Utc::now().timestamp_millis();
            let _: redis::RedisResult<()> = redis_conn
                .hset(
                    KEY_CID_MAP,
                    &exit_cid,
                    format!("{}:{}:{}:{}", bot_id, trade_id, dec.leg, trigger_ts_ms),
                )
                .await;

            let effective_exit_type = if dec.leg == "SL" && exit_plan.market_for_stop_loss {
                crate::workflow::exec_ir::ExitOrderType::Market
            } else {
                exit_plan.exit_order_type
            };

            let (exit_order_type_str, exit_limit_price) = match effective_exit_type {
                crate::workflow::exec_ir::ExitOrderType::Market => ("MARKET".to_string(), None),
                crate::workflow::exec_ir::ExitOrderType::LimitIoc => {
                    let floor_px = compute_protected_sell_price(
                        &trade.symbol,
                        snap.price,
                        exit_plan.exit_max_slippage_pct,
                        exit_plan.exit_buffer_ticks,
                        redis_conn,
                    )
                    .await;
                    ("LIMIT_IOC".to_string(), Some(floor_px))
                }
                crate::workflow::exec_ir::ExitOrderType::LimitGtc => {
                    let floor_px = compute_protected_sell_price(
                        &trade.symbol,
                        snap.price,
                        exit_plan.exit_max_slippage_pct,
                        exit_plan.exit_buffer_ticks,
                        redis_conn,
                    )
                    .await;
                    ("LIMIT".to_string(), Some(floor_px))
                }
            };

            push_db_event(
                redis_conn,
                serde_json::json!({
                    "type": "ORDER_CREATED",
                    "trade_id": trade.trade_id,
                    "bot_id": trade.bot_id,
                    "user_id": trade.user_id,
                    "cred_id": trade.cred_id,
                    "exchange": trade.exchange,
                    "symbol": trade.symbol,
                    "side": "SELL",
                    "order_type": exit_order_type_str,
                    "leg": dec.leg,
                    "client_order_id": exit_cid,
                    "price": exit_limit_price.unwrap_or(snap.price),
                    "qty": safe_qty,
                    "created_at": now_sec
                }),
            )
            .await;

            let cmd = TransporterCommand::PlaceOrder {
                v: WIRE_VERSION,
                trade_id: trade.trade_id.clone(),
                bot_id: trade.bot_id.clone(),
                user_id: trade.user_id.clone(),
                cred_id: trade.cred_id.clone(),
                exchange: trade.exchange.clone(),
                symbol: trade.symbol.clone(),
                side: "SELL".to_string(),
                order_type: exit_order_type_str.clone(),
                leg: dec.leg.clone(),
                client_order_id: exit_cid.clone(),
                qty: Some(safe_qty),
                quote_qty: None,
                price: exit_limit_price,
                ts_ms: chrono::Utc::now().timestamp_millis(),
            };
            if let Ok(cbytes) = encode_bin(&cmd) {
                xadd_bin(redis_conn, STREAM_TRANSPORTER_CMD, STREAM_EXEC_MAXLEN, &cbytes).await;
            }

            // Auto-cancel resting LIMIT GTC exits after `exit_gtc_ttl_secs` so they never stay stuck (Live & Demo)
            if effective_exit_type == crate::workflow::exec_ir::ExitOrderType::LimitGtc
                && exit_plan.exit_gtc_ttl_secs > 0
            {
                let mut cancel_conn = redis_conn.clone();
                let c_trade_id = trade.trade_id.clone();
                let c_bot_id = trade.bot_id.clone();
                let c_user_id = trade.user_id.clone();
                let c_cred_id = trade.cred_id.clone();
                let c_exchange = trade.exchange.clone();
                let c_symbol = trade.symbol.clone();
                let c_cid = exit_cid.clone();
                let ttl_secs = exit_plan.exit_gtc_ttl_secs;
                tokio::spawn(async move {
                    tokio::time::sleep(std::time::Duration::from_secs(ttl_secs)).await;
                    let still_open: Option<String> = cancel_conn
                        .hget(KEY_CID_MAP, &c_cid)
                        .await
                        .ok()
                        .flatten();
                    if still_open.is_some() {
                        let cancel_cmd = TransporterCommand::CancelOrder {
                            v: WIRE_VERSION,
                            trade_id: c_trade_id,
                            bot_id: c_bot_id,
                            user_id: c_user_id,
                            cred_id: c_cred_id,
                            exchange: c_exchange,
                            symbol: c_symbol,
                            client_order_id: c_cid,
                        };
                        if let Ok(cb) = encode_bin(&cancel_cmd) {
                            xadd_bin(&mut cancel_conn, STREAM_TRANSPORTER_CMD, STREAM_EXEC_MAXLEN, &cb).await;
                        }
                    }
                });
            }

            info!(
                "🚨 [executor] Exit triggered | bot={} | {} | {} | type={} | qty={:.6}",
                bot_id, sym, dec.reason, exit_order_type_str, safe_qty
            );
            crate::wire::emit_bot_log(
                redis_conn,
                bot_id,
                "EXIT",
                if dec.leg == "SL" { "WARN" } else { "SUCCESS" },
                &trade.symbol,
                format!(
                    "Exit triggered ({}) · {} · selling {:.6}",
                    dec.leg, dec.reason, safe_qty
                ),
            )
            .await;
        } else if trade.trailing_activated != prev_trailing_active
            || trade.trailing_floor_price != prev_floor
            || (trade.peak_price - prev_peak).abs() > 1e-12
        {
            cache_dirty = true;
            // Persist updated peak / trailing floor back to Redis
            if let Ok(nb) = encode_bin(&trade) {
                let _: redis::RedisResult<()> = redis_conn
                    .hset(key_live_trades(bot_id), trade_id, nb)
                    .await;
            }
            if trade.trailing_activated && !prev_trailing_active {
                info!(
                    "🎯 [executor] Trailing ACTIVATED | bot={} | {} | peak={:.6} | floor={:?}",
                    bot_id, sym, trade.peak_price, trade.trailing_floor_price
                );
                push_db_event(
                    redis_conn,
                    serde_json::json!({
                        "type": "TRADE_META_UPDATED",
                        "trade_id": trade.trade_id,
                        "meta": trade_exit_meta(&trade)
                    }),
                )
                .await;
                let floor_label = trade
                    .trailing_floor_price
                    .map(|f| {
                        let locked = if trade.entry_price > 0.0 {
                            ((f - trade.entry_price) / trade.entry_price) * 100.0
                        } else {
                            0.0
                        };
                        format!("{:.6} ({:+.2}% locked)", f, locked)
                    })
                    .unwrap_or_else(|| "pending".to_string());
                crate::wire::emit_bot_log(
                    redis_conn,
                    bot_id,
                    "EXIT",
                    "SUCCESS",
                    &trade.symbol,
                    format!(
                        "Trailing Stop ARMED · peak {:.6} · floor {}",
                        trade.peak_price, floor_label
                    ),
                )
                .await;
            } else if trade.trailing_floor_price != prev_floor {
                if let Some(floor_px) = trade.trailing_floor_price {
                    let moved_enough = prev_floor
                        .map(|pf| pf <= 0.0 || ((floor_px - pf) / pf).abs() >= 0.001)
                        .unwrap_or(true);
                    info!(
                        "📈 [executor] Trailing floor ratcheted | bot={} | {} | {:?} -> {:.6} (peak={:.6})",
                        bot_id, sym, prev_floor, floor_px, trade.peak_price
                    );
                    push_db_event(
                        redis_conn,
                        serde_json::json!({
                            "type": "TRADE_META_UPDATED",
                            "trade_id": trade.trade_id,
                            "meta": trade_exit_meta(&trade)
                        }),
                    )
                    .await;
                    if moved_enough {
                        let locked = if trade.entry_price > 0.0 {
                            ((floor_px - trade.entry_price) / trade.entry_price) * 100.0
                        } else {
                            0.0
                        };
                        crate::wire::emit_bot_log(
                            redis_conn,
                            bot_id,
                            "EXIT",
                            "INFO",
                            &trade.symbol,
                            format!(
                                "Trailing Stop raised -> floor {:.6} ({:+.2}% locked · peak {:.6})",
                                floor_px, locked, trade.peak_price
                            ),
                        )
                        .await;
                    }
                }
            }
        }
    }

    if cache_dirty {
        open_trades_cache.remove(sym);
    }
}

/// Auto-cancel `PENDING` Limit Orders (including slippage-capped Market BUY GTC orders)
/// whose age exceeds `ttl_secs`.
async fn sweep_expired_limit_orders(
    bots: &DashMap<String, CompiledBotExec>,
    redis_conn: &mut redis::aio::ConnectionManager,
) {
    let now_sec = chrono::Utc::now().timestamp();
    let bot_specs: Vec<(String, u64)> = bots
        .iter()
        .filter_map(|entry| match &entry.value().execution.entry.order {
            CompiledOrderSpec::Limit { ttl_secs, .. } => {
                Some((entry.key().clone(), (*ttl_secs).max(5)))
            }
            CompiledOrderSpec::Market { .. } => {
                Some((entry.key().clone(), PROTECTED_MARKET_TTL_SECS))
            }
        })
        .collect();

    for (bot_id, ttl_secs) in bot_specs {
        let Ok(raw_trades) = redis_conn
            .hgetall::<_, HashMap<String, Vec<u8>>>(key_live_trades(&bot_id))
            .await
        else {
            continue;
        };
        for (_, tbytes) in raw_trades {
            let Ok(trade) = decode_bin::<LiveTrade>(&tbytes) else {
                continue;
            };
            if (trade.status != "PENDING" && trade.status != "PARTIAL") || trade.entry_order_type != "LIMIT" {
                continue;
            }
            if now_sec - trade.opened_at < ttl_secs as i64 {
                continue;
            }
            let lock_key = format!("zb:lock:cancel:{}", trade.entry_client_order_id);
            let locked: Option<String> = redis::cmd("SET")
                .arg(&lock_key)
                .arg("1")
                .arg("NX")
                .arg("EX")
                .arg(60)
                .query_async(redis_conn)
                .await
                .ok()
                .flatten();
            if locked.is_none() {
                continue;
            }
            let cmd = TransporterCommand::CancelOrder {
                v: WIRE_VERSION,
                trade_id: trade.trade_id.clone(),
                bot_id: trade.bot_id.clone(),
                user_id: trade.user_id.clone(),
                cred_id: trade.cred_id.clone(),
                exchange: trade.exchange.clone(),
                symbol: trade.symbol.clone(),
                client_order_id: trade.entry_client_order_id.clone(),
            };
            if let Ok(cbytes) = encode_bin(&cmd) {
                xadd_bin(redis_conn, STREAM_TRANSPORTER_CMD, STREAM_EXEC_MAXLEN, &cbytes).await;
                info!(
                    "⌛ [executor] Auto-canceling expired LIMIT order {} ({}s >= {}s) | bot={} {}",
                    trade.entry_client_order_id,
                    now_sec - trade.opened_at,
                    ttl_secs,
                    trade.bot_id,
                    trade.symbol
                );
            }
        }
    }
}

/// Handles a manual Force-Close command published from Next.js `/api/bots/trading`.
async fn handle_force_close(
    payload: &[u8],
    market: &DashMap<String, MarketSnap>,
    redis_conn: &mut redis::aio::ConnectionManager,
) {
    let Ok(val) = serde_json::from_slice::<serde_json::Value>(payload) else {
        return;
    };
    let Some(bot_id) = val.get("bot_id").and_then(|v| v.as_str()) else {
        return;
    };
    let Some(trade_id) = val.get("trade_id").and_then(|v| v.as_str()) else {
        return;
    };
    let reason = val
        .get("reason")
        .and_then(|v| v.as_str())
        .unwrap_or("MANUAL_CLOSE")
        .to_string();

    let raw: Option<Vec<u8>> = redis_conn
        .hget(key_live_trades(bot_id), trade_id)
        .await
        .ok()
        .flatten();
    let Some(bytes) = raw else {
        warn!(
            "⚠️ [executor] Force-close: live trade {}:{} not found in Redis — reconciling Postgres row as CLOSED",
            bot_id, trade_id
        );
        push_db_event(
            redis_conn,
            serde_json::json!({
                "type": "TRADE_CLOSED",
                "trade_id": trade_id,
                "bot_id": bot_id,
                "exit_price": 0.0,
                "realized_pnl_usdt": 0.0,
                "realized_pnl_pct": 0.0,
                "fee_usdt": 0.0,
                "exit_reason": "MANUAL_RECONCILED",
                "closed_at": chrono::Utc::now().timestamp()
            }),
        )
        .await;
        return;
    };
    let Ok(mut trade) = decode_bin::<LiveTrade>(&bytes) else {
        warn!(
            "⚠️ [executor] Force-close ignored: failed to decode LiveTrade {}:{}",
            bot_id, trade_id
        );
        return;
    };
    // Allow Force-Close on both OPEN and stuck CLOSING trades (30s close_lock still prevents double-sells)
    if (trade.status != "OPEN" && trade.status != "CLOSING") || trade.remaining_qty <= 0.0 {
        warn!(
            "⚠️ [executor] Force-close ignored for {}:{} (status={}, rem_qty={:.6})",
            bot_id, trade_id, trade.status, trade.remaining_qty
        );
        return;
    }

    let acquired: Option<String> = redis::cmd("SET")
        .arg(key_close_lock(trade_id))
        .arg("1")
        .arg("NX")
        .arg("EX")
        .arg(30)
        .query_async(redis_conn)
        .await
        .ok()
        .flatten();
    if acquired.is_none() {
        warn!(
            "⚠️ [executor] Force-close skipped for {}:{} — 30s close_lock already active",
            bot_id, trade_id
        );
        return;
    }

    let cur_px = market
        .get(&trade.symbol)
        .map(|s| s.price)
        .filter(|p| *p > 0.0)
        .unwrap_or(trade.entry_price);
    let free_base: Option<f64> = redis_conn
        .hget(key_account_balance(&trade.cred_id), &trade.symbol)
        .await
        .ok()
        .flatten();
    if let Some(fb) = free_base {
        if fb <= 1e-8 || (cur_px > 0.0 && fb * cur_px < 1.0) {
            close_trade_externally(
                bot_id,
                trade_id,
                &mut trade,
                cur_px,
                "zero/dust balance on exchange at manual close",
                redis_conn,
            )
            .await;
            return;
        }
    }
    let safe_qty = match free_base {
        Some(fb) if fb > 0.0 => trade.remaining_qty.min(fb),
        _ => trade.remaining_qty,
    };

    trade.status = "CLOSING".to_string();
    if let Ok(nb) = encode_bin(&trade) {
        let _: redis::RedisResult<()> = redis_conn
            .hset(key_live_trades(bot_id), trade_id, nb)
            .await;
    }

    let now_sec = chrono::Utc::now().timestamp();
    let short_id = trade_id.replace('-', "");
    let exit_cid = format!("zb_{}_M", &short_id[..16]);
    let trigger_ts_ms = chrono::Utc::now().timestamp_millis();
    let _: redis::RedisResult<()> = redis_conn
        .hset(
            KEY_CID_MAP,
            &exit_cid,
            format!("{}:{}:{}:{}", bot_id, trade_id, reason, trigger_ts_ms),
        )
        .await;

    push_db_event(
        redis_conn,
        serde_json::json!({
            "type": "ORDER_CREATED",
            "trade_id": trade.trade_id,
            "bot_id": trade.bot_id,
            "user_id": trade.user_id,
            "cred_id": trade.cred_id,
            "exchange": trade.exchange,
            "symbol": trade.symbol,
            "side": "SELL",
            "order_type": "MARKET",
            "leg": reason,
            "client_order_id": exit_cid,
            "price": cur_px,
            "qty": safe_qty,
            "created_at": now_sec
        }),
    )
    .await;

    let cmd = TransporterCommand::PlaceOrder {
        v: WIRE_VERSION,
        trade_id: trade.trade_id.clone(),
        bot_id: trade.bot_id.clone(),
        user_id: trade.user_id.clone(),
        cred_id: trade.cred_id.clone(),
        exchange: trade.exchange.clone(),
        symbol: trade.symbol.clone(),
        side: "SELL".to_string(),
        order_type: "MARKET".to_string(),
        leg: reason.clone(),
        client_order_id: exit_cid,
        qty: Some(safe_qty),
        quote_qty: None,
        price: None,
        ts_ms: chrono::Utc::now().timestamp_millis(),
    };
    if let Ok(cbytes) = encode_bin(&cmd) {
        xadd_bin(redis_conn, STREAM_TRANSPORTER_CMD, STREAM_EXEC_MAXLEN, &cbytes).await;
        info!(
            "🛑 [executor] Dispatched MANUAL Force-Close SELL | bot={} | {} qty={:.6} reason={}",
            bot_id, trade.symbol, safe_qty, reason
        );
        crate::wire::emit_bot_log(
            redis_conn,
            bot_id,
            "EXIT",
            "WARN",
            &trade.symbol,
            format!("Manual Force-Close MARKET SELL dispatched (qty {:.6})", safe_qty),
        )
        .await;
    }
}

/// Re-evaluates SL, TP ladder, and Time-Stop TTL on all currently `OPEN` trades
/// whenever a bot's Execution workflow is edited and hot-reloaded.
async fn rearm_open_trades_for_bots(
    bots: &DashMap<String, CompiledBotExec>,
    market: &DashMap<String, MarketSnap>,
    redis_conn: &mut redis::aio::ConnectionManager,
) {
    let plans: Vec<(String, Option<CompiledExitPlan>)> = bots
        .iter()
        .map(|e| (e.key().clone(), e.value().execution.exit.clone()))
        .collect();

    for (bot_id, exit_opt) in plans {
        let all_trades: HashMap<String, Vec<u8>> = redis_conn
            .hgetall(key_live_trades(&bot_id))
            .await
            .unwrap_or_default();
        if all_trades.is_empty() {
            continue;
        }

        for (trade_id, raw) in all_trades {
            let Ok(mut trade) = decode_bin::<LiveTrade>(&raw) else {
                continue;
            };
            if trade.status != "OPEN" || trade.entry_price <= 0.0 {
                continue;
            }

            let snap = market
                .get(&trade.symbol)
                .map(|s| s.clone())
                .unwrap_or_default();

            let prev_sl = trade.stop_loss_price;
            let prev_ttl = trade.ttl_deadline;
            let prev_tps: Vec<(u8, i64, Option<i64>)> = trade
                .take_profits
                .iter()
                .map(|t| {
                    (
                        t.level,
                        (t.price * 1e8).round() as i64,
                        t.alloc_pct.map(|p| (p * 100.0).round() as i64),
                    )
                })
                .collect();

            if let Some(exit) = &exit_opt {
                // 1. Stop-Loss
                trade.stop_loss_price = exit.stop_loss_ast.as_ref().and_then(|ast| {
                    snap.eval_math(ast, trade.entry_price)
                        .filter(|px| *px > 0.0 && px.is_finite())
                });

                // 2. Time-Stop TTL (anchored to trade.opened_at)
                trade.ttl_deadline = exit
                    .time_stop
                    .as_ref()
                    .map(|ts| trade.opened_at + ts.ttl_secs);

                // 3. Take-Profit ladder
                match &exit.take_profit {
                    CompiledTakeProfit::TargetSell {
                        from_signal,
                        fallback_targets,
                    } => {
                        if !*from_signal || trade.take_profits.is_empty() {
                            trade.take_profits = fallback_targets
                                .iter()
                                .filter_map(|t| {
                                    snap.eval_math(&t.ast, trade.entry_price)
                                        .filter(|px| *px > 0.0 && px.is_finite())
                                        .map(|px| SignalTarget {
                                            level: t.level,
                                            price: px,
                                            alloc_pct: t.alloc_pct,
                                        })
                                })
                                .collect();
                        }
                    }
                    CompiledTakeProfit::None
                    | CompiledTakeProfit::TrailingStop { .. }
                    | CompiledTakeProfit::IndicatorExit { .. } => {
                        trade.take_profits.clear();
                    }
                }
            } else {
                trade.stop_loss_price = None;
                trade.ttl_deadline = None;
                trade.take_profits.clear();
            }

            let next_tps: Vec<(u8, i64, Option<i64>)> = trade
                .take_profits
                .iter()
                .map(|t| {
                    (
                        t.level,
                        (t.price * 1e8).round() as i64,
                        t.alloc_pct.map(|p| (p * 100.0).round() as i64),
                    )
                })
                .collect();

            let sl_changed = match (prev_sl, trade.stop_loss_price) {
                (Some(a), Some(b)) => (a - b).abs() > 1e-10,
                (None, None) => false,
                _ => true,
            };
            let changed = sl_changed || prev_ttl != trade.ttl_deadline || prev_tps != next_tps;

            if changed {
                if let Ok(nb) = encode_bin(&trade) {
                    let _: redis::RedisResult<()> = redis_conn
                        .hset(key_live_trades(&bot_id), &trade_id, nb)
                        .await;
                }
                push_db_event(
                    redis_conn,
                    serde_json::json!({
                        "type": "TRADE_META_UPDATED",
                        "trade_id": trade.trade_id,
                        "meta": trade_exit_meta(&trade)
                    }),
                )
                .await;

                let tp_summary = if trade.take_profits.is_empty() {
                    "none".to_string()
                } else {
                    trade
                        .take_profits
                        .iter()
                        .map(|t| format!("TP{}={:.6}({:.0}%)", t.level, t.price, t.alloc_pct.unwrap_or(100.0)))
                        .collect::<Vec<_>>()
                        .join(", ")
                };
                info!(
                    "🔄 [executor] Re-armed OPEN trade {} | bot={} | SL={:?} | TPs=[{}] | TTL={:?}",
                    trade.symbol, bot_id, trade.stop_loss_price, tp_summary, trade.ttl_deadline
                );
                crate::wire::emit_bot_log(
                    redis_conn,
                    &bot_id,
                    "EXIT",
                    "INFO",
                    &trade.symbol,
                    format!(
                        "Workflow updated — re-armed SL={:?} · TPs=[{}] · TTL={:?}",
                        trade.stop_loss_price, tp_summary, trade.ttl_deadline
                    ),
                )
                .await;
            }
        }
    }
}

static GLOBAL_SL_TICK_THROTTLE: std::sync::OnceLock<DashMap<String, std::time::Instant>> =
    std::sync::OnceLock::new();

/// Evaluates a bot's Global Stop-Loss (realized PnL + live unrealized PnL across OPEN trades).
/// If breached, pauses the bot immediately, notifies `db_worker` (Postgres + WS + Telegram),
/// and optionally dispatches `Force-Close` for all OPEN trades (`CloseAndPause`).
async fn maybe_trigger_global_stop_loss(
    bot: &CompiledBotExec,
    bots: &DashMap<String, CompiledBotExec>,
    market: &DashMap<String, MarketSnap>,
    redis_conn: &mut redis::aio::ConnectionManager,
    force_check: bool,
) {
    let Some(ref gsl) = bot.global_stop_loss else {
        return;
    };
    if !gsl.enabled || !gsl.max_loss_usdt.is_finite() || gsl.max_loss_usdt <= 0.0 {
        return;
    }
    if !force_check {
        let throttle = GLOBAL_SL_TICK_THROTTLE.get_or_init(DashMap::new);
        if let Some(last) = throttle.get(&bot.bot_id) {
            if last.elapsed() < Duration::from_secs(3) {
                return;
            }
        }
        throttle.insert(bot.bot_id.clone(), std::time::Instant::now());
        if throttle.len() > 2000 {
            throttle.retain(|_, ts| ts.elapsed() < Duration::from_secs(60));
        }
    }

    let realized_pnl: f64 = redis::cmd("HGET")
        .arg(key_bot_wallet(&bot.bot_id))
        .arg("realized_pnl_usdt")
        .query_async::<Option<String>>(redis_conn)
        .await
        .ok()
        .flatten()
        .and_then(|s| s.parse().ok())
        .unwrap_or(0.0);

    let trades_raw: HashMap<String, Vec<u8>> = redis::cmd("HGETALL")
        .arg(key_live_trades(&bot.bot_id))
        .query_async(redis_conn)
        .await
        .unwrap_or_default();
    let mut unrealized_pnl = 0.0_f64;
    let mut open_trade_ids: Vec<String> = Vec::new();
    for bytes in trades_raw.values() {
        if let Ok(t) = decode_bin::<LiveTrade>(bytes) {
            if t.status == "OPEN" && t.remaining_qty > 0.0 && t.entry_price > 0.0 {
                open_trade_ids.push(t.trade_id.clone());
                let sym = t.symbol.to_uppercase().trim_end_matches("USDT").to_string();
                let live_px = market
                    .get(&sym)
                    .map(|m| if m.bid > 0.0 { m.bid } else { m.price })
                    .unwrap_or(t.entry_price);
                if live_px > 0.0 {
                    unrealized_pnl += (live_px - t.entry_price) * t.remaining_qty;
                }
            }
        }
    }

    let net_equity_pnl = realized_pnl + unrealized_pnl;
    if net_equity_pnl > -gsl.max_loss_usdt {
        return;
    }

    let lock_key = format!("zb:lock:global_sl:{}", bot.bot_id);
    let acquired: Option<String> = redis::cmd("SET")
        .arg(&lock_key)
        .arg("1")
        .arg("NX")
        .arg("EX")
        .arg(60)
        .query_async(redis_conn)
        .await
        .ok()
        .flatten();
    if acquired.is_none() {
        return;
    }

    // Immediately pull bot from active execution memory & Redis so zero new buys can fire,
    // and set a 5m Redis tombstone so `workflow_parser` cannot resurrect it while `db_worker` commits PAUSED.
    bots.remove(&bot.bot_id);
    let _: redis::RedisResult<()> = redis::cmd("HDEL")
        .arg(KEY_BOTS_EXEC)
        .arg(&bot.bot_id)
        .query_async(redis_conn)
        .await;
    let _: redis::RedisResult<()> = redis::cmd("SET")
        .arg(format!("zb:bot:gsl_paused:{}", bot.bot_id))
        .arg("1")
        .arg("EX")
        .arg(300)
        .query_async(redis_conn)
        .await;

    let action_label = match gsl.action {
        crate::workflow::exec_ir::GlobalStopLossAction::CloseAndPause => "CLOSE_AND_PAUSE",
        crate::workflow::exec_ir::GlobalStopLossAction::PauseOnly => "PAUSE_ONLY",
    };
    warn!(
        "🛑 [executor] GLOBAL STOP-LOSS triggered for bot={} | net_pnl={:+.2} USDT (limit=-{:.2} USDT) | action={}",
        bot.bot_id, net_equity_pnl, gsl.max_loss_usdt, action_label
    );
    crate::wire::emit_bot_log(
        redis_conn,
        &bot.bot_id,
        "EXIT",
        "WARN",
        "GLOBAL_SL",
        format!(
            "Global Stop-Loss triggered ({:+.2} USDT <= -{:.2} USDT limit) — bot PAUSED ({})",
            net_equity_pnl, gsl.max_loss_usdt, action_label
        ),
    )
    .await;

    push_db_event(
        redis_conn,
        serde_json::json!({
            "type": "BOT_STATUS_CHANGED",
            "bot_id": &bot.bot_id,
            "user_id": &bot.user_id,
            "status": "PAUSED",
            "reason": format!(
                "GLOBAL_STOP_LOSS:{:.2}:{:.2}:{}",
                net_equity_pnl, gsl.max_loss_usdt, action_label
            )
        }),
    )
    .await;

    if gsl.action == crate::workflow::exec_ir::GlobalStopLossAction::CloseAndPause {
        for tid in open_trade_ids {
            let cmd_payload = serde_json::json!({
                "bot_id": &bot.bot_id,
                "trade_id": tid,
                "reason": "GLOBAL_STOP_LOSS"
            });
            let _: redis::RedisResult<()> = redis_conn
                .publish(CH_FORCE_CLOSE, cmd_payload.to_string())
                .await;
        }
    }
}

async fn hydrate_active_trade_symbols(
    redis_conn: &mut redis::aio::ConnectionManager,
    bots: &DashMap<String, CompiledBotExec>,
    active_trade_symbols: &DashSet<String>,
) {
    let mut fresh: std::collections::HashSet<String> = std::collections::HashSet::new();
    let bot_ids: Vec<String> = bots.iter().map(|e| e.key().clone()).collect();
    for bot_id in bot_ids {
        let Ok(raw_trades) = redis_conn
            .hgetall::<_, HashMap<String, Vec<u8>>>(key_live_trades(&bot_id))
            .await
        else {
            continue;
        };
        for (_, tbytes) in raw_trades {
            if let Ok(trade) = decode_bin::<LiveTrade>(&tbytes) {
                if trade.status == "OPEN" {
                    let sym = trade.symbol.to_uppercase().trim_end_matches("USDT").to_string();
                    active_trade_symbols.insert(sym.clone());
                    fresh.insert(sym);
                }
            }
        }
    }
    // Atomically prune any stale symbols that no longer have an OPEN trade across active bots
    active_trade_symbols.retain(|sym| fresh.contains(sym));
}

pub async fn run() {
    let redis_url = env::var("REDIS_URL").unwrap_or_else(|_| "redis://127.0.0.1:6379/0".to_string());
    let client = redis::Client::open(redis_url.as_str()).expect("Invalid REDIS_URL");
    let mut cmd_conn = client
        .get_connection_manager()
        .await
        .expect("Failed to connect Redis");

    let bots: Arc<DashMap<String, CompiledBotExec>> = Arc::new(DashMap::new());
    let market: Arc<DashMap<String, MarketSnap>> = Arc::new(DashMap::new());
    let active_trade_symbols: Arc<DashSet<String>> = Arc::new(DashSet::new());
    load_all_bot_execs(&mut cmd_conn, &bots).await;
    hydrate_active_trade_symbols(&mut cmd_conn, &bots, &active_trade_symbols).await;
    if let Some(init_bill) = load_billing_config(&mut cmd_conn).await {
        info!(
            "💳 [executor] Loaded live billing config | tiers={} | enforce={}",
            init_bill.exec_fee_tiers.len(),
            init_bill.enforce_credits
        );
        set_live_billing_config(Some(init_bill));
    } else {
        set_live_billing_config(None);
        warn!("⛔ [executor] zb:billing:config not set in Admin — fail-closed for new entries until published!");
    }

    info!(
        "⚡ [ZADBOLT executor] Pure-Redis Strategy Brain ready | bots={} | active_trade_symbols={}",
        bots.len(),
        active_trade_symbols.len()
    );

    // Durable Redis Stream consumer for FillEvents (`zb:xstream:exec:fills`) — zero missed fills on restart.
    // IMPORTANT: Uses its own dedicated Redis connection so `XREADGROUP BLOCK` NEVER stalls `cmd_conn`.
    let open_trades_cache: Arc<OpenTradesCache> = Arc::new(DashMap::new());
    {
        let f_client = client.clone();
        let mut ack_conn = cmd_conn.clone();
        let bots_f = Arc::clone(&bots);
        let market_f = Arc::clone(&market);
        let active_syms_f = Arc::clone(&active_trade_symbols);
        let cache_f = Arc::clone(&open_trades_cache);
        tokio::spawn(async move {
            const GRP: &str = "executors";
            const CONSUMER: &str = "executor_1";
            let mut stream_conn = match f_client.get_connection_manager().await {
                Ok(c) => c,
                Err(e) => {
                    error!("❌ [executor] Dedicated fill-stream Redis connect failed: {}", e);
                    return;
                }
            };
            xgroup_ensure(&mut stream_conn, STREAM_EXEC_FILLS, GRP).await;
            let mut draining_pending = true;
            info!(
                "⚡ [executor] Consuming durable Redis Stream {} (group={})",
                STREAM_EXEC_FILLS, GRP
            );
            loop {
                let start_id = if draining_pending { "0" } else { ">" };
                let block_ms = if draining_pending { 0 } else { 2000 };
                match xread_group_bytes(
                    &mut stream_conn,
                    STREAM_EXEC_FILLS,
                    GRP,
                    CONSUMER,
                    "data",
                    start_id,
                    50,
                    block_ms,
                )
                .await
                {
                    Ok(entries) if !entries.is_empty() => {
                        let mut acked: Vec<String> = Vec::with_capacity(entries.len());
                        for (entry_id, bytes) in entries {
                            if let Ok(fill) = decode_bin::<FillEvent>(&bytes) {
                                if fill.v == WIRE_VERSION {
                                    let sym_up = fill.symbol.to_uppercase().trim_end_matches("USDT").to_string();
                                    handle_fill_event(
                                        fill,
                                        &bots_f,
                                        &market_f,
                                        &active_syms_f,
                                        &mut ack_conn,
                                    )
                                    .await;
                                    cache_f.remove(&sym_up);
                                }
                            }
                            acked.push(entry_id);
                        }
                        xack_ids(&mut ack_conn, STREAM_EXEC_FILLS, GRP, &acked).await;
                    }
                    Ok(_) => {
                        if draining_pending {
                            draining_pending = false;
                        }
                    }
                    Err(e) => {
                        warn!("⚠️ [executor] Fill XREADGROUP error: {}", e);
                        xgroup_ensure(&mut stream_conn, STREAM_EXEC_FILLS, GRP).await;
                        tokio::time::sleep(Duration::from_secs(2)).await;
                    }
                }
            }
        });
    }

    // Dedicated Priority Command PubSub task: isolates Force-Close, Buy Intents, External Reconcile,
    // and config reloads from high-frequency market ticks (eliminates head-of-line blocking!).
    {
        let p_client = client.clone();
        let mut p_cmd_conn = cmd_conn.clone();
        let bots_p = Arc::clone(&bots);
        let market_p = Arc::clone(&market);
        let active_syms_p = Arc::clone(&active_trade_symbols);
        let cache_p = Arc::clone(&open_trades_cache);
        tokio::spawn(async move {
            loop {
                let mut pubsub = match p_client.get_async_pubsub().await {
                    Ok(p) => p,
                    Err(e) => {
                        error!("❌ [executor] Priority PubSub connect failed: {}. Retrying in 2s...", e);
                        tokio::time::sleep(Duration::from_secs(2)).await;
                        continue;
                    }
                };
                for ch in [
                    CH_BOTS_EXEC_UPDATED,
                    CH_BILLING_CONFIG_UPDATED,
                    CH_EXECUTION_INTENTS,
                    CH_FORCE_CLOSE,
                    CH_EXTERNAL_RECONCILE,
                ] {
                    let _ = pubsub.subscribe(ch).await;
                }
                info!("⚡ [executor] Dedicated Priority Command PubSub active (Force-Close / Intents / Config)");
                let mut stream = pubsub.on_message();
                let mut limit_sweep_iv = tokio::time::interval(Duration::from_secs(5));
                limit_sweep_iv.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

                loop {
                    let msg = tokio::select! {
                        _ = limit_sweep_iv.tick() => {
                            sweep_expired_limit_orders(&bots_p, &mut p_cmd_conn).await;
                            continue;
                        }
                        maybe_msg = stream.next() => match maybe_msg {
                            Some(m) => m,
                            None => break,
                        }
                    };
                    let ch = msg.get_channel_name();
                    let payload = msg.get_payload_bytes();

                    if ch == CH_BOTS_EXEC_UPDATED {
                        load_all_bot_execs(&mut p_cmd_conn, &bots_p).await;
                        hydrate_active_trade_symbols(&mut p_cmd_conn, &bots_p, &active_syms_p).await;
                        rearm_open_trades_for_bots(&bots_p, &market_p, &mut p_cmd_conn).await;
                        cache_p.clear();
                        continue;
                    }
                    if ch == CH_BILLING_CONFIG_UPDATED {
                        if let Some(cfg) = load_billing_config(&mut p_cmd_conn).await {
                            info!(
                                "🔄 [executor] Hot-reloaded billing config | tiers={} | enforce={}",
                                cfg.exec_fee_tiers.len(),
                                cfg.enforce_credits
                            );
                            set_live_billing_config(Some(cfg));
                        } else {
                            set_live_billing_config(None);
                            warn!("⛔ [executor] zb:billing:config cleared — fail-closed for new entries!");
                        }
                        continue;
                    }
                    if ch == CH_EXECUTION_INTENTS {
                        if let Ok(intent) = decode_bin::<BotSignalIntent>(payload) {
                            if intent.v == WIRE_VERSION {
                                let sym_up = intent.symbol.to_uppercase().trim_end_matches("USDT").to_string();
                                handle_signal_intent(intent, &bots_p, &market_p, &mut p_cmd_conn).await;
                                cache_p.remove(&sym_up);
                            }
                        }
                        continue;
                    }
                    if ch == CH_FORCE_CLOSE {
                        handle_force_close(payload, &market_p, &mut p_cmd_conn).await;
                        cache_p.clear();
                        continue;
                    }
                    if ch == CH_EXTERNAL_RECONCILE {
                        handle_external_reconcile(payload, &market_p, &active_syms_p, &mut p_cmd_conn).await;
                        cache_p.clear();
                        continue;
                    }
                }

                warn!("⚠️ [executor] Priority PubSub disconnected. Reconnecting in 2s...");
                tokio::time::sleep(Duration::from_secs(2)).await;
            }
        });
    }

    // Dedicated Market-Data PubSub loop (high-frequency price ticks, klines, and indicator frames)
    loop {
        let mut pubsub = match client.get_async_pubsub().await {
            Ok(p) => p,
            Err(e) => {
                error!("❌ [executor] Market PubSub connect failed: {}. Retrying in 2s...", e);
                tokio::time::sleep(Duration::from_secs(2)).await;
                continue;
            }
        };

        for ch in [
            CH_PRICE_UPDATES,
            CH_KLINES_CLOSED,
            CH_INDEX_UPDATES,
        ] {
            let _ = pubsub.subscribe(ch).await;
        }

        let mut stream = pubsub.on_message();
        while let Some(msg) = stream.next().await {
            let ch = msg.get_channel_name();
            let payload = msg.get_payload_bytes();

            if ch == CH_PRICE_UPDATES {
                if let Ok(tick) = decode_bin::<PriceTick>(payload) {
                    let sym = tick.symbol.to_uppercase().trim_end_matches("USDT").to_string();
                    let mid = (tick.bid + tick.ask) * 0.5;
                    let mut entry = market.entry(sym.clone()).or_default();
                    entry.price = mid;
                    entry.bid = tick.bid;
                    entry.ask = tick.ask;
                    drop(entry);
                    check_open_trades_for_symbol(
                        &sym,
                        None,
                        &bots,
                        &market,
                        &active_trade_symbols,
                        &open_trades_cache,
                        &mut cmd_conn,
                    )
                    .await;
                }
                continue;
            }
            if ch == CH_KLINES_CLOSED {
                if let Ok(ev) = decode_bin::<KlineClosedEvent>(payload) {
                    let sym = ev.symbol.to_uppercase().trim_end_matches("USDT").to_string();
                    let mut entry = market.entry(sym.clone()).or_default();
                    entry.price = ev.bar.close;
                    entry.klines.insert(ev.tf, ev.bar);
                    drop(entry);
                    check_open_trades_for_symbol(
                        &sym,
                        Some(ev.tf),
                        &bots,
                        &market,
                        &active_trade_symbols,
                        &open_trades_cache,
                        &mut cmd_conn,
                    )
                    .await;
                }
                continue;
            }
            if ch == CH_INDEX_UPDATES {
                if let Ok(frame) = decode_bin::<TimeframeFrame>(payload) {
                    let sym = frame.symbol.to_uppercase().trim_end_matches("USDT").to_string();
                    let tf = frame.tf;
                    let mut entry = market.entry(sym.clone()).or_default();
                    entry.price = frame.close_price;
                    if let Some(prev) = entry.frames.insert(tf, frame) {
                        entry.prev_frames.insert(tf, prev);
                    }
                    drop(entry);
                    check_open_trades_for_symbol(
                        &sym,
                        Some(tf),
                        &bots,
                        &market,
                        &active_trade_symbols,
                        &open_trades_cache,
                        &mut cmd_conn,
                    )
                    .await;
                }
            }
        }

        warn!("⚠️ [executor] Market PubSub disconnected. Reconnecting in 2s...");
        tokio::time::sleep(Duration::from_secs(2)).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_trade(entry: f64) -> LiveTrade {
        LiveTrade {
            trade_id: "t1".to_string(),
            bot_id: "b1".to_string(),
            user_id: "u1".to_string(),
            cred_id: "c1".to_string(),
            exchange: "binance".to_string(),
            symbol: "SOL".to_string(),
            side: "BUY".to_string(),
            status: "OPEN".to_string(),
            entry_order_type: "MARKET".to_string(),
            entry_client_order_id: "zb_1_E".to_string(),
            entry_price: entry,
            gross_qty: 1.0,
            net_qty: 0.999,
            remaining_qty: 0.999,
            notional_usdt: entry,
            fee_usdt: 0.1,
            stop_loss_price: Some(entry * 0.985),
            take_profits: vec![],
            tp_filled_levels: vec![],
            trailing_activated: false,
            trailing_floor_price: None,
            peak_price: entry,
            opened_at: 1000,
            ttl_deadline: Some(4600),
        }
    }

    #[test]
    fn hard_sl_takes_priority_and_fixed_staircase_trails() {
        let mut t = sample_trade(100.0);
        let plan = CompiledExitPlan {
            take_profit: CompiledTakeProfit::TrailingStop {
                mode: TrailingStopMode::FixedStaircase {
                    rungs_pct: vec![1.0, 2.0, 3.0],
                },
                activation_step_pct: 1.0,
                use_initial_stop: true,
                timing: ExitCheckTiming::Tick,
                candle_tf: TimeframeId::M1,
            },
            stop_loss_ast: None,
            time_stop: Some(crate::workflow::exec_ir::CompiledTimeStop {
                ttl_secs: 3600,
                condition: TtlCondition::ExitIfUnderwater,
            }),
            smart_exit_slots: vec![],
            exit_order_type: crate::workflow::exec_ir::ExitOrderType::LimitIoc,
            exit_buffer_ticks: 3,
            exit_max_slippage_pct: 0.5,
            exit_gtc_ttl_secs: 30,
            market_for_stop_loss: true,
        };

        // Price climbs to 102.5 (+2.5%) -> activates and locks floor at +1.0% (101.0)
        let snap_up = MarketSnap { price: 102.5, bid: 102.5, ask: 102.5, ..Default::default() };
        assert!(evaluate_exit_decision(&mut t, &plan, &snap_up, None, 1100).is_none());
        assert!(t.trailing_activated);
        assert!((t.trailing_floor_price.unwrap() - 101.0).abs() < 1e-6);

        // Price pulls back to 100.9 -> triggers TRAILING_STOP
        let snap_pull = MarketSnap { price: 100.9, bid: 100.9, ask: 100.9, ..Default::default() };
        let dec = evaluate_exit_decision(&mut t, &plan, &snap_pull, None, 1200).unwrap();
        assert_eq!(dec.leg, "TRAILING");

        // Hard SL check on fresh trade
        let mut t2 = sample_trade(100.0);
        let snap_sl = MarketSnap { price: 98.4, bid: 98.4, ask: 98.4, ..Default::default() };
        let dec2 = evaluate_exit_decision(&mut t2, &plan, &snap_sl, None, 1200).unwrap();
        assert_eq!(dec2.leg, "SL");

        // TTL EXIT_IF_UNDERWATER: does NOT exit in profit, DOES exit underwater
        let mut t3 = sample_trade(100.0);
        let snap_profit = MarketSnap { price: 100.5, bid: 100.5, ask: 100.5, ..Default::default() };
        assert!(evaluate_exit_decision(&mut t3, &plan, &snap_profit, None, 5000).is_none());
        let snap_loss = MarketSnap { price: 99.5, bid: 99.5, ask: 99.5, ..Default::default() };
        let dec3 = evaluate_exit_decision(&mut t3, &plan, &snap_loss, None, 5000).unwrap();
        assert_eq!(dec3.leg, "TIME_STOP");
    }

    #[test]
    fn merge_average_dca_recalculates_blended_entry_price() {
        let mut trade = sample_trade(100.0);
        trade.net_qty = 1.0;
        trade.remaining_qty = 1.0;
        // Initial trade: 1.0 qty @ $100.00 -> add 3.0 qty @ $90.00 -> blended avg = $92.50
        apply_blended_dca_fill(&mut trade, 90.0, 3.0, 3.0, 0.27);
        assert!((trade.entry_price - 92.5).abs() < 1e-6);
        assert!((trade.net_qty - 4.0).abs() < 1e-6);
        assert!((trade.remaining_qty - 4.0).abs() < 1e-6);
    }
}
