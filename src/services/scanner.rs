use crate::wire::{
    decode_bin, encode_bin, key_funnel_active, ArmedSetup, BotSignalIntent, FastDepthTick,
    KlineBar, KlineClosedEvent, PlannedEntryZone, PriceTick, SignalEvent, SignalKind,
    SignalTarget, TimeframeFrame, TimeframeId, WatcherRoute, xadd_json, CH_BOTS_EXEC_UPDATED,
    CH_EXECUTION_INTENTS, CH_FAST_DEPTH, CH_FUNNEL_SETUP, CH_INDEX_UPDATES, CH_KLINES_CLOSED,
    CH_PRICE_UPDATES, CH_SIGNALS, CH_WORKFLOWS_COMPILED, KEY_BOTS_ROUTES, KEY_WORKFLOWS_COMPILED,
    STREAM_DB_EVENTS, STREAM_DB_MAXLEN, STREAM_USAGE_EVENTS, STREAM_USAGE_MAXLEN, WIRE_VERSION,
    KEY_CREDITS, CH_BILLING_CONFIG_UPDATED, load_billing_config,
};
use std::sync::atomic::{AtomicBool, AtomicI64, Ordering};

static LIVE_BILLING_READY: AtomicBool = AtomicBool::new(false);
static LIVE_SIGNAL_COST_MICRO_USD: AtomicI64 = AtomicI64::new(0);
static LIVE_ENFORCE_CREDITS: AtomicBool = AtomicBool::new(true);
use crate::workflow::ir::{
    Combinator, CompareOp, CompiledGridMode, CompiledNodeKind, CompiledOperand, CompiledRule,
    CompiledTrigger, CompiledWatcher, GridSpacingMode, MarketField, SymbolScope, ValueRef,
};
use dashmap::DashMap;
use futures_util::StreamExt;
use redis::AsyncCommands;
use std::collections::{HashMap, VecDeque};
use std::env;
use std::sync::Arc;
use tracing::{error, info, warn};
use uuid::Uuid;

/// Normalize any incoming exchange symbol (e.g. `"btcusdt"`, `"BTCUSDT"`, `"BTC"`) to uppercase base (`"BTC"`).
#[inline]
pub fn normalize_symbol(raw: &str) -> String {
    let up = raw.trim().to_uppercase();
    up.strip_suffix("USDT").unwrap_or(&up).to_string()
}

/// Zero-Redis-GET in-memory market snapshot for a single symbol.
#[derive(Debug, Default, Clone)]
pub struct SymbolState {
    pub exchange: String,
    pub price: Option<PriceTick>,
    pub depth: Option<FastDepthTick>,
    pub klines: HashMap<TimeframeId, KlineBar>,
    pub current_frames: HashMap<TimeframeId, TimeframeFrame>,
    pub prev_frames: HashMap<TimeframeId, TimeframeFrame>,
    /// Armed Setup signal price injected by `entry_scanner` (referenced as `watch.price` / `setup.price`).
    pub setup_price: Option<f64>,
    /// Armed Setup suggested entry prices injected by `entry_scanner` (`watch.entry1` -> idx 0, ...).
    pub watch_entries: Vec<f64>,
}

impl SymbolState {
    pub fn mid_price(&self, trigger_tf: Option<TimeframeId>) -> Option<f64> {
        if let Some(p) = &self.price {
            let mid = (p.bid + p.ask) * 0.5;
            if mid.is_finite() && mid > 0.0 {
                return Some(mid);
            }
        }
        if let Some(tf) = trigger_tf {
            if let Some(f) = self.current_frames.get(&tf) {
                if f.close_price.is_finite() && f.close_price > 0.0 {
                    return Some(f.close_price);
                }
            }
            if let Some(k) = self.klines.get(&tf) {
                if k.close.is_finite() && k.close > 0.0 {
                    return Some(k.close);
                }
            }
        }
        for f in self.current_frames.values() {
            if f.close_price.is_finite() && f.close_price > 0.0 {
                return Some(f.close_price);
            }
        }
        for k in self.klines.values() {
            if k.close.is_finite() && k.close > 0.0 {
                return Some(k.close);
            }
        }
        None
    }

    pub fn spread_pct(&self) -> Option<f64> {
        if let Some(d) = &self.depth {
            if d.spread_pct.is_finite() {
                return Some(d.spread_pct);
            }
        }
        if let Some(p) = &self.price {
            if p.bid > 0.0 && p.ask >= p.bid {
                return Some((p.ask - p.bid) / p.bid * 100.0);
            }
        }
        None
    }

    fn active_kline(&self, trigger_tf: Option<TimeframeId>) -> Option<&KlineBar> {
        if let Some(tf) = trigger_tf {
            if let Some(k) = self.klines.get(&tf) {
                return Some(k);
            }
        }
        self.klines
            .get(&TimeframeId::M1)
            .or_else(|| self.klines.values().next())
    }

    pub fn resolve_ref(
        &self,
        vref: &ValueRef,
        use_prev: bool,
        trigger_tf: Option<TimeframeId>,
    ) -> Option<f64> {
        let val = match vref {
            ValueRef::Market(mf) => match mf {
                MarketField::Price => self.mid_price(trigger_tf)?,
                MarketField::Bid => self.price.as_ref()?.bid,
                MarketField::Ask => self.price.as_ref()?.ask,
                MarketField::SpreadPct => self.spread_pct()?,
                MarketField::Obi => self.depth.as_ref()?.obi,
                MarketField::BidDepthUsd => self.depth.as_ref()?.bid_depth_usd,
                MarketField::AskDepthUsd => self.depth.as_ref()?.ask_depth_usd,
                MarketField::Open => self.active_kline(trigger_tf)?.open,
                MarketField::High => self.active_kline(trigger_tf)?.high,
                MarketField::Low => self.active_kline(trigger_tf)?.low,
                MarketField::Close => self
                    .active_kline(trigger_tf)
                    .map(|k| k.close)
                    .or_else(|| self.mid_price(trigger_tf))?,
                MarketField::Volume => self.active_kline(trigger_tf)?.volume,
                MarketField::TakerBuyVolume => self.active_kline(trigger_tf)?.taker_buy_vol,
                MarketField::TakerSellVolume => self.active_kline(trigger_tf)?.taker_sell_vol,
                MarketField::SetupPrice => self.setup_price?,
                MarketField::WatchEntry(idx) => *self.watch_entries.get(*idx)?,
            },
            ValueRef::Indicator { tf, slot_idx } => {
                let frame = if use_prev {
                    self.prev_frames.get(tf)?
                } else {
                    self.current_frames.get(tf)?
                };
                *frame.values.get(*slot_idx)?
            }
        };
        if val.is_finite() {
            Some(val)
        } else {
            None
        }
    }
}

/// Pre-indexed in-memory registry of active `CompiledWatcher` workflows.
#[derive(Default)]
pub struct WorkflowRegistry {
    workflows: HashMap<String, Arc<CompiledWatcher>>,
    price_tick_all: Vec<Arc<CompiledWatcher>>,
    price_tick_by_symbol: HashMap<String, Vec<Arc<CompiledWatcher>>>,
    candle_close_all: HashMap<TimeframeId, Vec<Arc<CompiledWatcher>>>,
    candle_close_by_tf_symbol: HashMap<(TimeframeId, String), Vec<Arc<CompiledWatcher>>>,
}

impl WorkflowRegistry {
    pub fn len(&self) -> usize {
        self.workflows.len()
    }

    pub fn contains(&self, workflow_id: &str) -> bool {
        self.workflows.contains_key(workflow_id)
    }

    pub fn upsert(&mut self, wf: CompiledWatcher) {
        self.workflows.insert(wf.workflow_id.clone(), Arc::new(wf));
        self.rebuild_indexes();
    }

    pub fn remove(&mut self, workflow_id: &str) {
        if self.workflows.remove(workflow_id).is_some() {
            self.rebuild_indexes();
        }
    }

    pub fn replace_all(&mut self, list: Vec<CompiledWatcher>) {
        self.workflows.clear();
        for wf in list {
            self.workflows.insert(wf.workflow_id.clone(), Arc::new(wf));
        }
        self.rebuild_indexes();
    }

    fn rebuild_indexes(&mut self) {
        self.price_tick_all.clear();
        self.price_tick_by_symbol.clear();
        self.candle_close_all.clear();
        self.candle_close_by_tf_symbol.clear();

        for wf in self.workflows.values() {
            match &wf.trigger {
                CompiledTrigger::PriceTick { .. } => match &wf.symbols {
                    SymbolScope::All => self.price_tick_all.push(Arc::clone(wf)),
                    SymbolScope::AllowList(syms) => {
                        for sym in syms {
                            self.price_tick_by_symbol
                                .entry(normalize_symbol(sym))
                                .or_default()
                                .push(Arc::clone(wf));
                        }
                    }
                },
                CompiledTrigger::CandleClose { tf } => match &wf.symbols {
                    SymbolScope::All => {
                        self.candle_close_all
                            .entry(*tf)
                            .or_default()
                            .push(Arc::clone(wf));
                    }
                    SymbolScope::AllowList(syms) => {
                        for sym in syms {
                            self.candle_close_by_tf_symbol
                                .entry((*tf, normalize_symbol(sym)))
                                .or_default()
                                .push(Arc::clone(wf));
                        }
                    }
                },
                CompiledTrigger::Schedule { .. } | CompiledTrigger::WatchSignal { .. } => {
                    // Scheduled workflows use timer ticks; WatchSignal is owned exclusively by `entry_scanner`.
                }
            }
        }
    }

    pub fn matching_price_tick(&self, symbol: &str) -> Vec<Arc<CompiledWatcher>> {
        let mut out = Vec::new();
        out.extend(self.price_tick_all.iter().cloned());
        if let Some(list) = self.price_tick_by_symbol.get(symbol) {
            out.extend(list.iter().cloned());
        }
        out
    }

    pub fn matching_candle_close(
        &self,
        tf: TimeframeId,
        symbol: &str,
    ) -> Vec<Arc<CompiledWatcher>> {
        let mut out = Vec::new();
        if let Some(list) = self.candle_close_all.get(&tf) {
            out.extend(list.iter().cloned());
        }
        if let Some(list) = self.candle_close_by_tf_symbol.get(&(tf, symbol.to_string())) {
            out.extend(list.iter().cloned());
        }
        out
    }
}

fn eval_operand_num(
    op: &CompiledOperand,
    state: &SymbolState,
    use_prev: bool,
    trigger_tf: Option<TimeframeId>,
) -> Option<f64> {
    match op {
        CompiledOperand::Number(n) => Some(*n),
        CompiledOperand::Ref(r) => state.resolve_ref(r, use_prev, trigger_tf),
        CompiledOperand::Math(ast) => {
            let base = state.mid_price(trigger_tf).unwrap_or(0.0);
            ast.eval(base, &|r| state.resolve_ref(r, use_prev, trigger_tf))
        }
        CompiledOperand::Text(t) => t.trim().parse::<f64>().ok().filter(|v| v.is_finite()),
    }
}

fn eval_rule(
    rule: &CompiledRule,
    state: &SymbolState,
    trigger_tf: Option<TimeframeId>,
) -> bool {
    match rule.op {
        CompareOp::CrossesAbove => {
            let Some(cur_l) = eval_operand_num(&rule.left, state, false, trigger_tf) else {
                return false;
            };
            let Some(cur_r) = eval_operand_num(&rule.right, state, false, trigger_tf) else {
                return false;
            };
            let Some(prev_l) = eval_operand_num(&rule.left, state, true, trigger_tf) else {
                return false;
            };
            let Some(prev_r) = eval_operand_num(&rule.right, state, true, trigger_tf) else {
                return false;
            };
            prev_l <= prev_r && cur_l > cur_r
        }
        CompareOp::CrossesBelow => {
            let Some(cur_l) = eval_operand_num(&rule.left, state, false, trigger_tf) else {
                return false;
            };
            let Some(cur_r) = eval_operand_num(&rule.right, state, false, trigger_tf) else {
                return false;
            };
            let Some(prev_l) = eval_operand_num(&rule.left, state, true, trigger_tf) else {
                return false;
            };
            let Some(prev_r) = eval_operand_num(&rule.right, state, true, trigger_tf) else {
                return false;
            };
            prev_l >= prev_r && cur_l < cur_r
        }
        CompareOp::In | CompareOp::NotIn => {
            let matched = match (&rule.left, &rule.right) {
                (CompiledOperand::Text(l), CompiledOperand::Text(r)) => r
                    .split(',')
                    .map(|s| s.trim())
                    .any(|item| item.eq_ignore_ascii_case(l.trim())),
                _ => {
                    let l = eval_operand_num(&rule.left, state, false, trigger_tf);
                    let r = eval_operand_num(&rule.right, state, false, trigger_tf);
                    match (l, r) {
                        (Some(lv), Some(rv)) => (lv - rv).abs() < 1e-9,
                        _ => false,
                    }
                }
            };
            if matches!(rule.op, CompareOp::In) {
                matched
            } else {
                !matched
            }
        }
        _ => {
            let Some(l) = eval_operand_num(&rule.left, state, false, trigger_tf) else {
                return false;
            };
            let Some(r) = eval_operand_num(&rule.right, state, false, trigger_tf) else {
                return false;
            };
            match rule.op {
                CompareOp::Gt => l > r,
                CompareOp::Gte => l >= r,
                CompareOp::Lt => l < r,
                CompareOp::Lte => l <= r,
                CompareOp::Eq => (l - r).abs() < 1e-9,
                CompareOp::Neq => (l - r).abs() >= 1e-9,
                _ => false,
            }
        }
    }
}

fn eval_rules(
    combinator: Combinator,
    rules: &[CompiledRule],
    state: &SymbolState,
    trigger_tf: Option<TimeframeId>,
) -> bool {
    if rules.is_empty() {
        return true;
    }
    match combinator {
        Combinator::And => rules.iter().all(|r| eval_rule(r, state, trigger_tf)),
        Combinator::Or => rules.iter().any(|r| eval_rule(r, state, trigger_tf)),
    }
}

/// Evaluate a compiled watcher DAG against the in-memory `SymbolState` with O(1) lookups.
/// Uses State-Latch (Edge-Trigger) dedup keyed by `(exchange, workflow_id, symbol, side)`:
/// emits ONCE when conditions transition `false -> true`, suppresses while `true`, and re-arms on `false`.
pub fn evaluate_watcher(
    wf: &CompiledWatcher,
    symbol: &str,
    state: &SymbolState,
    trigger_tf: Option<TimeframeId>,
    now_sec: i64,
    cooldowns: &DashMap<(String, String, String), i64>,
    signal_latch: &DashMap<(String, String, String, String), bool>,
) -> Vec<SignalEvent> {
    let exchange = if state.exchange.is_empty() {
        "binance".to_string()
    } else {
        state.exchange.to_lowercase()
    };

    if let CompiledTrigger::PriceTick {
        max_spread_pct: Some(max_sp),
    } = wf.trigger
    {
        if let Some(sp) = state.spread_pct() {
            if sp > max_sp {
                if !wf.has_explicit_cooldown {
                    signal_latch.remove(&(exchange.clone(), wf.workflow_id.clone(), symbol.to_string(), "BUY".to_string()));
                    signal_latch.remove(&(exchange, wf.workflow_id.clone(), symbol.to_string(), "SELL".to_string()));
                }
                return Vec::new();
            }
        }
    }

    let mut signals = Vec::new();
    let mut active_sides: Vec<String> = Vec::new();
    let mut visited = vec![false; wf.nodes.len()];
    let mut queue: VecDeque<usize> = wf.entry_indices.iter().copied().collect();

    while let Some(idx) = queue.pop_front() {
        if idx >= wf.nodes.len() || visited[idx] {
            continue;
        }
        visited[idx] = true;
        let node = &wf.nodes[idx];

        match &node.kind {
            CompiledNodeKind::PassThrough => {
                for &nxt in &node.next_main {
                    queue.push_back(nxt);
                }
            }
            CompiledNodeKind::ChartAlert(alert) => {
                let cur_px = state.mid_price(trigger_tf).unwrap_or(0.0);
                let prev_frame = trigger_tf.and_then(|tf| state.prev_frames.get(&tf));
                let prev_px = prev_frame
                    .map(|f| f.close_price)
                    .filter(|v| v.is_finite() && *v > 0.0);
                let prev_sec = trigger_tf.map(|tf| now_sec - tf.as_secs());
                if alert.eval(symbol, cur_px, prev_px, now_sec, prev_sec) {
                    for &nxt in &node.next_main {
                        queue.push_back(nxt);
                    }
                } else {
                    for &nxt in &node.next_false {
                        queue.push_back(nxt);
                    }
                }
            }
            CompiledNodeKind::Filter { combinator, rules }
            | CompiledNodeKind::AndOrGate { combinator, rules } => {
                if eval_rules(*combinator, rules, state, trigger_tf) {
                    for &nxt in &node.next_main {
                        queue.push_back(nxt);
                    }
                }
            }
            CompiledNodeKind::IfBranch { combinator, rules } => {
                if eval_rules(*combinator, rules, state, trigger_tf) {
                    for &nxt in &node.next_main {
                        queue.push_back(nxt);
                    }
                } else {
                    for &nxt in &node.next_false {
                        queue.push_back(nxt);
                    }
                }
            }
            CompiledNodeKind::Cooldown { secs } => {
                let key = (wf.workflow_id.clone(), node.id.clone(), symbol.to_string());
                if let Some(last) = cooldowns.get(&key) {
                    if now_sec - *last < *secs as i64 {
                        continue;
                    }
                }
                cooldowns.insert(key, now_sec);
                for &nxt in &node.next_main {
                    queue.push_back(nxt);
                }
            }
            CompiledNodeKind::Stop => {}
            CompiledNodeKind::EmitSignal {
                side,
                sl_ast,
                tp_asts,
            } => {
                let Some(base_price) = state.mid_price(trigger_tf) else {
                    continue;
                };
                active_sides.push(side.clone());

                // State-Latch (Edge-Trigger) dedup when no explicit Cooldown node exists:
                // emit ONCE on `false -> true`, skip while condition stays `true`, re-arm on `false`.
                if !wf.has_explicit_cooldown {
                    let latch_k = (
                        exchange.clone(),
                        wf.workflow_id.clone(),
                        symbol.to_string(),
                        side.clone(),
                    );
                    if signal_latch.contains_key(&latch_k) {
                        continue;
                    }
                    signal_latch.insert(latch_k, true);
                }

                let dedup_key = format!(
                    "{}:{}:{}:{}:{}",
                    exchange, wf.workflow_id, symbol, side, now_sec
                );

                let suggested_sl = sl_ast.as_ref().and_then(|ast| {
                    ast.eval(base_price, &|r| state.resolve_ref(r, false, trigger_tf))
                });
                let mut suggested_tps = Vec::with_capacity(tp_asts.len());
                for tp in tp_asts {
                    if let Some(tp_price) = tp
                        .ast
                        .eval(base_price, &|r| state.resolve_ref(r, false, trigger_tf))
                    {
                        suggested_tps.push(SignalTarget {
                            level: tp.level,
                            price: tp_price,
                            alloc_pct: tp.alloc_pct,
                        });
                    }
                }
                let mut indicators = Vec::with_capacity(wf.indicator_slots.len());
                for (label, tf, slot_idx) in &wf.indicator_slots {
                    if let Some(val) = state
                        .current_frames
                        .get(tf)
                        .and_then(|f| f.values.get(*slot_idx))
                        .copied()
                    {
                        if val.is_finite() {
                            indicators.push((label.clone(), val));
                        }
                    }
                }
                signals.push(SignalEvent {
                    v: WIRE_VERSION,
                    signal_id: Uuid::new_v4().to_string(),
                    dedup_key,
                    workflow_id: wf.workflow_id.clone(),
                    workflow_version: wf.version,
                    owner_id: wf.owner_id.clone(),
                    bot_id: None,
                    exchange: exchange.clone(),
                    symbol: symbol.to_string(),
                    side: side.clone(),
                    signal_kind: SignalKind::Buy,
                    size_multiplier: 1.0,
                    merge_position: false,
                    price: base_price,
                    suggested_sl,
                    suggested_tps,
                    entry_zones: Vec::new(),
                    indicators,
                    alert_message: None,
                    emitted_at: now_sec,
                    max_safe_notional_usdt: state
                        .depth
                        .as_ref()
                        .map(|d| d.ask_depth_usd)
                        .filter(|v| v.is_finite() && *v > 0.0),
                });
                for &nxt in &node.next_main {
                    queue.push_back(nxt);
                }
            }
            CompiledNodeKind::EmitWatchSignal {
                entry_zones,
                sl_ast,
                tp_asts,
            } => {
                let Some(base_price) = state.mid_price(trigger_tf) else {
                    continue;
                };
                active_sides.push("WATCH".to_string());
                if !wf.has_explicit_cooldown {
                    let latch_k = (
                        exchange.clone(),
                        wf.workflow_id.clone(),
                        symbol.to_string(),
                        "WATCH".to_string(),
                    );
                    if signal_latch.contains_key(&latch_k) {
                        continue;
                    }
                    signal_latch.insert(latch_k, true);
                }
                let suggested_sl = sl_ast.as_ref().and_then(|ast| {
                    ast.eval(base_price, &|r| state.resolve_ref(r, false, trigger_tf))
                });
                let mut suggested_tps = Vec::with_capacity(tp_asts.len());
                for tp in tp_asts {
                    if let Some(tp_price) = tp
                        .ast
                        .eval(base_price, &|r| state.resolve_ref(r, false, trigger_tf))
                    {
                        suggested_tps.push(SignalTarget {
                            level: tp.level,
                            price: tp_price,
                            alloc_pct: tp.alloc_pct,
                        });
                    }
                }
                let mut resolved_zones = Vec::with_capacity(entry_zones.len());
                for (z_idx, zone) in entry_zones.iter().enumerate() {
                    let Some(ep) = zone
                        .price_ast
                        .eval(base_price, &|r| state.resolve_ref(r, false, trigger_tf))
                    else {
                        continue;
                    };
                    if ep <= 0.0 || !ep.is_finite() {
                        continue;
                    }
                    let z_sl = zone.sl_ast.as_ref().and_then(|ast| {
                        ast.eval(ep, &|r| state.resolve_ref(r, false, trigger_tf))
                    });
                    let mut z_tps = Vec::with_capacity(zone.tp_asts.len());
                    for tp in &zone.tp_asts {
                        if let Some(tp_price) = tp
                            .ast
                            .eval(ep, &|r| state.resolve_ref(r, false, trigger_tf))
                        {
                            z_tps.push(SignalTarget {
                                level: tp.level,
                                price: tp_price,
                                alloc_pct: tp.alloc_pct,
                            });
                        }
                    }
                    resolved_zones.push(PlannedEntryZone {
                        index: z_idx as u16,
                        entry_price: ep,
                        suggested_sl: z_sl,
                        suggested_tps: z_tps,
                        consumed: false,
                    });
                }
                let dedup_key = format!(
                    "{}:{}:{}:WATCH:{}",
                    exchange, wf.workflow_id, symbol, now_sec
                );
                signals.push(SignalEvent {
                    v: WIRE_VERSION,
                    signal_id: Uuid::new_v4().to_string(),
                    dedup_key,
                    workflow_id: wf.workflow_id.clone(),
                    workflow_version: wf.version,
                    owner_id: wf.owner_id.clone(),
                    bot_id: None,
                    exchange: exchange.clone(),
                    symbol: symbol.to_string(),
                    side: "BUY".to_string(),
                    signal_kind: SignalKind::Watch,
                    size_multiplier: 1.0,
                    merge_position: false,
                    price: base_price,
                    suggested_sl,
                    suggested_tps,
                    entry_zones: resolved_zones,
                    indicators: Vec::new(),
                    alert_message: None,
                    emitted_at: now_sec,
                    max_safe_notional_usdt: state
                        .depth
                        .as_ref()
                        .map(|d| d.ask_depth_usd)
                        .filter(|v| v.is_finite() && *v > 0.0),
                });
                for &nxt in &node.next_main {
                    queue.push_back(nxt);
                }
            }
            CompiledNodeKind::EmitBuySignal {
                size_multiplier,
                entry_zones,
                sl_ast,
                tp_asts,
            } => {
                let Some(base_price) = state.mid_price(trigger_tf) else {
                    continue;
                };
                active_sides.push("BUY".to_string());
                if !wf.has_explicit_cooldown {
                    let latch_k = (
                        exchange.clone(),
                        wf.workflow_id.clone(),
                        symbol.to_string(),
                        "BUY".to_string(),
                    );
                    if signal_latch.contains_key(&latch_k) {
                        continue;
                    }
                    signal_latch.insert(latch_k, true);
                }
                let suggested_sl = sl_ast.as_ref().and_then(|ast| {
                    ast.eval(base_price, &|r| state.resolve_ref(r, false, trigger_tf))
                });
                let mut suggested_tps = Vec::with_capacity(tp_asts.len());
                for tp in tp_asts {
                    if let Some(tp_price) = tp
                        .ast
                        .eval(base_price, &|r| state.resolve_ref(r, false, trigger_tf))
                    {
                        suggested_tps.push(SignalTarget {
                            level: tp.level,
                            price: tp_price,
                            alloc_pct: tp.alloc_pct,
                        });
                    }
                }
                let mut resolved_zones = Vec::with_capacity(entry_zones.len());
                for (z_idx, zone) in entry_zones.iter().enumerate() {
                    let Some(ep) = zone
                        .price_ast
                        .eval(base_price, &|r| state.resolve_ref(r, false, trigger_tf))
                    else {
                        continue;
                    };
                    if ep <= 0.0 || !ep.is_finite() {
                        continue;
                    }
                    let z_sl = zone.sl_ast.as_ref().and_then(|ast| {
                        ast.eval(ep, &|r| state.resolve_ref(r, false, trigger_tf))
                    });
                    let mut z_tps = Vec::with_capacity(zone.tp_asts.len());
                    for tp in &zone.tp_asts {
                        if let Some(tp_price) = tp
                            .ast
                            .eval(ep, &|r| state.resolve_ref(r, false, trigger_tf))
                        {
                            z_tps.push(SignalTarget {
                                level: tp.level,
                                price: tp_price,
                                alloc_pct: tp.alloc_pct,
                            });
                        }
                    }
                    resolved_zones.push(PlannedEntryZone {
                        index: z_idx as u16,
                        entry_price: ep,
                        suggested_sl: z_sl,
                        suggested_tps: z_tps,
                        consumed: false,
                    });
                }
                let dedup_key = format!(
                    "{}:{}:{}:BUY:{}",
                    exchange, wf.workflow_id, symbol, now_sec
                );
                signals.push(SignalEvent {
                    v: WIRE_VERSION,
                    signal_id: Uuid::new_v4().to_string(),
                    dedup_key,
                    workflow_id: wf.workflow_id.clone(),
                    workflow_version: wf.version,
                    owner_id: wf.owner_id.clone(),
                    bot_id: None,
                    exchange: exchange.clone(),
                    symbol: symbol.to_string(),
                    side: "BUY".to_string(),
                    signal_kind: SignalKind::Buy,
                    size_multiplier: (*size_multiplier).max(0.1),
                    merge_position: false,
                    price: base_price,
                    suggested_sl,
                    suggested_tps,
                    entry_zones: resolved_zones,
                    indicators: Vec::new(),
                    alert_message: None,
                    emitted_at: now_sec,
                    max_safe_notional_usdt: state
                        .depth
                        .as_ref()
                        .map(|d| d.ask_depth_usd)
                        .filter(|v| v.is_finite() && *v > 0.0),
                });
                for &nxt in &node.next_main {
                    queue.push_back(nxt);
                }
            }
            CompiledNodeKind::GridLevels {
                mode,
                sl_ast,
                rearm_on_rise,
                merge_position,
            } => {
                let Some(base_price) = state.mid_price(trigger_tf) else {
                    continue;
                };
                let ref_p = state.setup_price.unwrap_or(base_price);
                let mut pairs: Vec<(f64, f64)> = Vec::new(); // (buy_level, tp_level)

                match mode {
                    CompiledGridMode::Range {
                        lower_ast,
                        upper_ast,
                        grid_count,
                        spacing,
                    } => {
                        let Some(lower) = lower_ast.eval(ref_p, &|r| state.resolve_ref(r, false, trigger_tf)) else {
                            continue;
                        };
                        let Some(upper) = upper_ast.eval(ref_p, &|r| state.resolve_ref(r, false, trigger_tf)) else {
                            continue;
                        };
                        if lower <= 0.0 || upper <= lower || *grid_count < 2 {
                            continue;
                        }
                        let n = *grid_count;
                        let mut lvls = Vec::with_capacity(n);
                        match spacing {
                            GridSpacingMode::Arithmetic => {
                                let step = (upper - lower) / (n - 1) as f64;
                                for i in 0..n {
                                    lvls.push(lower + step * i as f64);
                                }
                            }
                            GridSpacingMode::Geometric => {
                                let ratio = (upper / lower).powf(1.0 / (n - 1) as f64);
                                for i in 0..n {
                                    lvls.push(lower * ratio.powi(i as i32));
                                }
                            }
                        }
                        for i in 0..(n - 1) {
                            pairs.push((lvls[i], lvls[i + 1]));
                        }
                    }
                    CompiledGridMode::AtrStep {
                        anchor_ast,
                        atr_ref,
                        step_multiplier,
                        grid_count,
                    } => {
                        let Some(anchor) = anchor_ast.eval(ref_p, &|r| state.resolve_ref(r, false, trigger_tf)) else {
                            continue;
                        };
                        let Some(atr) = state.resolve_ref(atr_ref, false, trigger_tf) else {
                            continue;
                        };
                        let step = atr * (*step_multiplier);
                        if anchor <= 0.0 || step <= 0.0 || *grid_count < 2 {
                            continue;
                        }
                        for i in 1..=*grid_count {
                            let buy_lvl = anchor - step * (i as f64);
                            let tp_lvl = anchor - step * ((i - 1) as f64);
                            if buy_lvl > 0.0 && tp_lvl > buy_lvl {
                                pairs.push((buy_lvl, tp_lvl));
                            }
                        }
                    }
                    CompiledGridMode::CustomLevels { levels } => {
                        for (buy_ast, tp_ast) in levels {
                            let Some(buy_lvl) = buy_ast.eval(ref_p, &|r| state.resolve_ref(r, false, trigger_tf)) else {
                                continue;
                            };
                            if buy_lvl <= 0.0 || !buy_lvl.is_finite() {
                                continue;
                            }
                            let tp_lvl = tp_ast
                                .eval(buy_lvl, &|r| state.resolve_ref(r, false, trigger_tf))
                                .unwrap_or(buy_lvl * 1.02);
                            pairs.push((buy_lvl, tp_lvl));
                        }
                    }
                }

                let grid_sl = sl_ast.as_ref().and_then(|ast| {
                    ast.eval(ref_p, &|r| state.resolve_ref(r, false, trigger_tf))
                });
                for (i, (buy_lvl, tp_lvl)) in pairs.into_iter().enumerate() {
                    let lvl_key = (
                        exchange.clone(),
                        wf.workflow_id.clone(),
                        symbol.to_string(),
                        format!("GRID:{}", i),
                    );
                    if *rearm_on_rise && base_price >= tp_lvl {
                        signal_latch.remove(&lvl_key);
                        continue;
                    }
                    if base_price <= buy_lvl && !signal_latch.contains_key(&lvl_key) {
                        signal_latch.insert(lvl_key, true);
                        signals.push(SignalEvent {
                            v: WIRE_VERSION,
                            signal_id: Uuid::new_v4().to_string(),
                            dedup_key: format!(
                                "{}:{}:{}:GRID:{}:{}",
                                exchange, wf.workflow_id, symbol, i, now_sec
                            ),
                            workflow_id: wf.workflow_id.clone(),
                            workflow_version: wf.version,
                            owner_id: wf.owner_id.clone(),
                            bot_id: None,
                            exchange: exchange.clone(),
                            symbol: symbol.to_string(),
                            side: "BUY".to_string(),
                            signal_kind: SignalKind::Buy,
                            size_multiplier: 1.0,
                            merge_position: *merge_position,
                            price: base_price,
                            suggested_sl: grid_sl,
                            suggested_tps: vec![SignalTarget {
                                level: 1,
                                price: tp_lvl,
                                alloc_pct: Some(100.0),
                            }],
                            entry_zones: Vec::new(),
                            indicators: Vec::new(),
                            alert_message: None,
                            emitted_at: now_sec,
                            max_safe_notional_usdt: state
                                .depth
                                .as_ref()
                                .map(|d| d.ask_depth_usd)
                                .filter(|v| v.is_finite() && *v > 0.0),
                        });
                    }
                }
            }
            CompiledNodeKind::DcaLadder {
                rungs,
                merge_position,
            } => {
                let Some(base_price) = state.mid_price(trigger_tf) else {
                    continue;
                };
                let ref_p = state.setup_price.unwrap_or(base_price);
                for (r_idx, rung) in rungs.iter().enumerate() {
                    let price_ok = match &rung.trigger_ast {
                        Some(ast) => match ast.eval(ref_p, &|r| state.resolve_ref(r, false, trigger_tf)) {
                            Some(tp) if tp > 0.0 && tp.is_finite() => base_price <= tp,
                            _ => false,
                        },
                        None => true,
                    };
                    let cond_ok = match &rung.condition {
                        Some(rule) => eval_rule(rule, state, trigger_tf),
                        None => true,
                    };
                    let rung_key = (
                        exchange.clone(),
                        wf.workflow_id.clone(),
                        symbol.to_string(),
                        format!("DCA:{}", r_idx),
                    );
                    if price_ok && cond_ok && !signal_latch.contains_key(&rung_key) {
                        signal_latch.insert(rung_key, true);
                        let rung_sl = rung.sl_ast.as_ref().and_then(|ast| {
                            ast.eval(base_price, &|r| state.resolve_ref(r, false, trigger_tf))
                        });
                        let mut rung_tps = Vec::new();
                        if let Some(tp_price) = rung.tp_ast.as_ref().and_then(|ast| {
                            ast.eval(base_price, &|r| state.resolve_ref(r, false, trigger_tf))
                        }) {
                            rung_tps.push(SignalTarget {
                                level: 1,
                                price: tp_price,
                                alloc_pct: Some(100.0),
                            });
                        }
                        signals.push(SignalEvent {
                            v: WIRE_VERSION,
                            signal_id: Uuid::new_v4().to_string(),
                            dedup_key: format!(
                                "{}:{}:{}:DCA:{}:{}",
                                exchange, wf.workflow_id, symbol, r_idx, now_sec
                            ),
                            workflow_id: wf.workflow_id.clone(),
                            workflow_version: wf.version,
                            owner_id: wf.owner_id.clone(),
                            bot_id: None,
                            exchange: exchange.clone(),
                            symbol: symbol.to_string(),
                            side: "BUY".to_string(),
                            signal_kind: SignalKind::Buy,
                            size_multiplier: rung.size_multiplier.max(0.1),
                            merge_position: *merge_position,
                            price: base_price,
                            suggested_sl: rung_sl,
                            suggested_tps: rung_tps,
                            entry_zones: Vec::new(),
                            indicators: Vec::new(),
                            alert_message: None,
                            emitted_at: now_sec,
                            max_safe_notional_usdt: state
                                .depth
                                .as_ref()
                                .map(|d| d.ask_depth_usd)
                                .filter(|v| v.is_finite() && *v > 0.0),
                        });
                    }
                }
            }
            CompiledNodeKind::TelegramAlert { message } => {
                let side_key = "ALERT".to_string();
                if !active_sides.contains(&side_key) {
                    active_sides.push(side_key.clone());
                }
                let latch_key = (
                    exchange.clone(),
                    wf.workflow_id.clone(),
                    symbol.to_string(),
                    side_key.clone(),
                );
                if !wf.has_explicit_cooldown {
                    if signal_latch.contains_key(&latch_key) {
                        continue;
                    }
                    signal_latch.insert(latch_key, true);
                }
                let base_price = state.mid_price(trigger_tf).unwrap_or(0.0);
                let bid_px = state.price.as_ref().map(|p| p.bid).unwrap_or(base_price);
                let ask_px = state.price.as_ref().map(|p| p.ask).unwrap_or(base_price);
                let tf_label = trigger_tf.map(|t| t.as_str()).unwrap_or("tick");
                let rendered = message
                    .replace("{{ symbol }}", symbol)
                    .replace("{{symbol}}", symbol)
                    .replace("{{ price }}", &format!("{:.6}", base_price))
                    .replace("{{price}}", &format!("{:.6}", base_price))
                    .replace("{{ bid }}", &format!("{:.6}", bid_px))
                    .replace("{{bid}}", &format!("{:.6}", bid_px))
                    .replace("{{ ask }}", &format!("{:.6}", ask_px))
                    .replace("{{ask}}", &format!("{:.6}", ask_px))
                    .replace("{{ exchange }}", &exchange.to_uppercase())
                    .replace("{{exchange}}", &exchange.to_uppercase())
                    .replace("{{ timeframe }}", tf_label)
                    .replace("{{timeframe}}", tf_label)
                    .replace("{{ tf }}", tf_label)
                    .replace("{{tf}}", tf_label)
                    .replace("{{ workflow }}", &wf.workflow_id)
                    .replace("{{workflow}}", &wf.workflow_id);
                signals.push(SignalEvent {
                    v: WIRE_VERSION,
                    signal_id: Uuid::new_v4().to_string(),
                    dedup_key: format!("{}:{}:{}:ALERT:{}", exchange, wf.workflow_id, symbol, now_sec),
                    workflow_id: wf.workflow_id.clone(),
                    workflow_version: wf.version,
                    owner_id: wf.owner_id.clone(),
                    bot_id: None,
                    exchange: exchange.clone(),
                    symbol: symbol.to_string(),
                    side: "ALERT".to_string(),
                    signal_kind: SignalKind::Alert,
                    size_multiplier: 1.0,
                    merge_position: false,
                    price: base_price,
                    suggested_sl: None,
                    suggested_tps: Vec::new(),
                    entry_zones: Vec::new(),
                    indicators: Vec::new(),
                    alert_message: Some(rendered),
                    emitted_at: now_sec,
                    max_safe_notional_usdt: state
                        .depth
                        .as_ref()
                        .map(|d| d.ask_depth_usd)
                        .filter(|v| v.is_finite() && *v > 0.0),
                });
            }
        }
    }

    // Re-arm any side whose condition turned `false` on this evaluation
    if !wf.has_explicit_cooldown {
        for side in ["BUY", "SELL", "WATCH", "ALERT"] {
            if !active_sides.iter().any(|s| s == side) {
                signal_latch.remove(&(
                    exchange.clone(),
                    wf.workflow_id.clone(),
                    symbol.to_string(),
                    side.to_string(),
                ));
            }
        }
    }

    signals
}

async fn load_all_compiled(
    redis_conn: &mut redis::aio::ConnectionManager,
    registry: &mut WorkflowRegistry,
) {
    let raw_map: Result<HashMap<String, Vec<u8>>, _> =
        redis_conn.hgetall(KEY_WORKFLOWS_COMPILED).await;
    match raw_map {
        Ok(map) => {
            let mut loaded = Vec::with_capacity(map.len());
            for (wf_id, bytes) in map {
                match decode_bin::<CompiledWatcher>(&bytes) {
                    Ok(wf) => loaded.push(wf),
                    Err(e) => warn!(
                        "⚠️ [scanner] Failed to decode compiled watcher '{}': {}",
                        wf_id, e
                    ),
                }
            }
            registry.replace_all(loaded);
            info!(
                "⚡ [scanner] Loaded {} compiled watcher workflow(s) into memory",
                registry.len()
            );
        }
        Err(e) => warn!(
            "⚠️ [scanner] Failed to HGETALL {}: {}",
            KEY_WORKFLOWS_COMPILED, e
        ),
    }
}

async fn load_bot_routes(
    redis_conn: &mut redis::aio::ConnectionManager,
) -> HashMap<String, Vec<WatcherRoute>> {
    let mut out = HashMap::new();
    let raw_map: Result<HashMap<String, Vec<u8>>, _> = redis_conn.hgetall(KEY_BOTS_ROUTES).await;
    if let Ok(map) = raw_map {
        for (wf_id, bytes) in map {
            if let Ok(rlist) = decode_bin::<Vec<WatcherRoute>>(&bytes) {
                out.insert(wf_id, rlist);
            }
        }
    }
    out
}

async fn publish_signals(
    redis_conn: &mut redis::aio::ConnectionManager,
    signals: Vec<SignalEvent>,
    routes: &HashMap<String, Vec<WatcherRoute>>,
) {
    // Fail-closed: if Admin has not published `zb:billing:config`, block new signals
    if !LIVE_BILLING_READY.load(Ordering::Relaxed) {
        if !signals.is_empty() {
            warn!("⛔ [scanner] Blocked {} signal(s) — zb:billing:config not configured in Admin", signals.len());
        }
        return;
    }
    let sig_cost = LIVE_SIGNAL_COST_MICRO_USD.load(Ordering::Relaxed);
    let enforce = LIVE_ENFORCE_CREDITS.load(Ordering::Relaxed);

    for sig in signals {
        // Hard credit gate BEFORE any Redis PUBLISH (CH_SIGNALS, CH_FUNNEL_SETUP, CH_EXECUTION_INTENTS)
        if enforce && !sig.owner_id.is_empty() {
            let bal_micro: i64 = redis_conn
                .hget(KEY_CREDITS, &sig.owner_id)
                .await
                .unwrap_or(0);
            if bal_micro < sig_cost.max(1) {
                if let Some(wf_routes) = routes.get(&sig.workflow_id) {
                    for route in wf_routes {
                        let bot_id = match route {
                            WatcherRoute::FunnelSetup { bot_id, .. }
                            | WatcherRoute::ExecuteBot { bot_id, .. } => bot_id,
                        };
                        if crate::wire::emit_insufficient_credits_log(
                            redis_conn,
                            bot_id,
                            "SETUP",
                            &sig.symbol,
                            "Insufficient credits — setup signal skipped. Top up credits in Billing.",
                        )
                        .await
                        {
                            warn!(
                                "💳 [scanner] Bot {} skipped {} — insufficient credits ({} micro-USD < {})",
                                bot_id, sig.symbol, bal_micro, sig_cost.max(1)
                            );
                        }
                    }
                }
                continue;
            }
        }

        // Dedicated Telegram Alert node (`zadbolt.notify.telegram`):
        // Deliver directly via `db_worker` -> `notifications_worker` (independent of FunnelSetup/ExecuteBot)
        // and bill as a single Watcher Signal per recipient.
        if sig.signal_kind == SignalKind::Alert {
            if let Some(ref msg) = sig.alert_message {
                let mut recipients: std::collections::HashMap<String, bool> = std::collections::HashMap::new();
                if let Some(wf_routes) = routes.get(&sig.workflow_id) {
                    for route in wf_routes {
                        match route {
                            WatcherRoute::FunnelSetup { user_id, exchange, .. }
                            | WatcherRoute::ExecuteBot { user_id, exchange, .. } => {
                                if !user_id.trim().is_empty() {
                                    let is_demo = exchange.eq_ignore_ascii_case("demo");
                                    recipients
                                        .entry(user_id.clone())
                                        .and_modify(|d| { if !is_demo { *d = false; } })
                                        .or_insert(is_demo);
                                }
                            }
                        }
                    }
                }
                if recipients.is_empty() && !sig.owner_id.is_empty() {
                    recipients.insert(sig.owner_id.clone(), false);
                }
                for (uid, is_demo) in recipients {
                    let tg_ev = serde_json::json!({
                        "type": "TELEGRAM_ALERT",
                        "user_id": &uid,
                        "workflow_id": &sig.workflow_id,
                        "symbol": &sig.symbol,
                        "message": msg,
                        "cooldown_key": format!("wf_tg:{}:{}:{}", sig.workflow_id, uid, sig.symbol),
                    });
                    xadd_json(redis_conn, STREAM_DB_EVENTS, STREAM_DB_MAXLEN, &tg_ev.to_string()).await;
                    let usage_ev = serde_json::json!({
                        "kind": "WATCHER_SIGNAL",
                        "idempotency_key": format!("sig:{}:{}", sig.signal_id, uid),
                        "user_id": &uid,
                        "workflow_id": &sig.workflow_id,
                        "symbol": &sig.symbol,
                        "side": "ALERT",
                        "signal_id": &sig.signal_id,
                        "is_demo": is_demo,
                        "ts": sig.emitted_at
                    });
                    xadd_json(redis_conn, STREAM_USAGE_EVENTS, STREAM_USAGE_MAXLEN, &usage_ev.to_string()).await;
                }
            }
            continue;
        }

        let mut has_routes = false;
        let mut delivered_routes: usize = 0;
        // Maps subscriber user_id -> is_demo (true only if all routed bots for that user are Demo)
        let mut billed_subscribers: std::collections::HashMap<String, bool> = std::collections::HashMap::new();

        // Pre-compiled funnel routing drawn by `workflow_parser` (zero guessing!)
        if let Some(wf_routes) = routes.get(&sig.workflow_id) {
            has_routes = !wf_routes.is_empty();
            let now_ms = chrono::Utc::now().timestamp_millis();
            for route in wf_routes {
                match route {
                    WatcherRoute::FunnelSetup {
                        bot_id,
                        user_id,
                        exchange,
                        has_execution,
                        ..
                    } => {
                        if *has_execution
                            && crate::wire::is_exec_bot_at_capacity(
                                redis_conn,
                                bot_id,
                                &sig.symbol,
                                sig.merge_position,
                            )
                            .await
                        {
                            continue;
                        }
                        delivered_routes += 1;
                        let route_is_demo = exchange.eq_ignore_ascii_case("demo");
                        if !user_id.trim().is_empty() {
                            billed_subscribers
                                .entry(user_id.clone())
                                .and_modify(|d| { if !route_is_demo { *d = false; } })
                                .or_insert(route_is_demo);
                        }
                        let armed = ArmedSetup {
                            v: WIRE_VERSION,
                            bot_id: bot_id.clone(),
                            setup_workflow_id: sig.workflow_id.clone(),
                            exchange: sig.exchange.clone(),
                            symbol: sig.symbol.clone(),
                            side: sig.side.clone(),
                            setup_price: sig.price,
                            suggested_sl: sig.suggested_sl,
                            suggested_tps: sig.suggested_tps.clone(),
                            entries: sig.entry_zones.clone(),
                            armed_at_ms: now_ms,
                        };
                        if let Ok(abytes) = encode_bin(&armed) {
                            let _: redis::RedisResult<()> = redis::cmd("HSET")
                                .arg(key_funnel_active(bot_id))
                                .arg(&sig.symbol)
                                .arg(abytes.as_slice())
                                .query_async(redis_conn)
                                .await;
                            let _: redis::RedisResult<()> = redis::cmd("PUBLISH")
                                .arg(CH_FUNNEL_SETUP)
                                .arg(abytes.as_slice())
                                .query_async(redis_conn)
                                .await;
                            crate::wire::emit_bot_log(
                                redis_conn,
                                bot_id,
                                "SETUP",
                                "INFO",
                                &sig.symbol,
                                format!(
                                    "Armed Watch Signal @ {:.6} ({} entry zones)",
                                    sig.price,
                                    sig.entry_zones.len()
                                ),
                            )
                            .await;
                        }
                    }
                    WatcherRoute::ExecuteBot {
                        bot_id,
                        user_id,
                        exchange,
                        requires_setup_funnel,
                    } => {
                        if sig.signal_kind == SignalKind::Watch {
                            continue;
                        }
                        if *requires_setup_funnel {
                            let ok: bool = redis::cmd("SISMEMBER")
                                .arg(key_funnel_active(bot_id))
                                .arg(&sig.symbol)
                                .query_async(redis_conn)
                                .await
                                .unwrap_or(false);
                            if !ok {
                                continue;
                            }
                        }
                        if crate::wire::is_exec_bot_at_capacity(
                            redis_conn,
                            bot_id,
                            &sig.symbol,
                            sig.merge_position,
                        )
                        .await
                        {
                            continue;
                        }
                        delivered_routes += 1;
                        let route_is_demo = exchange.eq_ignore_ascii_case("demo");
                        if !user_id.trim().is_empty() {
                            billed_subscribers
                                .entry(user_id.clone())
                                .and_modify(|d| { if !route_is_demo { *d = false; } })
                                .or_insert(route_is_demo);
                        }
                        let intent = BotSignalIntent {
                            v: WIRE_VERSION,
                            intent_id: uuid::Uuid::new_v4().to_string(),
                            bot_id: bot_id.clone(),
                            user_id: user_id.clone(),
                            watcher_workflow_id: sig.workflow_id.clone(),
                            exchange: exchange.clone(),
                            symbol: sig.symbol.clone(),
                            side: sig.side.clone(),
                            size_multiplier: sig.size_multiplier.max(0.1),
                            merge_position: sig.merge_position,
                            signal_price: sig.price,
                            suggested_sl: sig.suggested_sl,
                            suggested_tps: sig.suggested_tps.clone(),
                            ts_ms: now_ms,
                            max_safe_notional_usdt: sig.max_safe_notional_usdt,
                        };
                        if let Ok(ibytes) = encode_bin(&intent) {
                            let _: redis::RedisResult<()> = redis_conn
                                .publish(CH_EXECUTION_INTENTS, ibytes)
                                .await;
                            crate::wire::emit_bot_log(
                                redis_conn,
                                bot_id,
                                "SETUP",
                                "SUCCESS",
                                &sig.symbol,
                                format!(
                                    "Emitted direct {} Signal @ {:.6} ({:.2}x)",
                                    sig.side, sig.price, sig.size_multiplier.max(0.1)
                                ),
                            )
                            .await;
                        }
                    }
                }
            }
        }

        // Delivery Gate: if this workflow has attached bot routes and ZERO bots accepted the signal
        // (e.g. capacity full, maxConcurrentPerToken hit, outside schedule, or Watch signal with no Entry Watcher),
        // drop it completely — no CH_SIGNALS broadcast, no DB row, and 0 Credits charged.
        // Pure Signals-Only workflows (`has_routes == false`) still emit and bill normally.
        if has_routes && delivered_routes == 0 {
            continue;
        }

        match encode_bin(&sig) {
            Ok(bytes) => {
                if let Err(e) = redis_conn.publish::<_, _, ()>(CH_SIGNALS, bytes).await {
                    error!(
                        "❌ [scanner] Failed to publish signal {} to {}: {}",
                        sig.signal_id, CH_SIGNALS, e
                    );
                } else {
                    info!(
                        "📡 [scanner] Signal {} | wf={} | {} {} @ {:.6} | SL={:?} | TPs={}",
                        sig.signal_id,
                        sig.workflow_id,
                        sig.side,
                        sig.symbol,
                        sig.price,
                        sig.suggested_sl,
                        sig.suggested_tps.len()
                    );
                }
            }
            Err(e) => error!("❌ [scanner] Failed to bincode-encode signal: {}", e),
        }

        // Durable async handoff to `db_worker` via Redis Stream for PostgreSQL `signals` persistence
        if let Ok(db_payload) = serde_json::to_string(&serde_json::json!({
            "type": "SIGNAL_EMITTED",
            "signal": sig
        })) {
            xadd_json(redis_conn, STREAM_DB_EVENTS, STREAM_DB_MAXLEN, &db_payload).await;
        }

        // Push raw usage event(s) to dedicated `usage_tracker` service (single billing brain).
        // Always bill each active subscriber `user_id` routed to this signal (with their exact Demo/Live flag);
        // fall back to `sig.owner_id` only for pure Signals-Only workflows with no attached bot routes.
        if !billed_subscribers.is_empty() {
            for (sub_uid, sub_is_demo) in billed_subscribers {
                if let Ok(usage_payload) = serde_json::to_string(&serde_json::json!({
                    "kind": "WATCHER_SIGNAL",
                    "idempotency_key": format!("sig:{}:{}", sig.signal_id, sub_uid),
                    "user_id": &sub_uid,
                    "workflow_id": &sig.workflow_id,
                    "symbol": &sig.symbol,
                    "side": &sig.side,
                    "signal_id": &sig.signal_id,
                    "is_demo": sub_is_demo,
                    "ts": sig.emitted_at
                })) {
                    xadd_json(redis_conn, STREAM_USAGE_EVENTS, STREAM_USAGE_MAXLEN, &usage_payload).await;
                }
            }
        } else if !sig.owner_id.is_empty() {
            if let Ok(usage_payload) = serde_json::to_string(&serde_json::json!({
                "kind": "WATCHER_SIGNAL",
                "idempotency_key": format!("sig:{}", sig.signal_id),
                "user_id": &sig.owner_id,
                "workflow_id": &sig.workflow_id,
                "symbol": &sig.symbol,
                "side": &sig.side,
                "signal_id": &sig.signal_id,
                "is_demo": false,
                "ts": sig.emitted_at
            })) {
                xadd_json(redis_conn, STREAM_USAGE_EVENTS, STREAM_USAGE_MAXLEN, &usage_payload).await;
            }
        }
    }
}

pub async fn run() {
    let redis_url = env::var("REDIS_URL").unwrap_or_else(|_| "redis://127.0.0.1:6379".to_string());
    info!("⚡ [scanner] Hot Data Plane starting (Redis: {})", redis_url);

    let client = match redis::Client::open(redis_url.as_str()) {
        Ok(c) => c,
        Err(e) => {
            error!("❌ [scanner] Invalid REDIS_URL: {}", e);
            return;
        }
    };

    let mut redis_conn = match client.get_connection_manager().await {
        Ok(c) => c,
        Err(e) => {
            error!("❌ [scanner] Redis connection failed: {}", e);
            return;
        }
    };

    let mut registry = WorkflowRegistry::default();
    load_all_compiled(&mut redis_conn, &mut registry).await;
    let mut bot_routes = load_bot_routes(&mut redis_conn).await;
    if let Some(init_bill) = load_billing_config(&mut redis_conn).await {
        LIVE_SIGNAL_COST_MICRO_USD.store(init_bill.signal_cost_micro_usd.max(0), Ordering::Relaxed);
        LIVE_ENFORCE_CREDITS.store(init_bill.enforce_credits, Ordering::Relaxed);
        LIVE_BILLING_READY.store(true, Ordering::Relaxed);
        info!(
            "💳 [scanner] Loaded live billing config | signal={}u$ | enforce={}",
            init_bill.signal_cost_micro_usd, init_bill.enforce_credits
        );
    } else {
        LIVE_BILLING_READY.store(false, Ordering::Relaxed);
        warn!("⛔ [scanner] zb:billing:config not set in Admin — fail-closed until published!");
    }

    let market_state: DashMap<String, SymbolState> = DashMap::new();
    let cooldowns: DashMap<(String, String, String), i64> = DashMap::new();
    let signal_latch: DashMap<(String, String, String, String), bool> = DashMap::new();

    // Resilient reconnect loop with dedicated Priority Control PubSub + Market Data PubSub
    // (`biased;` select guarantees hot-reloads never queue behind market ticks!)
    loop {
        let mut ctrl_pubsub = match client.get_async_pubsub().await {
            Ok(ps) => ps,
            Err(e) => {
                error!("❌ [scanner] Control PubSub connect failed: {}. Retrying in 2s...", e);
                tokio::time::sleep(std::time::Duration::from_secs(2)).await;
                continue;
            }
        };
        let mut mkt_pubsub = match client.get_async_pubsub().await {
            Ok(ps) => ps,
            Err(e) => {
                error!("❌ [scanner] Market PubSub connect failed: {}. Retrying in 2s...", e);
                tokio::time::sleep(std::time::Duration::from_secs(2)).await;
                continue;
            }
        };

        let ctrl_channels = [
            CH_WORKFLOWS_COMPILED,
            CH_BOTS_EXEC_UPDATED,
            CH_BILLING_CONFIG_UPDATED,
        ];
        let mkt_channels = [
            CH_PRICE_UPDATES,
            CH_FAST_DEPTH,
            CH_KLINES_CLOSED,
            CH_INDEX_UPDATES,
        ];
        let mut sub_ok = true;
        for ch in ctrl_channels {
            if let Err(e) = ctrl_pubsub.subscribe(ch).await {
                error!("❌ [scanner] Failed to subscribe to {}: {}", ch, e);
                sub_ok = false;
                break;
            }
        }
        if sub_ok {
            for ch in mkt_channels {
                if let Err(e) = mkt_pubsub.subscribe(ch).await {
                    error!("❌ [scanner] Failed to subscribe to {}: {}", ch, e);
                    sub_ok = false;
                    break;
                }
            }
        }
        if !sub_ok {
            tokio::time::sleep(std::time::Duration::from_secs(2)).await;
            continue;
        }
        info!("📡 [scanner] Subscribed (split control={:?} | market={:?})", ctrl_channels, mkt_channels);

        let mut ctrl_stream = ctrl_pubsub.on_message();
        let mut mkt_stream = mkt_pubsub.on_message();
        loop {
            let msg = tokio::select! {
                biased;
                maybe_ctrl = ctrl_stream.next() => match maybe_ctrl {
                    Some(m) => m,
                    None => break,
                },
                maybe_mkt = mkt_stream.next() => match maybe_mkt {
                    Some(m) => m,
                    None => break,
                },
            };
            let ch = msg.get_channel_name();
            let payload = msg.get_payload_bytes();

        if ch == CH_BOTS_EXEC_UPDATED {
            bot_routes = load_bot_routes(&mut redis_conn).await;
            continue;
        }

        if ch == CH_BILLING_CONFIG_UPDATED {
            if let Some(cfg) = load_billing_config(&mut redis_conn).await {
                LIVE_SIGNAL_COST_MICRO_USD.store(cfg.signal_cost_micro_usd.max(0), Ordering::Relaxed);
                LIVE_ENFORCE_CREDITS.store(cfg.enforce_credits, Ordering::Relaxed);
                LIVE_BILLING_READY.store(true, Ordering::Relaxed);
                info!(
                    "🔄 [scanner] Hot-reloaded billing config | signal={}u$ | enforce={}",
                    cfg.signal_cost_micro_usd, cfg.enforce_credits
                );
            } else {
                LIVE_BILLING_READY.store(false, Ordering::Relaxed);
                warn!("⛔ [scanner] zb:billing:config cleared — fail-closed!");
            }
            continue;
        }

        if ch == CH_WORKFLOWS_COMPILED {
            let wf_id = String::from_utf8_lossy(payload).trim().to_string();
            if wf_id == "*" || wf_id.is_empty() {
                load_all_compiled(&mut redis_conn, &mut registry).await;
                cooldowns.retain(|(id, _, _), _| registry.contains(id));
                signal_latch.retain(|(_, id, _, _), _| registry.contains(id));
            } else {
                let bytes_res: Result<Option<Vec<u8>>, _> =
                    redis_conn.hget(KEY_WORKFLOWS_COMPILED, &wf_id).await;
                match bytes_res {
                    Ok(Some(bytes)) => match decode_bin::<CompiledWatcher>(&bytes) {
                        Ok(wf) => {
                            registry.upsert(wf);
                            cooldowns.retain(|(id, _, _), _| id != &wf_id);
                            signal_latch.retain(|(_, id, _, _), _| id != &wf_id);
                            info!(
                                "🔄 [scanner] Hot-reloaded watcher '{}' (total active: {})",
                                wf_id,
                                registry.len()
                            );
                        }
                        Err(e) => warn!(
                            "⚠️ [scanner] Failed to decode watcher '{}' on hot-reload: {}",
                            wf_id, e
                        ),
                    },
                    Ok(None) => {
                        registry.remove(&wf_id);
                        cooldowns.retain(|(id, _, _), _| id != &wf_id);
                        signal_latch.retain(|(_, id, _, _), _| id != &wf_id);
                        info!(
                            "🗑️ [scanner] Removed watcher '{}' (total active: {})",
                            wf_id,
                            registry.len()
                        );
                    }
                    Err(e) => warn!(
                        "⚠️ [scanner] Redis HGET failed for watcher '{}': {}",
                        wf_id, e
                    ),
                }
            }
            continue;
        }

        if ch == CH_PRICE_UPDATES {
            if let Ok(tick) = decode_bin::<PriceTick>(payload) {
                let sym = normalize_symbol(&tick.symbol);
                let exch = tick.exchange.clone();
                let mut entry = market_state.entry(sym.clone()).or_default();
                entry.exchange = exch;
                entry.price = Some(tick);
                let state_snapshot = entry.clone();
                drop(entry);

                let matching = registry.matching_price_tick(&sym);
                if !matching.is_empty() {
                    let now_sec = chrono::Utc::now().timestamp();
                    let mut all_signals = Vec::new();
                    for wf in matching {
                        let sigs = evaluate_watcher(
                            &wf,
                            &sym,
                            &state_snapshot,
                            None,
                            now_sec,
                            &cooldowns,
                            &signal_latch,
                        );
                        all_signals.extend(sigs);
                    }
                    if !all_signals.is_empty() {
                        publish_signals(&mut redis_conn, all_signals, &bot_routes).await;
                    }
                }
            }
            continue;
        }

        if ch == CH_FAST_DEPTH {
            if let Ok(depth) = decode_bin::<FastDepthTick>(payload) {
                let sym = normalize_symbol(&depth.symbol);
                let mut entry = market_state.entry(sym).or_default();
                if entry.exchange.is_empty() {
                    entry.exchange = depth.exchange.clone();
                }
                entry.depth = Some(depth);
            }
            continue;
        }

        if ch == CH_KLINES_CLOSED {
            if let Ok(ev) = decode_bin::<KlineClosedEvent>(payload) {
                let sym = normalize_symbol(&ev.symbol);
                let mut entry = market_state.entry(sym).or_default();
                if entry.exchange.is_empty() {
                    entry.exchange = ev.exchange.clone();
                }
                entry.klines.insert(ev.tf, ev.bar);
            }
            continue;
        }

        if ch == CH_INDEX_UPDATES {
            if let Ok(frame) = decode_bin::<TimeframeFrame>(payload) {
                let sym = normalize_symbol(&frame.symbol);
                let tf = frame.tf;
                let mut entry = market_state.entry(sym.clone()).or_default();
                if entry.exchange.is_empty() {
                    entry.exchange = frame.exchange.clone();
                }
                if let Some(prev) = entry.current_frames.insert(tf, frame) {
                    entry.prev_frames.insert(tf, prev);
                }
                let state_snapshot = entry.clone();
                drop(entry);

                let matching = registry.matching_candle_close(tf, &sym);
                if !matching.is_empty() {
                    let now_sec = chrono::Utc::now().timestamp();
                    let mut all_signals = Vec::new();
                    for wf in matching {
                        let sigs = evaluate_watcher(
                            &wf,
                            &sym,
                            &state_snapshot,
                            Some(tf),
                            now_sec,
                            &cooldowns,
                            &signal_latch,
                        );
                        all_signals.extend(sigs);
                    }
                    if !all_signals.is_empty() {
                        publish_signals(&mut redis_conn, all_signals, &bot_routes).await;
                    }
                }
            }
        }
        }

        warn!("⚠️ [scanner] PubSub disconnected. Reconnecting in 2s...");
        tokio::time::sleep(std::time::Duration::from_secs(2)).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::IndicatorsSchemaView;
    use crate::workflow::ir::{compile_watcher_workflow, RawWorkflowGraph};

    #[test]
    fn test_crosses_above_and_sl_tp_math() {
        let mut slot_map = HashMap::new();
        slot_map.insert("sma_7".to_string(), 0usize);
        slot_map.insert("ema_9".to_string(), 1usize);
        let schema = IndicatorsSchemaView {
            schema_version: 1,
            updated_at: 1700000000,
            slot_map,
        };

        let raw_json = serde_json::json!({
            "nodes": [
                {
                    "id": "n1",
                    "name": "Candle Close",
                    "type": "zadbolt.trigger.candleClose",
                    "parameters": { "timeframe": "1m", "symbols": ["BTC"] }
                },
                {
                    "id": "n2",
                    "name": "Evaluate",
                    "type": "zadbolt.logic.evaluate",
                    "parameters": {}
                },
                {
                    "id": "n3",
                    "name": "SMA",
                    "type": "zadbolt.indicator.sma",
                    "parameters": { "indicatorKey": "sma_7", "timeframe": "1m" }
                },
                {
                    "id": "n4",
                    "name": "EMA",
                    "type": "zadbolt.indicator.ema",
                    "parameters": { "indicatorKey": "ema_9", "timeframe": "1m" }
                },
                {
                    "id": "n5",
                    "name": "Gate",
                    "type": "zadbolt.logic.merge",
                    "parameters": {
                        "mode": "AND",
                        "conditions": [
                            { "field": "{{ 1m:sma_7 }}", "operator": "crosses_above", "value": "{{ 1m:ema_9 }}" }
                        ]
                    }
                },
                {
                    "id": "n6",
                    "name": "Emit Signal",
                    "type": "zadbolt.signal.emit",
                    "parameters": {
                        "side": "BUY",
                        "suggestedSl": "-1.5%",
                        "suggestedTps": [
                            { "value": "{{ 1m:sma_7 }} + 1%", "allocPct": 50 },
                            { "value": "+3%", "allocPct": 50 }
                        ]
                    }
                }
            ],
            "connections": {
                "Candle Close": { "main": [[{ "node": "Evaluate" }]] },
                "Evaluate": {
                    "main": [[{ "node": "Gate" }]],
                    "indicators": [[{ "node": "SMA" }, { "node": "EMA" }]]
                },
                "Gate": { "main": [[{ "node": "Emit Signal" }]] }
            }
        });

        let graph: RawWorkflowGraph = serde_json::from_value(raw_json).unwrap();
        let wf = compile_watcher_workflow("wf_cross", 1, "u1", "Cross", &graph, &schema).unwrap();
        let cooldowns: DashMap<(String, String, String), i64> = DashMap::new();
        let signal_latch: DashMap<(String, String, String, String), bool> = DashMap::new();

        // Bar 1: sma_7 (99) <= ema_9 (100), no prev_frame -> should NOT fire
        let mut state = SymbolState {
            exchange: "binance".to_string(),
            ..Default::default()
        };
        let frame1 = TimeframeFrame {
            v: WIRE_VERSION,
            schema_version: 1,
            exchange: "binance".to_string(),
            symbol: "BTCUSDT".to_string(),
            tf: TimeframeId::M1,
            ts_sec: 1700000060,
            close_price: 100.0,
            values: vec![99.0, 100.0],
        };
        state.current_frames.insert(TimeframeId::M1, frame1.clone());
        let sigs1 = evaluate_watcher(
            &wf,
            "BTC",
            &state,
            Some(TimeframeId::M1),
            1700000060,
            &cooldowns,
            &signal_latch,
        );
        assert!(sigs1.is_empty());

        // Bar 2: sma_7 (101) > ema_9 (100) with prev_frame (99 <= 100) -> MUST fire!
        state.prev_frames.insert(TimeframeId::M1, frame1);
        let frame2 = TimeframeFrame {
            v: WIRE_VERSION,
            schema_version: 1,
            exchange: "binance".to_string(),
            symbol: "BTCUSDT".to_string(),
            tf: TimeframeId::M1,
            ts_sec: 1700000120,
            close_price: 100.0,
            values: vec![101.0, 100.0],
        };
        state.current_frames.insert(TimeframeId::M1, frame2.clone());
        let sigs2 = evaluate_watcher(
            &wf,
            "BTC",
            &state,
            Some(TimeframeId::M1),
            1700000120,
            &cooldowns,
            &signal_latch,
        );
        assert_eq!(sigs2.len(), 1);
        let sig = &sigs2[0];
        assert_eq!(sig.symbol, "BTC");
        assert_eq!(sig.side, "BUY");
        assert_eq!(sig.dedup_key, "binance:wf_cross:BTC:BUY:1700000120");
        assert!((sig.suggested_sl.unwrap() - 98.5).abs() < 1e-6);
        assert_eq!(sig.suggested_tps.len(), 2);
        assert!((sig.suggested_tps[0].price - 102.01).abs() < 1e-6); // 101 * 1.01
        assert!((sig.suggested_tps[1].price - 103.0).abs() < 1e-6); // 100 * 1.03

        // Bar 3: sma_7 (102) > ema_9 (100) with prev_frame (101 > 100) -> already above, must NOT re-fire!
        state.prev_frames.insert(TimeframeId::M1, frame2);
        state.current_frames.insert(
            TimeframeId::M1,
            TimeframeFrame {
                v: WIRE_VERSION,
                schema_version: 1,
                exchange: "binance".to_string(),
                symbol: "BTCUSDT".to_string(),
                tf: TimeframeId::M1,
                ts_sec: 1700000180,
                close_price: 102.0,
                values: vec![102.0, 100.0],
            },
        );
        let sigs3 = evaluate_watcher(
            &wf,
            "BTC",
            &state,
            Some(TimeframeId::M1),
            1700000180,
            &cooldowns,
            &signal_latch,
        );
        assert!(sigs3.is_empty());
    }

    #[test]
    fn test_state_latch_edge_trigger() {
        let schema = IndicatorsSchemaView::default();
        let raw_json = serde_json::json!({
            "nodes": [
                {
                    "id": "n1",
                    "name": "Live Price",
                    "type": "zadbolt.trigger.priceTick",
                    "parameters": { "symbols": ["ALL"] }
                },
                {
                    "id": "n2",
                    "name": "Filter",
                    "type": "zadbolt.logic.filter",
                    "parameters": {
                        "combinator": "AND",
                        "conditions": [
                            { "field": "{{ price }}", "operator": ">", "value": "100" }
                        ]
                    }
                },
                {
                    "id": "n3",
                    "name": "Emit Signal",
                    "type": "zadbolt.signal.emit",
                    "parameters": { "side": "BUY" }
                }
            ],
            "connections": {
                "Live Price": { "main": [[{ "node": "Filter" }]] },
                "Filter": { "main": [[{ "node": "Emit Signal" }]] }
            }
        });

        let graph: RawWorkflowGraph = serde_json::from_value(raw_json).unwrap();
        let wf = compile_watcher_workflow("wf_latch", 1, "u1", "Latch", &graph, &schema).unwrap();
        let cooldowns: DashMap<(String, String, String), i64> = DashMap::new();
        let signal_latch: DashMap<(String, String, String, String), bool> = DashMap::new();

        let mut state = SymbolState {
            exchange: "binance".to_string(),
            ..Default::default()
        };

        // Tick 1: price = 101 (> 100) -> false -> true -> EMITS 1 signal
        state.price = Some(PriceTick {
            v: WIRE_VERSION,
            exchange: "binance".to_string(),
            symbol: "SOLUSDT".to_string(),
            ts_ms: 1700000101000,
            bid: 101.0,
            ask: 101.0,
        });
        let s1 = evaluate_watcher(&wf, "SOL", &state, None, 1700000101, &cooldowns, &signal_latch);
        assert_eq!(s1.len(), 1);

        // Tick 2 & 3: stays > 100 even minutes later -> LATCHED -> emits 0 signals
        let s2 = evaluate_watcher(&wf, "SOL", &state, None, 1700000105, &cooldowns, &signal_latch);
        let s3 = evaluate_watcher(&wf, "SOL", &state, None, 1700000500, &cooldowns, &signal_latch);
        assert!(s2.is_empty());
        assert!(s3.is_empty());

        // Tick 4: price drops to 99 (<= 100) -> condition false -> RE-ARMS latch
        state.price = Some(PriceTick {
            v: WIRE_VERSION,
            exchange: "binance".to_string(),
            symbol: "SOLUSDT".to_string(),
            ts_ms: 1700000510000,
            bid: 99.0,
            ask: 99.0,
        });
        let s4 = evaluate_watcher(&wf, "SOL", &state, None, 1700000510, &cooldowns, &signal_latch);
        assert!(s4.is_empty());

        // Tick 5: price rises to 102 (> 100) -> false -> true -> EMITS fresh signal!
        state.price = Some(PriceTick {
            v: WIRE_VERSION,
            exchange: "binance".to_string(),
            symbol: "SOLUSDT".to_string(),
            ts_ms: 1700000520000,
            bid: 102.0,
            ask: 102.0,
        });
        let s5 = evaluate_watcher(&wf, "SOL", &state, None, 1700000520, &cooldowns, &signal_latch);
        assert_eq!(s5.len(), 1);
    }
}
