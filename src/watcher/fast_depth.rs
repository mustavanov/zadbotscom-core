use crate::wire::{FastDepthTick, WIRE_VERSION};
use chrono::Utc;

/// Computes `FastDepthTick` (42 bytes) in-place inside the watcher from raw bid/ask levels.
/// Replaces forwarding raw 20-level JSON arrays over Redis (eliminates ~55 MB/s loopback traffic).
pub fn compute_fast_depth_tick(
    exchange: &str,
    symbol: &str,
    bids: &[(f64, f64)],
    asks: &[(f64, f64)],
) -> Option<FastDepthTick> {
    let mut bid_vol = 0.0;
    let mut ask_vol = 0.0;
    let mut best_bid = 0.0f64;
    let mut best_ask = f64::MAX;

    for &(p, q) in bids {
        if p > 0.0 && q > 0.0 {
            bid_vol += p * q;
            if p > best_bid {
                best_bid = p;
            }
        }
    }
    for &(p, q) in asks {
        if p > 0.0 && q > 0.0 {
            ask_vol += p * q;
            if p < best_ask {
                best_ask = p;
            }
        }
    }

    let total = bid_vol + ask_vol;
    if total <= 0.0 {
        return None;
    }

    let obi = (bid_vol - ask_vol) / total;
    let spread_pct = if best_ask > 0.0 && best_ask < f64::MAX && best_bid > 0.0 && best_ask >= best_bid {
        ((best_ask - best_bid) / best_ask) * 100.0
    } else {
        0.0
    };

    Some(FastDepthTick {
        v: WIRE_VERSION,
        exchange: exchange.to_lowercase(),
        symbol: symbol.to_uppercase(),
        ts_ms: Utc::now().timestamp_millis(),
        obi,
        spread_pct,
        bid_depth_usd: bid_vol,
        ask_depth_usd: ask_vol,
    })
}
