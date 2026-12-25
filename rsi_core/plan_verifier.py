"""
Causal Path-Aware Triple-Barrier Verifier (rsi_core/plan_verifier.py)

Replaces the biased post-hoc conditional-wick statistic previously in rsi_core/PLAN.md
with a zero-lookahead, path-aware 1m kline simulator that honestly reports:
  1. Signal count & causal fill probability (strict trade-through: low < entry_px) + Wilson 95% CI.
  2. Conservative intra-bar tie-breaking: if a bar hits BOTH SL and TP, SL ALWAYS wins (worst-case).
  3. Exact fee + slippage net return (Maker 0.02%/side on TP; Maker 0.02% + Taker 0.05% + 0.07% slippage on SL/TTL).
  4. Exact TP-vs-SL break-even win rate and empirical win rate + Wilson 95% CI.

Note: 1m kline evaluation is a macroeconomic & path-sanity screen ONLY. Final strategy promotion
still requires 14-day self-recorded mainnet L2 Mode A replay (queue + 250ms latency) and the 4-gate check.
"""

from __future__ import annotations

import math
from dataclasses import dataclass
from pathlib import Path
from typing import Sequence

Z_95 = 1.959963984540054


@dataclass(frozen=True)
class BarrierSpec:
    bid_depth_atr_multiplier: float = 3.0
    take_profit_pct: float = 0.0065
    hard_stop_pct: float = 0.015
    ttl_minutes: int = 30
    resting_ttl_bars: int = 5
    maker_fee_rate: float = 0.0002
    taker_fee_rate: float = 0.0005
    stop_slippage_pct: float = 0.0007


@dataclass(frozen=True)
class KlineBar:
    open_time_ms: int
    open: float
    high: float
    low: float
    close: float
    volume: float


@dataclass(frozen=True)
class SimulatedTrade:
    signal_idx: int
    fill_idx: int
    exit_idx: int
    entry_price: float
    exit_price: float
    exit_reason: str  # "TAKE_PROFIT" | "HARD_STOP" | "TTL_FLATTEN"
    net_return_pct: float


@dataclass(frozen=True)
class PathAwareEvalResult:
    bars_total: int
    signals_placed: int
    filled_trades: int
    unfilled_signals: int
    take_profit_count: int
    hard_stop_count: int
    ttl_flatten_count: int
    ttl_win_count: int
    win_count: int
    loss_count: int
    fill_rate: float
    fill_rate_ci95: tuple[float, float]
    win_rate: float
    win_rate_ci95: tuple[float, float]
    break_even_win_rate: float
    mean_net_return_pct: float
    avg_win_return_pct: float
    avg_loss_return_pct: float
    trades: tuple[SimulatedTrade, ...]


def compute_break_even_win_rate(spec: BarrierSpec) -> float:
    """
    Exact fee-and-slippage adjusted TP-vs-SL break-even win rate:
      W_TP = take_profit_pct - 2 * maker_fee_rate
      L_SL = hard_stop_pct + maker_fee_rate + taker_fee_rate + stop_slippage_pct
      p_BE = L_SL / (W_TP + L_SL)
    """
    w_tp = spec.take_profit_pct - 2.0 * spec.maker_fee_rate
    l_sl = spec.hard_stop_pct + spec.maker_fee_rate + spec.taker_fee_rate + spec.stop_slippage_pct
    if w_tp <= 0.0:
        return 1.0
    return l_sl / (w_tp + l_sl)


def wilson_ci_95(wins: int, total: int, z: float = Z_95) -> tuple[float, float]:
    """Exact Wilson score 95% confidence interval for a binomial proportion."""
    if total <= 0:
        return (0.0, 1.0)
    n = float(total)
    p = max(0.0, min(1.0, float(wins) / n))
    z2 = z * z
    denom = 1.0 + z2 / n
    center = (p + z2 / (2.0 * n)) / denom
    half = (z * math.sqrt((p * (1.0 - p) + z2 / (4.0 * n)) / n)) / denom
    return (max(0.0, center - half), min(1.0, center + half))


def evaluate_path_aware_bars(
    bars: Sequence[KlineBar],
    spec: BarrierSpec,
    *,
    atr_period: int = 14,
    shock_atr_mult: float = 1.5,
    shock_vol_mult: float = 2.0,
) -> PathAwareEvalResult:
    """
    Causal, zero-lookahead path-aware 1m kline simulation:
      - Computes causal rolling ATR & volume mean strictly from bars prior to bar i.
      - Trigger: bearish shock bar (close < open and (open - low) >= shock_atr_mult * atr_prev
        and volume >= shock_vol_mult * vol_mean_prev) -> places a resting limit BUY at
        entry_px = close[i] - bid_depth_atr_multiplier * atr_prev for next `resting_ttl_bars` bars.
      - Strict trade-through fill: fills ONLY if bar j in [i+1, i+resting_ttl_bars] has low < entry_px.
      - Conservative SL-first path: starting at fill bar j through j + ttl_minutes, if low <= sl_px
        (even on the same bar as high > tp_px), exits at HARD_STOP. Only if low > sl_px and
        high > tp_px does it exit at TAKE_PROFIT. Otherwise exits at TTL_FLATTEN at bar close.
      - One position at a time per symbol (no overlapping double-counting).
    """
    n = len(bars)
    be_wr = compute_break_even_win_rate(spec)
    if n <= atr_period + 1:
        return PathAwareEvalResult(
            bars_total=n,
            signals_placed=0,
            filled_trades=0,
            unfilled_signals=0,
            take_profit_count=0,
            hard_stop_count=0,
            ttl_flatten_count=0,
            ttl_win_count=0,
            win_count=0,
            loss_count=0,
            fill_rate=0.0,
            fill_rate_ci95=(0.0, 1.0),
            win_rate=0.0,
            win_rate_ci95=(0.0, 1.0),
            break_even_win_rate=be_wr,
            mean_net_return_pct=0.0,
            avg_win_return_pct=0.0,
            avg_loss_return_pct=0.0,
            trades=(),
        )

    # Precompute per-bar true ranges and volumes
    trs: list[float] = [bars[0].high - bars[0].low]
    for i in range(1, n):
        prev_c = bars[i - 1].close
        tr = max(
            bars[i].high - bars[i].low,
            abs(bars[i].high - prev_c),
            abs(bars[i].low - prev_c),
        )
        trs.append(tr)

    signals_placed = 0
    trades: list[SimulatedTrade] = []
    i = atr_period
    while i < n - 1:
        # Causal ATR & mean volume strictly from [i - atr_period, i - 1]
        atr_prev = sum(trs[i - atr_period : i]) / float(atr_period)
        vol_prev = sum(b.volume for b in bars[i - atr_period : i]) / float(atr_period)
        bar = bars[i]

        if atr_prev <= 0.0:
            i += 1
            continue

        is_bearish_shock = (
            bar.close < bar.open
            and (bar.open - bar.low) >= shock_atr_mult * atr_prev
            and (vol_prev <= 0.0 or bar.volume >= shock_vol_mult * vol_prev)
        )
        if not is_bearish_shock:
            i += 1
            continue

        entry_px = bar.close - spec.bid_depth_atr_multiplier * atr_prev
        if entry_px <= 0.0:
            i += 1
            continue

        signals_placed += 1
        # Search for strict trade-through fill in [i+1, min(n-1, i + resting_ttl_bars)]
        fill_end = min(n - 1, i + max(1, spec.resting_ttl_bars))
        fill_idx: int | None = None
        for j in range(i + 1, fill_end + 1):
            if bars[j].low < entry_px:
                fill_idx = j
                break

        if fill_idx is None:
            # Resting order expired unfilled; advance past resting window
            i = fill_end + 1
            continue

        sl_px = entry_px * (1.0 - spec.hard_stop_pct)
        tp_px = entry_px * (1.0 + spec.take_profit_pct)
        ttl_end = min(n - 1, fill_idx + max(1, spec.ttl_minutes))

        exit_idx = ttl_end
        exit_reason = "TTL_FLATTEN"
        exit_px = bars[ttl_end].close
        net_ret = (exit_px - entry_px) / entry_px - (
            spec.maker_fee_rate + spec.taker_fee_rate + spec.stop_slippage_pct
        )

        for k in range(fill_idx, ttl_end + 1):
            b = bars[k]
            # Conservative SL-first tie-breaking when both barriers are touched on same bar
            if b.low <= sl_px:
                exit_idx = k
                exit_reason = "HARD_STOP"
                exit_px = sl_px
                net_ret = -spec.hard_stop_pct - (
                    spec.maker_fee_rate + spec.taker_fee_rate + spec.stop_slippage_pct
                )
                break
            if b.high > tp_px:
                exit_idx = k
                exit_reason = "TAKE_PROFIT"
                exit_px = tp_px
                net_ret = spec.take_profit_pct - (2.0 * spec.maker_fee_rate)
                break

        trades.append(
            SimulatedTrade(
                signal_idx=i,
                fill_idx=fill_idx,
                exit_idx=exit_idx,
                entry_price=entry_px,
                exit_price=exit_px,
                exit_reason=exit_reason,
                net_return_pct=net_ret,
            )
        )
        # Resume scanning strictly after exit bar
        i = exit_idx + 1

    filled = len(trades)
    unfilled = signals_placed - filled
    tp_cnt = sum(1 for t in trades if t.exit_reason == "TAKE_PROFIT")
    sl_cnt = sum(1 for t in trades if t.exit_reason == "HARD_STOP")
    ttl_cnt = sum(1 for t in trades if t.exit_reason == "TTL_FLATTEN")
    ttl_wins = sum(1 for t in trades if t.exit_reason == "TTL_FLATTEN" and t.net_return_pct > 0.0)
    wins = [t.net_return_pct for t in trades if t.net_return_pct > 0.0]
    losses = [abs(t.net_return_pct) for t in trades if t.net_return_pct <= 0.0]

    fill_rate = (filled / signals_placed) if signals_placed > 0 else 0.0
    win_rate = (len(wins) / filled) if filled > 0 else 0.0
    mean_ret = (sum(t.net_return_pct for t in trades) / filled) if filled > 0 else 0.0
    avg_win = (sum(wins) / len(wins)) if wins else 0.0
    avg_loss = (sum(losses) / len(losses)) if losses else 0.0

    return PathAwareEvalResult(
        bars_total=n,
        signals_placed=signals_placed,
        filled_trades=filled,
        unfilled_signals=unfilled,
        take_profit_count=tp_cnt,
        hard_stop_count=sl_cnt,
        ttl_flatten_count=ttl_cnt,
        ttl_win_count=ttl_wins,
        win_count=len(wins),
        loss_count=len(losses),
        fill_rate=fill_rate,
        fill_rate_ci95=wilson_ci_95(filled, signals_placed),
        win_rate=win_rate,
        win_rate_ci95=wilson_ci_95(len(wins), filled),
        break_even_win_rate=be_wr,
        mean_net_return_pct=mean_ret,
        avg_win_return_pct=avg_win,
        avg_loss_return_pct=avg_loss,
        trades=tuple(trades),
    )


def load_kline_parquets(root_dir: Path | str, dates: Sequence[str], symbol: str) -> list[KlineBar]:
    """Load and chronologically concatenate 1m kline Parquet files for a symbol across dates."""
    import pyarrow.parquet as pq

    root = Path(root_dir)
    sym = symbol.upper().strip()
    out: list[KlineBar] = []
    for d in sorted(dates):
        p = root / f"date={d}" / f"{sym}.parquet"
        if not p.exists():
            raise FileNotFoundError(f"Missing kline parquet: {p}")
        tbl = pq.read_table(p, columns=["open_time_ms", "open", "high", "low", "close", "volume"])
        cols = tbl.to_pydict()
        for idx in range(tbl.num_rows):
            out.append(
                KlineBar(
                    open_time_ms=int(cols["open_time_ms"][idx]),
                    open=float(cols["open"][idx]),
                    high=float(cols["high"][idx]),
                    low=float(cols["low"][idx]),
                    close=float(cols["close"][idx]),
                    volume=float(cols["volume"][idx]),
                )
            )
    out.sort(key=lambda b: b.open_time_ms)
    return out
