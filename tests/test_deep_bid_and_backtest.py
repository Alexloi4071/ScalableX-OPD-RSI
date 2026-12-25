"""Unit tests for trading/strategies/deep_bid_strategy.py and trading/nodes/run_backtest.py."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from nautilus_trader.model.enums import BookType

from trading.nodes.run_backtest import (
    ReplayEvent,
    ReplaySimulationConfig,
    build_mode_a_backtest_engine,
    replay_strategy_events,
    run_paired_backtest,
)
from trading.strategies.deep_bid_strategy import (
    LiquidationPulseDetector,
    RollingATR,
    compute_deep_bid_limit_price,
)
from trading.strategies.strategy_config import DeepBidStrategyParams


def test_dual_signal_liquidation_pulse_force_order_and_agg_sell_depth_drop() -> None:
    params = DeepBidStrategyParams(
        liq_pulse_window_sec=10,
        min_liq_notional_usdt=50_000.0,
        min_agg_sell_notional_usdt=100_000.0,
        min_bid_depth_drop_pct=0.25,
    )
    t0 = datetime(2026, 12, 1, 0, 0, 0, tzinfo=timezone.utc)

    # Path A: !forceOrder@arr SELL liquidation pulse
    det_a = LiquidationPulseDetector(params)
    det_a.on_force_order("SELL", 60_000.0, t0)
    snap_a = det_a.evaluate(t0 + timedelta(seconds=2))
    assert snap_a.triggered is True
    assert snap_a.trigger_source == "force_order"

    # Path B: Zero forceOrder (undersampled 1s snapshot), compensated by @aggTrade sell + L2 bid depth drop
    det_b = LiquidationPulseDetector(params)
    det_b.on_depth_snapshot(200_000.0, t0)
    det_b.on_agg_trade(is_buyer_maker=True, notional_usdt=120_000.0, ts_utc=t0 + timedelta(seconds=1))
    det_b.on_depth_snapshot(120_000.0, t0 + timedelta(seconds=2))  # 40% depth drop >= 25%
    snap_b = det_b.evaluate(t0 + timedelta(seconds=3))
    assert snap_b.triggered is True
    assert snap_b.trigger_source == "agg_sell_depth_drop"
    assert snap_b.bid_depth_drop_pct == pytest.approx(0.40)

    # Causal ATR + deep bid price strictly below best bid
    atr = RollingATR(lookback=4)
    for _ in range(4):
        atr.update(high=0.2010, low=0.1990, close=0.2000)
    assert atr.ready is True
    assert atr.value == pytest.approx(0.0020)
    px = compute_deep_bid_limit_price(best_bid=0.2000, atr=atr.value, params=params, price_precision=4)
    # 0.2000 - 3.0 * 0.0020 = 0.1940
    assert px == pytest.approx(0.1940)
    assert px < 0.2000


def test_mode_a_nautilus_backtest_engine_config() -> None:
    from nautilus_trader.model.identifiers import Venue

    engine = build_mode_a_backtest_engine(starting_balance_usdt=1000.0, simulated_latency_ms=250.0)
    try:
        venues = engine.list_venues()
        assert Venue("BINANCE") in venues
        with pytest.raises(ValueError, match="simulated_latency_ms"):
            build_mode_a_backtest_engine(starting_balance_usdt=1000.0, simulated_latency_ms=50.0)
    finally:
        engine.dispose()


def _build_synthetic_multi_bucket_events() -> tuple[list[ReplayEvent], list[str]]:
    """Build deterministic events spanning 4 non-overlapping 6h UTC buckets on 2026-12-01."""
    events: list[ReplayEvent] = []
    buckets = ["2026-12-01_B0", "2026-12-01_B1", "2026-12-01_B2", "2026-12-01_B3"]
    base_day = datetime(2026, 12, 1, 0, 0, tzinfo=timezone.utc)

    # Warm up 14 causal 1m bars with ATR = 0.0020 around 0.2000
    for i in range(14):
        t = base_day + timedelta(minutes=i)
        events.append(
            ReplayEvent(t, "bar", "WIFUSDT", {"high": 0.2010, "low": 0.1990, "close": 0.2000})
        )

    # One clean liquidation wick + rebound inside each of the 4 6h buckets
    for b_idx in range(4):
        t = base_day + timedelta(hours=b_idx * 6, minutes=20)
        # Fresh BTCUSDT benchmark tick (fail-closed BTC freshness requirement)
        events.append(ReplayEvent(t, "btc_price", "BTCUSDT", {"price": 95_000.0}))
        # Depth best_bid = 0.2000
        events.append(ReplayEvent(t, "depth", "WIFUSDT", {"best_bid": 0.2000, "top5_bid_notional_usdt": 150_000.0}))
        # Force order triggers deep bid placement (k=3.0 -> limit=0.1940, k=2.5 -> limit=0.1950)
        events.append(ReplayEvent(t + timedelta(milliseconds=100), "force_order", "WIFUSDT", {"side": "SELL", "notional_usdt": 80_000.0}))
        # Trade before 250ms latency arrives must NOT fill
        events.append(ReplayEvent(t + timedelta(milliseconds=200), "agg_trade", "WIFUSDT", {"price": 0.1930, "qty": 500.0, "is_buyer_maker": True}))
        # Trade AFTER 250ms latency strictly trades through both 0.1950 and 0.1940
        events.append(ReplayEvent(t + timedelta(milliseconds=500), "agg_trade", "WIFUSDT", {"price": 0.1935, "qty": 500.0, "is_buyer_maker": True}))
        # Rebound strictly trades above TP (+0.65% of 0.1940 = 0.1953; +0.90% of 0.1940 = 0.19575)
        events.append(ReplayEvent(t + timedelta(minutes=5), "agg_trade", "WIFUSDT", {"price": 0.1970, "qty": 500.0, "is_buyer_maker": False}))

    return events, buckets


def test_paired_backtest_end_to_end_with_mode_a_and_four_gates(tmp_path: Path) -> None:
    events, buckets = _build_synthetic_multi_bucket_events()
    inc_params = DeepBidStrategyParams(
        strategy_version="v1.0.0",
        bid_depth_atr_multiplier=2.5,  # fills at 0.1950
        take_profit_pct=0.0065,        # exits at 0.1963
    )
    cand_params = DeepBidStrategyParams(
        strategy_version="v1.1.0",
        bid_depth_atr_multiplier=3.0,  # deeper fill at 0.1940
        take_profit_pct=0.0090,        # higher TP at 0.1957
    )

    outcome, cand_recs, inc_recs = run_paired_backtest(
        events=events,
        incumbent_params=inc_params,
        candidate_params=cand_params,
        locked_bucket_ids=buckets,
        work_dir=tmp_path,
        kind="improve",
        sim_cfg=ReplaySimulationConfig(simulated_latency_ms=250.0),
        real_latency_ms=250.0,
    )
    assert len(inc_recs) == 4
    assert len(cand_recs) == 4
    assert outcome.selected is True
    assert outcome.candidate_total_pnl_usdt > outcome.incumbent_total_pnl_usdt
    assert all(outcome.gates.values())
