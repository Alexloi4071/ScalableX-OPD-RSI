"""
R4 Adversarial Red->Green tests for Honest Mode A Matching, C2 Replay/Sandbox Parity,
Real Broker Reconciliation, Atomic FSM Exit Settlement, Stuck-State Recovery, and Precision Alignment.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from decimal import Decimal
from pathlib import Path
from typing import Any

import pytest
import yaml

from trading.harness.order_guard import EntryOrderIntent, OrderGuard
from trading.harness.rollout_logger import RolloutLogger
from trading.nodes.run_backtest import (
    ReplayEvent,
    ReplaySimulationConfig,
    replay_strategy_events,
)
from trading.nodes.run_sandbox import StrictSandboxSettings
from trading.strategies.base_strategy import (
    PositionState,
    PositionStateMachineStore,
    StrategyExecutionCoordinator,
)
from trading.strategies.deep_bid_strategy import DeepBidStrategyLogic
from trading.strategies.strategy_config import DeepBidStrategyParams


def _warmup_bar_events(base: datetime, sym: str = "WIFUSDT") -> list[ReplayEvent]:
    return [
        ReplayEvent(base + timedelta(minutes=i), "bar", sym, {"high": 0.2010, "low": 0.1990, "close": 0.2000})
        for i in range(14)
    ] + [ReplayEvent(base + timedelta(minutes=14), "adl_risk", sym, {"adl_risk": "low"})]


def test_r4_queue_and_partial_fill_prevents_optimistic_full_fill(tmp_path: Path) -> None:
    """
    Mode A honesty: a resting BUY limit behind queue_ahead_qty MUST NOT fill 100% on a tiny
    trade_px < limit_price print. It must first consume queue_ahead_qty, then fill only up to
    the remaining trade volume (partial fill).
    """
    base = datetime(2026, 12, 1, 0, 0, tzinfo=timezone.utc)
    events = _warmup_bar_events(base)
    t0 = base + timedelta(minutes=20)
    events.extend([
        ReplayEvent(t0, "btc_price", "BTCUSDT", {"price": 95_000.0}),
        # Explicit L2 bid queue at/above limit price: 80 qty ahead of our order at 0.1940
        ReplayEvent(
            t0,
            "depth",
            "WIFUSDT",
            {
                "best_bid": 0.2000,
                "top5_bid_notional_usdt": 150_000.0,
                "queue_ahead_qty_at_limit": 80.0,
            },
        ),
        # Force order places deep bid BUY limit at 0.1940 for ~103 qty ($20U)
        ReplayEvent(t0 + timedelta(milliseconds=100), "force_order", "WIFUSDT", {"side": "SELL", "notional_usdt": 80_000.0}),
        # Trade 1 after 250ms latency: qty=50 (< 80 queue ahead) -> MUST NOT FILL AT ALL!
        ReplayEvent(t0 + timedelta(milliseconds=500), "agg_trade", "WIFUSDT", {"price": 0.1935, "qty": 50.0, "is_buyer_maker": True}),
        # Trade 2: qty=70 -> consumes remaining 30 queue ahead, yields PARTIAL FILL of exactly 40.0 qty!
        ReplayEvent(t0 + timedelta(milliseconds=900), "agg_trade", "WIFUSDT", {"price": 0.1935, "qty": 70.0, "is_buyer_maker": True}),
        # Rebound trades through TP with plenty of volume -> exits our partial 40.0 qty position
        ReplayEvent(t0 + timedelta(minutes=2), "agg_trade", "WIFUSDT", {"price": 0.1980, "qty": 500.0, "is_buyer_maker": False}),
    ])

    params = DeepBidStrategyParams(
        strategy_version="v1.0.0",
        bid_depth_atr_multiplier=3.0,  # 0.2000 - 3*0.0020 = 0.1940
        take_profit_pct=0.0065,
    )
    recs = replay_strategy_events(
        events=events,
        params=params,
        work_dir=tmp_path,
        sim_cfg=ReplaySimulationConfig(order_notional_usdt=20.0, simulated_latency_ms=250.0),
    )
    assert len(recs) == 1
    # Partial fill MUST be 40.0 qty (NOT the full ~103 qty!)
    assert recs[0].qty == pytest.approx(40.0, abs=1e-6)
    assert recs[0].entry_price == pytest.approx(0.1940, abs=1e-6)
    assert recs[0].exit_reason == "TAKE_PROFIT"


def test_r4_250ms_latency_on_entry_cancel_and_exit_plus_resting_expiry(tmp_path: Path) -> None:
    """
    1. Cancel latency (250ms): BTC crash requests cancel at t_c, but an adverse trade at t_c+100ms
       (< t_c+250ms) STILL fills the order in flight (cancel race)!
    2. Exit latency (250ms): HARD_STOP triggers at t_sl (px=0.1900), market drops to 0.1850 by
       t_sl+300ms -> exit MUST fill at delayed price 0.1850 * (1 - slip), NOT optimistic 0.1900!
    3. Resting expiry on non-trade events (BTC/timer): expired resting order cancels cleanly.
    """
    base = datetime(2026, 12, 1, 0, 0, tzinfo=timezone.utc)
    events = _warmup_bar_events(base)
    t0 = base + timedelta(minutes=20)
    events.extend([
        ReplayEvent(t0, "btc_price", "BTCUSDT", {"price": 100_000.0}),
        ReplayEvent(t0, "depth", "WIFUSDT", {"best_bid": 0.2000, "top5_bid_notional_usdt": 150_000.0, "queue_ahead_qty_at_limit": 0.0}),
        # Order submitted at t0+100ms -> arrives at t0+350ms at limit 0.1940
        ReplayEvent(t0 + timedelta(milliseconds=100), "force_order", "WIFUSDT", {"side": "SELL", "notional_usdt": 80_000.0}),
        # BTC crashes -3% at t0+500ms -> cancel requested (cancel lands at t0+750ms!)
        ReplayEvent(t0 + timedelta(milliseconds=500), "btc_price", "BTCUSDT", {"price": 97_000.0}),
        # Adverse trade at t0+600ms (BEFORE cancel lands at t0+750ms) -> MUST STILL FILL (cancel race)!
        ReplayEvent(t0 + timedelta(milliseconds=600), "agg_trade", "WIFUSDT", {"price": 0.1930, "qty": 500.0, "is_buyer_maker": True}),
        # Hard stop triggered at t0+1000ms (sl = 0.1940 * 0.985 = 0.19109; trade at 0.1900 triggers SL;
        # exit market order arrives at t0+1250ms!)
        ReplayEvent(t0 + timedelta(milliseconds=1000), "agg_trade", "WIFUSDT", {"price": 0.1900, "qty": 500.0, "is_buyer_maker": True}),
        # Price keeps falling during 250ms exit latency to 0.1850 at t0+1300ms -> exit fills off 0.1850!
        ReplayEvent(t0 + timedelta(milliseconds=1300), "agg_trade", "WIFUSDT", {"price": 0.1850, "qty": 500.0, "is_buyer_maker": True}),
    ])

    params = DeepBidStrategyParams(
        strategy_version="v1.0.0",
        bid_depth_atr_multiplier=3.0,
        hard_stop_pct=0.015,
        stop_loss_penalty_slippage=0.0007,
    )
    recs = replay_strategy_events(
        events=events,
        params=params,
        work_dir=tmp_path / "race_and_exit_latency",
        sim_cfg=ReplaySimulationConfig(order_notional_usdt=20.0, simulated_latency_ms=250.0),
    )
    assert len(recs) == 1, "Cancel-in-flight adverse trade MUST fill the order and later exit on delayed SL"
    assert recs[0].exit_reason == "HARD_STOP"
    expected_delayed_exit = 0.1850 * (1.0 - 0.0007)
    assert recs[0].exit_price == pytest.approx(expected_delayed_exit, rel=1e-4)

    # Also test resting order expires via non-trade timer/BTC tick (no WIFUSDT trade during timeout)
    events_exp = _warmup_bar_events(base)
    events_exp.extend([
        ReplayEvent(t0, "btc_price", "BTCUSDT", {"price": 100_000.0}),
        ReplayEvent(t0, "depth", "WIFUSDT", {"best_bid": 0.2000, "top5_bid_notional_usdt": 150_000.0, "queue_ahead_qty_at_limit": 0.0}),
        ReplayEvent(t0 + timedelta(milliseconds=100), "force_order", "WIFUSDT", {"side": "SELL", "notional_usdt": 80_000.0}),
        # Advance clock past order_resting_timeout_sec=60s via BTC ticks (no WIFUSDT trade yet)
        ReplayEvent(t0 + timedelta(seconds=65), "btc_price", "BTCUSDT", {"price": 100_000.0}),
        ReplayEvent(t0 + timedelta(seconds=66), "btc_price", "BTCUSDT", {"price": 100_000.0}),
        # Late trade AFTER cancel landed MUST NOT resurrect the expired resting order!
        ReplayEvent(t0 + timedelta(seconds=70), "agg_trade", "WIFUSDT", {"price": 0.1900, "qty": 500.0, "is_buyer_maker": True}),
    ])
    recs_exp = replay_strategy_events(
        events=events_exp,
        params=params,
        work_dir=tmp_path / "resting_expiry",
        sim_cfg=ReplaySimulationConfig(order_notional_usdt=20.0, simulated_latency_ms=250.0),
    )
    assert recs_exp == [], "Expired resting order MUST NOT resurrect and fill on a later trade!"


def test_r4_backtest_tail_open_positions_marked_to_market_not_dropped(tmp_path: Path) -> None:
    """Open losing position at the end of replay MUST be marked-to-market, never silently dropped."""
    base = datetime(2026, 12, 1, 0, 0, tzinfo=timezone.utc)
    events = _warmup_bar_events(base)
    t0 = base + timedelta(minutes=20)
    events.extend([
        ReplayEvent(t0, "btc_price", "BTCUSDT", {"price": 95_000.0}),
        ReplayEvent(t0, "depth", "WIFUSDT", {"best_bid": 0.2000, "top5_bid_notional_usdt": 150_000.0, "queue_ahead_qty_at_limit": 0.0}),
        ReplayEvent(t0 + timedelta(milliseconds=100), "force_order", "WIFUSDT", {"side": "SELL", "notional_usdt": 80_000.0}),
        # Filled at 0.1940
        ReplayEvent(t0 + timedelta(milliseconds=500), "agg_trade", "WIFUSDT", {"price": 0.1935, "qty": 500.0, "is_buyer_maker": True}),
        # Price drifts down -1.0% to 0.1920 (above SL=0.19109, before TTL=30m) and replay ENDS!
        ReplayEvent(t0 + timedelta(minutes=5), "agg_trade", "WIFUSDT", {"price": 0.1920, "qty": 100.0, "is_buyer_maker": True}),
    ])
    params = DeepBidStrategyParams(strategy_version="v1.0.0", bid_depth_atr_multiplier=3.0)
    recs = replay_strategy_events(
        events=events,
        params=params,
        work_dir=tmp_path,
        sim_cfg=ReplaySimulationConfig(order_notional_usdt=20.0, simulated_latency_ms=250.0),
    )
    assert len(recs) == 1, "Tail open position was silently dropped instead of marked-to-market!"
    assert recs[0].net_pnl_usdt < 0.0
    assert recs[0].metadata.get("mtm_end_of_replay") is True


def test_r4_backtest_and_sandbox_shared_simulator_zero_drift_c2_and_real_reconcile(tmp_path: Path) -> None:
    """
    S8-2 Honest Scope Disclosure — Offline Shared-Simulator Determinism ONLY (NOT Live C2 Sign-off):
      - Verifies that feeding an identical offline event stream into `replay_strategy_events()`
        (routed through Nautilus BacktestEngine + ModeAExecutionSimulator) and directly into
        `ModeAExecutionSimulator` yields bit-exact identical RolloutRecords.
      - Because both paths share `ModeAExecutionSimulator`, this is a regression guard against
        offline wiring drift and does NOT verify live 24h mainnet WS recording vs offline replay
        C2 parity (which remains UNVERIFIED pending A2/C2 live deployment).
      - Also verifies independent exchange-ledger reconciliation detects phantom remote positions.
    """
    from trading.execution.mode_a_simulator import ModeAExecutionSimulator

    base = datetime(2026, 12, 1, 0, 0, tzinfo=timezone.utc)
    events = _warmup_bar_events(base)
    t0 = base + timedelta(minutes=20)
    events.extend([
        ReplayEvent(t0, "btc_price", "BTCUSDT", {"price": 95_000.0}),
        ReplayEvent(t0, "depth", "WIFUSDT", {"best_bid": 0.2000, "top5_bid_notional_usdt": 150_000.0, "queue_ahead_qty_at_limit": 20.0}),
        ReplayEvent(t0 + timedelta(milliseconds=100), "force_order", "WIFUSDT", {"side": "SELL", "notional_usdt": 80_000.0}),
        ReplayEvent(t0 + timedelta(milliseconds=500), "agg_trade", "WIFUSDT", {"price": 0.1935, "qty": 500.0, "is_buyer_maker": True}),
        ReplayEvent(t0 + timedelta(minutes=3), "agg_trade", "WIFUSDT", {"price": 0.1970, "qty": 500.0, "is_buyer_maker": False}),
    ])
    params = DeepBidStrategyParams(strategy_version="v1.0.0", bid_depth_atr_multiplier=3.0)
    sim_cfg = ReplaySimulationConfig(order_notional_usdt=20.0, simulated_latency_ms=250.0)

    # Path 1: Offline Backtest Replay
    bt_recs = replay_strategy_events(
        events=events,
        params=params,
        work_dir=tmp_path / "bt",
        sim_cfg=sim_cfg,
    )

    # Path 2: Live Sandbox Runtime Simulator using the exact same ModeAExecutionSimulator
    sb_dir = tmp_path / "sb"
    sb_dir.mkdir()
    sb_db = sb_dir / "state.db"
    og = OrderGuard.from_config("config/risk_limits.yaml", db_path=sb_db)
    fsm = PositionStateMachineStore(sb_db)
    rl = RolloutLogger(db_path=sb_db, rollouts_dir=sb_dir / "rollouts", bucket_hours=6)
    coord = StrategyExecutionCoordinator(og, fsm, rl, strategy_version=params.strategy_version, memory_hash="genesis")
    logic = DeepBidStrategyLogic(params=params, coordinator=coord)
    sim = ModeAExecutionSimulator(
        params=params,
        logic=logic,
        coordinator=coord,
        fsm_store=fsm,
        order_guard=og,
        simulated_latency_ms=250.0,
        maker_fee_rate=sim_cfg.maker_fee_rate,
        taker_fee_rate=sim_cfg.taker_fee_rate,
        initial_equity_usdt=sim_cfg.initial_equity_usdt,
        order_notional_usdt=sim_cfg.order_notional_usdt,
    )
    for ev in events:
        sim.process_event(ev)
    sb_recs = sim.completed_rollouts

    assert len(bt_recs) == 1 and len(sb_recs) == 1
    assert bt_recs[0].entry_price == sb_recs[0].entry_price
    assert bt_recs[0].exit_price == sb_recs[0].exit_price
    assert bt_recs[0].qty == sb_recs[0].qty
    assert bt_recs[0].fee_usdt == sb_recs[0].fee_usdt
    assert bt_recs[0].net_pnl_usdt == sb_recs[0].net_pnl_usdt
    assert bt_recs[0].exit_reason == sb_recs[0].exit_reason

    # Real reconciliation test: tamper simulated exchange ledger independently of FSM -> drift MUST be detected!
    sim._exchange_positions_qty["PHANTOMUSDT"] = 42.0
    rep = fsm.reconcile_positions(remote_qty_by_symbol=sim.exchange_positions_qty(), now_utc=t0 + timedelta(minutes=5))
    assert rep.drift_detected is True
    assert rep.phantom_remote_symbols == ["PHANTOMUSDT"]


def test_r4_fsm_atomic_finalize_exit_stuck_recovery_and_mark_price_stop(tmp_path: Path) -> None:
    """
    1. If RolloutLogger.log_rollout fails, finalize_exit MUST NOT leave FSM in CLOSED!
    2. finalize_exit MUST reject ERROR_RETRY state (no fake settlement).
    3. Duplicate rollout_id in create_placing MUST raise ValueError (no silent overwrite).
    4. Stuck states (CANCELING / ERROR_RETRY / PLACING / expired RESTING) recover cleanly via
       resolve_recovered_stuck_states against exchange truth.
    5. Mark-price stop & timer TTL trigger exits even without any agg_trade!
    """
    db = tmp_path / "fsm.db"
    now = datetime(2026, 12, 24, 10, 0, tzinfo=timezone.utc)
    fsm = PositionStateMachineStore(db)
    og = OrderGuard.from_config("config/risk_limits.yaml", db_path=db)
    og.correlation_guard.record_btc_price(95_000.0, now)
    rl = RolloutLogger(db_path=db, rollouts_dir=tmp_path / "rollouts")

    class _FlakyLogger:
        def __init__(self, inner: RolloutLogger) -> None:
            self.inner = inner
            self.should_fail = True

        def log_rollout(self, **kwargs: Any) -> Any:
            if self.should_fail:
                raise RuntimeError("simulated_disk_full")
            return self.inner.log_rollout(**kwargs)

    flaky = _FlakyLogger(rl)
    coord = StrategyExecutionCoordinator(og, fsm, flaky, strategy_version="v1.0.0", memory_hash="m1")  # type: ignore[arg-type]

    ap, pos = coord.request_entry(
        rollout_id="RO-ATOMIC-1",
        intent=EntryOrderIntent(symbol="WIFUSDT", side="BUY", limit_price=0.20, qty=100.0, post_only=True, ttl_minutes=30),
        equity_usdt=1000.0,
        now_utc=now,
    )
    assert ap.approved and pos is not None
    # Duplicate rollout_id MUST fail
    with pytest.raises(ValueError, match="already exists"):
        fsm.create_placing(
            rollout_id="RO-ATOMIC-1",
            symbol="WIFUSDT",
            side="BUY",
            limit_price=0.20,
            qty=100.0,
            tp_price=0.202,
            sl_price=0.195,
            ttl_deadline_utc=now + timedelta(minutes=30),
            strategy_version="v1.0.0",
            harness_hash="h1",
            memory_hash="m1",
            now_utc=now,
        )

    fsm.transition("RO-ATOMIC-1", PositionState.RESTING, now + timedelta(seconds=1))
    fsm.transition("RO-ATOMIC-1", PositionState.IN_POSITION, now + timedelta(seconds=2), opened_ts_utc=now + timedelta(seconds=2))

    # First finalize_exit fails inside logger -> FSM MUST stay CLOSING (retriable), NOT CLOSED!
    with pytest.raises(RuntimeError, match="simulated_disk_full"):
        coord.finalize_exit(
            rollout_id="RO-ATOMIC-1",
            exit_price=0.202,
            exit_ts_utc=now + timedelta(minutes=1),
            exit_reason="TAKE_PROFIT",
            fee_usdt=0.01,
        )
    assert fsm.get("RO-ATOMIC-1").state == PositionState.CLOSING  # type: ignore[union-attr]

    # Retry succeeds -> now transitions CLOSING -> CLOSED
    flaky.should_fail = False
    rec = coord.finalize_exit(
        rollout_id="RO-ATOMIC-1",
        exit_price=0.202,
        exit_ts_utc=now + timedelta(minutes=1, seconds=5),
        exit_reason="TAKE_PROFIT",
        fee_usdt=0.01,
    )
    assert rec.rollout_id == "RO-ATOMIC-1"
    assert fsm.get("RO-ATOMIC-1").state == PositionState.CLOSED  # type: ignore[union-attr]

    # ERROR_RETRY MUST NOT allow fake finalize_exit
    ap2, pos2 = coord.request_entry(
        rollout_id="RO-ERR-1",
        intent=EntryOrderIntent(symbol="SOLUSDT", side="BUY", limit_price=100.0, qty=0.2, post_only=True, ttl_minutes=30),
        equity_usdt=1000.0,
        now_utc=now + timedelta(seconds=10),
    )
    assert ap2.approved and pos2 is not None
    fsm.transition("RO-ERR-1", PositionState.ERROR_RETRY, now + timedelta(seconds=11))
    with pytest.raises(ValueError, match="ERROR_RETRY"):
        coord.finalize_exit(
            rollout_id="RO-ERR-1",
            exit_price=100.0,
            exit_ts_utc=now + timedelta(seconds=12),
            exit_reason="HARD_STOP",
            fee_usdt=0.01,
        )

    # Restart + resolve_recovered_stuck_states unblocks ERROR_RETRY against exchange truth (qty=0 -> IDLE)
    restarted = PositionStateMachineStore(db)
    rep = restarted.recover_open_positions(now_utc=now + timedelta(minutes=2))
    assert "RO-ERR-1" in rep.stuck_recovery_ids
    resolved = restarted.resolve_recovered_stuck_states(remote_qty_by_symbol={}, now_utc=now + timedelta(minutes=2))
    assert "RO-ERR-1" in resolved["released_to_idle"]
    assert restarted.get("RO-ERR-1").state == PositionState.IDLE  # type: ignore[union-attr]
    assert "SOLUSDT" not in restarted.active_positions_notional()

    # Mark-price stop without any agg_trade!
    base = datetime(2026, 12, 1, 0, 0, tzinfo=timezone.utc)
    mp_events = _warmup_bar_events(base)
    t0 = base + timedelta(minutes=20)
    mp_events.extend([
        ReplayEvent(t0, "btc_price", "BTCUSDT", {"price": 95_000.0}),
        ReplayEvent(t0, "depth", "WIFUSDT", {"best_bid": 0.2000, "top5_bid_notional_usdt": 150_000.0, "queue_ahead_qty_at_limit": 0.0}),
        ReplayEvent(t0 + timedelta(milliseconds=100), "force_order", "WIFUSDT", {"side": "SELL", "notional_usdt": 80_000.0}),
        ReplayEvent(t0 + timedelta(milliseconds=500), "agg_trade", "WIFUSDT", {"price": 0.1935, "qty": 500.0, "is_buyer_maker": True}),
        # NO more agg_trade! Only mark_price drops below SL (0.19109) at t0+10s, then another mark_price at t0+11s
        ReplayEvent(t0 + timedelta(seconds=10), "mark_price", "WIFUSDT", {"mark_price": 0.1900}),
        ReplayEvent(t0 + timedelta(seconds=11), "mark_price", "WIFUSDT", {"mark_price": 0.1895}),
    ])
    mp_recs = replay_strategy_events(
        events=mp_events,
        params=DeepBidStrategyParams(strategy_version="v1.0.0", bid_depth_atr_multiplier=3.0),
        work_dir=tmp_path / "mp_stop",
    )
    assert len(mp_recs) == 1
    assert mp_recs[0].exit_reason == "HARD_STOP"
    assert mp_recs[0].metadata.get("mtm_end_of_replay") is not True


def test_r4_precision_step_size_tick_size_and_strict_settings_validation(tmp_path: Path) -> None:
    """
    1. Prices (limit, TP, SL) align strictly to tick_size and qty floors strictly to step_size.
    2. StrictSandboxSettings.from_yaml refuses weakened Mode A settings.
    """
    from trading.strategies.deep_bid_strategy import SymbolPrecision

    db = tmp_path / "prec.db"
    now = datetime(2026, 12, 24, 10, 0, tzinfo=timezone.utc)
    og = OrderGuard.from_config("config/risk_limits.yaml", db_path=db)
    og.correlation_guard.record_btc_price(95_000.0, now)
    fsm = PositionStateMachineStore(db)
    rl = RolloutLogger(db_path=db, rollouts_dir=tmp_path / "rollouts")
    coord = StrategyExecutionCoordinator(og, fsm, rl, strategy_version="v1.0.0")
    params = DeepBidStrategyParams(bid_depth_atr_multiplier=3.0, take_profit_pct=0.0065, hard_stop_pct=0.015)

    logic = DeepBidStrategyLogic(
        params=params,
        coordinator=coord,
        symbol_precision_map={
            "WIFUSDT": SymbolPrecision(tick_size=Decimal("0.0005"), step_size=Decimal("1")),
        },
    )
    for _ in range(14):
        logic.on_bar("WIFUSDT", 0.2010, 0.1990, 0.2000)
    logic.on_force_order("WIFUSDT", "SELL", 80_000.0, now)
    _, ap, pos = logic.evaluate_entry(
        symbol="WIFUSDT",
        best_bid=0.2000,
        equity_usdt=1000.0,
        order_notional_usdt=20.0,
        now_utc=now,
    )
    assert ap is not None and ap.approved and pos is not None
    # Verify exact multiples of tick_size=0.0005 and step_size=1
    assert (Decimal(str(pos.entry_price)) % Decimal("0.0005")) == Decimal("0")
    assert (Decimal(str(pos.tp_price)) % Decimal("0.0005")) == Decimal("0")
    assert (Decimal(str(pos.sl_price)) % Decimal("0.0005")) == Decimal("0")
    assert (Decimal(str(pos.qty)) % Decimal("1")) == Decimal("0")
    assert pos.entry_price * pos.qty <= 20.0 + 1e-9

    # Weakened settings YAML MUST be rejected fail-closed!
    bad_settings = yaml.safe_load(Path("config/settings.yaml").read_text(encoding="utf-8"))
    bad_settings["execution_sim"]["prob_fill_on_limit"] = 0.5
    bad_path = tmp_path / "bad_settings.yaml"
    bad_path.write_text(yaml.safe_dump(bad_settings), encoding="utf-8")
    with pytest.raises(ValueError, match="prob_fill_on_limit"):
        StrictSandboxSettings.from_yaml(bad_path, "config/risk_limits.yaml")
