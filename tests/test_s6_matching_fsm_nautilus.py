"""
S6 紅隊驗收測試：撮合／FSM 誠實化與 Nautilus 真接線 (tests/test_s6_matching_fsm_nautilus.py)

嚴格對應 REPAIR_SPEC S6-1 ～ S6-6（含 S6-5 選項 (ii) 真接線 Nautilus 入口）：
  - S6-1: Queue 預設非零並記錄、TP queue + 方向分離、單筆 trade qty 不可重用消耗
  - S6-2: Latency / Maker fee / Taker fee / Slippage 下限強制 + 決策延遲揭露
  - S6-3: DB/JSON 雙寫中途 crash 冪等恢復不卡 CLOSING + 雙重 finalize 併發互斥/冪等
  - S6-4: 禁止開機自對帳、drift 超閾值停機+警報、CLOSING remote>0 超時轉出、過期 RESTING 殭屍單清理
  - S6-5(ii): BacktestEngine 與 StrictSandboxExecutionClient 均為真實執行入口（整合測試證明實際被呼叫）
  - S6-6: gather 監督失敗警報停機、BTC benchmark-only 禁入場、WS 主網 host 校驗、重啟 rollout_id 唯一、min_notional 檢查、log rotation
"""

from __future__ import annotations

import asyncio
import logging
import threading
from datetime import datetime, timedelta, timezone
from decimal import Decimal
from pathlib import Path
from typing import Any

import pytest
import yaml

from trading.data.funding_tracker import FundingTracker
from trading.data.live_recorder import ParsedStreamEvent, RecorderConfig
from trading.execution.mode_a_simulator import ModeAExecutionSimulator, ReplayEvent
from trading.harness.order_guard import EntryOrderIntent, OrderGuard
from trading.harness.rollout_logger import RolloutLogger, init_state_db
from trading.nodes.run_backtest import ReplaySimulationConfig, replay_strategy_events
from trading.nodes.run_sandbox import StrictSandboxSettings
from trading.strategies.base_strategy import (
    PositionState,
    PositionStateMachineStore,
    StrategyExecutionCoordinator,
)
from trading.strategies.deep_bid_strategy import DeepBidStrategyLogic, SymbolPrecision
from trading.strategies.strategy_config import DeepBidStrategyParams


def _warmup_bars(base: datetime, sym: str = "WIFUSDT") -> list[ReplayEvent]:
    return [
        ReplayEvent(base + timedelta(minutes=i), "bar", sym, {"high": 0.2010, "low": 0.1990, "close": 0.2000})
        for i in range(14)
    ] + [ReplayEvent(base + timedelta(minutes=14), "adl_risk", sym, {"adl_risk": "low"})]


# ---------------------------------------------------------------------------
# S6-1: Non-zero default queue + TP queue direction + no trade qty double-use
# ---------------------------------------------------------------------------


def test_s6_1_non_zero_default_queue_tp_queue_direction_and_no_double_consume(tmp_path: Path) -> None:
    """
    (a) Omitted queue ahead MUST NOT default to 0.0 -> uses conservative non-zero default & logs record.
    (b) Maker SELL TP requires buyer-initiated (is_buyer_maker=False) volume strictly > tp_price AND
        must consume tp_queue_ahead first (seller-initiated prints & insufficient qty do NOT fill TP).
    (c) One agg_trade's qty MUST NOT be consumed twice across two resting orders on the same symbol.
    """
    base = datetime(2026, 12, 26, 10, 0, tzinfo=timezone.utc)
    t0 = base + timedelta(minutes=20)

    # --- (a) Omitted queue_ahead -> conservative non-zero default blocks tiny fill & records fallback ---
    db_a = init_state_db(tmp_path / "s61a.db")
    og_a = OrderGuard.from_config("config/risk_limits.yaml", db_path=db_a)
    fsm_a = PositionStateMachineStore(db_a)
    rl_a = RolloutLogger(db_path=db_a, rollouts_dir=tmp_path / "r_a")
    coord_a = StrategyExecutionCoordinator(og_a, fsm_a, rl_a, strategy_version="v1.0.0")
    params = DeepBidStrategyParams(bid_depth_atr_multiplier=3.0, take_profit_pct=0.0065)
    logic_a = DeepBidStrategyLogic(params=params, coordinator=coord_a)
    sim_a = ModeAExecutionSimulator(
        params=params,
        logic=logic_a,
        coordinator=coord_a,
        fsm_store=fsm_a,
        order_guard=og_a,
        simulated_latency_ms=250.0,
        order_notional_usdt=20.0,
    )
    for ev in _warmup_bars(base):
        sim_a.process_event(ev)
    sim_a.process_event(ReplayEvent(t0, "btc_price", "BTCUSDT", {"price": 95_000.0}))
    # Depth has NO 'bids' and NO 'queue_ahead_qty_at_limit'
    sim_a.process_event(ReplayEvent(t0, "depth", "WIFUSDT", {"best_bid": 0.2000, "top5_bid_notional_usdt": 150_000.0}))
    sim_a.process_event(ReplayEvent(t0 + timedelta(milliseconds=100), "force_order", "WIFUSDT", {"side": "SELL", "notional_usdt": 80_000.0}))
    assert len(sim_a._resting_orders) == 1
    resting = next(iter(sim_a._resting_orders.values()))
    assert resting.queue_ahead_qty > 0.0, "Default queue ahead MUST NOT be 0!"
    assert len(sim_a.queue_fallback_records) >= 1
    # Trade smaller than default queue MUST NOT fill at all
    sim_a.process_event(ReplayEvent(t0 + timedelta(milliseconds=500), "agg_trade", "WIFUSDT", {"price": 0.1930, "qty": resting.queue_ahead_qty * 0.5, "is_buyer_maker": True}))
    assert len(sim_a._open_positions) == 0

    # --- (b) TP queue ahead & direction separation (only buyer-initiated lifts resting SELL TP) ---
    db_b = init_state_db(tmp_path / "s61b.db")
    og_b = OrderGuard.from_config("config/risk_limits.yaml", db_path=db_b)
    fsm_b = PositionStateMachineStore(db_b)
    rl_b = RolloutLogger(db_path=db_b, rollouts_dir=tmp_path / "r_b")
    coord_b = StrategyExecutionCoordinator(og_b, fsm_b, rl_b, strategy_version="v1.0.0")
    logic_b = DeepBidStrategyLogic(params=params, coordinator=coord_b)
    sim_b = ModeAExecutionSimulator(
        params=params,
        logic=logic_b,
        coordinator=coord_b,
        fsm_store=fsm_b,
        order_guard=og_b,
        simulated_latency_ms=250.0,
        order_notional_usdt=20.0,
    )
    for ev in _warmup_bars(base):
        sim_b.process_event(ev)
    sim_b.process_event(ReplayEvent(t0, "btc_price", "BTCUSDT", {"price": 95_000.0}))
    sim_b.process_event(
        ReplayEvent(
            t0,
            "depth",
            "WIFUSDT",
            {
                "best_bid": 0.2000,
                "top5_bid_notional_usdt": 150_000.0,
                "queue_ahead_qty_at_limit": 0.0,
                "tp_queue_ahead_qty_at_limit": 80.0,
            },
        )
    )
    sim_b.process_event(ReplayEvent(t0 + timedelta(milliseconds=100), "force_order", "WIFUSDT", {"side": "SELL", "notional_usdt": 80_000.0}))
    # Fill entry (~103 qty at 0.1940; TP = 0.1953)
    sim_b.process_event(ReplayEvent(t0 + timedelta(milliseconds=500), "agg_trade", "WIFUSDT", {"price": 0.1930, "qty": 200.0, "is_buyer_maker": True}))
    assert len(sim_b._open_positions) == 1

    # Seller-initiated trade above TP (is_buyer_maker=True) MUST NOT fill resting SELL TP!
    sim_b.process_event(ReplayEvent(t0 + timedelta(seconds=5), "agg_trade", "WIFUSDT", {"price": 0.1980, "qty": 500.0, "is_buyer_maker": True}))
    assert len(sim_b.completed_rollouts) == 0, "Seller-initiated print must not fill resting SELL TP!"

    # Buyer-initiated trade of qty 60 (< 80 TP queue) MUST NOT fill TP!
    sim_b.process_event(ReplayEvent(t0 + timedelta(seconds=6), "agg_trade", "WIFUSDT", {"price": 0.1980, "qty": 60.0, "is_buyer_maker": False}))
    assert len(sim_b.completed_rollouts) == 0, "TP filled before TP queue_ahead was consumed!"

    # Buyer-initiated trade of qty 50 consumes remaining 20 queue -> only 30 left (< ~103 pos qty) -> STILL not filled!
    sim_b.process_event(ReplayEvent(t0 + timedelta(seconds=7), "agg_trade", "WIFUSDT", {"price": 0.1980, "qty": 50.0, "is_buyer_maker": False}))
    assert len(sim_b.completed_rollouts) == 0

    # Buyer-initiated trade of qty 100 completes remaining fill -> TP exits!
    sim_b.process_event(ReplayEvent(t0 + timedelta(seconds=8), "agg_trade", "WIFUSDT", {"price": 0.1980, "qty": 100.0, "is_buyer_maker": False}))
    assert len(sim_b.completed_rollouts) == 1
    assert sim_b.completed_rollouts[0].exit_reason == "TAKE_PROFIT"

    # --- (c) One trade qty MUST NOT be reused across two resting orders on the same symbol ---
    from trading.execution.mode_a_simulator import _SimRestingOrder

    db_c = init_state_db(tmp_path / "s61c.db")
    og_c = OrderGuard.from_config("config/risk_limits.yaml", db_path=db_c)
    og_c.correlation_guard.record_btc_price(95_000.0, t0)
    fsm_c = PositionStateMachineStore(db_c)
    rl_c = RolloutLogger(db_path=db_c, rollouts_dir=tmp_path / "r_c")
    coord_c = StrategyExecutionCoordinator(og_c, fsm_c, rl_c, strategy_version="v1.0.0")
    logic_c = DeepBidStrategyLogic(params=params, coordinator=coord_c)
    sim_c = ModeAExecutionSimulator(
        params=params,
        logic=logic_c,
        coordinator=coord_c,
        fsm_store=fsm_c,
        order_guard=og_c,
        simulated_latency_ms=250.0,
    )
    for rid, px in (("R-DUP-1", 0.1950), ("R-DUP-2", 0.1940)):
        fsm_c.create_placing(
            rollout_id=rid,
            symbol="WIFUSDT",
            side="BUY",
            limit_price=px,
            qty=80.0,
            tp_price=0.2000,
            sl_price=0.1900,
            ttl_deadline_utc=t0 + timedelta(minutes=30),
            strategy_version="v1.0.0",
            harness_hash=og_c.harness_hash,
            memory_hash="m1",
            now_utc=t0,
        )
        fsm_c.transition(rid, PositionState.RESTING, t0)
        sim_c._resting_orders[rid] = _SimRestingOrder(
            rollout_id=rid,
            symbol="WIFUSDT",
            limit_price=px,
            ordered_qty=80.0,
            filled_qty=0.0,
            remaining_qty=80.0,
            queue_ahead_qty=0.0,
            arrives_at=t0 + timedelta(milliseconds=250),
            expires_at=t0 + timedelta(seconds=60),
        )
    # Single trade of 100.0 qty below BOTH limits -> total filled across both orders MUST be strictly <= 100.0!
    sim_c.process_event(ReplayEvent(t0 + timedelta(milliseconds=500), "agg_trade", "WIFUSDT", {"price": 0.1930, "qty": 100.0, "is_buyer_maker": True}))
    total_filled = sum(
        (fsm_c.get(rid).qty or 0.0)
        for rid in ("R-DUP-1", "R-DUP-2")
        if fsm_c.get(rid) is not None and fsm_c.get(rid).state == PositionState.IN_POSITION  # type: ignore[union-attr]
    )
    assert total_filled == pytest.approx(100.0, abs=1e-6), f"Trade qty 100 was double-consumed: total_filled={total_filled}"


# ---------------------------------------------------------------------------
# S6-2: Latency / fees / slippage lower bounds enforced + decision latency disclosed
# ---------------------------------------------------------------------------


def test_s6_2_latency_fees_slippage_floors_enforced_and_decision_latency_disclosed(tmp_path: Path) -> None:
    """Setting latency, maker fee, taker fee, or slippage to 0 / below Mode A floor MUST be rejected."""
    with pytest.raises(ValueError, match="simulated_latency_ms"):
        ReplaySimulationConfig(simulated_latency_ms=0.0)
    with pytest.raises(ValueError, match="simulated_latency_ms"):
        ReplaySimulationConfig(simulated_latency_ms=100.0)
    with pytest.raises(ValueError, match="maker_fee_rate"):
        ReplaySimulationConfig(maker_fee_rate=0.0)
    with pytest.raises(ValueError, match="taker_fee_rate"):
        ReplaySimulationConfig(taker_fee_rate=0.0)
    with pytest.raises(ValueError, match="stop_loss_penalty_slippage"):
        ReplaySimulationConfig(stop_loss_penalty_slippage=0.0)

    # ModeAExecutionSimulator enforces same hard floors
    db = init_state_db(tmp_path / "s62.db")
    og = OrderGuard.from_config("config/risk_limits.yaml", db_path=db)
    fsm = PositionStateMachineStore(db)
    rl = RolloutLogger(db_path=db, rollouts_dir=tmp_path / "r62")
    coord = StrategyExecutionCoordinator(og, fsm, rl, strategy_version="v1.0.0")
    params = DeepBidStrategyParams()
    logic = DeepBidStrategyLogic(params=params, coordinator=coord)

    with pytest.raises(ValueError, match="simulated_latency_ms"):
        ModeAExecutionSimulator(params=params, logic=logic, coordinator=coord, fsm_store=fsm, order_guard=og, simulated_latency_ms=0.0)
    with pytest.raises(ValueError, match="maker_fee_rate"):
        ModeAExecutionSimulator(params=params, logic=logic, coordinator=coord, fsm_store=fsm, order_guard=og, maker_fee_rate=0.0)
    with pytest.raises(ValueError, match="taker_fee_rate"):
        ModeAExecutionSimulator(params=params, logic=logic, coordinator=coord, fsm_store=fsm, order_guard=og, taker_fee_rate=0.0)

    # StrictSandboxSettings.from_yaml rejects zero fees or slippage in settings.yaml
    for field in ("maker_fee_rate", "taker_fee_rate", "stop_loss_penalty_slippage"):
        bad_cfg = yaml.safe_load(Path("config/settings.yaml").read_text(encoding="utf-8"))
        bad_cfg["execution_sim"][field] = 0.0
        bad_p = tmp_path / f"bad_{field}.yaml"
        bad_p.write_text(yaml.safe_dump(bad_cfg), encoding="utf-8")
        with pytest.raises(ValueError, match=field):
            StrictSandboxSettings.from_yaml(bad_p, "config/risk_limits.yaml")

    # Decision latency is explicitly modeled or disclosed
    valid_cfg = ReplaySimulationConfig()
    assert hasattr(valid_cfg, "decision_latency_ms")
    assert hasattr(valid_cfg, "decision_latency_disclosure")
    assert "optimistic" in valid_cfg.decision_latency_disclosure.lower() or "未建模" in valid_cfg.decision_latency_disclosure


# ---------------------------------------------------------------------------
# S6-3: Idempotent crash recovery between DB/JSON dual-write + dual finalize race
# ---------------------------------------------------------------------------


def test_s6_3_dual_write_crash_idempotent_recovery_and_concurrent_finalize_race(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """
    (a) Crash between SQLite INSERT commit and JSON os.replace / CLOSING->CLOSED:
        Restarting and retrying finalize_exit MUST complete settlement idempotently (no stuck CLOSING,
        JSON restored, single DB rollout row, single PnL booking).
    (b) Two concurrent finalize_exit_with_status calls on the same position -> exactly 1 settles now,
        the other recognizes already_settled, no crash, no double-counting.
    """
    import os

    db = init_state_db(tmp_path / "s63.db")
    rollouts_dir = tmp_path / "rollouts"
    t0 = datetime(2026, 12, 26, 10, 0, tzinfo=timezone.utc)
    og = OrderGuard.from_config("config/risk_limits.yaml", db_path=db)
    og.correlation_guard.record_btc_price(95_000.0, t0)
    fsm = PositionStateMachineStore(db)
    rl = RolloutLogger(db_path=db, rollouts_dir=rollouts_dir)
    coord = StrategyExecutionCoordinator(og, fsm, rl, strategy_version="v1.0.0", memory_hash="m1")

    ap, pos = coord.request_entry(
        rollout_id="RO-CRASH-DUAL-1",
        intent=EntryOrderIntent(symbol="WIFUSDT", side="BUY", limit_price=0.20, qty=100.0, post_only=True, ttl_minutes=30),
        equity_usdt=1000.0,
        now_utc=t0,
    )
    assert ap.approved and pos is not None
    fsm.transition("RO-CRASH-DUAL-1", PositionState.RESTING, t0 + timedelta(seconds=1))
    fsm.transition("RO-CRASH-DUAL-1", PositionState.IN_POSITION, t0 + timedelta(seconds=2), opened_ts_utc=t0 + timedelta(seconds=2))

    # Inject crash right at os.replace (AFTER SQLite INSERT committed, BEFORE final JSON rename & CLOSED!)
    real_replace = os.replace

    def _crash_on_replace(src: Any, dst: Any) -> None:
        raise OSError("simulated_power_loss_between_db_and_json")

    monkeypatch.setattr(os, "replace", _crash_on_replace)
    with pytest.raises(OSError, match="simulated_power_loss"):
        coord.finalize_exit(
            rollout_id="RO-CRASH-DUAL-1",
            exit_price=0.205,
            exit_ts_utc=t0 + timedelta(minutes=2),
            exit_reason="TAKE_PROFIT",
            fee_usdt=0.01,
        )
    monkeypatch.setattr(os, "replace", real_replace)

    # Verify post-crash state: DB position is STILL CLOSING, rollout row exists, final JSON is missing!
    fsm_restarted = PositionStateMachineStore(db)
    fsm_restarted.recover_open_positions(t0 + timedelta(minutes=3))
    assert fsm_restarted.get("RO-CRASH-DUAL-1").state == PositionState.CLOSING  # type: ignore[union-attr]
    expected_json = rollouts_dir / "2026-12-26" / "RO-CRASH-DUAL-1.json"
    assert not expected_json.exists()

    # Restart coordinator and retry finalize_exit -> MUST recover idempotently, write JSON, transition CLOSED!
    og2 = OrderGuard.from_config("config/risk_limits.yaml", db_path=db)
    rl2 = RolloutLogger(db_path=db, rollouts_dir=rollouts_dir)
    coord2 = StrategyExecutionCoordinator(og2, fsm_restarted, rl2, strategy_version="v1.0.0", memory_hash="m1")
    rec_recovered, settled_now = coord2.finalize_exit_with_status(
        rollout_id="RO-CRASH-DUAL-1",
        exit_price=0.205,
        exit_ts_utc=t0 + timedelta(minutes=3),
        exit_reason="TAKE_PROFIT",
        fee_usdt=0.01,
    )
    assert rec_recovered.rollout_id == "RO-CRASH-DUAL-1"
    assert fsm_restarted.get("RO-CRASH-DUAL-1").state == PositionState.CLOSED  # type: ignore[union-attr]
    assert expected_json.exists(), "Recovered settlement must materialize missing JSON!"

    # --- (b) Concurrent finalize race (simulator vs emergency callback) ---
    og2.correlation_guard.record_btc_price(95_000.0, t0 + timedelta(minutes=4))
    ap2, pos2 = coord2.request_entry(
        rollout_id="RO-RACE-1",
        intent=EntryOrderIntent(symbol="SOLUSDT", side="BUY", limit_price=10.0, qty=2.0, post_only=True, ttl_minutes=30),
        equity_usdt=1000.0,
        now_utc=t0 + timedelta(minutes=4),
    )
    assert ap2.approved and pos2 is not None
    fsm_restarted.transition("RO-RACE-1", PositionState.RESTING, t0 + timedelta(minutes=4, seconds=1))
    fsm_restarted.transition("RO-RACE-1", PositionState.IN_POSITION, t0 + timedelta(minutes=4, seconds=2), opened_ts_utc=t0 + timedelta(minutes=4, seconds=2))

    barrier = threading.Barrier(2)
    outcomes: list[tuple[str, bool]] = []
    errors: list[Exception] = []

    def _worker(reason: str, px: float) -> None:
        try:
            barrier.wait(timeout=5.0)
            rec_w, settled = coord2.finalize_exit_with_status(
                rollout_id="RO-RACE-1",
                exit_price=px,
                exit_ts_utc=t0 + timedelta(minutes=5),
                exit_reason=reason,
                fee_usdt=0.01,
            )
            outcomes.append((rec_w.rollout_id, settled))
        except Exception as exc:
            errors.append(exc)

    th1 = threading.Thread(target=_worker, args=("HARD_STOP", 9.8))
    th2 = threading.Thread(target=_worker, args=("KILL_SWITCH", 9.7))
    th1.start()
    th2.start()
    th1.join(timeout=10.0)
    th2.join(timeout=10.0)

    assert not errors, f"Concurrent finalize raised unexpected errors: {errors}"
    assert len(outcomes) == 2
    assert sum(1 for _, s in outcomes if s) == 1, f"Expected exactly 1 settled_now=True, got {outcomes}"
    assert sum(1 for _, s in outcomes if not s) == 1, f"Expected exactly 1 already-settled recognition, got {outcomes}"
    assert fsm_restarted.get("RO-RACE-1").state == PositionState.CLOSED  # type: ignore[union-attr]


# ---------------------------------------------------------------------------
# S6-4: Real reconciliation drift halt + CLOSING timeout + expired RESTING zombie
# ---------------------------------------------------------------------------


def test_s6_4_real_reconcile_drift_halt_closing_timeout_and_expired_resting_zombie(tmp_path: Path) -> None:
    """
    (a) Reconcile drift -> halts engine (sets stop_event + locks kill switch) AND emits red-light alert.
    (b) CLOSING with remote_qty > 0 exceeding closing_timeout_sec -> escalates to ERROR_RETRY (not stuck forever).
    (c) Expired RESTING zombie order (> resting_timeout_sec=60s even before 30m TTL) -> canceled to IDLE on recovery.
    (d) Unconfigured BinanceRestPositionProvider explicitly marks remote reconciliation unverified.
    """
    from trading.nodes.run_sandbox import (
        BinanceRestPositionProvider,
        check_reconcile_and_halt,
    )

    db = init_state_db(tmp_path / "s64.db")
    t0 = datetime(2026, 12, 26, 10, 0, tzinfo=timezone.utc)
    og = OrderGuard.from_config("config/risk_limits.yaml", db_path=db)
    og.correlation_guard.record_btc_price(95_000.0, t0)
    fsm = PositionStateMachineStore(db)

    # (a) Drift triggers BOTH halt and alert!
    fsm.create_placing(
        rollout_id="RO-DRIFT-1",
        symbol="WIFUSDT",
        side="BUY",
        limit_price=0.20,
        qty=100.0,
        tp_price=0.205,
        sl_price=0.195,
        ttl_deadline_utc=t0 + timedelta(minutes=30),
        strategy_version="v1.0.0",
        harness_hash=og.harness_hash,
        memory_hash="m1",
        now_utc=t0,
    )
    fsm.transition("RO-DRIFT-1", PositionState.RESTING, t0)
    fsm.transition("RO-DRIFT-1", PositionState.IN_POSITION, t0, opened_ts_utc=t0)

    stop_event = asyncio.Event()
    alerts: list[tuple[str, str]] = []
    rep = check_reconcile_and_halt(
        fsm_store=fsm,
        correlation_guard=og.correlation_guard,
        remote_qty_by_symbol={"WIFUSDT": 250.0},  # local=100 vs remote=250 -> DRIFT!
        now_utc=t0 + timedelta(seconds=10),
        stop_event=stop_event,
        on_alert=lambda title, desc: alerts.append((title, desc)),
    )
    assert rep.drift_detected is True
    assert stop_event.is_set() is True, "Drift MUST halt the engine (set stop_event)!"
    assert og.correlation_guard.is_kill_switch_locked(t0 + timedelta(seconds=11)) is True
    assert len(alerts) == 1

    # (b) CLOSING with remote > 0 past closing_timeout_sec -> escalates to ERROR_RETRY (not stuck!)
    fsm2 = PositionStateMachineStore(init_state_db(tmp_path / "s64b.db"))
    fsm2.create_placing(
        rollout_id="RO-CLOSING-STUCK",
        symbol="SOLUSDT",
        side="BUY",
        limit_price=10.0,
        qty=2.0,
        tp_price=10.5,
        sl_price=9.75,
        ttl_deadline_utc=t0 + timedelta(minutes=30),
        strategy_version="v1.0.0",
        harness_hash=og.harness_hash,
        memory_hash="m1",
        now_utc=t0,
    )
    fsm2.transition("RO-CLOSING-STUCK", PositionState.RESTING, t0)
    fsm2.transition("RO-CLOSING-STUCK", PositionState.IN_POSITION, t0, opened_ts_utc=t0)
    fsm2.transition("RO-CLOSING-STUCK", PositionState.CLOSING, t0 + timedelta(minutes=1))

    # (c) RESTING zombie older than resting_timeout_sec=60s (even though ttl_deadline_utc is 30m away!)
    fsm2.create_placing(
        rollout_id="RO-ZOMBIE-RESTING",
        symbol="DOGEUSDT",
        side="BUY",
        limit_price=0.10,
        qty=200.0,
        tp_price=0.105,
        sl_price=0.0975,
        ttl_deadline_utc=t0 + timedelta(minutes=30),
        strategy_version="v1.0.0",
        harness_hash=og.harness_hash,
        memory_hash="m1",
        now_utc=t0,
    )
    fsm2.transition("RO-ZOMBIE-RESTING", PositionState.RESTING, t0 + timedelta(seconds=5))

    restarted2 = PositionStateMachineStore(tmp_path / "s64b.db")
    t_boot = t0 + timedelta(minutes=10)  # 9m in CLOSING (> 300s timeout), ~10m in RESTING (> 60s timeout)
    rec2 = restarted2.recover_open_positions(now_utc=t_boot, resting_timeout_sec=60.0)
    assert "RO-ZOMBIE-RESTING" in rec2.expired_resting_ids

    resolved2 = restarted2.resolve_recovered_stuck_states(
        remote_qty_by_symbol={"SOLUSDT": 2.0},  # remote STILL > 0 for SOLUSDT, 0 for DOGEUSDT
        now_utc=t_boot,
        closing_timeout_sec=300.0,
        resting_timeout_sec=60.0,
    )
    assert "RO-CLOSING-STUCK" in resolved2["closing_timed_out_escalated"]
    assert restarted2.get("RO-CLOSING-STUCK").state == PositionState.ERROR_RETRY  # type: ignore[union-attr]
    assert "RO-ZOMBIE-RESTING" in resolved2["released_to_idle"]
    assert restarted2.get("RO-ZOMBIE-RESTING").state == PositionState.IDLE  # type: ignore[union-attr]

    # (d) REST provider without credentials explicitly reports unverified (never fakes self-reconcile!)
    rest_provider = BinanceRestPositionProvider(api_key="", api_secret="")
    snap = rest_provider.fetch_remote_positions()
    assert snap.verified is False
    assert "unverified" in snap.source.lower()


# ---------------------------------------------------------------------------
# S6-5(ii): REAL Nautilus BacktestEngine & StrictSandboxExecutionClient wired!
# ---------------------------------------------------------------------------


async def test_s6_5_nautilus_backtest_engine_and_strict_sandbox_client_really_executed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """
    S6-5 Option (ii) integration proof:
      1. replay_strategy_events_with_report() genuinely calls build_mode_a_backtest_engine()
         and runs Nautilus BacktestEngine.run() (iterations > 0, strategy.on_data executed).
      2. SandboxNautilusRuntime genuinely instantiates & connects StrictSandboxExecutionClient,
         enforces Mode A settings, and receives live WS OrderBookDelta + TradeTick via SandboxWsEventHandler.
    """
    import trading.nodes.run_backtest as rb
    from nautilus_trader.model.enums import BookType
    from trading.nodes.run_sandbox import SandboxNautilusRuntime, SandboxWsEventHandler

    called = {"build_engine": 0}
    orig_build = rb.build_mode_a_backtest_engine

    def _spy_build(*args: Any, **kwargs: Any) -> Any:
        called["build_engine"] += 1
        return orig_build(*args, **kwargs)

    monkeypatch.setattr(rb, "build_mode_a_backtest_engine", _spy_build)

    base = datetime(2026, 12, 1, 0, 0, tzinfo=timezone.utc)
    t0 = base + timedelta(minutes=20)
    events = _warmup_bars(base) + [
        ReplayEvent(t0, "btc_price", "BTCUSDT", {"price": 95_000.0}),
        ReplayEvent(t0, "depth", "WIFUSDT", {"best_bid": 0.2000, "top5_bid_notional_usdt": 150_000.0, "queue_ahead_qty_at_limit": 10.0}),
        ReplayEvent(t0 + timedelta(milliseconds=100), "force_order", "WIFUSDT", {"side": "SELL", "notional_usdt": 80_000.0}),
        ReplayEvent(t0 + timedelta(milliseconds=500), "agg_trade", "WIFUSDT", {"price": 0.1930, "qty": 300.0, "is_buyer_maker": True}),
        ReplayEvent(t0 + timedelta(minutes=2), "agg_trade", "WIFUSDT", {"price": 0.1980, "qty": 400.0, "is_buyer_maker": False}),
    ]
    recs, proof = rb.replay_strategy_events_with_report(
        events=events,
        params=DeepBidStrategyParams(strategy_version="v1.0.0", bid_depth_atr_multiplier=3.0),
        work_dir=tmp_path / "nautilus_bt",
        sim_cfg=ReplaySimulationConfig(order_notional_usdt=20.0, simulated_latency_ms=250.0),
    )
    assert called["build_engine"] == 1, "build_mode_a_backtest_engine() was NOT actually called!"
    assert proof.nautilus_engine_executed is True
    assert proof.iterations >= len(events)
    assert "BINANCE" in proof.venues
    assert proof.mode_a_verified is True
    assert len(recs) == 1 and recs[0].exit_reason == "TAKE_PROFIT"

    # 2. SandboxNautilusRuntime + SandboxWsEventHandler genuinely drive StrictSandboxExecutionClient
    loop = asyncio.get_running_loop()
    runtime = SandboxNautilusRuntime(
        loop=loop,
        symbols=["WIFUSDT", "BTCUSDT"],
        starting_balance_usdt=1000.0,
        simulated_latency_ms=250.0,
    )
    try:
        runtime.connect()
        assert runtime.connected is True
        assert runtime.client.exchange.fill_model.prob_fill_on_limit == 0.0
        assert runtime.client.exchange.book_type == BookType.L2_MBP
        assert runtime.client.exchange.queue_position is True

        db_sb = init_state_db(tmp_path / "nautilus_sb.db")
        tracker = FundingTracker(db_sb)
        og = OrderGuard.from_config("config/risk_limits.yaml", db_path=db_sb)
        fsm = PositionStateMachineStore(db_sb)
        rl = RolloutLogger(db_path=db_sb, rollouts_dir=tmp_path / "sb_r", funding_tracker=tracker)
        coord = StrategyExecutionCoordinator(og, fsm, rl, strategy_version="v1.0.0")
        params = DeepBidStrategyParams()
        logic = DeepBidStrategyLogic(params=params, coordinator=coord)
        sim = ModeAExecutionSimulator(
            params=params, logic=logic, coordinator=coord, fsm_store=fsm, order_guard=og, simulated_latency_ms=250.0
        )
        handler = SandboxWsEventHandler(
            simulator=sim,
            funding_tracker=tracker,
            nautilus_runtime=runtime,
            clock=lambda: t0,
        )
        ts_ms = int(t0.timestamp() * 1000)
        handler.handle_event(
            ParsedStreamEvent(
                stream_type="depth20",
                symbol="WIFUSDT",
                event_time_ms=ts_ms,
                dedup_key="d1",
                record={
                    "best_bid_price": 0.2000,
                    "top5_bid_notional_usdt": 150_000.0,
                    "bids": [[0.2000, 500.0]],
                    "asks": [[0.2010, 500.0]],
                },
            )
        )
        handler.handle_event(
            ParsedStreamEvent(
                stream_type="agg_trade",
                symbol="WIFUSDT",
                event_time_ms=ts_ms + 500,
                dedup_key="t1",
                record={"price": 0.1995, "qty": 50.0, "is_buyer_maker": True},
            )
        )
        assert runtime.deltas_forwarded >= 1
        assert runtime.trades_forwarded >= 1
    finally:
        runtime.disconnect()
        assert runtime.connected is False


# ---------------------------------------------------------------------------
# S6-6: Task supervision, BTC benchmark-only, WS host check, unique rollout_id, min_notional, log rotation
# ---------------------------------------------------------------------------


async def test_s6_6_sandbox_supervision_btc_block_ws_url_unique_id_min_notional_and_log_rotation(
    tmp_path: Path,
) -> None:
    from trading.data.live_recorder import validate_mainnet_ws_url
    from trading.nodes.run_sandbox import (
        SandboxWsEventHandler,
        configure_rotating_file_logger,
        supervise_daemon_tasks,
    )

    # 1. Task supervision: failing child triggers alert, cancels sibling cleanly, and raises
    stop_ev = asyncio.Event()
    sibling_canceled = False
    failures: list[tuple[str, str]] = []

    async def _boom() -> None:
        await asyncio.sleep(0.02)
        raise RuntimeError("ws_recorder_exploded")

    async def _sibling() -> None:
        nonlocal sibling_canceled
        try:
            await asyncio.sleep(10.0)
        except asyncio.CancelledError:
            sibling_canceled = True
            raise

    with pytest.raises(RuntimeError, match="ws_recorder_exploded"):
        await supervise_daemon_tasks(
            {"recorder": asyncio.create_task(_boom()), "heartbeat": asyncio.create_task(_sibling())},
            stop_event=stop_ev,
            on_failure=lambda name, exc: failures.append((name, str(exc))),
        )
    assert stop_ev.is_set() is True
    assert sibling_canceled is True
    assert failures and failures[0][0] == "recorder"

    # 2. BTC benchmark-only blocked across OrderGuard, DeepBidStrategyLogic, and SandboxWsEventHandler
    db = init_state_db(tmp_path / "s66.db")
    t0 = datetime(2026, 12, 26, 10, 0, tzinfo=timezone.utc)
    og = OrderGuard.from_config("config/risk_limits.yaml", db_path=db)
    og.correlation_guard.record_btc_price(95_000.0, t0)
    ap_btc = og.validate_entry(
        EntryOrderIntent(symbol="BTCUSDT", side="BUY", limit_price=90_000.0, qty=0.0002, post_only=True),
        active_positions_notional={},
        equity_usdt=1000.0,
        now_utc=t0,
    )
    assert ap_btc.approved is False
    assert "benchmark_only" in ap_btc.reason

    tracker = FundingTracker(db)
    fsm = PositionStateMachineStore(db)
    rl = RolloutLogger(db_path=db, rollouts_dir=tmp_path / "r66", funding_tracker=tracker)
    coord = StrategyExecutionCoordinator(og, fsm, rl, strategy_version="v1.0.0")
    params = DeepBidStrategyParams()
    logic = DeepBidStrategyLogic(params=params, coordinator=coord)
    sim = ModeAExecutionSimulator(params=params, logic=logic, coordinator=coord, fsm_store=fsm, order_guard=og, simulated_latency_ms=250.0)
    handler = SandboxWsEventHandler(simulator=sim, funding_tracker=tracker, clock=lambda: t0)
    handler.handle_event(
        ParsedStreamEvent(
            stream_type="force_order",
            symbol="BTCUSDT",
            event_time_ms=int(t0.timestamp() * 1000),
            dedup_key="btc-fo-1",
            record={"side": "SELL", "notional_usdt": 500_000.0},
        )
    )
    assert handler.blocked_benchmark_events_count >= 1
    assert len(sim._resting_orders) == 0

    # 3. Mainnet WS URL host validation
    assert validate_mainnet_ws_url("wss://fstream.binance.com/public/stream").startswith("wss://fstream.binance.com")
    for bad_url in (
        "ws://fstream.binance.com/public/stream",
        "wss://stream.binancefuture.com/public/stream",
        "wss://fstream.binance.com.evil.com/public/stream",
        "https://fstream.binance.com/public/stream",
    ):
        with pytest.raises(ValueError, match="(?i)ws|host|mainnet|scheme"):
            validate_mainnet_ws_url(bad_url)
        with pytest.raises(ValueError):
            RecorderConfig(ws_public_url=bad_url)

    # 4. rollout_id unique across restarts at the EXACT same timestamp
    for _ in range(14):
        logic.on_bar("WIFUSDT", 0.2010, 0.1990, 0.2000)
    logic.on_force_order("WIFUSDT", "SELL", 80_000.0, t0)
    _, ap1, pos1 = logic.evaluate_entry(symbol="WIFUSDT", best_bid=0.2000, equity_usdt=1000.0, order_notional_usdt=20.0, now_utc=t0)
    assert ap1 and ap1.approved and pos1 is not None
    # Simulate restart: fresh DeepBidStrategyLogic (seq reset in memory) at the SAME t0 timestamp
    logic_restarted = DeepBidStrategyLogic(params=params, coordinator=coord)
    for _ in range(14):
        logic_restarted.on_bar("SOLUSDT", 10.10, 9.90, 10.00)
    logic_restarted.on_force_order("SOLUSDT", "SELL", 80_000.0, t0)
    _, ap2, pos2 = logic_restarted.evaluate_entry(symbol="SOLUSDT", best_bid=10.00, equity_usdt=1000.0, order_notional_usdt=20.0, now_utc=t0)
    assert ap2 and ap2.approved and pos2 is not None
    assert pos1.rollout_id != pos2.rollout_id
    # Even same symbol at exact same timestamp after releasing slot produces unique rollout_id!
    rid_before = pos1.rollout_id
    fsm.transition(pos1.rollout_id, PositionState.IDLE, t0)
    coord.on_order_terminal(pos1.rollout_id, reason="canceled", now_utc=t0)
    logic_restarted2 = DeepBidStrategyLogic(params=params, coordinator=coord)
    for _ in range(14):
        logic_restarted2.on_bar("WIFUSDT", 0.2010, 0.1990, 0.2000)
    logic_restarted2.on_force_order("WIFUSDT", "SELL", 80_000.0, t0)
    _, ap3, pos3 = logic_restarted2.evaluate_entry(symbol="WIFUSDT", best_bid=0.2000, equity_usdt=1000.0, order_notional_usdt=20.0, now_utc=t0)
    assert ap3 and ap3.approved and pos3 is not None
    assert pos3.rollout_id != rid_before

    # 5. min_notional enforcement (< $5.0 rejected by both strategy and OrderGuard)
    ap_tiny = og.validate_entry(
        EntryOrderIntent(symbol="DOGEUSDT", side="BUY", limit_price=0.10, qty=10.0, post_only=True),  # $1.0 < $5.0
        active_positions_notional={},
        equity_usdt=1000.0,
        now_utc=t0,
    )
    assert ap_tiny.approved is False
    assert "min_notional" in ap_tiny.reason

    logic_min = DeepBidStrategyLogic(
        params=params,
        coordinator=coord,
        symbol_precision_map={"DOGEUSDT": SymbolPrecision(tick_size=Decimal("0.0001"), step_size=Decimal("1"), min_notional_usdt=5.0)},
    )
    for _ in range(14):
        logic_min.on_bar("DOGEUSDT", 0.1010, 0.0990, 0.1000)
    logic_min.on_force_order("DOGEUSDT", "SELL", 80_000.0, t0)
    _, ap_min, pos_min = logic_min.evaluate_entry(symbol="DOGEUSDT", best_bid=0.1000, equity_usdt=1000.0, order_notional_usdt=3.0, now_utc=t0)
    assert ap_min is not None and ap_min.approved is False and pos_min is None
    assert "min_notional" in ap_min.reason

    # 6. Log rotation configured with RotatingFileHandler and actually rotates
    log_dir = tmp_path / "rot_logs"
    rot_logger = configure_rotating_file_logger(log_dir, name=f"test_rot_{tmp_path.name}", max_bytes=256, backup_count=2)
    for i in range(40):
        rot_logger.info("sandbox rotation payload line %03d %s", i, "x" * 30)
    for h in rot_logger.handlers:
        h.flush()
    assert (log_dir / "sandbox.log").exists()
    assert (log_dir / "sandbox.log.1").exists(), "RotatingFileHandler did not rotate log file!"
