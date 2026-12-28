"""
S5 紅隊驗收測試：硬風控殘口 (tests/test_s5_hard_risk_residuals.py)

嚴格對應 REPAIR_SPEC S5-1 ～ S5-4：
  - S5-1: 曝險預留多進程鎖 + consume 不即釋放全部預留 + partial 餘量續計 + cancel/expiry 釋放與審計記錄
  - S5-2: NaN / Inf 全路徑封死（YAML 載入拒啟動、RollingATR 拒 bar+警報不污染、BTC 價 NaN 隔離+計數警報不打死 WS）
  - S5-3: realized PnL 持久化 (PRAGMA synchronous=FULL)、emergency 平倉 PnL 回寫帳本、重啟續計、移除 allow_ephemeral 後門
  - S5-4: BTC feed 新鮮度用接收時間並記錄偏差、sandbox 不用事件時間當而家、斷流超 60s 主動撤 resting + 拒新單直至新鮮恢復
"""

from __future__ import annotations

import asyncio
import json
import subprocess
import sys
import textwrap
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
import yaml

from ops.emergency import EmergencyExecutor, SandboxFsmBrokerAdapter
from trading.data.funding_tracker import FundingTracker
from trading.data.live_recorder import ParsedStreamEvent
from trading.execution.mode_a_simulator import ModeAExecutionSimulator, ReplayEvent
from trading.harness.correlation_guard import CorrelationGuard, CorrelationLimits
from trading.harness.kelly_guard import CST, KellyGuard, KellyLimits
from trading.harness.order_guard import (
    EntryOrderIntent,
    ExecutionMode,
    OrderGuard,
    OrderGuardLimits,
)
from trading.harness.rollout_logger import RolloutLogger, init_state_db
from trading.nodes.run_sandbox import StrictSandboxSettings
from trading.strategies.base_strategy import (
    PositionState,
    PositionStateMachineStore,
    StrategyExecutionCoordinator,
)
from trading.strategies.deep_bid_strategy import DeepBidStrategyLogic, RollingATR
from trading.strategies.strategy_config import DeepBidStrategyParams


# ---------------------------------------------------------------------------
# S5-1: Multiprocess exposure reservation lock + partial fill remainder
# ---------------------------------------------------------------------------


def test_s5_1_multiprocess_concurrent_approvals_never_exceed_caps(tmp_path: Path) -> None:
    """
    S5-1(a): Two+ OS processes concurrently approving entries against the same SQLite state.db
    MUST be serialized by cross-process lock + SQLite reservation table so total exposure never
    exceeds $250 and distinct symbols never exceed 3.
    """
    db_path = tmp_path / "shared_state.db"
    init_state_db(db_path)
    t0 = datetime(2026, 12, 26, 10, 0, tzinfo=timezone.utc)
    barrier_file = tmp_path / "go.flag"

    # Case 1: 4 processes race to approve 4 distinct symbols ($20 each) -> at most 3 approved!
    child_sym_script = textwrap.dedent(
        """
        import json, sys, time
        from datetime import datetime, timezone
        from pathlib import Path
        from trading.harness.order_guard import EntryOrderIntent, OrderGuard

        db_path = Path(sys.argv[1])
        barrier = Path(sys.argv[2])
        sym = sys.argv[3]
        t0 = datetime.fromisoformat(sys.argv[4])

        og = OrderGuard.from_config("config/risk_limits.yaml", db_path=db_path)
        og.correlation_guard.record_btc_price(95_000.0, t0, received_at_utc=t0)
        while not barrier.exists():
            time.sleep(0.005)

        ap = og.validate_entry(
            EntryOrderIntent(symbol=sym, side="BUY", limit_price=0.20, qty=100.0, post_only=True),
            active_positions_notional={},
            equity_usdt=1000.0,
            now_utc=t0,
        )
        print(json.dumps({"symbol": sym, "approved": ap.approved, "reason": ap.reason}))
        """
    )

    procs = [
        subprocess.Popen(
            [sys.executable, "-c", child_sym_script, str(db_path), str(barrier_file), sym, t0.isoformat()],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        for sym in ("WIFUSDT", "SOLUSDT", "DOGEUSDT", "PEPEUSDT")
    ]
    barrier_file.write_text("go", encoding="utf-8")
    results = []
    for p in procs:
        out, err = p.communicate(timeout=20)
        assert p.returncode == 0, f"Child failed: {err}"
        results.append(json.loads(out.strip()))

    approved_syms = [r["symbol"] for r in results if r["approved"]]
    assert len(approved_syms) == 3, f"Expected strictly 3 approved symbols across 4 racing processes, got {results}"

    # Case 2: 3 processes race to reserve $100 each on 3 symbols against $250 cap -> at most 2 ($200 <= $250)!
    db_path2 = tmp_path / "shared_exposure.db"
    init_state_db(db_path2)
    barrier2 = tmp_path / "go2.flag"
    child_exp_script = textwrap.dedent(
        """
        import json, sys, time
        from datetime import datetime, timezone
        from pathlib import Path
        from trading.harness.correlation_guard import CorrelationGuard, CorrelationLimits

        db_path = Path(sys.argv[1])
        barrier = Path(sys.argv[2])
        sym = sys.argv[3]
        rid = sys.argv[4]
        t0 = datetime.fromisoformat(sys.argv[5])

        guard = CorrelationGuard(CorrelationLimits.from_yaml("config/risk_limits.yaml"), db_path=db_path)
        guard.record_btc_price(95_000.0, t0, received_at_utc=t0)
        while not barrier.exists():
            time.sleep(0.005)

        res = guard.check_and_reserve_entry(
            reservation_id=rid,
            symbol=sym,
            new_notional_usdt=100.0,
            active_positions_notional={},
            equity_usdt=1000.0,
            now_utc=t0,
            ttl_sec=30.0,
        )
        print(json.dumps({"symbol": sym, "allowed": res.allowed, "reason": res.reason}))
        """
    )
    procs2 = [
        subprocess.Popen(
            [sys.executable, "-c", child_exp_script, str(db_path2), str(barrier2), sym, f"rid-{sym}", t0.isoformat()],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        for sym in ("WIFUSDT", "SOLUSDT", "DOGEUSDT")
    ]
    barrier2.write_text("go", encoding="utf-8")
    results2 = []
    for p in procs2:
        out, err = p.communicate(timeout=20)
        assert p.returncode == 0, f"Child2 failed: {err}"
        results2.append(json.loads(out.strip()))

    approved_2 = [r for r in results2 if r["allowed"]]
    assert len(approved_2) == 2, f"Expected at most 2 * $100 <= $250 across 3 racing processes, got {results2}"


def test_s5_1_partial_fill_retains_resting_remainder_and_cancel_releases_with_audit(tmp_path: Path) -> None:
    """
    S5-1(b) & (c):
      - consume_approval MUST NOT immediately release the entire exposure reservation.
      - After 50% partial fill ($10 filled, $10 resting), new order approval MUST still count the $10 remainder.
      - After order cancel, reservation is released with an explicit audit record and slot/notional re-opens.
      - Unconsumed expired reservations record expiry audit events.
    """
    db = tmp_path / "s51.db"
    og = OrderGuard.from_config("config/risk_limits.yaml", db_path=db)
    t0 = datetime(2026, 12, 26, 10, 0, tzinfo=timezone.utc)
    og.correlation_guard.record_btc_price(95_000.0, t0, received_at_utc=t0)

    # Existing active position = $230 -> only $20 remaining under $250 cap
    intent_wif = EntryOrderIntent(symbol="WIFUSDT", side="BUY", limit_price=0.20, qty=100.0, post_only=True)
    ap1 = og.validate_entry(intent_wif, active_positions_notional={"SOLUSDT": 230.0}, equity_usdt=1000.0, now_utc=t0)
    assert ap1.approved is True and ap1.approval_token is not None

    # Consume approval -> MUST keep reservation alive while order is resting!
    ok_c, reason_c = og.consume_approval(ap1.approval_token, intent_wif, now_utc=t0 + timedelta(seconds=1))
    assert ok_c is True, reason_c
    active_res = og.correlation_guard.get_active_reservations(t0 + timedelta(seconds=1))
    assert ap1.approval_token in active_res
    assert active_res[ap1.approval_token]["reserved_notional_usdt"] == pytest.approx(20.0)

    # 50% partial fill ($10 filled -> now in active_positions_notional; $10 still resting in reservation!)
    t1 = t0 + timedelta(seconds=5)
    rem = og.record_partial_fill(ap1.approval_token, filled_notional_usdt=10.0, now_utc=t1)
    assert rem == pytest.approx(10.0)

    # New $10 order on DOGEUSDT with active={"SOLUSDT": 230, "WIFUSDT": 10}:
    # True exposure = 230 + 10 (filled) + 10 (resting remainder) + 10 (new) = 260 > 250 -> MUST BE REJECTED!
    intent_doge = EntryOrderIntent(symbol="DOGEUSDT", side="BUY", limit_price=0.10, qty=100.0, post_only=True)
    ap_blocked = og.validate_entry(
        intent_doge,
        active_positions_notional={"SOLUSDT": 230.0, "WIFUSDT": 10.0},
        equity_usdt=1000.0,
        now_utc=t1,
    )
    assert ap_blocked.approved is False
    assert "max_total_exposure" in ap_blocked.reason

    # Cancel remaining resting order -> reservation released + audit record persisted
    t2 = t0 + timedelta(seconds=10)
    og.release_reservation(ap1.approval_token, reason="order_canceled", now_utc=t2)
    assert ap1.approval_token not in og.correlation_guard.get_active_reservations(t2)

    events = og.correlation_guard.get_reservation_events(ap1.approval_token)
    ev_types = [e["event_type"] for e in events]
    assert "RESERVED" in ev_types
    assert "CONSUMED" in ev_types
    assert "PARTIAL_FILL" in ev_types
    assert "RELEASED" in ev_types
    assert events[-1]["reason"] == "order_canceled"

    # Now $10 DOGEUSDT order fits (230 + 10 + 10 = 250 <= 250) -> APPROVED
    ap_ok = og.validate_entry(
        intent_doge,
        active_positions_notional={"SOLUSDT": 230.0, "WIFUSDT": 10.0},
        equity_usdt=1000.0,
        now_utc=t2,
    )
    assert ap_ok.approved is True and ap_ok.approval_token is not None

    # Let ap_ok expire without consuming -> EXPIRED audit event recorded
    t_exp = t2 + timedelta(seconds=60)
    og.correlation_guard.expire_stale_reservations(t_exp)
    exp_events = og.correlation_guard.get_reservation_events(ap_ok.approval_token)
    assert any(e["event_type"] == "EXPIRED" for e in exp_events)


# ---------------------------------------------------------------------------
# S5-2: NaN / Inf blocked across YAML config, RollingATR, and WS BTC handler
# ---------------------------------------------------------------------------


def test_s5_2_yaml_config_nan_and_inf_refuse_startup(tmp_path: Path) -> None:
    """YAML limit fields containing NaN or Inf MUST refuse startup (raise ValueError, never substitute 0)."""
    base_risk = yaml.safe_load(Path("config/risk_limits.yaml").read_text(encoding="utf-8"))
    base_settings = yaml.safe_load(Path("config/settings.yaml").read_text(encoding="utf-8"))

    # 1. CorrelationLimits NaN / Inf
    for bad_val in (".nan", ".inf", "-.inf"):
        bad_risk = tmp_path / f"risk_corr_{bad_val}.yaml"
        txt = Path("config/risk_limits.yaml").read_text(encoding="utf-8").replace(
            "max_total_exposure_usdt: 250.0", f"max_total_exposure_usdt: {bad_val}"
        )
        bad_risk.write_text(txt, encoding="utf-8")
        with pytest.raises(ValueError, match="(?i)finite|nan|inf"):
            CorrelationLimits.from_yaml(bad_risk)

    # 2. KellyLimits NaN
    bad_kelly = tmp_path / "risk_kelly_nan.yaml"
    bad_kelly.write_text(
        Path("config/risk_limits.yaml").read_text(encoding="utf-8").replace(
            "canary_order_usdt: 20.0", "canary_order_usdt: .nan"
        ),
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="(?i)finite|nan|inf"):
        KellyLimits.from_yaml(bad_kelly)

    # 3. OrderGuardLimits NaN
    bad_og = tmp_path / "risk_og_nan.yaml"
    bad_og.write_text(
        Path("config/risk_limits.yaml").read_text(encoding="utf-8").replace(
            "default_hard_stop_pct: 0.025", "default_hard_stop_pct: .nan"
        ),
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="(?i)finite|nan|inf"):
        OrderGuardLimits.from_yaml(bad_og)

    # 4. StrictSandboxSettings NaN simulated_latency_ms (previously bypassed `< 250.0`!)
    bad_set = tmp_path / "settings_nan.yaml"
    bad_set.write_text(
        Path("config/settings.yaml").read_text(encoding="utf-8").replace(
            "simulated_latency_ms: 250", "simulated_latency_ms: .nan"
        ),
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="(?i)finite|nan|inf"):
        StrictSandboxSettings.from_yaml(bad_set, "config/risk_limits.yaml")

    # Sanity check unmodified configs still load
    assert base_risk["product_authorization"]["live_capital_unlocked"] is False
    assert base_settings["execution_sim"]["prob_fill_on_limit"] == 0.0
    assert CorrelationLimits.from_yaml("config/risk_limits.yaml").max_total_exposure_usdt == 250.0


def test_s5_2_rolling_atr_rejects_nan_bar_alerts_and_stays_unpolluted() -> None:
    """RollingATR fed NaN/Inf bar MUST reject the bar, trigger alert, and NEVER pollute ATR or substitute 0."""
    alerts: list[str] = []
    atr = RollingATR(lookback=4, on_invalid_bar=alerts.append)
    for _ in range(4):
        atr.update(high=0.2010, low=0.1990, close=0.2000)
    assert atr.ready is True
    clean_val = atr.value
    assert clean_val == pytest.approx(0.0020)

    # Inject NaN, Inf, and inverted high < low bars
    for bad_bar in (
        (float("nan"), 0.1990, 0.2000),
        (0.2010, float("-inf"), 0.2000),
        (0.1980, 0.2020, 0.2000),
    ):
        ret = atr.update(*bad_bar)
        assert atr.last_bar_accepted is False
        assert ret == pytest.approx(clean_val)
        assert atr.value == pytest.approx(clean_val)

    assert atr.rejected_bars_count == 3
    assert len(alerts) == 3

    # Next valid bar continues cleanly from previous valid close (0.2000)
    atr.update(high=0.2010, low=0.1990, close=0.2000)
    assert atr.last_bar_accepted is True
    assert atr.value == pytest.approx(0.0020)


def test_s5_2_btc_nan_isolated_in_ws_handler_without_killing_loop(tmp_path: Path) -> None:
    """BTC price NaN/Inf in WS handler MUST be isolated, counted, and alerted — NEVER crash WS or pass 0."""
    from trading.nodes.run_sandbox import SandboxWsEventHandler

    db = init_state_db(tmp_path / "ws_nan.db")
    tracker = FundingTracker(db)
    og = OrderGuard.from_config("config/risk_limits.yaml", db_path=db)
    fsm = PositionStateMachineStore(db)
    rl = RolloutLogger(db_path=db, rollouts_dir=tmp_path / "rollouts", funding_tracker=tracker)
    coord = StrategyExecutionCoordinator(order_guard=og, fsm_store=fsm, rollout_logger=rl, strategy_version="v1.0.0")
    params = DeepBidStrategyParams()
    logic = DeepBidStrategyLogic(params=params, coordinator=coord)
    sim = ModeAExecutionSimulator(
        params=params,
        logic=logic,
        coordinator=coord,
        fsm_store=fsm,
        order_guard=og,
        simulated_latency_ms=250.0,
    )
    ws_alerts: list[tuple[str, str]] = []
    t0 = datetime(2026, 12, 26, 10, 0, tzinfo=timezone.utc)
    handler = SandboxWsEventHandler(
        simulator=sim,
        funding_tracker=tracker,
        clock=lambda: t0,
        on_alert=lambda title, desc: ws_alerts.append((title, desc)),
    )

    # First a valid BTC tick
    handler.handle_event(
        ParsedStreamEvent(
            stream_type="agg_trade",
            symbol="BTCUSDT",
            event_time_ms=int(t0.timestamp() * 1000),
            dedup_key="btc-1",
            record={"price": 95_000.0, "qty": 1.0, "is_buyer_maker": False},
        )
    )
    assert og.correlation_guard.is_btc_feed_fresh(t0) is True

    # Now inject NaN and Inf BTC prices -> MUST NOT raise, MUST isolate + count + alert, MUST NOT trigger crash
    for idx, bad_px in enumerate((float("nan"), float("inf"), "nan")):
        handler.handle_event(
            ParsedStreamEvent(
                stream_type="agg_trade",
                symbol="BTCUSDT",
                event_time_ms=int((t0 + timedelta(seconds=idx + 1)).timestamp() * 1000),
                dedup_key=f"btc-bad-{idx}",
                record={"price": bad_px, "qty": 1.0, "is_buyer_maker": False},
            )
        )

    assert handler.isolated_btc_nan_count == 3
    assert handler.isolated_malformed_events_count >= 3
    assert len(ws_alerts) >= 3
    assert og.correlation_guard.is_btc_cooldown_active(t0 + timedelta(seconds=5)) is False

    # Subsequent valid BTC tick still works (WS handler survived!)
    t1 = t0 + timedelta(seconds=10)
    handler._clock = lambda: t1
    handler.handle_event(
        ParsedStreamEvent(
            stream_type="agg_trade",
            symbol="BTCUSDT",
            event_time_ms=int(t1.timestamp() * 1000),
            dedup_key="btc-ok-2",
            record={"price": 95_100.0, "qty": 1.0, "is_buyer_maker": False},
        )
    )
    assert og.correlation_guard.last_btc_received_utc == t1


# ---------------------------------------------------------------------------
# S5-3: Kill-switch realized PnL persistence + emergency flatten write-back
# ---------------------------------------------------------------------------


def test_s5_3_realized_pnl_and_kill_switch_survive_restart_with_synchronous_full(tmp_path: Path) -> None:
    """
    S5-3:
      - SQLite connection MUST use PRAGMA synchronous=FULL (2).
      - Realized PnL near -$30 limit persists across restart (does NOT reset to 0).
      - Post-restart additional loss sums with pre-restart loss and trips -$30 kill switch.
    """
    db = tmp_path / "pnl_persist.db"
    limits = CorrelationLimits.from_yaml("config/risk_limits.yaml")
    g1 = CorrelationGuard(limits, db_path=db)

    # Check PRAGMA synchronous == FULL (2)
    with g1._connect() as conn:
        sync_mode = conn.execute("PRAGMA synchronous;").fetchone()[0]
    assert sync_mode == 2, f"Expected PRAGMA synchronous=FULL (2), got {sync_mode}"

    t0 = datetime(2026, 12, 26, 14, 0, tzinfo=CST).astimezone(timezone.utc)
    assert g1.record_realized_pnl(-26.0, t0, source="trade_exit", reference_id="r-1") == pytest.approx(-26.0)
    ks1 = g1.evaluate_daily_loss(
        daily_realized_pnl_usdt=g1.current_daily_realized_pnl(t0),
        unrealized_pnl_usdt=0.0,
        equity_usdt=1000.0,
        now_utc=t0,
    )
    assert ks1.locked is False

    # Simulate process restart -> new CorrelationGuard instance on same DB
    t1 = t0 + timedelta(minutes=5)
    g2 = CorrelationGuard(limits, db_path=db)
    assert g2.current_daily_realized_pnl(t1) == pytest.approx(-26.0)

    # Even if caller forgets and passes 0.0 realized with -$5 unrealized, persisted -$26 MUST still trip -$30!
    ks_fail_closed = g2.evaluate_daily_loss(
        daily_realized_pnl_usdt=0.0,
        unrealized_pnl_usdt=-5.0,
        equity_usdt=1000.0,
        now_utc=t1,
    )
    assert ks_fail_closed.triggered is True
    assert ks_fail_closed.locked is True
    assert ks_fail_closed.total_daily_pnl_usdt == pytest.approx(-31.0)

    # Restart again -> kill switch STILL locked and realized PnL STILL preserved!
    g3 = CorrelationGuard(limits, db_path=db)
    assert g3.is_kill_switch_locked(t1 + timedelta(minutes=1)) is True
    assert g3.current_daily_realized_pnl(t1 + timedelta(minutes=1)) == pytest.approx(-26.0)


def test_s5_3_emergency_flatten_pnl_written_back_to_ledger(tmp_path: Path) -> None:
    """Emergency flatten MUST book realized PnL back into CorrelationGuard's persistent ledger."""
    db = init_state_db(tmp_path / "emerg_pnl.db")
    tracker = FundingTracker(db)
    og = OrderGuard.from_config("config/risk_limits.yaml", db_path=db)
    fsm = PositionStateMachineStore(db)
    rl = RolloutLogger(db_path=db, rollouts_dir=tmp_path / "rollouts", funding_tracker=tracker)
    coord = StrategyExecutionCoordinator(order_guard=og, fsm_store=fsm, rollout_logger=rl, strategy_version="v1.0.0")

    t0 = datetime.now(timezone.utc)
    fsm.create_placing(
        rollout_id="emerg-r1",
        symbol="WIFUSDT",
        side="BUY",
        limit_price=0.20,
        qty=500.0,  # $100 notional
        tp_price=0.21,
        sl_price=0.195,
        ttl_deadline_utc=t0 + timedelta(minutes=30),
        strategy_version="v1.0.0",
        harness_hash=og.harness_hash,
        memory_hash="mem1",
        now_utc=t0,
    )
    fsm.transition("emerg-r1", PositionState.RESTING, t0)
    fsm.transition("emerg-r1", PositionState.IN_POSITION, t0, entry_price=0.20, qty=500.0, opened_ts_utc=t0)

    # Market dropped to 0.17 -> emergency flatten loses ~$15+ (plus slippage & fees)
    broker = SandboxFsmBrokerAdapter(
        db_path=db,
        fsm_store=fsm,
        coordinator=coord,
        correlation_guard=og.correlation_guard,
        price_provider=lambda sym: 0.17 if sym == "WIFUSDT" else None,
    )
    executor = EmergencyExecutor(broker=broker, correlation_guard=og.correlation_guard, db_path=db)
    res = asyncio.run(executor.execute_flatten_and_cancel(reason="watchdog_timeout", lock_kill_switch=True))
    assert res.ok is True
    assert res.flattened_count == 1
    assert res.realized_pnl_booked_usdt < -14.0

    # Reload CorrelationGuard after restart -> emergency flatten loss MUST be persisted in ledger!
    reloaded = CorrelationGuard(CorrelationLimits.from_yaml("config/risk_limits.yaml"), db_path=db)
    persisted_pnl = reloaded.current_daily_realized_pnl(datetime.now(timezone.utc))
    assert persisted_pnl == pytest.approx(res.realized_pnl_booked_usdt)
    assert persisted_pnl < -14.0


def test_s5_3_allow_ephemeral_backdoor_removed() -> None:
    """allow_ephemeral_memory backdoor MUST be removed (db_path=None always fails closed)."""
    limits = CorrelationLimits.from_yaml("config/risk_limits.yaml")
    with pytest.raises(ValueError, match="db_path"):
        CorrelationGuard(limits, db_path=None)
    with pytest.raises(TypeError):
        CorrelationGuard(limits, db_path=None, allow_ephemeral_memory=True)  # type: ignore[call-arg]
    with pytest.raises(TypeError):
        OrderGuard.from_config("config/risk_limits.yaml", db_path=None, allow_ephemeral_memory=True)  # type: ignore[call-arg]


# ---------------------------------------------------------------------------
# S5-4: BTC feed freshness by receipt time + stall cancels resting orders
# ---------------------------------------------------------------------------


def test_s5_4_freshness_uses_receipt_time_not_event_time_and_records_deviation(tmp_path: Path) -> None:
    """
    S5-4(a):
      - Old event time (120s ago) + fresh receipt time (now) -> judged fresh by receipt time, deviation recorded.
      - Fresh event time (now) + stale receipt time (90s ago) -> judged STALE by receipt time.
      - SandboxWsEventHandler MUST use wall-clock receipt time, NOT event_time_ms, as 'now'.
    """
    from trading.nodes.run_sandbox import SandboxWsEventHandler

    db = init_state_db(tmp_path / "fresh.db")
    guard = CorrelationGuard(CorrelationLimits.from_yaml("config/risk_limits.yaml"), db_path=db)
    t_now = datetime(2026, 12, 26, 12, 0, tzinfo=timezone.utc)

    # 1. Event time 120s old, receipt time fresh (t_now) -> fresh + deviation recorded
    guard.record_btc_price(95_000.0, t_now - timedelta(seconds=120), received_at_utc=t_now)
    assert guard.is_btc_feed_fresh(t_now) is True
    assert guard.last_btc_clock_skew_sec == pytest.approx(120.0)
    assert len(guard.btc_clock_skew_events) >= 1
    assert guard.btc_clock_skew_events[-1]["skew_sec"] == pytest.approx(120.0)

    # 2. Event time fresh (t_now), receipt time 90s old -> STALE (fail-closed!)
    guard2 = CorrelationGuard(CorrelationLimits.from_yaml("config/risk_limits.yaml"), db_path=tmp_path / "fresh2.db")
    guard2.record_btc_price(95_000.0, t_now, received_at_utc=t_now - timedelta(seconds=90))
    assert guard2.is_btc_feed_fresh(t_now) is False

    # 3. SandboxWsEventHandler uses wall clock receipt time, NOT event_time_ms!
    db3 = init_state_db(tmp_path / "ws_clock.db")
    tracker = FundingTracker(db3)
    og = OrderGuard.from_config("config/risk_limits.yaml", db_path=db3)
    fsm = PositionStateMachineStore(db3)
    rl = RolloutLogger(db_path=db3, rollouts_dir=tmp_path / "r3", funding_tracker=tracker)
    coord = StrategyExecutionCoordinator(order_guard=og, fsm_store=fsm, rollout_logger=rl, strategy_version="v1.0.0")
    params = DeepBidStrategyParams()
    logic = DeepBidStrategyLogic(params=params, coordinator=coord)
    sim = ModeAExecutionSimulator(
        params=params, logic=logic, coordinator=coord, fsm_store=fsm, order_guard=og, simulated_latency_ms=250.0
    )
    handler = SandboxWsEventHandler(simulator=sim, funding_tracker=tracker, clock=lambda: t_now)
    old_event_dt = t_now - timedelta(seconds=120)
    handler.handle_event(
        ParsedStreamEvent(
            stream_type="agg_trade",
            symbol="BTCUSDT",
            event_time_ms=int(old_event_dt.timestamp() * 1000),
            dedup_key="btc-skew",
            record={"price": 95_000.0, "qty": 1.0, "is_buyer_maker": False},
        )
    )
    assert og.correlation_guard.is_btc_feed_fresh(t_now) is True
    assert og.correlation_guard.last_btc_received_utc == t_now
    assert og.correlation_guard.last_btc_event_utc == old_event_dt
    assert og.correlation_guard.last_btc_clock_skew_sec == pytest.approx(120.0)


def test_s5_4_btc_feed_stall_60s_cancels_resting_buys_and_blocks_until_fresh_recovery(tmp_path: Path) -> None:
    """
    S5-4(b) & (c):
      - BTC feed stops > 60s -> actively cancels resting buy orders (even when order_resting_timeout_sec=300)
        and blocks new entries.
      - When feed recovers -> MUST verify freshness of recovery tick before allowing new entries.
    """
    db = init_state_db(tmp_path / "stall.db")
    tracker = FundingTracker(db)
    og = OrderGuard.from_config("config/risk_limits.yaml", db_path=db)
    fsm = PositionStateMachineStore(db)
    rl = RolloutLogger(db_path=db, rollouts_dir=tmp_path / "rollouts", funding_tracker=tracker)
    coord = StrategyExecutionCoordinator(order_guard=og, fsm_store=fsm, rollout_logger=rl, strategy_version="v1.0.0")
    # Set order_resting_timeout_sec=300s so 61s cancel is unambiguously driven by BTC feed stall!
    params = DeepBidStrategyParams(order_resting_timeout_sec=300, bid_depth_atr_multiplier=3.0)
    logic = DeepBidStrategyLogic(params=params, coordinator=coord)

    stall_cb_reasons: list[str] = []
    sim = ModeAExecutionSimulator(
        params=params,
        logic=logic,
        coordinator=coord,
        fsm_store=fsm,
        order_guard=og,
        simulated_latency_ms=250.0,
        on_btc_feed_stall_cb=stall_cb_reasons.append,
    )

    base = datetime(2026, 12, 26, 10, 0, tzinfo=timezone.utc)
    for i in range(14):
        sim.process_event(
            ReplayEvent(base + timedelta(minutes=i), "bar", "WIFUSDT", {"high": 0.2010, "low": 0.1990, "close": 0.2000})
        )

    t0 = base + timedelta(minutes=20)
    # Fresh BTC tick + depth + liquidation pulse -> places resting BUY order
    sim.process_event(ReplayEvent(t0, "btc_price", "BTCUSDT", {"price": 95_000.0, "received_at_utc": t0}))
    sim.process_event(ReplayEvent(t0, "adl_risk", "WIFUSDT", {"adl_risk": "low"}))
    sim.process_event(
        ReplayEvent(t0, "depth", "WIFUSDT", {"best_bid": 0.2000, "top5_bid_notional_usdt": 150_000.0, "queue_ahead_qty_at_limit": 50.0})
    )
    sim.process_event(
        ReplayEvent(t0 + timedelta(milliseconds=100), "force_order", "WIFUSDT", {"side": "SELL", "notional_usdt": 80_000.0})
    )
    assert len(sim._resting_orders) == 1

    # Feed stalls for 61 seconds (> 60s threshold) -> resting buy MUST be canceled & new entries blocked!
    t_stall = t0 + timedelta(seconds=61)
    sim.on_timer(t_stall)
    assert len(stall_cb_reasons) >= 1
    assert "btc_feed" in stall_cb_reasons[0]

    # Advance 300ms for cancel latency -> resting order fully removed & FSM IDLE
    sim.on_timer(t_stall + timedelta(milliseconds=300))
    assert len(sim._resting_orders) == 0
    assert all(p.state == PositionState.IDLE for p in fsm._positions.values())

    # New entry attempt while feed still stalled MUST be rejected
    blocked = og.validate_entry(
        EntryOrderIntent(symbol="SOLUSDT", side="BUY", limit_price=10.0, qty=2.0, post_only=True),
        active_positions_notional={},
        equity_usdt=1000.0,
        now_utc=t_stall + timedelta(seconds=1),
    )
    assert blocked.approved is False
    assert "btc_feed" in blocked.reason

    # Recovery with STALE receipt timestamp -> STILL rejected (must verify freshness!)
    t_rec = t_stall + timedelta(seconds=10)
    og.correlation_guard.record_btc_price(95_000.0, t_rec, received_at_utc=t0 + timedelta(seconds=5))
    still_blocked = og.validate_entry(
        EntryOrderIntent(symbol="SOLUSDT", side="BUY", limit_price=10.0, qty=2.0, post_only=True),
        active_positions_notional={},
        equity_usdt=1000.0,
        now_utc=t_rec,
    )
    assert still_blocked.approved is False

    # Recovery with truly FRESH receipt timestamp -> entries allowed again!
    og.correlation_guard.record_btc_price(95_050.0, t_rec, received_at_utc=t_rec)
    allowed = og.validate_entry(
        EntryOrderIntent(symbol="SOLUSDT", side="BUY", limit_price=10.0, qty=2.0, post_only=True),
        active_positions_notional={},
        equity_usdt=1000.0,
        now_utc=t_rec + timedelta(seconds=1),
    )
    assert allowed.approved is True
