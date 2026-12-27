"""Unit tests for trading/harness/kelly_guard.py (Acceptance Criteria B1)."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from trading.harness.kelly_guard import (
    CST,
    CanaryProgress,
    KellyGuard,
    KellyLimits,
    compute_quarter_kelly_cap_usdt,
)


def _cst_to_utc(year: int, month: int, day: int, hour: int, minute: int = 0) -> datetime:
    return datetime(year, month, day, hour, minute, tzinfo=CST).astimezone(timezone.utc)


def test_canary_lock_enforces_20_usdt_until_40_trades_10_days_and_gates() -> None:
    limits = KellyLimits.from_yaml("config/risk_limits.yaml")
    assert limits.canary_order_usdt == 20.0
    assert limits.canary_min_trades == 40
    assert limits.canary_min_days == 10
    assert limits.kelly_fraction == 0.25
    assert limits.kelly_max_order_usdt == 80.0

    # 39 trades / 10 days -> still locked to $20U
    cap1 = compute_quarter_kelly_cap_usdt(
        equity_usdt=1000.0,
        win_rate=0.65,
        avg_win_return_pct=0.02,
        avg_loss_return_pct=0.01,
        canary=CanaryProgress(completed_trades=39, distinct_trade_days=10, four_gates_passed=True),
        limits=limits,
    )
    assert cap1 == pytest.approx(20.0)

    # 40 trades / 9 days -> still locked to $20U
    cap2 = compute_quarter_kelly_cap_usdt(
        equity_usdt=1000.0,
        win_rate=0.65,
        avg_win_return_pct=0.02,
        avg_loss_return_pct=0.01,
        canary=CanaryProgress(completed_trades=40, distinct_trade_days=9, four_gates_passed=True),
        limits=limits,
    )
    assert cap2 == pytest.approx(20.0)

    # 40 trades / 10 days / gates False -> still locked
    cap3 = compute_quarter_kelly_cap_usdt(
        equity_usdt=1000.0,
        win_rate=0.65,
        avg_win_return_pct=0.02,
        avg_loss_return_pct=0.01,
        canary=CanaryProgress(completed_trades=40, distinct_trade_days=10, four_gates_passed=False),
        limits=limits,
    )
    assert cap3 == pytest.approx(20.0)

    # Unlocked with mid-range edge (W=L=2.5%, p=50.2%) -> 1/4 Kelly = $40.00 (strictly between $20 and $80)
    cap_mid = compute_quarter_kelly_cap_usdt(
        equity_usdt=1000.0,
        win_rate=0.502,
        avg_win_return_pct=0.025,
        avg_loss_return_pct=0.025,
        canary=CanaryProgress(completed_trades=40, distinct_trade_days=10, four_gates_passed=True),
        limits=limits,
    )
    assert cap_mid == pytest.approx(40.0)

    # Unlocked with strong edge -> 1/4 Kelly hard-capped at $80U (8% of $1000)
    cap_unlocked = compute_quarter_kelly_cap_usdt(
        equity_usdt=1000.0,
        win_rate=0.65,
        avg_win_return_pct=0.02,
        avg_loss_return_pct=0.01,
        canary=CanaryProgress(completed_trades=40, distinct_trade_days=10, four_gates_passed=True),
        limits=limits,
    )
    assert cap_unlocked == pytest.approx(80.0)


def test_intraday_ratchet_blocks_scale_up_outside_03_cst_and_allows_scale_down(tmp_path: Path) -> None:
    limits = KellyLimits.from_yaml("config/risk_limits.yaml")
    db = tmp_path / "state.db"
    guard = KellyGuard(limits, db_path=db, initial_cap_usdt=20.0)
    unlocked = CanaryProgress(completed_trades=45, distinct_trade_days=12, four_gates_passed=True)

    # Every non-03 CST hour MUST reject scale-up 100%
    for hr in range(24):
        if hr == 3:
            continue
        dec = guard.update_cap(
            proposed_cap_usdt=50.0,
            equity_usdt=1000.0,
            now_utc=_cst_to_utc(2026, 12, 24, hr, 15),
            canary=unlocked,
        )
        assert dec.allowed is False
        assert dec.effective_cap_usdt == pytest.approx(20.0)
        assert "ratchet_blocked" in dec.reason

    # At 03:10 CST -> scale-up approved
    dec_up = guard.update_cap(
        proposed_cap_usdt=60.0,
        equity_usdt=1000.0,
        now_utc=_cst_to_utc(2026, 12, 24, 3, 10),
        canary=unlocked,
    )
    assert dec_up.allowed is True
    assert dec_up.effective_cap_usdt == pytest.approx(60.0)

    # Intraday scale-down at 14:30 CST -> ALWAYS allowed
    dec_down = guard.update_cap(
        proposed_cap_usdt=35.0,
        equity_usdt=950.0,
        now_utc=_cst_to_utc(2026, 12, 24, 14, 30),
        canary=unlocked,
    )
    assert dec_down.allowed is True
    assert dec_down.effective_cap_usdt == pytest.approx(35.0)

    # 1. Without authoritative rollouts + registry proof on disk, unconditional boot verification
    #    MUST revoke any elevated cap (> $20U) back down to $20U (fail-closed against DB tampering).
    reloaded_no_proof = KellyGuard(limits, db_path=db)
    assert reloaded_no_proof.current_cap_usdt == pytest.approx(20.0)
    assert reloaded_no_proof.canary_unlocked is False

    # 2. With genuine rollouts (40+ trades / 10+ days) + authentic S3-3 verified registry proof,
    #    restarting preserves the lowered intraday cap ($35U)!
    from datetime import timedelta

    from rsi_core.judge import judge_paired_rollouts
    from rsi_core.registry import Registry
    from trading.harness.rollout_logger import RolloutLogger

    db_verified = tmp_path / "verified.db"
    rl = RolloutLogger(db_path=db_verified, rollouts_dir=tmp_path / "ro")
    base_dt = datetime(2026, 12, 1, 1, 0, tzinfo=timezone.utc)
    for i in range(42):
        dt_e = base_dt + timedelta(hours=6 * i)
        rl.log_rollout(
            rollout_id=f"KR-{i}",
            symbol="WIFUSDT",
            side="BUY",
            entry_price=1.0,
            exit_price=1.0065,
            qty=20.0,
            entry_ts_utc=dt_e,
            exit_ts_utc=dt_e + timedelta(minutes=10),
            exit_reason="TAKE_PROFIT",
            fee_usdt=0.008,
            strategy_version="v1.1.0",
            harness_hash="h1",
            memory_hash="m1",
        )
    buckets = [f"2026-12-{1 + (i // 4):02d}_B{i % 4}" for i in range(40)]
    cand = [
        {"rollout_id": f"C-{i}", "symbol": "WIFUSDT" if i % 2 == 0 else "PEPEUSDT", "trade_date_utc": f"2026-12-{1 + (i // 4):02d}", "bucket_window_id": b, "net_pnl_usdt": 1.10 if i % 2 == 0 else 1.30, "strategy_version": "v1.1.0", "harness_hash": "h1", "memory_hash": "m1"}
        for i, b in enumerate(buckets)
    ]
    inc = [
        {"rollout_id": f"I-{i}", "symbol": "WIFUSDT" if i % 2 == 0 else "PEPEUSDT", "trade_date_utc": f"2026-12-{1 + (i // 4):02d}", "bucket_window_id": b, "net_pnl_usdt": -0.3, "strategy_version": "v1.0.0", "harness_hash": "h1", "memory_hash": "m1"}
        for i, b in enumerate(buckets)
    ]
    outcome = judge_paired_rollouts(cand_rollouts=cand, inc_rollouts=inc, locked_bucket_ids=buckets, kind="improve")
    reg_path = tmp_path / "reg.json"
    t_lock = datetime(2026, 12, 23, 0, 0, tzinfo=timezone.utc)
    reg = Registry(reg_path, clock_fn=lambda: t_lock)
    reg.add("EXP-KR", change="c", method="m", prediction="p", gate="g", worst_case="w", judge_by="2026-12-31", paired_tasks=buckets)
    reg.verdict("EXP-KR", "ok", selected=True, evaluation_ts_utc=t_lock + timedelta(hours=1), gate_outcome=outcome)

    guard2 = KellyGuard(limits, db_path=db_verified, initial_cap_usdt=20.0, registry_path=reg_path)
    guard2.update_cap(proposed_cap_usdt=60.0, equity_usdt=1000.0, now_utc=_cst_to_utc(2026, 12, 24, 3, 10), canary=unlocked)
    guard2.update_cap(proposed_cap_usdt=35.0, equity_usdt=950.0, now_utc=_cst_to_utc(2026, 12, 24, 14, 30), canary=unlocked)
    reloaded = KellyGuard(limits, db_path=db_verified, registry_path=reg_path)
    assert reloaded.current_cap_usdt == pytest.approx(35.0)
    ok, _ = reloaded.check_order_notional(35.0)
    assert ok is True
    bad, _ = reloaded.check_order_notional(36.0)
    assert bad is False
