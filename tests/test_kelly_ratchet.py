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

    # Persistence across restart preserves the lowered cap ($35U)
    reloaded = KellyGuard(limits, db_path=db)
    assert reloaded.current_cap_usdt == pytest.approx(35.0)
    ok, _ = reloaded.check_order_notional(35.0)
    assert ok is True
    bad, _ = reloaded.check_order_notional(36.0)
    assert bad is False
