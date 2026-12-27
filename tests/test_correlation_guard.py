"""Unit tests for trading/harness/correlation_guard.py & order_guard.py (Acceptance Criteria B2, B3, B4)."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from trading.harness.correlation_guard import CorrelationGuard, CorrelationLimits
from trading.harness.kelly_guard import CST, KellyGuard, KellyLimits
from trading.harness.order_guard import EntryOrderIntent, OrderGuard, OrderGuardLimits, compute_harness_hash


def test_max_3_symbols_and_250_usdt_exposure_cap(tmp_path: Path) -> None:
    limits = CorrelationLimits.from_yaml("config/risk_limits.yaml")
    guard = CorrelationGuard(limits, db_path=tmp_path / "corr.db")
    now = datetime(2026, 12, 24, 10, 0, tzinfo=timezone.utc)
    guard.record_btc_price(95_000.0, now)

    # 3 open symbols -> 4th symbol MUST be rejected
    active = {"WIFUSDT": 20.0, "SOLUSDT": 20.0, "DOGEUSDT": 20.0}
    res_4th = guard.check_new_entry("PEPEUSDT", 20.0, active, equity_usdt=1000.0, now_utc=now)
    assert res_4th.allowed is False
    assert "max_concurrent_positions" in res_4th.reason

    # 2 symbols totaling $240U -> adding $20U exceeds $250U (25%) cap -> rejected
    heavy = {"WIFUSDT": 120.0, "SOLUSDT": 120.0}
    res_exp = guard.check_new_entry("DOGEUSDT", 20.0, heavy, equity_usdt=1000.0, now_utc=now)
    assert res_exp.allowed is False
    assert "max_total_exposure" in res_exp.reason

    # 2 symbols totaling $200U -> adding $20U <= $250U -> allowed
    ok = guard.check_new_entry("DOGEUSDT", 20.0, {"WIFUSDT": 100.0, "SOLUSDT": 100.0}, equity_usdt=1000.0, now_utc=now)
    assert ok.allowed is True


def test_btc_5m_and_15m_crash_cancels_buys_and_enforces_30m_cooldown(tmp_path: Path) -> None:
    limits = CorrelationLimits.from_yaml("config/risk_limits.yaml")
    guard = CorrelationGuard(limits, db_path=tmp_path / "btc1.db")
    t0 = datetime(2026, 12, 24, 10, 0, tzinfo=timezone.utc)

    # 5m drop > 2.0% (100,000 -> 97,500 = -2.5%)
    r0 = guard.record_btc_price(100_000.0, t0)
    assert r0.triggered is False
    r1 = guard.record_btc_price(97_500.0, t0 + timedelta(minutes=3))
    assert r1.triggered is True
    assert r1.cancel_all_resting_buys is True
    assert r1.drop_5m_pct == pytest.approx(0.025)

    # Blocked during 30m cooldown
    blocked = guard.check_new_entry("WIFUSDT", 20.0, {}, 1000.0, t0 + timedelta(minutes=20))
    assert blocked.allowed is False
    assert "btc_crash_cooldown" in blocked.reason

    # Unblocked after 30m cooldown expires (t0 + 3m + 30m = t0 + 33m) with fresh BTC feed
    t_after = t0 + timedelta(minutes=34)
    guard.record_btc_price(97_600.0, t_after)
    allowed = guard.check_new_entry("WIFUSDT", 20.0, {}, 1000.0, t_after)
    assert allowed.allowed is True

    # Separate test for 15m drop > 3.5% without 5m exceeding 2.0%
    guard2 = CorrelationGuard(limits, db_path=tmp_path / "btc2.db")
    guard2.record_btc_price(100_000.0, t0)
    guard2.record_btc_price(98_200.0, t0 + timedelta(minutes=6))   # -1.8%
    r_15m = guard2.record_btc_price(96_300.0, t0 + timedelta(minutes=12))  # 5m drop=1.93%, 15m drop=3.7%
    assert r_15m.triggered is True
    assert "btc_crash_15m_drop" in r_15m.reason


def test_daily_loss_minus_30_locks_until_next_08_cst_and_persists_across_restart(tmp_path: Path) -> None:
    limits = CorrelationLimits.from_yaml("config/risk_limits.yaml")
    db = tmp_path / "state.db"
    guard = CorrelationGuard(limits, db_path=db)

    # 2026-12-24 15:00 CST
    now_utc = datetime(2026, 12, 24, 15, 0, tzinfo=CST).astimezone(timezone.utc)
    res = guard.evaluate_daily_loss(
        daily_realized_pnl_usdt=-22.0,
        unrealized_pnl_usdt=-8.5,  # total = -$30.50 <= -$30.00
        equity_usdt=1000.0,
        now_utc=now_utc,
    )
    assert res.triggered is True
    assert res.flatten_all_and_cancel is True
    assert res.locked is True
    assert res.lock_until_cst is not None
    assert "2026-12-25T08:00:00+08:00" in res.lock_until_cst

    # Simulate process restart -> reload from SQLite WAL -> STILL locked before 08:00 next day!
    reloaded = CorrelationGuard(limits, db_path=db)
    before_unlock = datetime(2026, 12, 25, 7, 59, tzinfo=CST).astimezone(timezone.utc)
    chk_locked = reloaded.check_new_entry("WIFUSDT", 20.0, {}, 1000.0, before_unlock)
    assert chk_locked.allowed is False
    assert "daily_kill_switch_locked" in chk_locked.reason

    # At 08:00 CST next day -> unlocked (with fresh BTC feed)
    at_unlock = datetime(2026, 12, 25, 8, 0, tzinfo=CST).astimezone(timezone.utc)
    reloaded.record_btc_price(95_000.0, at_unlock)
    chk_open = reloaded.check_new_entry("WIFUSDT", 20.0, {}, 1000.0, at_unlock)
    assert chk_open.allowed is True


def test_order_guard_enforces_1x_isolated_post_only_and_harness_hash(tmp_path: Path) -> None:
    og = OrderGuard.from_config("config/risk_limits.yaml", db_path=tmp_path / "og.db")
    now = datetime(2026, 12, 24, 10, 0, tzinfo=timezone.utc)
    og.correlation_guard.record_btc_price(95_000.0, now)

    # Reject 2x leverage
    bad_lev = og.validate_entry(
        EntryOrderIntent(symbol="WIFUSDT", side="BUY", limit_price=0.20, qty=100.0, post_only=True, leverage=2),
        {},
        1000.0,
        now,
    )
    assert bad_lev.approved is False
    assert "leverage_violation" in bad_lev.reason

    # Reject CROSS margin
    bad_margin = og.validate_entry(
        EntryOrderIntent(symbol="WIFUSDT", side="BUY", limit_price=0.20, qty=100.0, post_only=True, margin_type="CROSS"),
        {},
        1000.0,
        now,
    )
    assert bad_margin.approved is False
    assert "margin_type_violation" in bad_margin.reason

    # Reject non-Post-Only
    bad_gtx = og.validate_entry(
        EntryOrderIntent(symbol="WIFUSDT", side="BUY", limit_price=0.20, qty=100.0, post_only=False),
        {},
        1000.0,
        now,
    )
    assert bad_gtx.approved is False
    assert "post_only" in bad_gtx.reason

    # Valid $20U 1x ISOLATED Post-Only buy -> approved with 2.5% hard stop & TTL deadline
    ok = og.validate_entry(
        EntryOrderIntent(symbol="WIFUSDT", side="BUY", limit_price=0.20, qty=100.0, post_only=True, ttl_minutes=30),
        {},
        1000.0,
        now,
    )
    assert ok.approved is True
    assert ok.hard_stop_price == pytest.approx(0.195)
    assert ok.ttl_deadline_utc == now + timedelta(minutes=30)
    assert len(og.harness_hash) == 16
    assert og.harness_hash == compute_harness_hash()
    # S8-3: Verify hash is genuinely sensitive to risk_limits.yaml edits (not a constant/self-proof)
    tampered_risk = tmp_path / "tampered_risk_limits.yaml"
    tampered_risk.write_text(
        Path("config/risk_limits.yaml").read_text(encoding="utf-8") + "\n# tamper-check\n",
        encoding="utf-8",
    )
    assert compute_harness_hash("trading/harness", tampered_risk) != og.harness_hash
