"""
R3 紅隊攻擊測試：硬風控 Fail-Closed（tests/test_r3_fail_closed_guards.py）

嚴格對齊審計報告 R3 驗收門（NaN、並發／resting 預留、斷 BTC feed、強制持久化重啟、批准綁定一次性 intent hash）：
  1. NaN / Inf 注入所有硬風控一律 fail-closed（拒單或立即觸發熔斷）。
  2. 並發連批同快照與 resting 買單皆納入曝險預留，絕不突破 3 隻幣／$250U。
  3. OrderGuard 批准綁定 intent_hash + 一次性 approval_token + TTL + 交易所真實模式核驗，篡改／重放／過期一律攔截。
  4. BTC feed 缺失或超時（>60s）一律拒單。
  5. db_path=None 預設禁止（強制持久化防止漏傳重啟繞過），並驗證 CST 跨日 PnL 正確重置。
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from trading.harness.correlation_guard import CorrelationGuard, CorrelationLimits
from trading.harness.kelly_guard import CST, KellyGuard, KellyLimits
from trading.harness.order_guard import EntryOrderIntent, OrderGuard


def test_r3_nan_and_inf_inputs_fail_closed_across_all_guards(tmp_path: Path):
    db = tmp_path / "state.db"
    og = OrderGuard.from_config("config/risk_limits.yaml", db_path=db)
    t0 = datetime(2026, 12, 25, 10, 0, tzinfo=timezone.utc)
    og.correlation_guard.record_btc_price(95_000.0, t0)

    # 1. hard_stop_pct = NaN MUST be rejected (never produce hard_stop_price=NaN!)
    res_nan_sl = og.validate_entry(
        EntryOrderIntent(
            symbol="WIFUSDT",
            side="BUY",
            limit_price=0.20,
            qty=100.0,
            post_only=True,
            hard_stop_pct=float("nan"),
        ),
        {},
        1000.0,
        t0,
    )
    assert res_nan_sl.approved is False

    # 2. equity = NaN, limit_price = NaN, qty = Inf, take_profit_price = NaN -> ALL rejected
    for kwargs, eq in [
        ({"limit_price": float("nan"), "qty": 100.0}, 1000.0),
        ({"limit_price": 0.20, "qty": float("inf")}, 1000.0),
        ({"limit_price": 0.20, "qty": 100.0, "take_profit_price": float("nan")}, 1000.0),
        ({"limit_price": 0.20, "qty": 100.0}, float("nan")),
    ]:
        r = og.validate_entry(
            EntryOrderIntent(symbol="WIFUSDT", side="BUY", post_only=True, **kwargs),
            {},
            eq,
            t0,
        )
        assert r.approved is False

    # 3. CorrelationGuard: NaN BTC price raises ValueError; NaN exposure rejected; NaN daily PnL fail-closed locks!
    with pytest.raises(ValueError):
        og.correlation_guard.record_btc_price(float("nan"), t0 + timedelta(seconds=5))

    chk_nan_exp = og.correlation_guard.check_new_entry(
        "WIFUSDT", 20.0, {"DOGEUSDT": float("nan")}, 1000.0, t0 + timedelta(seconds=5)
    )
    assert chk_nan_exp.allowed is False

    ks_nan = og.correlation_guard.evaluate_daily_loss(
        daily_realized_pnl_usdt=float("nan"),
        unrealized_pnl_usdt=0.0,
        equity_usdt=1000.0,
        now_utc=t0 + timedelta(seconds=5),
    )
    assert ks_nan.locked is True
    assert ks_nan.flatten_all_and_cancel is True

    # 4. KellyGuard rejects NaN notional
    kg = KellyGuard(KellyLimits(), db_path=db)
    ok, _ = kg.check_order_notional(float("nan"))
    assert ok is False


def test_r3_concurrent_and_resting_exposure_reservation_blocks_overexposure(tmp_path: Path):
    db = tmp_path / "state.db"
    og = OrderGuard.from_config("config/risk_limits.yaml", db_path=db)
    t0 = datetime(2026, 12, 25, 10, 0, tzinfo=timezone.utc)
    og.correlation_guard.record_btc_price(95_000.0, t0)

    # Rapid concurrent calls with the SAME empty snapshot `{}`:
    # Approvals 1, 2, 3 reserve WIF/SOL/DOGE -> 4th symbol PEPE MUST be rejected!
    tokens: list[str] = []
    for sym in ("WIFUSDT", "SOLUSDT", "DOGEUSDT"):
        ap = og.validate_entry(
            EntryOrderIntent(symbol=sym, side="BUY", limit_price=0.20, qty=100.0, post_only=True),
            active_positions_notional={},
            equity_usdt=1000.0,
            now_utc=t0,
        )
        assert ap.approved is True
        assert ap.approval_token is not None
        tokens.append(ap.approval_token)

    ap_4th = og.validate_entry(
        EntryOrderIntent(symbol="PEPEUSDT", side="BUY", limit_price=0.20, qty=100.0, post_only=True),
        active_positions_notional={},
        equity_usdt=1000.0,
        now_utc=t0,
    )
    assert ap_4th.approved is False
    assert "max_concurrent_positions" in ap_4th.reason

    # Release one reservation -> slot opens cleanly
    og.release_reservation(tokens[0])
    ap_after_release = og.validate_entry(
        EntryOrderIntent(symbol="PEPEUSDT", side="BUY", limit_price=0.20, qty=100.0, post_only=True),
        active_positions_notional={},
        equity_usdt=1000.0,
        now_utc=t0,
    )
    assert ap_after_release.approved is True

    # Resting buy orders explicitly counted toward total exposure cap ($250U)
    guard2 = CorrelationGuard(CorrelationLimits.from_yaml("config/risk_limits.yaml"), db_path=tmp_path / "s2.db")
    guard2.record_btc_price(95_000.0, t0)
    chk_rest = guard2.check_new_entry(
        symbol="DOGEUSDT",
        new_notional_usdt=20.0,
        active_positions_notional={"WIFUSDT": 120.0},
        resting_orders_notional={"SOLUSDT": 120.0},
        equity_usdt=1000.0,
        now_utc=t0,
    )
    assert chk_rest.allowed is False
    assert "max_total_exposure" in chk_rest.reason


def test_r3_order_guard_intent_hash_token_single_use_and_tamper_detection(tmp_path: Path):
    db = tmp_path / "state.db"
    og = OrderGuard.from_config("config/risk_limits.yaml", db_path=db)
    t0 = datetime(2026, 12, 25, 10, 0, tzinfo=timezone.utc)
    og.correlation_guard.record_btc_price(95_000.0, t0)

    intent = EntryOrderIntent(symbol="WIFUSDT", side="BUY", limit_price=0.20, qty=100.0, post_only=True)
    ap = og.validate_entry(intent, {}, 1000.0, t0)
    assert ap.approved is True
    assert ap.approval_token is not None
    assert ap.intent_hash is not None and len(ap.intent_hash) == 64

    # 1. Tampering with qty/leverage/price AFTER approval MUST be rejected!
    tampered = EntryOrderIntent(symbol="WIFUSDT", side="BUY", limit_price=0.20, qty=500.0, post_only=True, leverage=5)
    ok_tamp, reason_tamp = og.consume_approval(ap.approval_token, tampered, now_utc=t0)
    assert ok_tamp is False
    assert "intent_hash_mismatch" in reason_tamp

    # 2. Mismatched real exchange account mode (e.g. exchange still 5x CROSS) MUST be rejected!
    ok_ex, reason_ex = og.consume_approval(
        ap.approval_token,
        intent,
        now_utc=t0,
        exchange_leverage=5,
        exchange_margin_type="CROSS",
    )
    assert ok_ex is False
    assert "exchange" in reason_ex

    # 3. Valid single-use consumption succeeds ONCE; replay fails!
    ok_1, _ = og.consume_approval(
        ap.approval_token,
        intent,
        now_utc=t0 + timedelta(seconds=1),
        exchange_leverage=1,
        exchange_margin_type="ISOLATED",
    )
    assert ok_1 is True

    ok_replay, reason_replay = og.consume_approval(
        ap.approval_token,
        intent,
        now_utc=t0 + timedelta(seconds=2),
        exchange_leverage=1,
        exchange_margin_type="ISOLATED",
    )
    assert ok_replay is False
    assert "already_consumed" in reason_replay or "unknown" in reason_replay

    # 4. Expired approval token rejected
    ap2 = og.validate_entry(
        EntryOrderIntent(symbol="DOGEUSDT", side="BUY", limit_price=0.20, qty=100.0, post_only=True),
        {},
        1000.0,
        t0,
    )
    assert ap2.approved is True and ap2.approval_token is not None
    ok_exp, reason_exp = og.consume_approval(
        ap2.approval_token,
        EntryOrderIntent(symbol="DOGEUSDT", side="BUY", limit_price=0.20, qty=100.0, post_only=True),
        now_utc=t0 + timedelta(seconds=120),
    )
    assert ok_exp is False
    assert "expired" in reason_exp


def test_r3_stale_or_missing_btc_feed_blocks_new_entries(tmp_path: Path):
    db = tmp_path / "state.db"
    guard = CorrelationGuard(CorrelationLimits.from_yaml("config/risk_limits.yaml"), db_path=db)
    t0 = datetime(2026, 12, 25, 10, 0, tzinfo=timezone.utc)

    # No BTC price ever recorded -> MUST reject (fail-closed!)
    no_feed = guard.check_new_entry("WIFUSDT", 20.0, {}, 1000.0, t0)
    assert no_feed.allowed is False
    assert "btc_feed" in no_feed.reason

    # Fresh BTC tick -> allowed
    guard.record_btc_price(95_000.0, t0)
    fresh = guard.check_new_entry("WIFUSDT", 20.0, {}, 1000.0, t0 + timedelta(seconds=20))
    assert fresh.allowed is True

    # Stale BTC tick (> 60s old) -> MUST reject!
    stale = guard.check_new_entry("WIFUSDT", 20.0, {}, 1000.0, t0 + timedelta(seconds=90))
    assert stale.allowed is False
    assert "btc_feed" in stale.reason


def test_r3_mandatory_persistence_and_cst_daily_pnl_reset(tmp_path: Path):
    limits = CorrelationLimits.from_yaml("config/risk_limits.yaml")

    # db_path=None MUST raise ValueError by default (cannot silently lose kill-switch durability!)
    with pytest.raises(ValueError, match="db_path"):
        CorrelationGuard(limits)

    with pytest.raises(ValueError, match="db_path"):
        OrderGuard.from_config("config/risk_limits.yaml")

    # CST daily PnL accumulator resets at UTC+8 midnight
    guard = CorrelationGuard(limits, db_path=tmp_path / "daily.db")
    day1 = datetime(2026, 12, 24, 23, 50, tzinfo=CST).astimezone(timezone.utc)
    day2 = datetime(2026, 12, 25, 0, 5, tzinfo=CST).astimezone(timezone.utc)

    assert guard.record_realized_pnl(-18.0, day1) == pytest.approx(-18.0)
    # Crosses 00:00 CST -> resets to 0 before adding day2's -$18.0 (does NOT falsely sum to -$36!)
    assert guard.record_realized_pnl(-18.0, day2) == pytest.approx(-18.0)
    ks = guard.evaluate_daily_loss(
        daily_realized_pnl_usdt=guard.current_daily_realized_pnl(day2),
        unrealized_pnl_usdt=0.0,
        equity_usdt=1000.0,
        now_utc=day2,
    )
    assert ks.locked is False
