"""
S1 Adversarial Red->Green tests (REPAIR_SPEC_138e9d1):
  - S1-1: live_capital_unlocked real enforcement in BOTH validate_entry and consume_approval;
          typed ExecutionMode enum (no caller string spoofing); missing YAML field or string
          "true" treated as False; SANDBOX mode approved normally.
  - S1-2: Staged Canary unlock progression eliminating deadlock; 39 trades blocked, 40 trades/9 days
          blocked, 40 trades/10 days without 4-gate proof blocked; manually tampering DB unlock
          flag revoked on restart when proofs are incomplete.
  - S1-3: Mandatory ExchangeModeVerifier in live/production paths (missing raises on init);
          mock leverage=5 rejected, mock margin=CROSSED rejected, mock timeout rejected;
          Testnet check verifies final cancel/flatten states and rejects oversized --qty / missing confirm.
"""

from __future__ import annotations

import json
import sqlite3
import urllib.parse
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Mapping

import pytest
import yaml

from trading.harness.kelly_guard import CST, CanaryProgress, KellyGuard, KellyLimits
from trading.harness.order_guard import EntryOrderIntent, OrderGuard, OrderGuardLimits
from trading.harness.rollout_logger import RolloutLogger, init_state_db
from trading.nodes.run_testnet_check import (
    TESTNET_BASE_URL,
    BinanceTestnetClient,
    HttpResponse,
    TestnetSafetyError,
    run_testnet_acceptance_check,
)


def _fresh_btc(og: OrderGuard, ts: datetime) -> None:
    og.correlation_guard.record_btc_price(95000.0, ts)


# ---------------------------------------------------------------------------
# S1-1: live_capital_unlocked real check + typed ExecutionMode
# ---------------------------------------------------------------------------

def test_s1_1_live_capital_lock_enforced_in_validate_and_consume_and_strict_bool(tmp_path: Path) -> None:
    from trading.harness.order_guard import (
        BinanceFuturesModeVerifier,
        ExecutionMode,
    )

    real_verifier = BinanceFuturesModeVerifier(api_key="k", api_secret="s")
    t0 = datetime(2026, 12, 26, 1, 0, tzinfo=timezone.utc)
    intent_live = EntryOrderIntent(
        symbol="WIFUSDT",
        side="BUY",
        limit_price=0.20,
        qty=100.0,
        post_only=True,
        execution_mode=ExecutionMode.LIVE_CANARY,
    )

    # (a) live_capital_unlocked=false + LIVE mode -> rejected in validate_entry
    og_live = OrderGuard.from_config(
        "config/risk_limits.yaml",
        db_path=tmp_path / "live_locked.db",
        execution_mode=ExecutionMode.LIVE_CANARY,
        exchange_verifier=real_verifier,
    )
    _fresh_btc(og_live, t0)
    ap_live = og_live.validate_entry(intent_live, {}, 1000.0, t0)
    assert ap_live.approved is False
    assert "live_capital_locked" in ap_live.reason

    # Defense-in-depth: even if someone injects a live intent against a SANDBOX guard, rejected!
    og_sb = OrderGuard.from_config(
        "config/risk_limits.yaml",
        db_path=tmp_path / "sb.db",
        execution_mode=ExecutionMode.SANDBOX,
    )
    _fresh_btc(og_sb, t0)
    ap_spoof = og_sb.validate_entry(intent_live, {}, 1000.0, t0)
    assert ap_spoof.approved is False

    # (b) YAML deletes live_capital_unlocked field -> treated as False -> live rejected
    base_raw = yaml.safe_load(Path("config/risk_limits.yaml").read_text(encoding="utf-8"))
    missing_raw = dict(base_raw)
    missing_raw["product_authorization"] = {
        k: v for k, v in base_raw["product_authorization"].items() if k != "live_capital_unlocked"
    }
    p_missing = tmp_path / "missing_flag.yaml"
    p_missing.write_text(yaml.safe_dump(missing_raw), encoding="utf-8")
    og_missing = OrderGuard.from_config(
        p_missing,
        db_path=tmp_path / "missing.db",
        execution_mode=ExecutionMode.LIVE_PRODUCTION,
        exchange_verifier=real_verifier,
    )
    assert og_missing.limits.live_capital_unlocked is False
    _fresh_btc(og_missing, t0)
    ap_missing = og_missing.validate_entry(
        EntryOrderIntent(
            symbol="WIFUSDT",
            side="BUY",
            limit_price=0.20,
            qty=100.0,
            post_only=True,
            execution_mode=ExecutionMode.LIVE_PRODUCTION,
        ),
        {},
        1000.0,
        t0,
    )
    assert ap_missing.approved is False
    assert "live_capital_locked" in ap_missing.reason

    # (c) YAML sets live_capital_unlocked: "true" (string, NOT bool) -> treated as False -> rejected!
    str_raw = dict(base_raw)
    str_raw["product_authorization"] = dict(base_raw["product_authorization"], live_capital_unlocked="true")
    p_str = tmp_path / "str_flag.yaml"
    p_str.write_text(yaml.safe_dump(str_raw), encoding="utf-8")
    og_str = OrderGuard.from_config(
        p_str,
        db_path=tmp_path / "str.db",
        execution_mode=ExecutionMode.LIVE_CANARY,
        exchange_verifier=real_verifier,
    )
    assert og_str.limits.live_capital_unlocked is False
    _fresh_btc(og_str, t0)
    ap_str = og_str.validate_entry(intent_live, {}, 1000.0, t0)
    assert ap_str.approved is False
    assert "live_capital_locked" in ap_str.reason

    # (d) SANDBOX mode with live_capital_unlocked=false -> approved & consumed normally!
    intent_sb = EntryOrderIntent(
        symbol="WIFUSDT",
        side="BUY",
        limit_price=0.20,
        qty=100.0,
        post_only=True,
        execution_mode=ExecutionMode.SANDBOX,
    )
    ap_ok = og_sb.validate_entry(intent_sb, {}, 1000.0, t0)
    assert ap_ok.approved is True and ap_ok.approval_token is not None
    ok_c, reason_c = og_sb.consume_approval(ap_ok.approval_token, intent_sb, t0)
    assert ok_c is True and reason_c == "ok"

    # Also verify consume_approval itself blocks live mode if limits.live_capital_unlocked is False
    # (simulate an unlocked guard whose limits are locked before consume)
    og_sb._pending_approvals["fake-live-tok"] = og_sb._pending_approvals[ap_ok.approval_token]
    og_sb._pending_approvals["fake-live-tok"].consumed = False
    og_sb.execution_mode = ExecutionMode.LIVE_CANARY
    ok_consume_live, reason_consume_live = og_sb.consume_approval("fake-live-tok", intent_sb, t0)
    assert ok_consume_live is False
    assert "live_capital_locked" in reason_consume_live


# ---------------------------------------------------------------------------
# S1-2: Staged Canary unlock progression & DB tamper revocation on restart
# ---------------------------------------------------------------------------

def _populate_rollouts(db_path: Path, rollouts_dir: Path, n_trades: int, n_days: int) -> None:
    rl = RolloutLogger(db_path=db_path, rollouts_dir=rollouts_dir)
    base_dt = datetime(2026, 12, 1, 1, 0, tzinfo=timezone.utc)
    for i in range(n_trades):
        day_offset = i % n_days
        dt_e = base_dt + timedelta(days=day_offset, minutes=10 * (i // n_days))
        is_win = (i % 4) != 0  # 75% win rate -> positive edge
        rl.log_rollout(
            rollout_id=f"S1-RO-{i:03d}",
            symbol="WIFUSDT",
            side="BUY",
            entry_price=1.0,
            exit_price=1.0065 if is_win else 0.9850,
            qty=20.0,
            entry_ts_utc=dt_e,
            exit_ts_utc=dt_e + timedelta(minutes=5),
            exit_reason="TAKE_PROFIT" if is_win else "HARD_STOP",
            fee_usdt=20.0 * (0.0004 if is_win else 0.0014),
            strategy_version="v1.1.0",
            harness_hash="h1",
            memory_hash="m1",
        )


def test_s1_2_canary_staged_unlock_and_restart_revokes_tampered_db_flag(tmp_path: Path) -> None:
    from jobs import job_0310_recalc_size

    # Verify config/risk_limits.yaml defines staged capital progression (no circular deadlock)
    raw = yaml.safe_load(Path("config/risk_limits.yaml").read_text(encoding="utf-8"))
    stages = raw["product_authorization"].get("capital_stages")
    assert isinstance(stages, dict)
    assert {"stage_1_shadow_paper", "stage_2_live_canary", "stage_3_live_kelly"}.issubset(stages.keys())
    assert stages["stage_2_live_canary"]["max_order_usdt"] == 20.0
    assert stages["stage_3_live_kelly"]["max_order_usdt"] == 80.0

    from rsi_core.judge import judge_paired_rollouts
    from rsi_core.registry import Registry

    locked_buckets = [f"2026-12-{1 + (i // 4):02d}_B{i % 4}" for i in range(40)]
    cand_r = [
        {
            "rollout_id": f"S1-C-{i}",
            "symbol": "WIFUSDT" if i % 2 == 0 else "PEPEUSDT",
            "trade_date_utc": f"2026-12-{1 + (i // 4):02d}",
            "bucket_window_id": bid,
            "net_pnl_usdt": 1.10 if i % 2 == 0 else 1.80,
            "strategy_version": "v1.1.0",
            "harness_hash": "h1",
            "memory_hash": "m1",
        }
        for i, bid in enumerate(locked_buckets)
    ]
    inc_r = [
        {
            "rollout_id": f"S1-I-{i}",
            "symbol": "WIFUSDT" if i % 2 == 0 else "PEPEUSDT",
            "trade_date_utc": f"2026-12-{1 + (i // 4):02d}",
            "bucket_window_id": bid,
            "net_pnl_usdt": -0.30,
            "strategy_version": "v1.0.0",
            "harness_hash": "h1",
            "memory_hash": "m1",
        }
        for i, bid in enumerate(locked_buckets)
    ]
    genuine_gate = judge_paired_rollouts(
        cand_rollouts=cand_r,
        inc_rollouts=inc_r,
        locked_bucket_ids=locked_buckets,
        kind="improve",
        replay_latency_ms=250.0,
        real_latency_ms=250.0,
    )
    assert genuine_gate.selected is True

    reg_pass = tmp_path / "reg_pass.json"
    t_lock = datetime(2026, 12, 25, 0, 0, tzinfo=timezone.utc)
    reg_obj = Registry(reg_pass, clock_fn=lambda: t_lock)
    reg_obj.add(
        "EXP-02",
        change="v1.1.0 staged canary test",
        method="16 paired 6h buckets",
        prediction="pass 4 gates",
        gate="4 gates + split half",
        worst_case="stay at $20U canary",
        judge_by="2026-12-31",
        paired_tasks=locked_buckets,
    )
    reg_obj.verdict(
        "EXP-02",
        "Authentic passing gate summary",
        selected=True,
        evaluation_ts_utc=t_lock + timedelta(hours=1),
        gate_outcome=genuine_gate,
    )
    reg_fail = tmp_path / "reg_fail.json"
    reg_fail.write_text(json.dumps([{"id": "EXP-01", "verdict": "rejected"}]), encoding="utf-8")

    t_0310 = datetime(2026, 12, 26, 3, 10, tzinfo=CST).astimezone(timezone.utc)

    # (a) 39 trades across 10 days + passing 4 gates -> NOT unlocked!
    db_a = tmp_path / "a39.db"
    _populate_rollouts(db_a, tmp_path / "ro_a", n_trades=39, n_days=10)
    sum_a = job_0310_recalc_size.run_job(db_path=db_a, registry_path=reg_pass, now_utc=t_0310)
    assert sum_a.decision.canary_unlocked is False
    assert sum_a.decision.effective_cap_usdt == pytest.approx(20.0)

    # (b) 40 trades across only 9 days + passing 4 gates -> NOT unlocked!
    db_b = tmp_path / "b9d.db"
    _populate_rollouts(db_b, tmp_path / "ro_b", n_trades=40, n_days=9)
    sum_b = job_0310_recalc_size.run_job(db_path=db_b, registry_path=reg_pass, now_utc=t_0310)
    assert sum_b.decision.canary_unlocked is False
    assert sum_b.decision.effective_cap_usdt == pytest.approx(20.0)

    # (c) 40 trades across 10 days, but 4-gate proof missing/rejected -> NOT unlocked!
    db_c = tmp_path / "c_nogate.db"
    _populate_rollouts(db_c, tmp_path / "ro_c", n_trades=40, n_days=10)
    sum_c = job_0310_recalc_size.run_job(db_path=db_c, registry_path=reg_fail, now_utc=t_0310)
    assert sum_c.decision.canary_unlocked is False
    assert sum_c.decision.effective_cap_usdt == pytest.approx(20.0)

    # (d) Manually tamper DB account_state flag to canary_unlocked=1 & cap=$80 while proofs are incomplete (39 trades)
    #     -> On restart, KellyGuard MUST re-verify proofs from rollouts + registry and REVOKE unlock back to $20!
    with sqlite3.connect(db_a) as conn:
        conn.execute(
            "UPDATE account_state SET allowed_order_cap_usdt = 80.0, canary_unlocked = 1"
        )
        conn.commit()

    limits = KellyLimits.from_yaml("config/risk_limits.yaml")
    restarted = KellyGuard(limits=limits, db_path=db_a, registry_path=reg_pass)
    assert restarted.canary_unlocked is False
    assert restarted.current_cap_usdt == pytest.approx(20.0)
    assert restarted.unlock_revoked_reason is not None
    ok_80, _ = restarted.check_order_notional(80.0)
    assert ok_80 is False


# ---------------------------------------------------------------------------
# S1-3: Mandatory ExchangeModeVerifier + Testnet final-state & qty-cap checks
# ---------------------------------------------------------------------------

def test_s1_3_exchange_mode_verifier_mandatory_in_live_and_blocks_mismatch_or_timeout(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import json

    from trading.harness.order_guard import (
        BinanceFuturesModeVerifier,
        ExecutionMode,
        SandboxModeVerifier,
    )

    class _FakeResp:
        def __init__(self, payload: object, status: int = 200) -> None:
            self.status = status
            self._body = json.dumps(payload).encode("utf-8")

        def read(self) -> bytes:
            return self._body

        def __enter__(self) -> "_FakeResp":
            return self

        def __exit__(self, exc_type: object, exc: object, tb: object) -> bool:
            return False

    # (a) Production/live OrderGuard WITHOUT real ExchangeModeVerifier -> raises on startup!
    with pytest.raises(ValueError, match="ExchangeModeVerifier|verifier"):
        OrderGuard.from_config(
            "config/risk_limits.yaml",
            db_path=tmp_path / "no_ver.db",
            execution_mode=ExecutionMode.LIVE_PRODUCTION,
            exchange_verifier=None,
        )
    with pytest.raises(ValueError, match="SandboxModeVerifier|real"):
        OrderGuard.from_config(
            "config/risk_limits.yaml",
            db_path=tmp_path / "sb_ver_in_live.db",
            execution_mode=ExecutionMode.LIVE_CANARY,
            exchange_verifier=SandboxModeVerifier(),
        )

    # Prepare a temp YAML with live_capital_unlocked=True ONLY for testing the verifier layer
    base_raw = yaml.safe_load(Path("config/risk_limits.yaml").read_text(encoding="utf-8"))
    unlocked_raw = dict(base_raw)
    unlocked_raw["product_authorization"] = dict(base_raw["product_authorization"], live_capital_unlocked=True)
    p_unlocked = tmp_path / "unlocked_for_verifier_test.yaml"
    p_unlocked.write_text(yaml.safe_dump(unlocked_raw), encoding="utf-8")

    t0 = datetime(2026, 12, 26, 1, 0, tzinfo=timezone.utc)
    intent = EntryOrderIntent(
        symbol="WIFUSDT",
        side="BUY",
        limit_price=0.20,
        qty=100.0,
        post_only=True,
        leverage=1,
        margin_type="ISOLATED",
        execution_mode=ExecutionMode.LIVE_CANARY,
    )

    # (b) Mock exchange returns leverage=5 -> REJECTED!
    monkeypatch.setattr(
        "urllib.request.urlopen",
        lambda req, timeout=5.0: _FakeResp([{"symbol": "WIFUSDT", "leverage": "5", "marginType": "isolated"}]),
    )
    ver_lev5 = BinanceFuturesModeVerifier(api_key="k", api_secret="s")
    og_lev5 = OrderGuard.from_config(
        p_unlocked,
        db_path=tmp_path / "lev5.db",
        execution_mode=ExecutionMode.LIVE_CANARY,
        exchange_verifier=ver_lev5,
    )
    _fresh_btc(og_lev5, t0)
    ap_b = og_lev5.validate_entry(intent, {}, 1000.0, t0)
    assert ap_b.approved is True and ap_b.approval_token is not None
    ok_b, reason_b = og_lev5.consume_approval(ap_b.approval_token, intent, t0)
    assert ok_b is False
    assert "leverage" in reason_b

    # (c) Mock exchange returns marginType=CROSSED -> REJECTED!
    monkeypatch.setattr(
        "urllib.request.urlopen",
        lambda req, timeout=5.0: _FakeResp([{"symbol": "WIFUSDT", "leverage": "1", "marginType": "cross"}]),
    )
    ver_cross = BinanceFuturesModeVerifier(api_key="k", api_secret="s")
    og_cross = OrderGuard.from_config(
        p_unlocked,
        db_path=tmp_path / "cross.db",
        execution_mode=ExecutionMode.LIVE_CANARY,
        exchange_verifier=ver_cross,
    )
    _fresh_btc(og_cross, t0)
    ap_c = og_cross.validate_entry(intent, {}, 1000.0, t0)
    assert ap_c.approved is True and ap_c.approval_token is not None
    ok_c, reason_c = og_cross.consume_approval(ap_c.approval_token, intent, t0)
    assert ok_c is False
    assert "margin" in reason_c

    # (d) Mock exchange raises TimeoutError -> fail-closed REJECTED!
    def _timeout_urlopen(req: object, timeout: float = 5.0) -> object:
        raise TimeoutError("binance_rest_timeout")

    monkeypatch.setattr("urllib.request.urlopen", _timeout_urlopen)
    ver_to = BinanceFuturesModeVerifier(api_key="k", api_secret="s")
    og_to = OrderGuard.from_config(
        p_unlocked,
        db_path=tmp_path / "to.db",
        execution_mode=ExecutionMode.LIVE_CANARY,
        exchange_verifier=ver_to,
    )
    _fresh_btc(og_to, t0)
    ap_d = og_to.validate_entry(intent, {}, 1000.0, t0)
    assert ap_d.approved is True and ap_d.approval_token is not None
    ok_d, reason_d = og_to.consume_approval(ap_d.approval_token, intent, t0)
    assert ok_d is False
    assert "verification_failed" in reason_d or "timeout" in reason_d.lower()


def test_s1_3_testnet_qty_cap_and_final_cancel_flatten_state_verification() -> None:
    from trading.nodes.run_testnet_check import MAX_TESTNET_QTY, validate_testnet_qty

    # (e) Oversized --qty rejected BEFORE placing any order
    with pytest.raises(TestnetSafetyError, match="qty"):
        validate_testnet_qty(MAX_TESTNET_QTY + 1.0)
    with pytest.raises(TestnetSafetyError, match="qty"):
        validate_testnet_qty(-0.001)

    client_qty = BinanceTestnetClient(
        api_key="k",
        api_secret="s",
        base_url=TESTNET_BASE_URL,
        transport=lambda m, u, h, t: (_ for _ in ()).throw(AssertionError("Should never call transport")),
    )
    with pytest.raises(TestnetSafetyError, match="qty"):
        run_testnet_acceptance_check(client_qty, symbol="BTCUSDT", test_qty=MAX_TESTNET_QTY + 0.5)

    # Verify Step 3 fails if HTTP 200 cancel response does NOT have status=CANCELED
    # AND Step 5 fails if positionRisk AFTER flatten still shows non-zero positionAmt!
    def _bad_final_state_transport(method: str, url: str, headers: Mapping[str, str], timeout: float) -> HttpResponse:
        parsed = urllib.parse.urlparse(url)
        qs = {k: v[0] for k, v in urllib.parse.parse_qs(parsed.query).items()}
        if parsed.path == "/fapi/v1/marginType":
            return HttpResponse(200, {"code": 200})
        if parsed.path == "/fapi/v1/leverage":
            return HttpResponse(200, {"leverage": 1})
        if parsed.path == "/fapi/v1/ticker/bookTicker":
            return HttpResponse(200, {"bidPrice": "95000.00", "askPrice": "95001.00"})
        if parsed.path == "/fapi/v1/order" and method == "POST":
            if qs.get("type") == "LIMIT" and float(qs["price"]) >= 95001.0:
                return HttpResponse(400, {"code": -5022, "msg": "Post Only rejected"})
            if qs.get("type") == "LIMIT":
                return HttpResponse(200, {"orderId": 101, "status": "NEW"})
            return HttpResponse(200, {"orderId": 102, "status": "FILLED"})
        if parsed.path == "/fapi/v1/order" and method == "DELETE":
            # HTTP 200 but order STILL NEW (not CANCELED)!
            return HttpResponse(200, {"orderId": 101, "status": "NEW"})
        if parsed.path == "/fapi/v2/positionRisk":
            # Position NEVER flattened (always 0.002 even after MARKET close)!
            return HttpResponse(200, [{"symbol": "BTCUSDT", "positionAmt": "0.002"}])
        if parsed.path == "/fapi/v1/openOrders":
            return HttpResponse(200, [])
        if parsed.path == "/fapi/v1/allOpenOrders":
            return HttpResponse(200, {"code": 200})
        return HttpResponse(200, {})

    c_bad = BinanceTestnetClient(
        api_key="k", api_secret="s", base_url=TESTNET_BASE_URL, transport=_bad_final_state_transport
    )
    rep = run_testnet_acceptance_check(c_bad, symbol="BTCUSDT", test_qty=0.002)
    assert rep.passed is False
    step3 = next(s for s in rep.steps if s.name == "cancel_resting_order")
    step5 = next(s for s in rep.steps if s.name == "kill_switch_cancel_and_flatten")
    assert step3.passed is False, "Step 3 passed despite cancel returning status=NEW!"
    assert step5.passed is False, "Step 5 passed despite post-flatten positionAmt remaining non-zero!"


def test_s1_3_strategy_coordinator_end_to_end_live_verifier_and_cli_confirm_guard(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import sys

    from trading.harness.order_guard import BinanceFuturesModeVerifier, ExecutionMode
    from trading.nodes import run_testnet_check
    from trading.strategies.base_strategy import PositionStateMachineStore, StrategyExecutionCoordinator
    from trading.strategies.deep_bid_strategy import DeepBidStrategyLogic
    from trading.strategies.strategy_config import DeepBidStrategyParams

    # 1. CLI main() MUST exit non-zero when --confirm-testnet-orders is omitted
    monkeypatch.setattr(sys, "argv", ["run_testnet_check.py", "--symbol", "BTCUSDT", "--qty", "0.002"])
    with pytest.raises(SystemExit) as exc_info:
        run_testnet_check.main()
    assert "--confirm-testnet-orders" in str(exc_info.value)

    # 2. End-to-end DeepBidStrategyLogic -> StrategyExecutionCoordinator -> OrderGuard -> BinanceFuturesModeVerifier:
    #    Even with live_capital_unlocked=True, if exchange returns leverage=5, request_entry MUST reject and NOT create FSM position!
    base_raw = yaml.safe_load(Path("config/risk_limits.yaml").read_text(encoding="utf-8"))
    unlocked_raw = dict(base_raw)
    unlocked_raw["product_authorization"] = dict(base_raw["product_authorization"], live_capital_unlocked=True)
    p_unlocked = tmp_path / "unlocked_e2e.yaml"
    p_unlocked.write_text(yaml.safe_dump(unlocked_raw), encoding="utf-8")

    import json

    class _FakeResp:
        def __init__(self, payload: object, status: int = 200) -> None:
            self.status = status
            self._body = json.dumps(payload).encode("utf-8")

        def read(self) -> bytes:
            return self._body

        def __enter__(self) -> "_FakeResp":
            return self

        def __exit__(self, exc_type: object, exc: object, tb: object) -> bool:
            return False

    db_e2e = init_state_db(tmp_path / "e2e.db")
    monkeypatch.setattr(
        "urllib.request.urlopen",
        lambda req, timeout=5.0: _FakeResp([{"symbol": "WIFUSDT", "leverage": "5", "marginType": "isolated"}]),
    )
    ver_lev5 = BinanceFuturesModeVerifier(api_key="k", api_secret="s")
    og = OrderGuard.from_config(
        p_unlocked,
        db_path=db_e2e,
        execution_mode=ExecutionMode.LIVE_CANARY,
        exchange_verifier=ver_lev5,
    )
    t0 = datetime(2026, 12, 26, 1, 0, tzinfo=timezone.utc)
    _fresh_btc(og, t0)
    fsm = PositionStateMachineStore(db_e2e)
    rl = RolloutLogger(db_path=db_e2e, rollouts_dir=tmp_path / "ro_e2e")
    coord = StrategyExecutionCoordinator(
        order_guard=og,
        fsm_store=fsm,
        rollout_logger=rl,
        strategy_version="v1.0.0",
    )
    params = DeepBidStrategyParams()
    logic = DeepBidStrategyLogic(params=params, coordinator=coord)
    # Seed 15 bars for ATR readiness and trigger a liquidation pulse
    for i in range(15):
        logic.on_bar("WIFUSDT", high=0.205, low=0.195, close=0.200)
    logic.on_force_order("WIFUSDT", side="SELL", notional_usdt=100_000.0, ts_utc=t0)
    pulse, approval, pos = logic.evaluate_entry(
        symbol="WIFUSDT",
        best_bid=0.200,
        equity_usdt=1000.0,
        order_notional_usdt=20.0,
        now_utc=t0,
    )
    assert pulse.triggered is True
    assert approval is not None and approval.approved is False
    assert "leverage" in approval.reason
    assert pos is None
    assert fsm.active_positions_notional() == {}

