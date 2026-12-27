"""
R9 Decision Gate Tests (Option A: Explicitly Authorized Binance USDS-M 1x ISOLATED Perpetual):
  1. config/risk_limits.yaml records Alex's explicit Option A product authorization,
     acknowledged perpetual risks (funding / mark-price / liquidation / not-spot),
     and live_capital_unlocked=False pending R10 + 14d L2 + EXP-02 4-gates + canary.
  2. OrderGuardLimits.from_yaml fails closed if product_authorization.approved_by_user != True,
     OR if YAML attempts to weaken hardcoded 1x leverage / ISOLATED margin invariants.
  3. GEMINI.md explicitly documents Alex's 2026-12-25 R9 Option A risk acknowledgement.
"""

from __future__ import annotations

from pathlib import Path

import pytest
import yaml

from trading.harness.order_guard import OrderGuard, OrderGuardLimits


def test_r9_risk_limits_records_option_a_approval_and_blocks_live_capital(tmp_path: Path) -> None:
    from datetime import datetime, timezone

    from trading.harness.order_guard import EntryOrderIntent, ExecutionMode

    raw = yaml.safe_load(Path("config/risk_limits.yaml").read_text(encoding="utf-8"))
    auth = raw.get("product_authorization")
    assert isinstance(auth, dict), "Missing product_authorization section in config/risk_limits.yaml"
    assert auth.get("decision") == "OPTION_A_USDS_M_PERPETUAL_1X_ISOLATED"
    assert auth.get("product_type") == "BINANCE_USDS_M_PERPETUAL"
    assert auth.get("approved_by_user") is True
    assert auth.get("approved_date") == "2026-12-25"
    assert auth.get("live_capital_unlocked") is False

    risks = set(auth.get("acknowledged_risks", []))
    assert {
        "dynamic_funding_rate_1h_to_8h",
        "mark_price_basis_and_liquidation_mechanism",
        "not_equivalent_to_spot",
    }.issubset(risks)

    # OrderGuard.from_config loads cleanly with the approved Option A config
    limits = OrderGuardLimits.from_yaml("config/risk_limits.yaml")
    assert limits.required_leverage == 1
    assert limits.required_margin_type == "ISOLATED"
    assert limits.product_type == "BINANCE_USDS_M_PERPETUAL"
    assert limits.live_capital_unlocked is False

    from trading.harness.order_guard import (
        BinanceFuturesModeVerifier,
        EntryOrderIntent,
        ExecutionMode,
    )

    # S8-2 / Batch 1 (#18): Behavioral verification —
    # (1) Live OrderGuard without ExchangeModeVerifier fails closed;
    # (2) Even WITH a real verified 1x ISOLATED BinanceFuturesModeVerifier, OrderGuard MUST actively
    #     reject LIVE_CANARY and LIVE_PRODUCTION entry orders while live_capital_unlocked=False,
    #     and allow SANDBOX shadow entries under the same limits.
    def _make_ok_verifier() -> BinanceFuturesModeVerifier:
        return BinanceFuturesModeVerifier(
            api_key="k",
            api_secret="s",
            transport=lambda m, u, h, t: type(
                "_R", (), {"status_code": 200, "body": [{"symbol": "WIFUSDT", "leverage": "1", "marginType": "isolated"}]}
            )(),
        )

    with pytest.raises(ValueError, match="ExchangeModeVerifier"):
        OrderGuard.from_config(
            "config/risk_limits.yaml",
            db_path=tmp_path / "no_verifier.db",
            execution_mode=ExecutionMode.LIVE_CANARY,
        )

    now = datetime(2026, 12, 26, 4, 0, tzinfo=timezone.utc)
    intent = EntryOrderIntent(
        symbol="WIFUSDT",
        side="BUY",
        limit_price=0.20,
        qty=100.0,  # $20U
        post_only=True,
        leverage=1,
        margin_type="ISOLATED",
    )
    og_canary = OrderGuard.from_config(
        "config/risk_limits.yaml",
        db_path=tmp_path / "canary.db",
        execution_mode=ExecutionMode.LIVE_CANARY,
        exchange_verifier=_make_ok_verifier(),
    )
    dec_canary = og_canary.validate_entry(intent, {}, 1000.0, now)
    assert dec_canary.approved is False
    assert "live_capital_locked" in dec_canary.reason

    og_prod = OrderGuard.from_config(
        "config/risk_limits.yaml",
        db_path=tmp_path / "prod.db",
        execution_mode=ExecutionMode.LIVE_PRODUCTION,
        exchange_verifier=_make_ok_verifier(),
    )
    dec_prod = og_prod.validate_entry(intent, {}, 1000.0, now)
    assert dec_prod.approved is False
    assert "live_capital_locked" in dec_prod.reason

    og_sandbox = OrderGuard.from_config(
        "config/risk_limits.yaml",
        db_path=tmp_path / "sandbox.db",
        execution_mode=ExecutionMode.SANDBOX,
    )
    og_sandbox.correlation_guard.record_btc_price(95_000.0, now)
    dec_sandbox = og_sandbox.validate_entry(intent, {}, 1000.0, now)
    assert dec_sandbox.approved is True


def test_r9_order_guard_fails_closed_on_unapproved_product_or_yaml_leverage_weakening(tmp_path: Path) -> None:
    base_raw = yaml.safe_load(Path("config/risk_limits.yaml").read_text(encoding="utf-8"))

    # 1. Flipping approved_by_user=False MUST raise ValueError (fail-closed)
    unapproved = dict(base_raw)
    unapproved["product_authorization"] = dict(base_raw.get("product_authorization", {}))
    unapproved["product_authorization"]["approved_by_user"] = False
    p_unapproved = tmp_path / "unapproved.yaml"
    p_unapproved.write_text(yaml.safe_dump(unapproved), encoding="utf-8")
    with pytest.raises(ValueError, match="product_authorization|approved_by_user"):
        OrderGuard.from_config(p_unapproved, db_path=tmp_path / "s1.db")

    # 2. Tampering YAML leverage=5 MUST be rejected by hardcoded 1x invariant!
    bad_lev = dict(base_raw)
    bad_lev["account"] = dict(base_raw["account"], leverage=5)
    p_lev = tmp_path / "bad_lev.yaml"
    p_lev.write_text(yaml.safe_dump(bad_lev), encoding="utf-8")
    with pytest.raises(ValueError, match="leverage.*1"):
        OrderGuardLimits.from_yaml(p_lev)

    # 3. Tampering YAML margin_type=CROSSED MUST be rejected by hardcoded ISOLATED invariant!
    bad_margin = dict(base_raw)
    bad_margin["account"] = dict(base_raw["account"], margin_type="CROSSED")
    p_margin = tmp_path / "bad_margin.yaml"
    p_margin.write_text(yaml.safe_dump(bad_margin), encoding="utf-8")
    with pytest.raises(ValueError, match="ISOLATED"):
        OrderGuardLimits.from_yaml(p_margin)


def test_r9_gemini_md_documents_option_a_perpetual_risk_acknowledgement() -> None:
    text = Path("GEMINI.md").read_text(encoding="utf-8")
    assert "R9" in text
    assert "選項 A" in text
    assert "不等於現貨" in text
    assert "2026-12-25" in text
