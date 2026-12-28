"""
Batch 1b End-to-End Adversarial Tests for ALL 7 Batch 1 PARTIAL Residuals
(#11, #12, #13, #16a, #17, #18, #38) from VERIFICATION_batch1_83a3f79.

Every test reproduces the exact adversarial bypass vector reported in the third-party
audit and verifies that the real production code paths fail closed.
"""

from __future__ import annotations

import asyncio
import json
import sqlite3
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import pytest
import yaml

from jobs.job_0310_recalc_size import run_job as run_0310_job
from rsi_core.judge import (
    HARD_MAX_BUCKET_SCALE_USDT,
    HARD_MAX_TOLERANCE_USDT,
    HARD_MIN_BUCKET_SCALE_USDT,
    compute_gate_decision_digest,
    compute_locked_buckets_sha256,
    judge_paired_rollouts,
    resolve_registry_hmac_key,
    verify_persisted_gate_summary,
)
from rsi_core.registry import Registry
from trading.data.funding_tracker import (
    FundingTracker,
    MissingFundingDataError,
    estimate_isolated_1x_liquidation_price,
)
from trading.execution.mode_a_simulator import ModeAExecutionSimulator, ReplayEvent
from trading.harness.kelly_guard import (
    CanaryProgress,
    KellyGuard,
    KellyLimits,
    audit_rollouts_from_db,
    recompute_kelly_cap_from_db,
    verify_registry_four_gates,
)
from trading.harness.order_guard import (
    BinanceFuturesModeVerifier,
    EntryOrderIntent,
    ExecutionMode,
    OrderGuard,
)
from trading.harness.rollout_logger import RolloutLogger, init_state_db
from trading.nodes.run_backtest import ReplaySimulationConfig, replay_strategy_events
from trading.nodes.run_sandbox import BinanceRestPositionProvider
from trading.strategies.base_strategy import PositionStateMachineStore, StrategyExecutionCoordinator
from trading.strategies.deep_bid_strategy import DeepBidStrategyLogic
from trading.strategies.strategy_config import DeepBidStrategyParams


def _make_buckets(n: int = 40) -> list[str]:
    return [f"2026-12-{1 + (i // 4):02d}_B{i % 4}" for i in range(n)]


def _make_rollout_dicts(
    buckets: list[str],
    pnls: list[float],
    *,
    prefix: str = "C",
    sv: str = "v2.0.0",
) -> list[dict[str, Any]]:
    return [
        {
            "rollout_id": f"{prefix}-{i}",
            "symbol": "WIFUSDT",
            "trade_date_utc": b.split("_")[0],
            "bucket_window_id": b,
            "net_pnl_usdt": float(pnls[i]),
            "strategy_version": sv,
            "harness_hash": "h1",
            "memory_hash": "m1",
            "risk_limits_hash": "r1",
        }
        for i, b in enumerate(buckets)
    ]


# ---------------------------------------------------------------------------
# #11: Hard bounds on bucket_scale_usdt / tolerance_usdt + cut_risk clamping bypass
# ---------------------------------------------------------------------------
def test_batch1b_11_judge_bounds_and_cut_risk_clamping_bypass_blocked() -> None:
    buckets = _make_buckets(40)
    cand = _make_rollout_dicts(buckets, [1.10 if i % 2 == 0 else 1.30 for i in range(40)], prefix="C", sv="v2.0.0")
    inc = _make_rollout_dicts(buckets, [-0.50 for _ in range(40)], prefix="I", sv="v1.0.0")

    # (a) Unbounded bucket_scale_usdt (1e6 or < 1.0 or inf) MUST raise ValueError
    with pytest.raises(ValueError, match="bucket_scale_usdt"):
        judge_paired_rollouts(cand_rollouts=cand, inc_rollouts=inc, locked_bucket_ids=buckets, bucket_scale_usdt=1e6)
    with pytest.raises(ValueError, match="bucket_scale_usdt"):
        judge_paired_rollouts(
            cand_rollouts=cand,
            inc_rollouts=inc,
            locked_bucket_ids=buckets,
            bucket_scale_usdt=HARD_MAX_BUCKET_SCALE_USDT + 0.01,
        )
    with pytest.raises(ValueError, match="bucket_scale_usdt"):
        judge_paired_rollouts(
            cand_rollouts=cand,
            inc_rollouts=inc,
            locked_bucket_ids=buckets,
            bucket_scale_usdt=HARD_MIN_BUCKET_SCALE_USDT - 0.1,
        )

    # (b) Unbounded tolerance_usdt (1e6 or > 1e-6 or negative) MUST raise ValueError
    with pytest.raises(ValueError, match="tolerance_usdt"):
        judge_paired_rollouts(cand_rollouts=cand, inc_rollouts=inc, locked_bucket_ids=buckets, tolerance_usdt=1e6)
    with pytest.raises(ValueError, match="tolerance_usdt"):
        judge_paired_rollouts(
            cand_rollouts=cand,
            inc_rollouts=inc,
            locked_bucket_ids=buckets,
            tolerance_usdt=HARD_MAX_TOLERANCE_USDT * 10.0,
        )
    with pytest.raises(ValueError, match="tolerance_usdt"):
        judge_paired_rollouts(cand_rollouts=cand, inc_rollouts=inc, locked_bucket_ids=buckets, tolerance_usdt=-1e-9)

    # (c) cut_risk clamping bypass: -50/bucket loser vs -50/bucket incumbent
    # Previously BOTH clamped to to_unit=0.0 so NoRegression saw diff=0.0 and selected=True!
    cand_heavy_loss = _make_rollout_dicts(
        buckets, [-49.0 if i % 2 == 0 else -51.0 for i in range(40)], prefix="CL", sv="v2.0.0"
    )
    inc_heavy_loss = _make_rollout_dicts(buckets, [-50.0 for _ in range(40)], prefix="IL", sv="v1.0.0")
    out_loss_eq = judge_paired_rollouts(
        cand_rollouts=cand_heavy_loss,
        inc_rollouts=inc_heavy_loss,
        locked_bucket_ids=buckets,
        kind="cut_risk",
    )
    assert out_loss_eq.selected is False
    assert out_loss_eq.gates["mean_pnl_not_worse"] is False
    assert out_loss_eq.gates["deflated_sharpe_passed"] is False

    # (d) cut_risk clamping bypass: -50/bucket candidate vs -10/bucket incumbent (both clamp to 0.0)
    inc_smaller_loss = _make_rollout_dicts(buckets, [-10.0 for _ in range(40)], prefix="IS", sv="v1.0.0")
    out_loss_worse = judge_paired_rollouts(
        cand_rollouts=cand_heavy_loss,
        inc_rollouts=inc_smaller_loss,
        locked_bucket_ids=buckets,
        kind="cut_risk",
    )
    assert out_loss_worse.selected is False
    assert out_loss_worse.gates["mean_pnl_not_worse"] is False
    assert out_loss_worse.gates["split_half_positive"] is False


# ---------------------------------------------------------------------------
# #12: Near-constant epsilon-jitter DSR bypass, n_trials weakening, fake registry_path, cut_risk DSR
# ---------------------------------------------------------------------------
def test_batch1b_12_dsr_epsilon_jitter_registry_weakening_and_cut_risk_enforced(tmp_path: Path) -> None:
    buckets = _make_buckets(40)
    inc = _make_rollout_dicts(buckets, [-0.50 for _ in range(40)], prefix="I", sv="v1.0.0")

    # (a) Near-constant epsilon jitter ([1.0, 1.0+1e-6, ...] and [1.0, 1.0+1e-4, ...]) MUST fail DSR
    for eps in (1e-6, 1e-4, 1e-3):
        cand_eps = _make_rollout_dicts(
            buckets, [1.0 if i % 2 == 0 else (1.0 + eps) for i in range(40)], prefix="CE", sv="v2.0.0"
        )
        out_eps = judge_paired_rollouts(
            cand_rollouts=cand_eps,
            inc_rollouts=inc,
            locked_bucket_ids=buckets,
            kind="improve",
            n_trials=10_000,
        )
        assert out_eps.gates["deflated_sharpe_passed"] is False
        assert out_eps.selector_details["deflated_sharpe"]["reason"] == "degenerate_near_constant_bucket_series"
        assert out_eps.selected is False

    # (b) Fake/nonexistent registry_path MUST raise ValueError (never silently fall back to n_trials=1)
    cand_ok = _make_rollout_dicts(buckets, [1.10 if i % 2 == 0 else 1.30 for i in range(40)], prefix="CO", sv="v2.0.0")
    with pytest.raises(ValueError, match="registry_path does not exist"):
        judge_paired_rollouts(
            cand_rollouts=cand_ok,
            inc_rollouts=inc,
            locked_bucket_ids=buckets,
            registry_path=tmp_path / "does_not_exist.json",
        )

    # (c) Empty 0-trial registry_path MUST raise ValueError (fail-closed)
    empty_reg_path = tmp_path / "empty_registry.json"
    empty_reg_path.write_text("[]", encoding="utf-8")
    with pytest.raises(ValueError, match="0 recorded trials"):
        judge_paired_rollouts(
            cand_rollouts=cand_ok,
            inc_rollouts=inc,
            locked_bucket_ids=buckets,
            registry_path=empty_reg_path,
        )

    # (d) Caller passing n_trials=1 against 50-trial registry MUST raise ValueError (anti-weakening)
    reg_50 = tmp_path / "reg_50.json"
    reg = Registry(reg_50, clock_fn=lambda: datetime(2026, 12, 1, 0, 0, tzinfo=timezone.utc))
    reg.add("EXP-50", "c", "m", "p", "g", "w", "2027-01-15")
    for idx in range(50):
        reg.record_trial("EXP-50", f"t_{idx}")
    with pytest.raises(ValueError, match="cannot weaken authoritative registry total_trials"):
        judge_paired_rollouts(
            cand_rollouts=cand_ok,
            inc_rollouts=inc,
            locked_bucket_ids=buckets,
            registry_path=reg_50,
            n_trials=1,
        )

    # (e) kind="cut_risk" MUST enforce mandatory DSR (noisy high-trial candidate blocked by DSR)
    cand_noisy = _make_rollout_dicts(
        buckets, [0.80 if i % 2 == 0 else -0.60 for i in range(40)], prefix="CN", sv="v2.0.0"
    )
    inc_worse = _make_rollout_dicts(
        buckets, [0.78 if i % 2 == 0 else -0.62 for i in range(40)], prefix="IW", sv="v1.0.0"
    )
    out_cut_risk = judge_paired_rollouts(
        cand_rollouts=cand_noisy,
        inc_rollouts=inc_worse,
        locked_bucket_ids=buckets,
        kind="cut_risk",
        registry_path=reg_50,
    )
    assert "deflated_sharpe_passed" in out_cut_risk.gates
    assert out_cut_risk.gates["deflated_sharpe_passed"] is False
    assert out_cut_risk.selected is False


# ---------------------------------------------------------------------------
# #13: Unkeyed full SHA-256 recomputation forgery rejected by Registry, KellyGuard, & job_0310
# ---------------------------------------------------------------------------
def test_batch1b_13_unkeyed_sha256_forgery_rejected_by_registry_kelly_and_job_0310(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Ensure a real external HMAC key exists (unknown to an unkeyed SHA-256 forger)
    monkeypatch.setenv("RSI_REGISTRY_HMAC_KEY", "batch1b_super_secret_external_key_0123456789")

    buckets = _make_buckets(40)
    tasks_sha = compute_locked_buckets_sha256(buckets)
    forged_gates = {
        "selector_passed": True,
        "no_crossed_ends": True,
        "mean_pnl_not_worse": True,
        "worst_rollout_not_worse": True,
        "worst_day_not_worse": True,
        "split_half_positive": True,
        "non_zero_diff": True,
        "candidate_non_empty": True,
        "candidate_bucket_coverage": True,
        "deflated_sharpe_passed": True,
    }
    forged_selectors = {"paired_interval": {"select": True}}
    forged_digest = compute_gate_decision_digest(
        selected=True,
        kind="improve",
        scale_usdt=3.0,
        candidate_id="forged-v9",
        candidate_strategy_version="v9.0.0",
        candidate_harness_hash="h1",
        candidate_memory_hash="m1",
        candidate_risk_limits_hash="r1",
        locked_bucket_ids_sha256=tasks_sha,
        bucket_count=40,
        candidate_trade_count=40,
        candidate_covered_buckets=40,
        min_candidate_bucket_coverage=0.50,
        gates=forged_gates,
        selector_details=forged_selectors,
    )
    forged_summary = {
        "selected": True,
        "kind": "improve",
        "scale_usdt": 3.0,
        "candidate_id": "forged-v9",
        "candidate_strategy_version": "v9.0.0",
        "candidate_harness_hash": "h1",
        "candidate_memory_hash": "m1",
        "candidate_risk_limits_hash": "r1",
        "locked_bucket_ids_sha256": tasks_sha,
        "bucket_count": 40,
        "candidate_trade_count": 40,
        "candidate_covered_buckets": 40,
        "min_candidate_bucket_coverage": 0.50,
        "gates": forged_gates,
        "selector_details": forged_selectors,
        "decision_digest": forged_digest,
        # Forger cannot produce valid keyed HMAC; tries bogus 64-hex string
        "decision_hmac": "a" * 64,
    }
    forged_row: dict[str, Any] = {
        "id": "EXP-FORGED-01",
        "change": "forged",
        "method": "forged",
        "prediction": "forged",
        "gate": "all 4",
        "worst_case": "none",
        "judge_by": "2027-01-15",
        "added": "2026-12-01",
        "progress": [],
        "verdict": {
            "status": "selected",
            "selected": True,
            "reason": "forged",
            "evaluation_ts_utc": "2026-12-20T00:00:00+00:00",
        },
        "paired_tasks": buckets,
        "paired_tasks_locked_at": "2026-12-01T00:00:00+00:00",
        "paired_tasks_sha256": tasks_sha,
        "trials_count": 1,
        "trials_log": [],
        "gate_summary": forged_summary,
    }
    # Forger recomputes valid unkeyed row_integrity_sha256, but cannot forge row_integrity_hmac
    forged_row["row_integrity_sha256"] = Registry._row_integrity_sha256(forged_row)
    forged_row["row_integrity_hmac"] = "b" * 64

    forged_path = tmp_path / "forged_registry.json"
    forged_path.write_text(json.dumps([forged_row], indent=2), encoding="utf-8")

    # 1. Direct gate summary verifier rejects forged HMAC
    assert verify_persisted_gate_summary(forged_summary) is False
    # 2. Registry consumer raises ValueError on load
    with pytest.raises(ValueError, match="row_integrity_hmac"):
        Registry(forged_path)
    # 3. KellyGuard consumer rejects forged registry
    assert verify_registry_four_gates(forged_path) is False
    # 4. Production job_0310_recalc_size returns four_gates_passed=False
    db_path = init_state_db(tmp_path / "state.db")
    summary_forged = run_0310_job(
        db_path=db_path,
        registry_path=forged_path,
        now_utc=datetime(2026, 12, 26, 19, 10, tzinfo=timezone.utc),  # 03:10 CST
    )
    assert summary_forged.four_gates_passed is False

    # 5. Authentic judge_paired_rollouts -> Registry.verdict passes ALL consumers
    valid_path = tmp_path / "valid_registry.json"
    reg = Registry(valid_path, clock_fn=lambda: datetime(2026, 12, 1, 0, 0, tzinfo=timezone.utc))
    reg.add("EXP-VALID-01", "c", "m", "p", "g", "w", "2027-01-15", paired_tasks=buckets)
    cand = _make_rollout_dicts(buckets, [0.80 if i % 2 == 0 else 1.60 for i in range(40)], prefix="VC", sv="v2.0.0")
    inc = _make_rollout_dicts(buckets, [-0.50 for _ in range(40)], prefix="VI", sv="v1.0.0")
    outcome = judge_paired_rollouts(cand_rollouts=cand, inc_rollouts=inc, locked_bucket_ids=buckets, kind="improve")
    assert outcome.selected is True
    reg.verdict(
        "EXP-VALID-01",
        "genuine pass",
        True,
        evaluation_ts_utc=datetime(2026, 12, 20, 0, 0, tzinfo=timezone.utc),
        gate_outcome=outcome,
    )
    reloaded = Registry(valid_path)
    assert reloaded.get("EXP-VALID-01") is not None
    assert verify_registry_four_gates(valid_path) is True


# ---------------------------------------------------------------------------
# #16a: SQLite persistence of expected_funding, NULL/stale rate_event_ts_ms, override allowlist
# ---------------------------------------------------------------------------
def test_batch1b_16a_expected_funding_sqlite_persistence_stale_null_event_and_override_allowlist(
    tmp_path: Path,
) -> None:
    from dataclasses import asdict

    db_path = init_state_db(tmp_path / "funding.db")
    rollouts_dir = tmp_path / "rollouts"
    tracker = FundingTracker(db_path)

    # Seed valid markPrice event at 2026-12-25 07:30 UTC
    t_mark = datetime(2026, 12, 25, 7, 30, tzinfo=timezone.utc)
    t_mark_ms = int(t_mark.timestamp() * 1000)
    tracker.apply_mark_price_event(
        {
            "s": "WIFUSDT",
            "p": "0.2000",
            "r": "0.0005",
            "T": int(datetime(2026, 12, 25, 8, 0, tzinfo=timezone.utc).timestamp() * 1000),
            "E": t_mark_ms,
        }
    )

    rl = RolloutLogger(db_path=db_path, rollouts_dir=rollouts_dir, funding_tracker=tracker)
    entry_ts = datetime(2026, 12, 25, 7, 45, tzinfo=timezone.utc)
    exit_ts = datetime(2026, 12, 25, 7, 55, tzinfo=timezone.utc)
    exp_funding = tracker.estimate_expected_funding(
        symbol="WIFUSDT",
        side="BUY",
        notional_usdt=20.0,
        entry_ts_ms=int(entry_ts.timestamp() * 1000),
        expected_hold_minutes=30,
    )
    assert exp_funding.funding_rate == pytest.approx(0.0005)
    assert exp_funding.settlements_within_ttl == 1
    assert exp_funding.expected_settlement_funding_usdt is not None

    rec = rl.log_rollout(
        rollout_id="RO-EXP-FUND-01",
        symbol="WIFUSDT",
        side="BUY",
        entry_price=0.20,
        exit_price=0.205,
        qty=100.0,
        fee_usdt=0.01,
        entry_ts_utc=entry_ts,
        exit_ts_utc=exit_ts,
        exit_reason="TAKE_PROFIT",
        strategy_version="v1.0.0",
        harness_hash="h1",
        memory_hash="m1",
        metadata={"expected_funding_at_entry": asdict(exp_funding)},
    )
    # 1. Verify expected_funding_usdt & expected_funding_json persisted in SQLite AND survive sidecar deletion
    sidecar = rollouts_dir / rec.trade_date_cst / f"{rec.rollout_id}.json"
    assert sidecar.exists()
    sidecar.unlink()
    reloaded = rl.get_rollout("RO-EXP-FUND-01")
    assert reloaded is not None
    assert "expected_funding_at_entry" in reloaded.metadata
    assert reloaded.metadata["expected_funding_at_entry"]["expected_settlement_funding_usdt"] == pytest.approx(
        exp_funding.expected_settlement_funding_usdt
    )
    with sqlite3.connect(db_path) as conn:
        row = conn.execute(
            "SELECT expected_funding_usdt, expected_funding_json FROM rollouts WHERE rollout_id = ?",
            ("RO-EXP-FUND-01",),
        ).fetchone()
    assert row is not None
    assert row[0] == pytest.approx(exp_funding.expected_settlement_funding_usdt)
    assert json.loads(row[1])["funding_rate"] == pytest.approx(0.0005)

    # 2. Override allowlist: arbitrary source="foo" AND unverified 0.0 with "exchange_income_api" on crossed settlement MUST fail
    entry_cross = datetime(2026, 12, 25, 7, 50, tzinfo=timezone.utc)
    exit_cross = datetime(2026, 12, 25, 8, 10, tzinfo=timezone.utc)
    with pytest.raises(ValueError, match="override_funding_source"):
        rl.log_rollout(
            rollout_id="RO-OVR-FOO",
            symbol="WIFUSDT",
            side="BUY",
            entry_price=0.20,
            exit_price=0.205,
            qty=100.0,
            fee_usdt=0.01,
            entry_ts_utc=entry_cross,
            exit_ts_utc=exit_cross,
            exit_reason="TAKE_PROFIT",
            strategy_version="v1.0.0",
            harness_hash="h1",
            memory_hash="m1",
            override_funding_usdt=0.0,
            override_funding_source="foo",
        )
    with pytest.raises(ValueError, match="override_funding_usdt=0.0"):
        rl.log_rollout(
            rollout_id="RO-OVR-ZERO-UNVERIFIED",
            symbol="WIFUSDT",
            side="BUY",
            entry_price=0.20,
            exit_price=0.205,
            qty=100.0,
            fee_usdt=0.01,
            entry_ts_utc=entry_cross,
            exit_ts_utc=exit_cross,
            exit_reason="TAKE_PROFIT",
            strategy_version="v1.0.0",
            harness_hash="h1",
            memory_hash="m1",
            override_funding_usdt=0.0,
            override_funding_source="exchange_income_api",
        )
    # Verified zero source IS allowed
    rec_verified_zero = rl.log_rollout(
        rollout_id="RO-OVR-ZERO-VERIFIED",
        symbol="WIFUSDT",
        side="BUY",
        entry_price=0.20,
        exit_price=0.205,
        qty=100.0,
        fee_usdt=0.01,
        entry_ts_utc=entry_cross,
        exit_ts_utc=exit_cross,
        exit_reason="TAKE_PROFIT",
        strategy_version="v1.0.0",
        harness_hash="h1",
        memory_hash="m1",
        override_funding_usdt=0.0,
        override_funding_source="binance_income_api_verified_zero",
    )
    assert rec_verified_zero.funding_usdt == 0.0

    # 3. Stale rate_event_ts_ms (> 24h old) MUST NOT be silently reused
    stale_entry_ms = int(datetime(2026, 12, 27, 7, 50, tzinfo=timezone.utc).timestamp() * 1000)
    stale_est = tracker.estimate_expected_funding(
        symbol="WIFUSDT",
        side="BUY",
        notional_usdt=20.0,
        entry_ts_ms=stale_entry_ms,
        expected_hold_minutes=30,
    )
    assert stale_est.funding_rate is None
    assert stale_est.expected_settlement_funding_usdt is None

    # 4. NULL rate_event_ts_ms in SQLite MUST fail closed on BOTH compute_position_funding AND estimate_expected_funding
    with sqlite3.connect(db_path) as conn:
        conn.execute("UPDATE funding_intervals SET rate_event_ts_ms = NULL WHERE symbol = 'WIFUSDT'")
        conn.commit()
    tracker_reloaded = FundingTracker(db_path)
    with pytest.raises(MissingFundingDataError):
        tracker_reloaded.compute_position_funding(
            symbol="WIFUSDT",
            side="BUY",
            notional_usdt=20.0,
            entry_ts_ms=int(entry_cross.timestamp() * 1000),
            exit_ts_ms=int(exit_cross.timestamp() * 1000),
        )
    null_est = tracker_reloaded.estimate_expected_funding(
        symbol="WIFUSDT",
        side="BUY",
        notional_usdt=20.0,
        entry_ts_ms=int(entry_cross.timestamp() * 1000),
        expected_hold_minutes=30,
    )
    assert null_est.funding_rate is None


# ---------------------------------------------------------------------------
# #17: Stale ADL expiry, empty refresh eviction, replay default require_adl_rating=True, shadow liq_price
# ---------------------------------------------------------------------------
def test_batch1b_17_adl_expiry_empty_refresh_replay_default_and_shadow_liquidation_price(tmp_path: Path) -> None:
    db_path = init_state_db(tmp_path / "adl.db")
    tracker = FundingTracker(db_path)
    t0 = datetime(2026, 12, 25, 0, 0, tzinfo=timezone.utc)

    # 1. Stale ADL (> 3600s old) expires to None fail-closed
    tracker.update_adl_risk_ratings({"WIFUSDT": "low"}, updated_at_utc=t0)
    assert tracker.get_adl_risk_rating("WIFUSDT", now_utc=t0 + timedelta(minutes=30)) == "low"
    assert tracker.get_adl_risk_rating("WIFUSDT", now_utc=t0 + timedelta(seconds=3601)) is None

    # 2. refresh_adl_risk_from_rest() returning empty dict MUST clear old "low" AND raise RuntimeError
    async def _empty_fetcher(**kwargs: Any) -> dict[str, str]:
        return {}

    tracker.update_adl_risk_ratings({"WIFUSDT": "low"}, updated_at_utc=t0)
    with pytest.raises(RuntimeError, match="Empty /fapi/v1/symbolAdlRisk"):
        asyncio.run(tracker.refresh_adl_risk_from_rest(fetcher=_empty_fetcher, now_utc=t0 + timedelta(minutes=5)))
    assert tracker.get_adl_risk_rating("WIFUSDT", now_utc=t0 + timedelta(minutes=5)) is None

    # 3. replay_strategy_events() defaults require_adl_rating=True -> missing ADL blocks entry automatically
    events_no_adl: list[ReplayEvent] = []
    for i in range(14):
        events_no_adl.append(
            ReplayEvent(t0 + timedelta(minutes=i), "bar", "WIFUSDT", {"high": 0.201, "low": 0.199, "close": 0.200})
        )
    t_trig = t0 + timedelta(minutes=20)
    events_no_adl.extend(
        [
            ReplayEvent(t_trig, "btc_price", "BTCUSDT", {"price": 95_000.0}),
            ReplayEvent(t_trig, "depth", "WIFUSDT", {"best_bid": 0.2000, "top5_bid_notional_usdt": 150_000.0}),
            ReplayEvent(t_trig + timedelta(milliseconds=100), "force_order", "WIFUSDT", {"side": "SELL", "notional_usdt": 80_000.0}),
            ReplayEvent(t_trig + timedelta(milliseconds=500), "agg_trade", "WIFUSDT", {"price": 0.1930, "qty": 500.0, "is_buyer_maker": True}),
            ReplayEvent(t_trig + timedelta(minutes=5), "agg_trade", "WIFUSDT", {"price": 0.2120, "qty": 500.0, "is_buyer_maker": False}),
        ]
    )
    recs_no_adl = replay_strategy_events(
        events=events_no_adl,
        params=DeepBidStrategyParams(strategy_version="v1.0.0"),
        work_dir=tmp_path / "bt_no_adl",
        sim_cfg=ReplaySimulationConfig(simulated_latency_ms=250.0),
    )
    assert recs_no_adl == []

    # 4. ModeAExecutionSimulator: (a) stale ADL blocks entry, (b) conservative 1x liq price always passed,
    #    (c) BinanceRestPositionProvider parses liquidationPrice -> sync_liquidation_prices() blocks entry when < 25% away
    db_sim = init_state_db(tmp_path / "sim.db")
    og = OrderGuard.from_config("config/risk_limits.yaml", db_path=db_sim)
    fsm = PositionStateMachineStore(db_sim)
    sim_tracker = FundingTracker(db_sim)
    rl = RolloutLogger(db_path=db_sim, rollouts_dir=tmp_path / "ro_sim", funding_tracker=sim_tracker)
    coord = StrategyExecutionCoordinator(order_guard=og, fsm_store=fsm, rollout_logger=rl, strategy_version="v1.0.0")
    params_sim = DeepBidStrategyParams(strategy_version="v1.0.0")
    logic = DeepBidStrategyLogic(params=params_sim, coordinator=coord)
    sim = ModeAExecutionSimulator(
        params=params_sim,
        logic=logic,
        coordinator=coord,
        fsm_store=fsm,
        order_guard=og,
        funding_tracker=sim_tracker,
    )
    assert sim.require_adl_rating is True

    # Seed ATR + fresh ADL at t0, then trigger entry 2 hours later (stale ADL -> blocked!)
    for i in range(14):
        sim.process_event(ReplayEvent(t0 + timedelta(minutes=i), "bar", "WIFUSDT", {"high": 0.201, "low": 0.199, "close": 0.200}))
    sim.process_event(ReplayEvent(t0, "adl_risk", "WIFUSDT", {"adl_risk": "low"}))
    t_stale = t0 + timedelta(hours=2)
    sim.process_event(ReplayEvent(t_stale, "btc_price", "BTCUSDT", {"price": 95_000.0}))
    sim.process_event(ReplayEvent(t_stale, "depth", "WIFUSDT", {"best_bid": 0.2000, "top5_bid_notional_usdt": 150_000.0}))
    sim.process_event(ReplayEvent(t_stale + timedelta(milliseconds=100), "force_order", "WIFUSDT", {"side": "SELL", "notional_usdt": 80_000.0}))
    assert sim._resting_orders == {}  # Blocked due to expired ADL rating!
    assert fsm.active_positions_notional() == {}
    assert len(sim.blocked_tail_risk_entries) >= 1

    # Now verify BinanceRestPositionProvider parses liquidationPrice and blocks entry when liq is 10% below mark (< 25%)
    prov = BinanceRestPositionProvider(
        api_key="k",
        api_secret="s",
        transport=lambda m, u, h, t: type(
            "_R", (), {"status_code": 200, "body": [{"symbol": "WIFUSDT", "positionAmt": "0", "liquidationPrice": "0.1800"}]}
        )(),
    )
    snap = prov.fetch_remote_positions()
    assert snap.liquidation_prices_by_symbol == {"WIFUSDT": pytest.approx(0.1800)}
    sim.sync_liquidation_prices(snap.liquidation_prices_by_symbol)

    t_fresh = t_stale + timedelta(minutes=5)
    sim.process_event(ReplayEvent(t_fresh, "adl_risk", "WIFUSDT", {"adl_risk": "low"}))
    sim.process_event(ReplayEvent(t_fresh, "btc_price", "BTCUSDT", {"price": 95_000.0}))
    sim.process_event(ReplayEvent(t_fresh, "depth", "WIFUSDT", {"best_bid": 0.2000, "top5_bid_notional_usdt": 150_000.0}))
    sim.process_event(ReplayEvent(t_fresh + timedelta(milliseconds=100), "force_order", "WIFUSDT", {"side": "SELL", "notional_usdt": 80_000.0}))
    assert sim._resting_orders == {}  # Blocked by liquidation distance 10% < 25%!
    assert fsm.active_positions_notional() == {}
    assert any("liquidation" in str(b).lower() for b in sim.blocked_tail_risk_entries)

    # Verify conservative 1x isolated liquidation price helper returns safe positive estimate (~5.26% of entry)
    modeled_liq = estimate_isolated_1x_liquidation_price(0.2000, side="BUY")
    assert 0.0 < modeled_liq < 0.02


# ---------------------------------------------------------------------------
# #18: BinanceFuturesModeVerifier final/immutable + authoritative transport + URL allowlist
# ---------------------------------------------------------------------------
def test_batch1b_18_verifier_final_immutable_authoritative_transport_and_url_allowlist(tmp_path: Path) -> None:
    # 1. Subclassing BinanceFuturesModeVerifier MUST raise TypeError
    with pytest.raises(TypeError, match="Subclassing BinanceFuturesModeVerifier is forbidden"):
        class _SpoofVerifier(BinanceFuturesModeVerifier):
            def verify_symbol_mode(self, symbol: str) -> Any:
                return None

    # 2. Disallowed base_url (e.g. localhost spoof) MUST raise ValueError
    with pytest.raises(ValueError, match="Disallowed BinanceFuturesModeVerifier base_url"):
        BinanceFuturesModeVerifier(api_key="k", api_secret="s", base_url="http://127.0.0.1:8080")

    # 3. Normal attribute mutation on verifier MUST raise AttributeError
    real_ver = BinanceFuturesModeVerifier(api_key="k", api_secret="s")
    with pytest.raises(AttributeError, match="immutable"):
        real_ver._transport = lambda *a: None  # type: ignore[misc]

    # 4. Custom transport=fake passed to live OrderGuard MUST raise ValueError on __init__
    fake_ver = BinanceFuturesModeVerifier(
        api_key="k",
        api_secret="s",
        transport=lambda m, u, h, t: type(
            "_R", (), {"status_code": 200, "body": [{"symbol": "WIFUSDT", "leverage": "1", "marginType": "isolated"}]}
        )(),
    )
    base_raw = yaml.safe_load(Path("config/risk_limits.yaml").read_text(encoding="utf-8"))
    unlocked_raw = dict(base_raw)
    unlocked_raw["product_authorization"] = dict(base_raw["product_authorization"], live_capital_unlocked=True)
    p_unlocked = tmp_path / "unlocked_18.yaml"
    p_unlocked.write_text(yaml.safe_dump(unlocked_raw), encoding="utf-8")

    with pytest.raises(ValueError, match="authoritative read-only HTTP transport"):
        OrderGuard.from_config(
            p_unlocked,
            db_path=tmp_path / "og_fake_t.db",
            execution_mode=ExecutionMode.LIVE_CANARY,
            exchange_verifier=fake_ver,
        )

    # 5. Even post-init object.__setattr__ bypass on _transport OR verify_symbol_mode MUST be caught by consume_approval!
    og_live = OrderGuard.from_config(
        p_unlocked,
        db_path=tmp_path / "og_mut.db",
        execution_mode=ExecutionMode.LIVE_CANARY,
        exchange_verifier=real_ver,
    )
    t0 = datetime(2026, 12, 26, 1, 0, tzinfo=timezone.utc)
    og_live.correlation_guard.record_btc_price(95_000.0, t0)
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
    ap1 = og_live.validate_entry(intent, {}, 1000.0, t0)
    assert ap1.approved is True and ap1.approval_token is not None
    object.__setattr__(real_ver, "_transport", lambda *a: None)
    ok1, reason1 = og_live.consume_approval(ap1.approval_token, intent, t0)
    assert ok1 is False
    assert "exchange_mode_verification_failed" in reason1
    assert "authoritative read-only HTTP transport" in reason1

    # Also test instance-level verify_symbol_mode shadowing
    real_ver2 = BinanceFuturesModeVerifier(api_key="k", api_secret="s")
    og_live2 = OrderGuard.from_config(
        p_unlocked,
        db_path=tmp_path / "og_shadow.db",
        execution_mode=ExecutionMode.LIVE_CANARY,
        exchange_verifier=real_ver2,
    )
    og_live2.correlation_guard.record_btc_price(95_000.0, t0)
    ap2 = og_live2.validate_entry(intent, {}, 1000.0, t0)
    assert ap2.approved is True and ap2.approval_token is not None
    object.__setattr__(real_ver2, "verify_symbol_mode", lambda sym: None)
    ok2, reason2 = og_live2.consume_approval(ap2.approval_token, intent, t0)
    assert ok2 is False
    assert "exchange_mode_verification_failed" in reason2
    assert "shadowed verify_symbol_mode" in reason2


# ---------------------------------------------------------------------------
# #38: DB tamper (equity inflation, return_pct tamper, multi-column rewrite, stripped row_hmac)
# ---------------------------------------------------------------------------
def test_batch1b_38_db_tamper_equity_return_pct_multicolumn_and_stripped_hmac_blocked(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("RSI_REGISTRY_HMAC_KEY", "batch1b_rollout_hmac_secret_9876543210")

    db_path = init_state_db(tmp_path / "kelly_tamper.db")
    rollouts_dir = tmp_path / "rollouts"
    reg_path = tmp_path / "registry.json"

    # Build authentic HMAC-signed 4-gate registry proof
    buckets = _make_buckets(40)
    reg = Registry(reg_path, clock_fn=lambda: datetime(2026, 12, 1, 0, 0, tzinfo=timezone.utc))
    reg.add("EXP-AUTH", "c", "m", "p", "g", "w", "2027-01-15", paired_tasks=buckets)
    cand = _make_rollout_dicts(buckets, [1.10 if i % 2 == 0 else 1.80 for i in range(40)], prefix="KC", sv="v2.0.0")
    inc = _make_rollout_dicts(buckets, [-0.50 for _ in range(40)], prefix="KI", sv="v1.0.0")
    out = judge_paired_rollouts(cand_rollouts=cand, inc_rollouts=inc, locked_bucket_ids=buckets, kind="improve")
    assert out.selected is True
    reg.verdict(
        "EXP-AUTH",
        "genuine",
        True,
        evaluation_ts_utc=datetime(2026, 12, 20, 0, 0, tzinfo=timezone.utc),
        gate_outcome=out,
    )

    # Seed 40 authentic trades across 10 days (modest positive Kelly -> cap well below $80 ceiling)
    rl = RolloutLogger(db_path=db_path, rollouts_dir=rollouts_dir)
    for i in range(40):
        day = 1 + (i % 10)
        entry_t = datetime(2026, 12, day, 1, 0, tzinfo=timezone.utc)
        exit_t = entry_t + timedelta(minutes=10)
        # 20 wins (+2.52% net), 20 losses (-2.50% net) -> 1/4 dimensionless Kelly cap ~$39.7 (well below $80 ceiling)
        exit_px = 0.20514 if i < 20 else 0.1951
        rl.log_rollout(
            rollout_id=f"K-TR-{i:02d}",
            symbol="WIFUSDT",
            side="BUY",
            entry_price=0.2000,
            exit_price=exit_px,
            qty=100.0,
            fee_usdt=0.01,
            entry_ts_utc=entry_t,
            exit_ts_utc=exit_t,
            exit_reason="TAKE_PROFIT" if exit_px > 0.20 else "HARD_STOP",
            strategy_version="v2.0.0",
            harness_hash="h1",
            memory_hash="m1",
            execution_mode="live_canary",
        )

    # Run authentic 03:10 job to unlock canary and record baseline cap
    t_0310 = datetime(2026, 12, 26, 19, 10, tzinfo=timezone.utc)  # 03:10 CST
    res_auth = run_0310_job(
        db_path=db_path,
        registry_path=reg_path,
        now_utc=t_0310,
        execution_mode="live_canary",
    )
    assert res_auth.decision.canary_unlocked is True
    baseline_cap = res_auth.decision.effective_cap_usdt
    assert 20.0 <= baseline_cap < 80.0

    # Attack A: Tamper account_state.equity_usdt = 1_000_000.0 -> KellyGuard MUST clamp to recomputed equity!
    with sqlite3.connect(db_path) as conn:
        conn.execute("UPDATE account_state SET equity_usdt = 1000000.0, allowed_order_cap_usdt = 80.0")
        conn.commit()
    kg_eq = KellyGuard(KellyLimits(), db_path=db_path, registry_path=reg_path, execution_mode="live_canary")
    assert kg_eq.current_cap_usdt <= baseline_cap + 1e-6
    assert kg_eq.current_cap_usdt < 80.0

    def _clone_db(src: Path, dst: Path) -> Path:
        with sqlite3.connect(src) as s_conn, sqlite3.connect(dst) as d_conn:
            s_conn.backup(d_conn)
        return dst

    # Attack B: Tamper rollouts.return_pct = 10.0 -> KellyGuard fails closed (cap=0.0) & job_0310 raises ValueError
    db_b = _clone_db(db_path, tmp_path / "tamper_ret.db")
    with sqlite3.connect(db_b) as conn:
        conn.execute("UPDATE rollouts SET return_pct = 10.0 WHERE rollout_id = 'K-TR-00'")
        conn.commit()
    kg_b = KellyGuard(KellyLimits(), db_path=db_b, registry_path=reg_path, execution_mode="live_canary")
    assert kg_b.current_cap_usdt == 0.0
    assert kg_b.canary_unlocked is False
    cap_b = recompute_kelly_cap_from_db(
        db_b,
        limits=KellyLimits(),
        equity_usdt=1000.0,
        canary=CanaryProgress(40, 10, True),
        require_live_execution_mode=True,
        execution_mode="live_canary",
    )
    assert cap_b == 0.0
    with pytest.raises(ValueError, match="tampered_return_pct_mismatch"):
        run_0310_job(
            db_path=db_b,
            registry_path=reg_path,
            now_utc=t_0310,
            execution_mode="live_canary",
        )

    # Attack C: Consistent multi-column rewrite (exit_price/gross/net/return_pct all consistent, old row_hmac)
    db_c = _clone_db(db_path, tmp_path / "tamper_multi.db")
    with sqlite3.connect(db_c) as conn:
        # entry=0.20, qty=100, notional=20, new exit=2.20 -> gross=200, fee=0.01, funding=0, net=199.99, ret=9.9995
        conn.execute(
            "UPDATE rollouts SET exit_price = 2.20, gross_pnl_usdt = 200.0, net_pnl_usdt = 199.99, "
            "return_pct = 9.9995 WHERE rollout_id = 'K-TR-00'"
        )
        conn.commit()
    ok_c, reason_c, *_ = audit_rollouts_from_db(db_c, limits=KellyLimits(), require_live_execution_mode=True)
    assert ok_c is False
    assert reason_c == "tampered_rollout_row_hmac_mismatch"
    kg_c = KellyGuard(KellyLimits(), db_path=db_c, registry_path=reg_path, execution_mode="live_canary")
    assert kg_c.current_cap_usdt == 0.0
    with pytest.raises(ValueError, match="tampered_rollout_row_hmac_mismatch"):
        run_0310_job(
            db_path=db_c,
            registry_path=reg_path,
            now_utc=t_0310,
            execution_mode="live_canary",
        )

    # Attack D: Consistent multi-column rewrite + stripping row_hmac (NULL blocked by schema, '' caught fail-closed!)
    db_d = _clone_db(db_c, tmp_path / "tamper_strip_hmac.db")
    with sqlite3.connect(db_d) as conn:
        with pytest.raises(sqlite3.IntegrityError):
            conn.execute("UPDATE rollouts SET row_hmac = NULL")
        conn.execute("UPDATE rollouts SET row_hmac = ''")
        conn.commit()
    ok_d, reason_d, *_ = audit_rollouts_from_db(db_d, limits=KellyLimits(), require_live_execution_mode=True)
    assert ok_d is False
    assert reason_d == "missing_or_invalid_rollout_row_hmac"
    kg_d = KellyGuard(KellyLimits(), db_path=db_d, registry_path=reg_path, execution_mode="live_canary")
    assert kg_d.current_cap_usdt == 0.0
    with pytest.raises(ValueError, match="missing_or_invalid_rollout_row_hmac"):
        run_0310_job(
            db_path=db_d,
            registry_path=reg_path,
            now_utc=t_0310,
            execution_mode="live_canary",
        )
