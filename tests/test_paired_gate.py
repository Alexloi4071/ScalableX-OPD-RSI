"""Unit tests for rsi_core/statistics.py, selectors.py, judge.py, and rules.py (Acceptance Criteria D1 & D2)."""

from __future__ import annotations

import pytest

from rsi_core.judge import (
    DEFAULT_BUCKET_SCALE_USDT,
    DEFAULT_SINGLE_SCALE_USDT,
    judge_paired_rollouts,
    to_unit,
)
from rsi_core.rules import CampaignRuleError, batch_from_one_release, check_replay_latency
from rsi_core.selectors import (
    OVERSHOOT,
    NoRegressionSelector,
    PairedIntervalSelector,
    WinLossSelector,
)
from rsi_core.statistics import (
    BOUND_TOLERANCE,
    MAX_BET,
    EvaluationResult,
    betting_paired_difference,
)


def _make_rollout(
    rid: str,
    bucket_id: str,
    day: str,
    symbol: str,
    net_pnl: float,
    sv: str = "v1.1.0",
    hh: str = "h1",
    mh: str = "m1",
    rlh: str = "r1",
) -> dict:
    return {
        "rollout_id": rid,
        "bucket_window_id": bucket_id,
        "trade_date_cst": day,
        "trade_date_utc": day,
        "symbol": symbol,
        "net_pnl_usdt": net_pnl,
        "strategy_version": sv,
        "harness_hash": hh,
        "memory_hash": mh,
        "risk_limits_hash": rlh,
    }


def test_llm_honing_constants_rounds_needed_and_crossed_ends_rejection() -> None:
    assert MAX_BET == 0.75
    assert BOUND_TOLERANCE == 1e-6
    assert OVERSHOOT == 0.5826

    # Upstream llm-honing docstring benchmark: paired_sd=0.5, effect=0.10, power=0.8 -> 279 (1 look), 280 (4 looks)
    sel_1 = PairedIntervalSelector(min_effect=0.0, confidence=0.95, looks=1)
    assert sel_1.rounds_needed(paired_sd=0.5, effect=0.10, power=0.8) == 279

    sel_4 = PairedIntervalSelector(min_effect=0.0, confidence=0.95, looks=4)
    assert sel_4.rounds_needed(paired_sd=0.5, effect=0.10, power=0.8) == 280

    # Regime drift: 10 big wins followed by 60 big losses -> Crossed Ends (low > high) MUST REJECT!
    n = 70
    task_ids = tuple(f"2026-12-{(i // 4) + 1:02d}_B{i % 4}" for i in range(n))
    cand = tuple([0.95] * 10 + [0.05] * 60)
    inc = tuple([0.05] * 10 + [0.95] * 60)
    ev = EvaluationResult(task_ids=task_ids, candidate_scores=cand, incumbent_scores=inc)
    interval = betting_paired_difference(ev, confidence=0.95)
    assert interval.low > interval.high  # Crossed ends detected!

    dec = sel_1.decide(None, ev)
    assert dec.outcome == "reject"
    assert dec.metrics["crossed_ends"] == 1.0


def test_dual_scale_prevents_bucket_tail_truncation() -> None:
    assert DEFAULT_SINGLE_SCALE_USDT == 1.00
    assert DEFAULT_BUCKET_SCALE_USDT == 3.00

    # At single-trade scale ($1.00), both -$1.20 and -$2.40 clip identically to 0.0 (tail-blind!)
    assert to_unit(-1.20, DEFAULT_SINGLE_SCALE_USDT) == 0.0
    assert to_unit(-2.40, DEFAULT_SINGLE_SCALE_USDT) == 0.0

    # At bucket scale ($3.00), -$1.20 and -$2.40 remain cleanly separated inside (0, 1)
    u_small_loss = to_unit(-1.20, DEFAULT_BUCKET_SCALE_USDT)
    u_big_loss = to_unit(-2.40, DEFAULT_BUCKET_SCALE_USDT)
    assert u_small_loss == pytest.approx(0.30)
    assert u_big_loss == pytest.approx(0.10)
    assert u_small_loss > u_big_loss > 0.0


def test_judge_enforces_all_four_gates_and_symbol_concentration_diagnostic() -> None:
    buckets = [f"2026-12-{(i // 4) + 1:02d}_B{i % 4}" for i in range(40)]  # 10 days * 4 6h-buckets

    # Healthy statistically-significant improvement across both halves, multiple symbols, better worst rollout & worst day
    inc = []
    cand = []
    syms = ["WIFUSDT", "SOLUSDT", "DOGEUSDT"]
    for i, b in enumerate(buckets):
        day = b.split("_")[0]
        sym = syms[i % len(syms)]
        inc_pnl = -0.30 if i % 4 == 0 else 0.10
        cand_pnl = 0.60 if i % 4 == 0 else 1.25
        inc.append(_make_rollout(f"I-{i}", b, day, sym, inc_pnl, sv="v1.0.0"))
        cand.append(_make_rollout(f"C-{i}", b, day, sym, cand_pnl, sv="v1.1.0"))

    ok = judge_paired_rollouts(
        cand_rollouts=cand,
        inc_rollouts=inc,
        locked_bucket_ids=buckets,
        kind="improve",
        bucket_scale_usdt=3.00,
    )
    assert ok.selected is True
    assert all(ok.gates.values())
    assert ok.symbol_utc_day_diagnostic["single_symbol_concentration_warning"] is False

    # Gate failure 1: Worst single rollout is worse (even though total profit is higher!)
    cand_bad_tail = list(cand)
    cand_bad_tail[0] = _make_rollout("C-0", buckets[0], "2026-12-01", "WIFUSDT", -0.80, sv="v1.1.0")
    res_tail = judge_paired_rollouts(
        cand_rollouts=cand_bad_tail,
        inc_rollouts=inc,
        locked_bucket_ids=buckets,
        kind="improve",
    )
    assert res_tail.selected is False
    assert res_tail.gates["worst_rollout_not_worse"] is False

    # Gate failure 2: Second half regresses -> fails split-half positive!
    cand_bad_h2 = []
    for i, b in enumerate(buckets):
        day = b.split("_")[0]
        sym = syms[i % len(syms)]
        pnl = 1.60 if i < 20 else -0.05  # huge first half, negative mean diff in second half
        cand_bad_h2.append(_make_rollout(f"C2-{i}", b, day, sym, pnl, sv="v1.1.0"))
    res_h2 = judge_paired_rollouts(
        cand_rollouts=cand_bad_h2,
        inc_rollouts=inc,
        locked_bucket_ids=buckets,
        kind="improve",
    )
    assert res_h2.selected is False
    assert res_h2.gates["split_half_positive"] is False

    # Gate failure 3: Zero-diff anomaly (candidate == incumbent)
    res_zero = judge_paired_rollouts(
        cand_rollouts=inc,
        inc_rollouts=inc,
        locked_bucket_ids=buckets,
        kind="improve",
    )
    assert res_zero.selected is False
    assert res_zero.zero_diff_anomaly is True

    # Gate failure 4: Replay latency < real latency raises CampaignRuleError
    with pytest.raises(CampaignRuleError, match="replay_latency_floor"):
        check_replay_latency(replay_latency_ms=100.0, real_latency_ms=250.0)


def test_batch_from_one_release_blocks_mixed_versions() -> None:
    r1 = _make_rollout("R1", "2026-12-01_B0", "2026-12-01", "WIFUSDT", 0.2, sv="v1.0.0", hh="h1", mh="m1", rlh="r1")
    r2 = _make_rollout("R2", "2026-12-01_B1", "2026-12-01", "WIFUSDT", 0.3, sv="v1.0.0", hh="h1", mh="m1", rlh="r1")
    assert batch_from_one_release([r1, r2]) == ("v1.0.0", "h1", "m1")

    r_mixed_sv = _make_rollout("R3", "2026-12-01_B2", "2026-12-01", "WIFUSDT", 0.1, sv="v1.1.0", hh="h1", mh="m1", rlh="r1")
    with pytest.raises(CampaignRuleError, match="batch_from_one_release"):
        batch_from_one_release([r1, r_mixed_sv])

    r_mixed_mem = _make_rollout("R4", "2026-12-01_B3", "2026-12-01", "WIFUSDT", 0.1, sv="v1.0.0", hh="h1", mh="m2", rlh="r1")
    with pytest.raises(CampaignRuleError, match="batch_from_one_release"):
        batch_from_one_release([r1, r_mixed_mem])
