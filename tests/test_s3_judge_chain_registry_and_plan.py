"""
S3 Adversarial Red->Green tests for Judge / Chain / Registry / PLAN Evidence Integrity:
  - S3-1: Empty candidate rollouts & low bucket coverage rejected; candidate identity/hashes bound in outcome.
  - S3-2: PairedIntervalSelector mandatory (Option i); 4 buckets @ +$0.04 rejected; duplicate/NaN/out-of-range blocked.
  - S3-3: ReleaseChain requires authentic judge-sealed gate proof, recomputes disk hashes by default,
          enables recover_torn_tail by default, forbids restore_hook=None, detects reverse-fork crash after hook,
          and rules.batch_from_one_release rejects missing risk_limits_hash.
  - S3-4: Registry requires evaluation_ts_utc, blocks backdated locked_at_utc, stamps add(paired_tasks=...),
          and verifies lock/row integrity hashes on every read.
  - S3-5: Offline PLAN blind-set evidence bundle recomputes exact PLAN.md numbers with SHA-256 verification,
          PLAN.md documents proxy-vs-V1 differences & break-even distinction, and registry.json records rejected verdict.
"""

from __future__ import annotations

import hashlib
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from rsi_core.chain import (
    ReleaseChain,
    ReleaseChainError,
    TradingReleaseSnapshot,
    compute_risk_limits_hash,
)
from rsi_core.judge import GateEvaluationOutcome, judge_paired_rollouts, to_unit
from rsi_core.memory import compute_memory_hash
from rsi_core.registry import Registry
from rsi_core.rules import CampaignRuleError, batch_from_one_release
from rsi_core.statistics import ContractError, EvaluationResult, UpdateCandidate
from trading.harness.order_guard import compute_harness_hash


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


def _make_56_buckets() -> list[str]:
    return [f"2026-12-{(i // 4) + 1:02d}_B{i % 4}" for i in range(56)]


# ---------------------------------------------------------------------------
# S3-1: Empty candidate + low bucket coverage + candidate binding
# ---------------------------------------------------------------------------


def test_s3_1_empty_candidate_and_low_bucket_coverage_rejected_and_candidate_bound() -> None:
    buckets = _make_56_buckets()
    inc_losing = [
        _make_rollout(f"I-{i}", b, b.split("_")[0], "WIFUSDT", -0.80, sv="v1.0.0", hh="h_inc", mh="m_inc", rlh="r_inc")
        for i, b in enumerate(buckets)
    ]

    # (a) Empty cand_rollouts=[] vs losing incumbent MUST be rejected (0 trades != winning!)
    res_empty = judge_paired_rollouts(
        cand_rollouts=[],
        inc_rollouts=inc_losing,
        locked_bucket_ids=buckets,
        kind="improve",
    )
    assert res_empty.selected is False
    assert res_empty.gates["candidate_non_empty"] is False
    assert res_empty.gates["candidate_bucket_coverage"] is False
    assert res_empty.candidate_trade_count == 0

    # (b) Only 1/56 bucket covered -> MUST be rejected
    cand_1_of_56 = [
        _make_rollout("C-0", buckets[0], "2026-12-01", "WIFUSDT", 2.50, sv="v1.1.0", hh="h_c", mh="m_c", rlh="r_c")
    ]
    res_sparse = judge_paired_rollouts(
        cand_rollouts=cand_1_of_56,
        inc_rollouts=inc_losing,
        locked_bucket_ids=buckets,
        kind="improve",
    )
    assert res_sparse.selected is False
    assert res_sparse.gates["candidate_bucket_coverage"] is False
    assert res_sparse.candidate_covered_buckets == 1
    assert res_sparse.candidate_bucket_coverage_ratio < 0.50

    # Invalid coverage threshold (0.0) MUST raise ValueError
    with pytest.raises(ValueError, match="coverage"):
        judge_paired_rollouts(
            cand_rollouts=cand_1_of_56,
            inc_rollouts=inc_losing,
            locked_bucket_ids=buckets,
            min_candidate_bucket_coverage=0.0,
        )

    # (c) Passing outcome binds candidate_id, hashes, locked_bucket_ids_sha256, and decision_digest
    cand_good = [
        _make_rollout(f"C-{i}", b, b.split("_")[0], "WIFUSDT", 1.10 if i % 2 == 0 else 1.80, sv="v1.2.0", hh="h_real", mh="m_real", rlh="r_real")
        for i, b in enumerate(buckets)
    ]
    meta = UpdateCandidate(
        candidate_id="cand-exp-02",
        parent_id="rel-0000",
        strategy_version="v1.2.0",
        harness_hash="h_real",
        memory_hash="m_real",
    )
    res_ok = judge_paired_rollouts(
        cand_rollouts=cand_good,
        inc_rollouts=inc_losing,
        locked_bucket_ids=buckets,
        kind="improve",
        candidate_meta=meta,
    )
    assert res_ok.selected is True
    assert res_ok.candidate_id == "cand-exp-02"
    assert res_ok.candidate_strategy_version == "v1.2.0"
    assert res_ok.candidate_harness_hash == "h_real"
    assert res_ok.candidate_memory_hash == "m_real"
    assert res_ok.candidate_risk_limits_hash == "r_real"
    assert len(res_ok.locked_bucket_ids_sha256) == 64
    assert len(res_ok.decision_digest) == 64
    assert res_ok.selector_details["paired_interval"]["candidate_id"] == "cand-exp-02"


# ---------------------------------------------------------------------------
# S3-2: PairedInterval mandatory (Option i) + strict statistical input guards
# ---------------------------------------------------------------------------


def test_s3_2_paired_interval_mandatory_blocks_4_bucket_tiny_gain_and_validates_inputs() -> None:
    buckets_4 = ["2026-12-01_B0", "2026-12-01_B1", "2026-12-01_B2", "2026-12-01_B3"]
    inc_4 = [_make_rollout(f"I-{i}", b, "2026-12-01", "WIFUSDT", 0.00, sv="v1.0.0") for i, b in enumerate(buckets_4)]
    cand_4 = [_make_rollout(f"C-{i}", b, "2026-12-01", "WIFUSDT", 0.04, sv="v1.1.0") for i, b in enumerate(buckets_4)]

    # (a) 4 buckets @ +$0.04 passes WinLoss (diagnostic only) but fails PairedInterval -> MUST REJECT!
    res = judge_paired_rollouts(
        cand_rollouts=cand_4,
        inc_rollouts=inc_4,
        locked_bucket_ids=buckets_4,
        kind="improve",
    )
    assert res.selected is False
    assert res.gates["selector_passed"] is False
    assert res.selector_details["paired_interval"]["select"] is False
    assert res.selector_details["win_loss"]["role"] == "diagnostic_only"

    # (b) Duplicate task IDs MUST be rejected
    with pytest.raises(CampaignRuleError, match="duplicate"):
        judge_paired_rollouts(
            cand_rollouts=cand_4,
            inc_rollouts=inc_4,
            locked_bucket_ids=["2026-12-01_B0", "2026-12-01_B0", "2026-12-01_B2", "2026-12-01_B3"],
        )

    # (c) NaN / out-of-range / bool scores rejected
    with pytest.raises(ContractError):
        EvaluationResult(task_ids=("B0",), candidate_scores=(float("nan"),), incumbent_scores=(0.5,))
    with pytest.raises(ContractError):
        EvaluationResult(task_ids=("B0",), candidate_scores=(1.01,), incumbent_scores=(0.5,))
    with pytest.raises(ContractError):
        EvaluationResult(task_ids=("B0",), candidate_scores=(True,), incumbent_scores=(0.5,))  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        to_unit(True, 3.0)  # type: ignore[arg-type]


# ---------------------------------------------------------------------------
# S3-3: Chain authentic gate proof, default disk hashes, torn-tail, reverse-fork, mandatory risk hash
# ---------------------------------------------------------------------------


def test_s3_3_chain_authentic_gate_disk_hashes_torn_tail_reverse_fork_and_mandatory_risk_hash(tmp_path: Path) -> None:
    wal = tmp_path / "commits.jsonl"
    mem_dir = tmp_path / "memory"
    mem_dir.mkdir()
    (mem_dir / "INDEX.md").write_text("# Memory Index\n", encoding="utf-8")

    real_hh = compute_harness_hash("trading/harness", "config/risk_limits.yaml")
    real_rlh = compute_risk_limits_hash("config/risk_limits.yaml")
    real_mh = compute_memory_hash(mem_dir)

    # Disallow disabling disk hash verification via None
    with pytest.raises(ReleaseChainError, match="harness_dir|risk_limits_path|memory_dir"):
        ReleaseChain(wal, harness_dir=None)  # type: ignore[arg-type]

    chain = ReleaseChain(
        wal,
        harness_dir="trading/harness",
        risk_limits_path="config/risk_limits.yaml",
        memory_dir=mem_dir,
    )
    chain.initialize(
        strategy_version="v1.0.0",
        harness_hash=real_hh,
        risk_limits_hash=real_rlh,
        memory_hash=real_mh,
        strategy_params={"k": 3.0},
    )

    # (a) Forged gate_summary dict MUST be rejected (even with all gate names True!)
    forged_dict = {
        "selected": True,
        "gates": {
            "selector_passed": True,
            "no_crossed_ends": True,
            "mean_pnl_not_worse": True,
            "worst_rollout_not_worse": True,
            "worst_day_not_worse": True,
            "split_half_positive": True,
            "non_zero_diff": True,
            "candidate_non_empty": True,
            "candidate_bucket_coverage": True,
        },
        "candidate_trade_count": 56,
        "candidate_covered_buckets": 56,
        "bucket_count": 56,
    }
    with pytest.raises(ReleaseChainError, match="authentic|forged|GateEvaluationOutcome|seal"):
        chain.publish(
            parent_id="rel-0000",
            strategy_version="v1.1.0",
            harness_hash=real_hh,
            risk_limits_hash=real_rlh,
            memory_hash=real_mh,
            strategy_params={"k": 3.2},
            gate_summary=forged_dict,
        )

    # (a2) Manually forged GateEvaluationOutcome without genuine judge seal MUST be rejected!
    forged_outcome = GateEvaluationOutcome(
        selected=True,
        kind="improve",
        scale_usdt=3.0,
        selector_details={"paired_interval": {"select": True}},
        gates=dict(forged_dict["gates"]),
        gate_reasons=[],
        bucket_count=56,
        candidate_total_pnl_usdt=50.0,
        incumbent_total_pnl_usdt=-10.0,
        candidate_mean_pnl_usdt=1.0,
        incumbent_mean_pnl_usdt=-0.2,
        worst_rollout_cand_usdt=0.5,
        worst_rollout_inc_usdt=-0.5,
        worst_day_cand_usdt=1.0,
        worst_day_inc_usdt=-1.0,
        first_half_mean_diff_usdt=1.0,
        second_half_mean_diff_usdt=1.0,
        candidate_id="forged",
        candidate_strategy_version="v1.1.0",
        candidate_harness_hash=real_hh,
        candidate_memory_hash=real_mh,
        candidate_risk_limits_hash=real_rlh,
        candidate_trade_count=56,
        candidate_covered_buckets=56,
        candidate_bucket_coverage_ratio=1.0,
        min_candidate_bucket_coverage=0.5,
        locked_bucket_ids_sha256="0" * 64,
        decision_digest="f" * 64,
    )
    with pytest.raises(ReleaseChainError, match="seal|forged|digest"):
        chain.publish(
            parent_id="rel-0000",
            strategy_version="v1.1.0",
            harness_hash=real_hh,
            risk_limits_hash=real_rlh,
            memory_hash=real_mh,
            strategy_params={"k": 3.2},
            gate_summary=forged_outcome,
        )

    # (c) Zero-trade candidate outcome MUST be rejected by publish()
    buckets = _make_56_buckets()
    inc_loss = [_make_rollout(f"I-{i}", b, b.split("_")[0], "WIFUSDT", -0.50, sv="v1.0.0", hh=real_hh, mh=real_mh, rlh=real_rlh) for i, b in enumerate(buckets)]
    zero_trade_outcome = judge_paired_rollouts(cand_rollouts=[], inc_rollouts=inc_loss, locked_bucket_ids=buckets)
    with pytest.raises(ReleaseChainError, match="selected|candidate_non_empty|gate"):
        chain.publish(
            parent_id="rel-0000",
            strategy_version="v1.1.0",
            harness_hash=real_hh,
            risk_limits_hash=real_rlh,
            memory_hash=real_mh,
            strategy_params={"k": 3.2},
            gate_summary=zero_trade_outcome,
        )

    # Genuine passing outcome from judge_paired_rollouts succeeds!
    cand_win = [
        _make_rollout(f"C-{i}", b, b.split("_")[0], "WIFUSDT", 1.10 if i % 2 == 0 else 1.80, sv="v1.1.0", hh=real_hh, mh=real_mh, rlh=real_rlh)
        for i, b in enumerate(buckets)
    ]
    genuine_outcome = judge_paired_rollouts(cand_rollouts=cand_win, inc_rollouts=inc_loss, locked_bucket_ids=buckets)
    assert genuine_outcome.selected is True

    # (b) Hash mismatch with disk MUST be rejected even with genuine outcome
    with pytest.raises(ReleaseChainError, match="harness_hash|mismatch"):
        chain.publish(
            parent_id="rel-0000",
            strategy_version="v1.1.0",
            harness_hash="0" * 16,
            risk_limits_hash=real_rlh,
            memory_hash=real_mh,
            strategy_params={"k": 3.2},
            gate_summary=genuine_outcome,
        )

    r1 = chain.publish(
        parent_id="rel-0000",
        strategy_version="v1.1.0",
        harness_hash=real_hh,
        risk_limits_hash=real_rlh,
        memory_hash=real_mh,
        strategy_params={"k": 3.2},
        gate_summary=genuine_outcome,
    )
    assert r1.release_id == "rel-0001"

    # (f) recover_torn_tail is enabled BY DEFAULT (no need to pass recover_torn_tail=True)
    with open(wal, "a", encoding="utf-8") as fh:
        fh.write('{"action": "publish", "release_id": "rel-0002", "broken_tail')
    chain_reloaded = ReleaseChain(
        wal,
        harness_dir="trading/harness",
        risk_limits_path="config/risk_limits.yaml",
        memory_dir=mem_dir,
    )
    assert chain_reloaded.head_id == "rel-0001"

    # (d1) restore_hook=None MUST be refused (no head-only rollback!)
    with pytest.raises(ReleaseChainError, match="restore_hook"):
        chain_reloaded.rollback("rel-0000", reason="no_hook", restore_hook=None)

    # (d2) Reverse-fork crash AFTER restore_hook succeeds but BEFORE WAL append ->
    #      next startup MUST detect fork and refuse to continue until explicit repair!
    restored_state: list[str] = []

    def _ok_hook(snap: TradingReleaseSnapshot) -> None:
        restored_state.append(snap.release_id)

    orig_append = chain_reloaded._append_wal

    def _crash_on_rollback_wal(entry):
        if entry.get("action") == "rollback":
            raise OSError("SIMULATED_POWER_LOSS_AFTER_RESTORE_HOOK")
        return orig_append(entry)

    chain_reloaded._append_wal = _crash_on_rollback_wal  # type: ignore[method-assign]
    with pytest.raises(OSError, match="SIMULATED_POWER_LOSS_AFTER_RESTORE_HOOK"):
        chain_reloaded.rollback("rel-0000", reason="power_loss_test", restore_hook=_ok_hook)
    assert restored_state == ["rel-0000"]

    # Restart MUST detect reverse-fork and refuse normal startup!
    with pytest.raises(ReleaseChainError, match="fork|rollback_in_progress|repair"):
        ReleaseChain(
            wal,
            harness_dir="trading/harness",
            risk_limits_path="config/risk_limits.yaml",
            memory_dir=mem_dir,
        )

    # Explicit repair path resolves the reverse fork cleanly
    repaired = ReleaseChain.repair_pending_rollback(
        wal,
        restore_hook=_ok_hook,
        harness_dir="trading/harness",
        risk_limits_path="config/risk_limits.yaml",
        memory_dir=mem_dir,
    )
    assert repaired.head_id == "rel-0000"

    # (e) rules.batch_from_one_release MUST reject missing risk_limits_hash by default!
    rollout_missing_risk = {
        "rollout_id": "R-NO-RISK",
        "strategy_version": "v1.0.0",
        "harness_hash": real_hh,
        "memory_hash": real_mh,
    }
    with pytest.raises(CampaignRuleError, match="risk_limits_hash"):
        batch_from_one_release([rollout_missing_risk])


# ---------------------------------------------------------------------------
# S3-4: Registry blocks backdating, requires evaluation_ts, stamps add(), checks hash on read
# ---------------------------------------------------------------------------


def test_s3_4_registry_blocks_backdating_requires_evaluation_ts_stamps_add_and_detects_tamper(tmp_path: Path) -> None:
    reg_path = tmp_path / "registry.json"
    reg = Registry(reg_path)
    reg.add("EXP-S3-1", "chg", "meth", "pred", "gate", "wc", "2027-01-15")

    # (a) Backdating locked_at_utc to yesterday MUST be rejected!
    yesterday = datetime.now(timezone.utc) - timedelta(days=1)
    with pytest.raises(ValueError, match="backdat|system clock|past"):
        reg.lock_paired_tasks("EXP-S3-1", ["2026-12-26_B0", "2026-12-26_B1"], locked_at_utc=yesterday)

    # Normal lock uses authoritative system clock
    reg.lock_paired_tasks("EXP-S3-1", ["2026-12-26_B0", "2026-12-26_B1"])
    row = reg.get("EXP-S3-1")
    assert row is not None and row.get("paired_tasks_locked_at") and row.get("paired_tasks_sha256")

    # (b) Missing evaluation_ts_utc MUST be rejected!
    with pytest.raises(ValueError, match="evaluation_ts_utc"):
        reg.verdict("EXP-S3-1", "Missing eval timestamp", selected=False)

    # add() with paired_tasks directly MUST stamp paired_tasks_locked_at & paired_tasks_sha256!
    reg.add(
        "EXP-S3-2",
        "chg2",
        "meth2",
        "pred2",
        "gate2",
        "wc2",
        "2027-01-15",
        paired_tasks=["2026-12-26_B2", "2026-12-26_B3"],
    )
    row2 = reg.get("EXP-S3-2")
    assert row2 is not None
    assert row2.get("paired_tasks_locked_at")
    assert row2.get("paired_tasks_sha256")

    # (c) Manual tamper of registry.json content MUST be rejected on next read!
    raw = json.loads(reg_path.read_text(encoding="utf-8"))
    raw[0]["paired_tasks"].append("2026-12-26_B99_INJECTED")
    reg_path.write_text(json.dumps(raw, indent=2), encoding="utf-8")
    with pytest.raises(ValueError, match="tamper|hash|mismatch|sha256"):
        Registry(reg_path)

    # Tampering a non-task field (e.g. gate) MUST ALSO be detected on read!
    reg2_path = tmp_path / "registry2.json"
    reg2 = Registry(reg2_path)
    reg2.add("EXP-S3-3", "chg3", "meth3", "pred3", "strict gate", "wc3", "2027-01-15")
    raw2 = json.loads(reg2_path.read_text(encoding="utf-8"))
    raw2[0]["gate"] = "RELAXED_AFTER_THE_FACT"
    reg2_path.write_text(json.dumps(raw2, indent=2), encoding="utf-8")
    with pytest.raises(ValueError, match="tamper|integrity|mismatch|sha256"):
        Registry(reg2_path)


# ---------------------------------------------------------------------------
# S3-5: Offline PLAN blind-set evidence bundle + honest registry.json verdict
# ---------------------------------------------------------------------------


def test_s3_5_plan_offline_evidence_recomputes_exact_numbers_and_registry_verdict_matches(tmp_path: Path) -> None:
    from rsi_core.plan_verifier import verify_blind_evidence_bundle

    manifest_path = Path("rsi_core/evidence/exp_20261224_01_manifest.json")
    assert manifest_path.exists(), "Offline blind evidence manifest missing"

    report = verify_blind_evidence_bundle(manifest_path)
    assert report["verified"] is True
    agg = report["aggregate"]
    assert agg["signals_placed"] == 315
    assert agg["filled_trades"] == 41
    assert agg["take_profit_count"] == 5
    assert agg["hard_stop_count"] == 1
    assert agg["ttl_flatten_count"] == 35
    assert agg["win_count"] == 12
    assert agg["win_rate"] == pytest.approx(12 / 41, rel=1e-6)
    assert round(agg["mean_net_return_pct"] * 100.0, 3) == pytest.approx(-0.181, abs=0.001)

    # Tampered manifest hash MUST fail verification!
    bad_manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    bad_manifest["bundle_sha256"] = "0" * 64
    bad_path = tmp_path / "bad_manifest.json"
    bad_path.write_text(json.dumps(bad_manifest), encoding="utf-8")
    with pytest.raises(ValueError, match="sha256|hash|mismatch"):
        verify_blind_evidence_bundle(bad_path)

    # PLAN.md must list proxy vs V1 structural differences & distinguish binary TP/SL vs TTL-mixed break-even
    plan_text = Path("rsi_core/PLAN.md").read_text(encoding="utf-8")
    assert "Proxy" in plan_text or "proxy" in plan_text
    assert "72.89%" in plan_text
    assert "53.6%" in plan_text
    assert "exp_20261224_01_manifest.json" in plan_text
    assert "verify_plan_blind.py" in plan_text

    # rsi_core/registry.json MUST load cleanly and have non-null rejected verdict matching PLAN.md
    reg = Registry("rsi_core/registry.json")
    exp = reg.get("EXP-20261224-01")
    assert exp is not None
    assert exp["verdict"] is not None, "EXP-20261224-01 verdict must NOT stay null!"
    assert exp["verdict"]["selected"] is False
    assert "rejected" in str(exp["verdict"].get("status", "")).lower() or "rejected" in str(exp["verdict"].get("text", "")).lower()


def test_s3_3_production_evaluate_and_record_release_wires_real_chain(tmp_path: Path) -> None:
    from trading.nodes.run_backtest import ReplayEvent, ReplaySimulationConfig, evaluate_and_record_release
    from trading.strategies.strategy_config import DeepBidStrategyParams

    # Build 56 non-overlapping 6h buckets (14 days) where candidate genuinely passes PairedIntervalSelector
    events: list[ReplayEvent] = []
    buckets: list[str] = []
    base = datetime(2026, 12, 1, 0, 0, tzinfo=timezone.utc)
    for i in range(14):
        events.append(ReplayEvent(base + timedelta(minutes=i), "bar", "WIFUSDT", {"high": 0.2010, "low": 0.1990, "close": 0.2000}))
    for b_idx in range(56):
        t = base + timedelta(hours=b_idx * 6, minutes=20)
        buckets.append(f"{t.strftime('%Y-%m-%d')}_B{t.hour // 6}")
        bump = (b_idx % 4) * 0.0040
        best_bid = round(0.2000 + bump, 4)
        events.append(ReplayEvent(t, "btc_price", "BTCUSDT", {"price": 95_000.0}))
        events.append(ReplayEvent(t, "adl_risk", "WIFUSDT", {"adl_risk": "low"}))
        events.append(ReplayEvent(t, "depth", "WIFUSDT", {"best_bid": best_bid, "top5_bid_notional_usdt": 150_000.0}))
        events.append(ReplayEvent(t + timedelta(milliseconds=100), "force_order", "WIFUSDT", {"side": "SELL", "notional_usdt": 80_000.0}))
        events.append(ReplayEvent(t + timedelta(milliseconds=500), "agg_trade", "WIFUSDT", {"price": round(best_bid - 0.0065, 4), "qty": 500.0, "is_buyer_maker": True}))
        if b_idx % 3 != 0:
            events.append(ReplayEvent(t + timedelta(minutes=5), "agg_trade", "WIFUSDT", {"price": round(best_bid * 1.06, 4), "qty": 500.0, "is_buyer_maker": False}))
        else:
            events.append(ReplayEvent(t + timedelta(minutes=5), "agg_trade", "WIFUSDT", {"price": round(best_bid * 0.996, 4), "qty": 500.0, "is_buyer_maker": False}))
            events.append(ReplayEvent(t + timedelta(minutes=31), "agg_trade", "WIFUSDT", {"price": round(best_bid * 0.996, 4), "qty": 500.0, "is_buyer_maker": False}))
            events.append(ReplayEvent(t + timedelta(minutes=31, milliseconds=300), "agg_trade", "WIFUSDT", {"price": round(best_bid * 0.996, 4), "qty": 500.0, "is_buyer_maker": False}))

    commits_wal = tmp_path / "commits.jsonl"
    mem_dir = tmp_path / "memory"
    mem_dir.mkdir()
    (mem_dir / "INDEX.md").write_text("# Memory\n", encoding="utf-8")

    outcome, snap = evaluate_and_record_release(
        events=events,
        incumbent_params=DeepBidStrategyParams(strategy_version="v1.0.0", bid_depth_atr_multiplier=2.5, take_profit_pct=0.0065),
        candidate_params=DeepBidStrategyParams(strategy_version="v1.1.0", bid_depth_atr_multiplier=3.0, take_profit_pct=0.0450),
        locked_bucket_ids=buckets,
        work_dir=tmp_path / "bt",
        commits_path=commits_wal,
        harness_dir="trading/harness",
        risk_limits_path="config/risk_limits.yaml",
        memory_dir=mem_dir,
        sim_cfg=ReplaySimulationConfig(simulated_latency_ms=250.0),
    )
    assert outcome.selected is True
    assert snap is not None and snap.release_id == "rel-0001"
    reloaded = ReleaseChain(
        commits_wal,
        harness_dir="trading/harness",
        risk_limits_path="config/risk_limits.yaml",
        memory_dir=mem_dir,
    )
    assert reloaded.head_id == "rel-0001"
    assert reloaded.head is not None
    assert reloaded.head.risk_limits_hash == compute_risk_limits_hash("config/risk_limits.yaml")
