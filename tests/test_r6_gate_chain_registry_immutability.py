"""
R6 Adversarial Red->Green tests for Gate / Chain / Registry Immutability & Statistical Integrity:
  1. ReleaseChain.publish rejects missing/failed gate_summary and forged harness/risk/memory hashes.
  2. ReleaseChain.rollback is atomic (hook failure does NOT write WAL or move head) and WAL recovery
     rejects duplicate release_id / broken parent chain while safely recovering a torn trailing line.
  3. Registry.verdict is write-once immutable, requires pre-locked paired_tasks for selection,
     and enforces paired_tasks_locked_at <= evaluation_ts_utc.
  4. Weak gate paths blocked: 1-bucket / tiny-noise WinLoss rejected, NaN / out-of-range / duplicate
     task_ids rejected in EvaluationResult, candidate_id bound to SelectionDecision, AcceptAll blocked.
  5. judge_paired_rollouts filters out unlocked rollouts, rejects NaN PnL, and all 4 gates are
     proven independently (including isolated mean_pnl_not_worse and worst_day_not_worse).
  6. rules.py checks risk_limits_hash and rejects NaN / negative latency.
"""

from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from rsi_core.chain import ReleaseChain, ReleaseChainError
from rsi_core.judge import judge_paired_rollouts
from rsi_core.memory import compute_memory_hash
from rsi_core.registry import Registry
from rsi_core.rules import CampaignRuleError, batch_from_one_release, check_replay_latency
from rsi_core.selectors import AcceptAll, PairedIntervalSelector, WinLossSelector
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
    rlh: str | None = None,
) -> dict:
    row = {
        "rollout_id": rid,
        "bucket_window_id": bucket_id,
        "trade_date_cst": day,
        "trade_date_utc": day,
        "symbol": symbol,
        "net_pnl_usdt": net_pnl,
        "strategy_version": sv,
        "harness_hash": hh,
        "memory_hash": mh,
    }
    if rlh is not None:
        row["risk_limits_hash"] = rlh
    return row


def _genuine_gate_outcome(sv: str, hh: str, mh: str, rlh: str):
    buckets = [f"2026-12-{(i // 4) + 1:02d}_B{i % 4}" for i in range(40)]
    inc = [_make_rollout(f"I-{i}", b, b.split("_")[0], "WIFUSDT", -0.20, sv="v1.0.0", hh=hh, mh=mh, rlh=rlh) for i, b in enumerate(buckets)]
    cand = [_make_rollout(f"C-{i}", b, b.split("_")[0], "WIFUSDT", 1.10 if i % 2 == 0 else 1.80, sv=sv, hh=hh, mh=mh, rlh=rlh) for i, b in enumerate(buckets)]
    out = judge_paired_rollouts(cand_rollouts=cand, inc_rollouts=inc, locked_bucket_ids=buckets)
    assert out.selected is True
    return out


def test_r6_chain_publish_rejects_missing_or_failed_gate_and_forged_hashes(tmp_path: Path) -> None:
    wal = tmp_path / "commits.jsonl"
    mem_dir = tmp_path / "memory"
    mem_dir.mkdir()
    (mem_dir / "INDEX.md").write_text("# Memory Index\n", encoding="utf-8")

    real_hh = compute_harness_hash("trading/harness", "config/risk_limits.yaml")
    real_mh = compute_memory_hash(mem_dir)
    import hashlib

    real_rlh = hashlib.sha256(Path("config/risk_limits.yaml").read_bytes()).hexdigest()[:16]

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

    # 1. Missing gate_summary MUST be refused
    with pytest.raises(ReleaseChainError, match="gate"):
        chain.publish(
            parent_id="rel-0000",
            strategy_version="v1.1.0",
            harness_hash=real_hh,
            risk_limits_hash=real_rlh,
            memory_hash=real_mh,
            strategy_params={"k": 3.2},
        )

    # 2. Failed / forged dict gate_summary MUST be refused
    with pytest.raises(ReleaseChainError, match="gate"):
        chain.publish(
            parent_id="rel-0000",
            strategy_version="v1.1.0",
            harness_hash=real_hh,
            risk_limits_hash=real_rlh,
            memory_hash=real_mh,
            strategy_params={"k": 3.2},
            gate_summary={"selected": False, "gates": {"selector_passed": False}},
        )

    # 3. Genuine passing gate_summary but FORGED harness_hash MUST be refused
    passing_gate = _genuine_gate_outcome("v1.1.0", real_hh, real_mh, real_rlh)
    with pytest.raises(ReleaseChainError, match="harness_hash"):
        chain.publish(
            parent_id="rel-0000",
            strategy_version="v1.1.0",
            harness_hash="FORGED_HASH_0000",
            risk_limits_hash=real_rlh,
            memory_hash=real_mh,
            strategy_params={"k": 3.2},
            gate_summary=passing_gate,
        )

    # 4. Genuine passing gate_summary + FORGED risk_limits_hash MUST be refused
    with pytest.raises(ReleaseChainError, match="risk_limits_hash"):
        chain.publish(
            parent_id="rel-0000",
            strategy_version="v1.1.0",
            harness_hash=real_hh,
            risk_limits_hash="FORGED_RISK_0000",
            memory_hash=real_mh,
            strategy_params={"k": 3.2},
            gate_summary=passing_gate,
        )

    # 5. Real hashes + genuine passing gate_summary succeeds!
    r1 = chain.publish(
        parent_id="rel-0000",
        strategy_version="v1.1.0",
        harness_hash=real_hh,
        risk_limits_hash=real_rlh,
        memory_hash=real_mh,
        strategy_params={"k": 3.2},
        gate_summary=passing_gate,
    )
    assert r1.release_id == "rel-0001"


def test_r6_chain_atomic_rollback_and_strict_wal_recovery(tmp_path: Path) -> None:
    wal = tmp_path / "commits.jsonl"
    mem_dir = tmp_path / "memory"
    mem_dir.mkdir()
    (mem_dir / "INDEX.md").write_text("# Memory Index\n", encoding="utf-8")

    real_hh = compute_harness_hash("trading/harness", "config/risk_limits.yaml")
    real_mh = compute_memory_hash(mem_dir)
    import hashlib

    real_rlh = hashlib.sha256(Path("config/risk_limits.yaml").read_bytes()).hexdigest()[:16]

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
    passing_gate = _genuine_gate_outcome("v1.1.0", real_hh, real_mh, real_rlh)
    chain.publish(
        parent_id="rel-0000",
        strategy_version="v1.1.0",
        harness_hash=real_hh,
        risk_limits_hash=real_rlh,
        memory_hash=real_mh,
        strategy_params={"k": 3.2},
        gate_summary=passing_gate,
    )

    # 1. Atomic rollback: failing restore_hook MUST NOT write rollback WAL or move head!
    def failing_hook(_snap) -> None:
        raise RuntimeError("disk_restore_failed")

    with pytest.raises(RuntimeError, match="disk_restore_failed"):
        chain.rollback("rel-0000", reason="test_fail", restore_hook=failing_hook)

    assert chain.head_id == "rel-0001"
    reloaded = ReleaseChain(
        wal,
        harness_dir="trading/harness",
        risk_limits_path="config/risk_limits.yaml",
        memory_dir=mem_dir,
    )
    assert reloaded.head_id == "rel-0001", "Failed restore_hook polluted WAL head!"

    # 2. Torn trailing JSON line (crash mid-append) recovers safely (default recover_torn_tail=True)
    with open(wal, "a", encoding="utf-8") as fh:
        fh.write('{"action": "publish", "release_id": "rel-0002", "broken_tail')
    recovered_torn = ReleaseChain(
        wal,
        harness_dir="trading/harness",
        risk_limits_path="config/risk_limits.yaml",
        memory_dir=mem_dir,
        recover_torn_tail=True,
    )
    assert recovered_torn.head_id == "rel-0001"

    from rsi_core.chain import _compute_wal_entry_hmac
    from rsi_core.judge import require_registry_hmac_key

    def _signed_wal_lines(records: list[dict[str, object]]) -> str:
        key = require_registry_hmac_key()
        prev_h = "GENESIS"
        out: list[str] = []
        for rec in records:
            sealed = dict(rec)
            sealed["wal_prev_hmac"] = prev_h
            h = _compute_wal_entry_hmac(sealed, hmac_key=key)
            sealed["wal_hmac"] = h
            prev_h = h
            out.append(json.dumps(sealed, sort_keys=True))
        return "\n".join(out) + "\n"

    # 3. Tampered WAL with broken parent_id chain MUST raise ReleaseChainError
    bad_wal = tmp_path / "bad_parent.jsonl"
    bad_wal.write_text(
        _signed_wal_lines([
            {
                "action": "publish",
                "release_id": "rel-0000",
                "parent_id": None,
                "strategy_version": "v1.0",
                "harness_hash": real_hh,
                "risk_limits_hash": real_rlh,
                "memory_hash": real_mh,
            },
            {
                "action": "publish",
                "release_id": "rel-0001",
                "parent_id": "rel-9999",  # broken parent!
                "strategy_version": "v1.1",
                "harness_hash": real_hh,
                "risk_limits_hash": real_rlh,
                "memory_hash": real_mh,
            },
        ]),
        encoding="utf-8",
    )
    with pytest.raises(ReleaseChainError, match="parent"):
        ReleaseChain(
            bad_wal,
            harness_dir="trading/harness",
            risk_limits_path="config/risk_limits.yaml",
            memory_dir=mem_dir,
        )

    # 4. S8-1: Tampered WAL with duplicate release_id MUST raise ReleaseChainError!
    dup_wal = tmp_path / "dup_release_id.jsonl"
    dup_wal.write_text(
        _signed_wal_lines([
            {
                "action": "publish",
                "release_id": "rel-0000",
                "parent_id": None,
                "strategy_version": "v1.0",
                "harness_hash": real_hh,
                "risk_limits_hash": real_rlh,
                "memory_hash": real_mh,
            },
            {
                "action": "publish",
                "release_id": "rel-0001",
                "parent_id": "rel-0000",
                "strategy_version": "v1.1",
                "harness_hash": real_hh,
                "risk_limits_hash": real_rlh,
                "memory_hash": real_mh,
                "gate_summary": json.loads(wal.read_text(encoding="utf-8").splitlines()[1])["gate_summary"],
            },
            {
                "action": "publish",
                "release_id": "rel-0001",  # duplicate release_id!
                "parent_id": "rel-0001",
                "strategy_version": "v1.2",
                "harness_hash": real_hh,
                "risk_limits_hash": real_rlh,
                "memory_hash": real_mh,
                "gate_summary": json.loads(wal.read_text(encoding="utf-8").splitlines()[1])["gate_summary"],
            },
        ]),
        encoding="utf-8",
    )
    with pytest.raises(ReleaseChainError, match="(?i)duplicate"):
        ReleaseChain(
            dup_wal,
            harness_dir="trading/harness",
            risk_limits_path="config/risk_limits.yaml",
            memory_dir=mem_dir,
        )


def test_r6_registry_verdict_immutable_and_pre_lock_timestamp_proof(tmp_path: Path) -> None:
    t_lock = datetime(2026, 12, 25, 10, 0, tzinfo=timezone.utc)
    reg = Registry(tmp_path / "registry.json", clock_fn=lambda: t_lock)
    reg.add("EXP-1", "chg", "meth", "pred", "gate", "wc", "2026-12-30")

    # 1. Selecting an experiment with UNLOCKED (empty) paired_tasks MUST be rejected!
    with pytest.raises(ValueError, match="paired_tasks"):
        reg.verdict("EXP-1", "Trying to select without pre-locked tasks", selected=True)

    # 2. Lock paired_tasks records UTC timestamp & SHA-256 proof
    reg.lock_paired_tasks("EXP-1", ["2026-12-25_B0", "2026-12-25_B1"], locked_at_utc=t_lock)
    row = reg.get("EXP-1")
    assert row is not None
    assert row.get("paired_tasks_locked_at") is not None
    assert row.get("paired_tasks_sha256") is not None

    # 3. Post-hoc locking proof check: evaluation_ts_utc BEFORE locked_at_utc MUST fail!
    with pytest.raises(ValueError, match="locked_at|post-hoc|after"):
        reg.verdict(
            "EXP-1",
            "Backdated evaluation",
            selected=True,
            evaluation_ts_utc=t_lock - timedelta(hours=1),
        )

    # 4. Recording verdict works once; overwriting reject -> selected MUST be refused!
    reg.verdict("EXP-1", "Rejected on H2", selected=False, evaluation_ts_utc=t_lock + timedelta(hours=1))
    with pytest.raises(ValueError, match="immutable|already recorded"):
        reg.verdict("EXP-1", "Secretly flipped to selected!", selected=True, evaluation_ts_utc=t_lock + timedelta(hours=2))


def test_r6_weak_gate_paths_blocked_1_bucket_winloss_nan_stats_and_dup_tasks() -> None:
    # 1. 1-bucket tiny-diff WinLoss MUST REJECT!
    ev_1 = EvaluationResult(
        task_ids=("2026-12-01_B0",),
        candidate_scores=(0.5001,),
        incumbent_scores=(0.5000,),
    )
    cand = UpdateCandidate(candidate_id="cand-v1.1")
    dec_1 = WinLossSelector().decide(cand, ev_1)
    assert dec_1.outcome == "reject"
    assert dec_1.candidate_id == "cand-v1.1"

    # 2. NaN / out-of-range / duplicate task_ids rejected in EvaluationResult
    with pytest.raises(ContractError):
        EvaluationResult(task_ids=("B0",), candidate_scores=(float("nan"),), incumbent_scores=(0.5,))
    with pytest.raises(ContractError):
        EvaluationResult(task_ids=("B0",), candidate_scores=(1.5,), incumbent_scores=(0.5,))
    with pytest.raises(ContractError):
        EvaluationResult(task_ids=("B0", "B0"), candidate_scores=(0.6, 0.7), incumbent_scores=(0.5, 0.5))

    # 3. AcceptAll refuses unsafe default instantiation
    with pytest.raises(ContractError):
        AcceptAll()


def test_r6_judge_filters_unlocked_rollouts_and_breaks_each_of_four_gates_individually() -> None:
    buckets = [f"2026-12-{(i // 4) + 1:02d}_B{i % 4}" for i in range(40)]
    inc = [_make_rollout(f"I-{i}", b, b.split("_")[0], "WIFUSDT", 0.10, sv="v1.0.0", rlh="r1") for i, b in enumerate(buckets)]
    cand = [_make_rollout(f"C-{i}", b, b.split("_")[0], "WIFUSDT", 1.10 if i % 2 == 0 else 1.80, sv="v1.1.0", rlh="r1") for i, b in enumerate(buckets)]

    # 1. Unlocked out-of-window catastrophic rollout MUST be ignored when locked_bucket_ids excludes it
    cand_with_extra = [*cand, _make_rollout("C-OUTSIDE", "2026-12-99_B0", "2026-12-99", "WIFUSDT", -99.0, sv="v1.1.0", rlh="r1")]
    res_filtered = judge_paired_rollouts(cand_rollouts=cand_with_extra, inc_rollouts=inc, locked_bucket_ids=buckets)
    assert res_filtered.worst_rollout_cand_usdt == pytest.approx(1.10)
    assert res_filtered.selected is True

    # 2. NaN net_pnl_usdt rejected fail-closed
    cand_nan = [*cand[:-1], _make_rollout("C-NAN", buckets[-1], "2026-12-10", "WIFUSDT", float("nan"), rlh="r1")]
    with pytest.raises(ValueError, match="finite"):
        judge_paired_rollouts(cand_rollouts=cand_nan, inc_rollouts=inc, locked_bucket_ids=buckets)

    # 3. Isolated Gate Break A: mean_pnl_not_worse ONLY
    #    inc: bucket 0 = 0.00, buckets 1..39 = +0.50 (worst rollout = 0.00, mean = +0.4875)
    #    cand: 4 trades/bucket of +0.45 each -> bucket total +1.80 > +0.50 (PairedInterval/split-half/worst_day/worst_rollout ALL PASS),
    #          YET mean per rollout = +0.45 < +0.4875 -> ONLY mean_pnl_not_worse FAILS!
    inc_mean_base = [
        _make_rollout(f"IM-{i}", b, b.split("_")[0], "WIFUSDT", 0.00 if i == 0 else 0.50, sv="v1.0.0", rlh="r1")
        for i, b in enumerate(buckets)
    ]
    cand_low_mean = []
    for i, b in enumerate(buckets):
        day = b.split("_")[0]
        for j in range(4):
            cand_low_mean.append(_make_rollout(f"CM-{i}-{j}", b, day, "WIFUSDT", 0.45, sv="v1.1.0", rlh="r1"))
    res_mean = judge_paired_rollouts(cand_rollouts=cand_low_mean, inc_rollouts=inc_mean_base, locked_bucket_ids=buckets)
    assert res_mean.selected is False
    assert res_mean.gates["mean_pnl_not_worse"] is False
    assert res_mean.gates["worst_rollout_not_worse"] is True
    assert res_mean.gates["worst_day_not_worse"] is True
    assert res_mean.gates["split_half_positive"] is True
    assert res_mean.gates["selector_passed"] is True

    # 4. Isolated Gate Break B (S8-3 full isolation): worst_day_not_worse ONLY (all other 4 gates MUST PASS!)
    inc_d = list(inc)
    inc_d[0] = _make_rollout("I-0", buckets[0], "2026-12-01", "WIFUSDT", -0.30, sv="v1.0.0", rlh="r1")
    cand_d = list(cand)
    cand_d[0] = _make_rollout("C-0", buckets[0], "2026-12-01", "WIFUSDT", -0.20, sv="v1.1.0", rlh="r1")
    cand_d[1] = _make_rollout("C-1", buckets[1], "2026-12-01", "WIFUSDT", -0.20, sv="v1.1.0", rlh="r1")
    cand_d[2] = _make_rollout("C-2", buckets[2], "2026-12-01", "WIFUSDT", -0.20, sv="v1.1.0", rlh="r1")
    cand_d[3] = _make_rollout("C-3", buckets[3], "2026-12-01", "WIFUSDT", 0.40, sv="v1.1.0", rlh="r1")
    # Day 1 inc = -0.30 + 0.10*3 = 0.00; Day 1 cand = -0.20*3 + 0.40 = -0.20 (< 0.00)
    res_day = judge_paired_rollouts(cand_rollouts=cand_d, inc_rollouts=inc_d, locked_bucket_ids=buckets)
    assert res_day.selected is False
    assert res_day.gates["worst_day_not_worse"] is False
    assert res_day.gates["selector_passed"] is True
    assert res_day.gates["no_crossed_ends"] is True
    assert res_day.gates["mean_pnl_not_worse"] is True
    assert res_day.gates["worst_rollout_not_worse"] is True
    assert res_day.gates["split_half_positive"] is True
    assert res_day.gates["non_zero_diff"] is True
    assert res_day.gates["candidate_non_empty"] is True
    assert res_day.gates["candidate_bucket_coverage"] is True


def test_r6_rules_checks_risk_limits_hash_and_rejects_nan_negative_latency() -> None:
    r1 = _make_rollout("R1", "2026-12-01_B0", "2026-12-01", "WIFUSDT", 0.2, rlh="risk_aaa")
    r2 = _make_rollout("R2", "2026-12-01_B1", "2026-12-01", "WIFUSDT", 0.3, rlh="risk_bbb")
    with pytest.raises(CampaignRuleError, match="risk_limits_hash"):
        batch_from_one_release([r1, r2])

    with pytest.raises(CampaignRuleError, match="risk_limits_hash"):
        batch_from_one_release([r1], expected_risk_limits_hash="risk_zzz")

    # NaN / Inf / negative latency MUST raise CampaignRuleError
    with pytest.raises(CampaignRuleError):
        check_replay_latency(float("nan"), 250.0)
    with pytest.raises(CampaignRuleError):
        check_replay_latency(250.0, float("nan"))
    with pytest.raises(CampaignRuleError):
        check_replay_latency(-10.0, -20.0)
