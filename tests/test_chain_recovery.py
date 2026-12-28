"""Unit tests for rsi_core/chain.py self-implemented WAL recovery and joint atomic rollback (Acceptance Criteria D4)."""

from __future__ import annotations

from pathlib import Path

import pytest

from rsi_core.chain import (
    ReleaseChain,
    ReleaseChainError,
    TradingReleaseSnapshot,
    compute_risk_limits_hash,
)
from rsi_core.judge import judge_paired_rollouts
from rsi_core.memory import compute_memory_hash
from trading.harness.order_guard import compute_harness_hash


def _genuine_passing_outcome(sv: str, hh: str, mh: str, rlh: str):
    buckets = [f"2026-12-{(i // 4) + 1:02d}_B{i % 4}" for i in range(40)]
    inc = [
        {
            "rollout_id": f"I-{i}",
            "bucket_window_id": b,
            "trade_date_cst": b.split("_")[0],
            "trade_date_utc": b.split("_")[0],
            "symbol": "WIFUSDT",
            "net_pnl_usdt": -0.20,
            "strategy_version": "v1.0.0",
            "harness_hash": hh,
            "memory_hash": mh,
            "risk_limits_hash": rlh,
        }
        for i, b in enumerate(buckets)
    ]
    cand = [
        {
            "rollout_id": f"C-{i}",
            "bucket_window_id": b,
            "trade_date_cst": b.split("_")[0],
            "trade_date_utc": b.split("_")[0],
            "symbol": "WIFUSDT",
            "net_pnl_usdt": 1.10 if i % 2 == 0 else 1.80,
            "strategy_version": sv,
            "harness_hash": hh,
            "memory_hash": mh,
            "risk_limits_hash": rlh,
        }
        for i, b in enumerate(buckets)
    ]
    outcome = judge_paired_rollouts(cand_rollouts=cand, inc_rollouts=inc, locked_bucket_ids=buckets)
    assert outcome.selected is True
    return outcome


def test_chain_fsync_wal_startup_recovery_and_joint_atomic_rollback(tmp_path: Path) -> None:
    wal_path = tmp_path / "commits.jsonl"
    mem_dir = tmp_path / "memory"
    mem_dir.mkdir()
    (mem_dir / "INDEX.md").write_text("# Genesis\n", encoding="utf-8")

    real_hh = compute_harness_hash("trading/harness", "config/risk_limits.yaml")
    real_rlh = compute_risk_limits_hash("config/risk_limits.yaml")
    m0 = compute_memory_hash(mem_dir)

    chain = ReleaseChain(
        wal_path,
        harness_dir="trading/harness",
        risk_limits_path="config/risk_limits.yaml",
        memory_dir=mem_dir,
    )

    r0 = chain.initialize(
        strategy_version="v1.0.0",
        harness_hash=real_hh,
        risk_limits_hash=real_rlh,
        memory_hash=m0,
        strategy_params={"bid_depth_atr_multiplier": 3.0, "take_profit_pct": 0.0065},
        memory_snapshot={"INDEX.md": "# Genesis"},
    )
    assert r0.release_id == "rel-0000"
    assert chain.head_id == "rel-0000"

    (mem_dir / "avoid_fomc.md").write_text("Avoid FOMC spikes\n", encoding="utf-8")
    m1 = compute_memory_hash(mem_dir)
    gate_v11 = _genuine_passing_outcome("v1.1.0", real_hh, m1, real_rlh)
    r1 = chain.publish(
        parent_id="rel-0000",
        strategy_version="v1.1.0",
        harness_hash=real_hh,
        risk_limits_hash=real_rlh,
        memory_hash=m1,
        strategy_params={"bid_depth_atr_multiplier": 3.2, "take_profit_pct": 0.0070},
        memory_snapshot={"INDEX.md": "# Rule 1", "avoid_fomc.md": "Avoid FOMC spikes"},
        gate_summary=gate_v11,
    )
    assert r1.release_id == "rel-0001"

    # Stale parent_id MUST be refused
    gate_v111 = _genuine_passing_outcome("v1.1.1", real_hh, m1, real_rlh)
    with pytest.raises(ReleaseChainError, match="Stale candidate parent_id"):
        chain.publish(
            parent_id="rel-0000",
            strategy_version="v1.1.1",
            harness_hash=real_hh,
            risk_limits_hash=real_rlh,
            memory_hash=m1,
            strategy_params={},
            gate_summary=gate_v111,
        )

    # Record a rejection -> does NOT move head
    chain.record_reject(
        parent_id="rel-0001",
        strategy_version="v1.2.0-bad",
        harness_hash=real_hh,
        risk_limits_hash=real_rlh,
        memory_hash=m1,
        reasons=["worst_rollout_worse"],
    )
    assert chain.head_id == "rel-0001"

    (mem_dir / "rule2.md").write_text("# Rule 2\n", encoding="utf-8")
    m2 = compute_memory_hash(mem_dir)
    gate_v12 = _genuine_passing_outcome("v1.2.0", real_hh, m2, real_rlh)
    r2 = chain.publish(
        parent_id="rel-0001",
        strategy_version="v1.2.0",
        harness_hash=real_hh,
        risk_limits_hash=real_rlh,
        memory_hash=m2,
        strategy_params={"bid_depth_atr_multiplier": 3.5, "take_profit_pct": 0.0080},
        memory_snapshot={"INDEX.md": "# Rule 2"},
        gate_summary=gate_v12,
    )
    assert r2.release_id == "rel-0002"

    # Simulate process restart -> recover full chain from commits.jsonl!
    recovered = ReleaseChain(
        wal_path,
        harness_dir="trading/harness",
        risk_limits_path="config/risk_limits.yaml",
        memory_dir=mem_dir,
    )
    assert recovered.head_id == "rel-0002"
    assert recovered.history == ["rel-0000", "rel-0001", "rel-0002"]
    assert recovered.head is not None
    assert recovered.head.strategy_params["bid_depth_atr_multiplier"] == 3.5

    # Joint atomic rollback to rel-0001 restores strategy params AND memory snapshot together
    restored_capture: list[TradingReleaseSnapshot] = []
    target = recovered.rollback(
        "rel-0001",
        reason="live_slippage_drift",
        restore_hook=restored_capture.append,
    )
    assert target.release_id == "rel-0001"
    assert recovered.head_id == "rel-0001"
    assert len(restored_capture) == 1
    assert restored_capture[0].strategy_params["bid_depth_atr_multiplier"] == 3.2
    assert "avoid_fomc.md" in restored_capture[0].memory_snapshot

    # Restart AGAIN -> head MUST remain rel-0001 (rolled back state persisted in WAL!)
    recovered_after_rb = ReleaseChain(
        wal_path,
        harness_dir="trading/harness",
        risk_limits_path="config/risk_limits.yaml",
        memory_dir=mem_dir,
    )
    assert recovered_after_rb.head_id == "rel-0001"
    assert recovered_after_rb.head is not None
    assert recovered_after_rb.head.memory_hash == m1
