"""Unit tests for rsi_core/chain.py self-implemented WAL recovery and joint atomic rollback (Acceptance Criteria D4)."""

from __future__ import annotations

from pathlib import Path

import pytest

from rsi_core.chain import ReleaseChain, ReleaseChainError, TradingReleaseSnapshot


def test_chain_fsync_wal_startup_recovery_and_joint_atomic_rollback(tmp_path: Path) -> None:
    wal_path = tmp_path / "commits.jsonl"
    chain = ReleaseChain(wal_path)

    r0 = chain.initialize(
        strategy_version="v1.0.0",
        harness_hash="h_abc",
        risk_limits_hash="r_001",
        memory_hash="m_000",
        strategy_params={"bid_depth_atr_multiplier": 3.0, "take_profit_pct": 0.0065},
        memory_snapshot={"INDEX.md": "# Genesis"},
    )
    assert r0.release_id == "rel-0000"
    assert chain.head_id == "rel-0000"

    passing_gate = {"selected": True, "gates": {"selector_passed": True, "split_half_positive": True}}
    r1 = chain.publish(
        parent_id="rel-0000",
        strategy_version="v1.1.0",
        harness_hash="h_abc",
        risk_limits_hash="r_001",
        memory_hash="m_001",
        strategy_params={"bid_depth_atr_multiplier": 3.2, "take_profit_pct": 0.0070},
        memory_snapshot={"INDEX.md": "# Rule 1", "avoid_fomc.md": "Avoid FOMC spikes"},
        gate_summary=passing_gate,
    )
    assert r1.release_id == "rel-0001"

    # Stale parent_id MUST be refused
    with pytest.raises(ReleaseChainError, match="Stale candidate parent_id"):
        chain.publish(
            parent_id="rel-0000",
            strategy_version="v1.1.1",
            harness_hash="h_abc",
            risk_limits_hash="r_001",
            memory_hash="m_001",
            strategy_params={},
            gate_summary=passing_gate,
        )

    # Record a rejection -> does NOT move head
    chain.record_reject(
        parent_id="rel-0001",
        strategy_version="v1.2.0-bad",
        harness_hash="h_abc",
        risk_limits_hash="r_001",
        memory_hash="m_001",
        reasons=["worst_rollout_worse"],
    )
    assert chain.head_id == "rel-0001"

    r2 = chain.publish(
        parent_id="rel-0001",
        strategy_version="v1.2.0",
        harness_hash="h_abc",
        risk_limits_hash="r_001",
        memory_hash="m_002",
        strategy_params={"bid_depth_atr_multiplier": 3.5, "take_profit_pct": 0.0080},
        memory_snapshot={"INDEX.md": "# Rule 2"},
        gate_summary=passing_gate,
    )
    assert r2.release_id == "rel-0002"

    # Simulate process restart -> recover full chain from commits.jsonl!
    recovered = ReleaseChain(wal_path)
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
    recovered_after_rb = ReleaseChain(wal_path)
    assert recovered_after_rb.head_id == "rel-0001"
    assert recovered_after_rb.head is not None
    assert recovered_after_rb.head.memory_hash == "m_001"
