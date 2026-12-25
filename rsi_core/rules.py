"""
反跨版本數據污染與評估前置規則 (rsi_core/rules.py)

借鑑 HectorHHZ/llm-honing (honing/campaign/rules.py) 概念改寫：
  - batch_from_one_release: 嚴禁將不同 strategy_version / harness_hash / memory_hash 跑出的 Rollout 混在同一批評估。
  - check_paired_tasks_locked: 確保配對任務數量與順序與評分前寫入 registry.json 鎖死的清單完全一致。
  - check_replay_latency: 確保回放延遲 >= 真實延遲（防未來函數）。
"""

from __future__ import annotations

import math
from typing import Any, Mapping, Sequence


class CampaignRuleError(ValueError):
    """Raised when an experiment batch or evaluation violates a campaign integrity rule."""

    def __init__(self, rule_name: str, message: str) -> None:
        self.rule_name = rule_name
        super().__init__(f"[{rule_name}] {message}")


def batch_from_one_release(
    rollouts: Sequence[Mapping[str, Any]],
    *,
    expected_strategy_version: str | None = None,
    expected_harness_hash: str | None = None,
    expected_memory_hash: str | None = None,
    expected_risk_limits_hash: str | None = None,
) -> tuple[str, str, str]:
    """
    Verify every rollout in a batch originates from the exact same
    (strategy_version, harness_hash, memory_hash) — and matching risk_limits_hash when present
    or expected — release tuple. Raises CampaignRuleError otherwise.
    """
    if not rollouts:
        raise CampaignRuleError("batch_from_one_release", "rollout batch is empty")

    seen_tuples: set[tuple[str, str, str]] = set()
    seen_risk_hashes: set[str] = set()
    any_has_risk = False
    for idx, r in enumerate(rollouts):
        sv = str(r.get("strategy_version", "")).strip()
        hh = str(r.get("harness_hash", "")).strip()
        mh = str(r.get("memory_hash", "")).strip()
        if not sv or not hh or not mh:
            raise CampaignRuleError(
                "batch_from_one_release",
                f"rollout index {idx} missing release metadata (strategy_version={sv!r}, harness_hash={hh!r}, memory_hash={mh!r})",
            )
        seen_tuples.add((sv, hh, mh))

        raw_rlh = r.get("risk_limits_hash")
        if raw_rlh is not None or expected_risk_limits_hash is not None:
            any_has_risk = True
            rlh = str(raw_rlh or "").strip()
            if not rlh:
                raise CampaignRuleError(
                    "batch_from_one_release",
                    f"rollout index {idx} missing risk_limits_hash",
                )
            seen_risk_hashes.add(rlh)

    if len(seen_tuples) > 1:
        raise CampaignRuleError(
            "batch_from_one_release",
            f"mixed release artifacts inside one evaluation batch: {sorted(seen_tuples)}",
        )
    if any_has_risk and len(seen_risk_hashes) != 1:
        raise CampaignRuleError(
            "batch_from_one_release",
            f"mixed risk_limits_hash inside one evaluation batch: {sorted(seen_risk_hashes)}",
        )

    sv, hh, mh = next(iter(seen_tuples))
    if expected_strategy_version is not None and sv != expected_strategy_version:
        raise CampaignRuleError(
            "batch_from_one_release",
            f"strategy_version mismatch: got {sv!r}, expected {expected_strategy_version!r}",
        )
    if expected_harness_hash is not None and hh != expected_harness_hash:
        raise CampaignRuleError(
            "batch_from_one_release",
            f"harness_hash mismatch: got {hh!r}, expected {expected_harness_hash!r}",
        )
    if expected_memory_hash is not None and mh != expected_memory_hash:
        raise CampaignRuleError(
            "batch_from_one_release",
            f"memory_hash mismatch: got {mh!r}, expected {expected_memory_hash!r}",
        )
    if expected_risk_limits_hash is not None:
        actual_rlh = next(iter(seen_risk_hashes)) if seen_risk_hashes else ""
        if actual_rlh != expected_risk_limits_hash:
            raise CampaignRuleError(
                "batch_from_one_release",
                f"risk_limits_hash mismatch: got {actual_rlh!r}, expected {expected_risk_limits_hash!r}",
            )
    return sv, hh, mh


def check_paired_tasks_locked(
    locked_task_ids: Sequence[str],
    evaluated_task_ids: Sequence[str],
) -> None:
    """Ensure evaluated paired tasks match the pre-locked task list in exact count and order."""
    locked = tuple(locked_task_ids)
    evaluated = tuple(evaluated_task_ids)
    if not locked:
        raise CampaignRuleError("paired_tasks_locked", "locked_task_ids cannot be empty")
    if len(set(locked)) != len(locked):
        raise CampaignRuleError("paired_tasks_locked", "locked_task_ids contains duplicate task IDs")
    if evaluated != locked:
        raise CampaignRuleError(
            "paired_tasks_locked",
            f"evaluated tasks ({len(evaluated)}) do not match pre-locked order/set ({len(locked)})",
        )


def check_replay_latency(replay_latency_ms: float, real_latency_ms: float) -> None:
    """Enforce PLAN.md anti-lookahead invariant: finite non-negative replay latency >= real latency."""
    if not (math.isfinite(replay_latency_ms) and math.isfinite(real_latency_ms)):
        raise CampaignRuleError(
            "replay_latency_floor",
            f"replay_latency_ms ({replay_latency_ms}) and real_latency_ms ({real_latency_ms}) must be finite",
        )
    if replay_latency_ms < 0.0 or real_latency_ms < 0.0:
        raise CampaignRuleError(
            "replay_latency_floor",
            f"latency values must be non-negative (replay={replay_latency_ms}, real={real_latency_ms})",
        )
    if replay_latency_ms < real_latency_ms:
        raise CampaignRuleError(
            "replay_latency_floor",
            f"replay_latency_ms ({replay_latency_ms}) < real_latency_ms ({real_latency_ms}); "
            "backtest latency must never be more optimistic than live latency",
        )
