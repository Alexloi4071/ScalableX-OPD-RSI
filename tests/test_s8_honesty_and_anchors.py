"""
Stage S8-3 Dedicated Adversarial & Anchor Tests (P0-32):
  1. Isolated `worst_day_not_worse` gate failure: proves breaking ONLY worst_day flips
     `selected=False` while EVERY other required gate remains `True`.
  2. Pinned `harness_hash` anchor (NOT self-comparing `h == h`):
       - Verifies exact pinned literal SHA-256 digest against a canonical fixture.
       - Copies live `trading/harness/` + `config/risk_limits.yaml` to `tmp_path`,
         tampers 1 byte in `risk_limits.yaml` and 1 byte in `order_guard.py`,
         proving the hash changes, breaks anchor equality, and causes `ReleaseChain.publish()`
         to reject the stale anchor.
  3. Discord control layer rejects `approve` on protected branches (`main`, `master`, `HEAD`)
     at BOTH `issue_approval_ticket()` and `handle_approve_branch()`, even when an attacker
     supplies a valid nonce minted for a legitimate patch branch.
"""

from __future__ import annotations

import hashlib
import shutil
from datetime import datetime, timezone
from pathlib import Path

import pytest

from ops.notifier_discord import DiscordControlController
from rsi_core.chain import ReleaseChain, ReleaseChainError, compute_risk_limits_hash
from rsi_core.judge import REQUIRED_GATE_NAMES, judge_paired_rollouts
from trading.harness.order_guard import compute_harness_hash


def test_s8_3_worst_day_gate_isolated_failure_while_all_other_gates_pass() -> None:
    """
    Construct a 16-bucket (4-day) paired experiment where candidate beats incumbent on
    overall mean PnL, betting interval, split-half positive, worst single rollout,
    coverage, and latency — EXCEPT Day 2 aggregates 4 moderate losses totaling -1.60U
    vs incumbent's worst day -1.20U. ONLY `worst_day_not_worse` may fail!
    """
    locked_buckets = [f"2026-12-{1 + (i // 4):02d}_B{i % 4}" for i in range(40)]
    cand_rollouts: list[dict] = []
    inc_rollouts: list[dict] = []

    for i, bid in enumerate(locked_buckets):
        day = 1 + (i // 4)
        day_str = f"2026-12-{day:02d}"
        sym = "WIFUSDT" if i % 2 == 0 else "PEPEUSDT"
        if day == 2:
            # 4 moderate losses (-0.40 each -> worst single rollout -0.40 >= inc -0.45,
            # BUT Day-2 sum = -1.60 < inc Day-2 sum = -1.20!)
            c_pnl = -0.40
            i_pnl = -0.30
        else:
            # Strong wins on Days 1 & 3..10 so both H1 and H2 are strongly positive and PairedInterval passes!
            c_pnl = 1.60
            i_pnl = -0.45 if i == 0 else -0.20

        cand_rollouts.append(
            {
                "rollout_id": f"WD-C-{i}",
                "symbol": sym,
                "trade_date_utc": day_str,
                "bucket_window_id": bid,
                "net_pnl_usdt": c_pnl,
                "strategy_version": "v1.2.0",
                "harness_hash": "h_anchor",
                "memory_hash": "m_anchor",
            }
        )
        inc_rollouts.append(
            {
                "rollout_id": f"WD-I-{i}",
                "symbol": sym,
                "trade_date_utc": day_str,
                "bucket_window_id": bid,
                "net_pnl_usdt": i_pnl,
                "strategy_version": "v1.0.0",
                "harness_hash": "h_anchor",
                "memory_hash": "m_anchor",
            }
        )

    out = judge_paired_rollouts(
        cand_rollouts=cand_rollouts,
        inc_rollouts=inc_rollouts,
        locked_bucket_ids=locked_buckets,
        kind="improve",
        replay_latency_ms=250.0,
        real_latency_ms=250.0,
    )

    assert out.selected is False
    assert out.gates["worst_day_not_worse"] is False
    assert out.worst_day_cand_usdt < out.worst_day_inc_usdt
    # Every other required gate MUST be True so this truly isolates worst_day_not_worse!
    other_gates = [g for g in REQUIRED_GATE_NAMES if g != "worst_day_not_worse"]
    for g in other_gates:
        assert out.gates[g] is True, f"Expected isolated gate {g!r} to be True, got {out.gates}"


def test_s8_3_harness_hash_pinned_anchor_detects_risk_and_code_tamper(tmp_path: Path) -> None:
    """
    Pin an explicit literal SHA-256 anchor on a deterministic fixture AND verify that a 1-byte
    tamper in either `config/risk_limits.yaml` or `trading/harness/order_guard.py` changes the
    hash, breaks the pinned anchor, and causes `ReleaseChain.publish()` to reject stale hashes.
    """
    # Part 1: Deterministic literal-pinned anchor (NEVER self-comparing compute_harness_hash() == compute_harness_hash())
    fix_harness = tmp_path / "fixture_harness"
    fix_harness.mkdir()
    (fix_harness / "a_guard.py").write_bytes(b"LIMIT = 1\n")
    fix_risk = tmp_path / "fixture_risk.yaml"
    fix_risk.write_bytes(b"live_capital_unlocked: false\n")

    expected_literal = hashlib.sha256(
        b"a_guard.py\x00LIMIT = 1\n\x00risk_limits.yaml\x00live_capital_unlocked: false\n"
    ).hexdigest()[:16]
    assert expected_literal == "187e78d853db836a"
    assert compute_harness_hash(fix_harness, fix_risk) == expected_literal

    # Part 2: Copy real repo harness + risk_limits.yaml into isolated workspace and pin baseline anchor
    ws = tmp_path / "repo_copy"
    shutil.copytree(Path("trading/harness"), ws / "trading/harness")
    (ws / "config").mkdir(parents=True)
    shutil.copy2(Path("config/risk_limits.yaml"), ws / "config/risk_limits.yaml")
    (ws / "rsi_core/memory").mkdir(parents=True)
    (ws / "rsi_core/memory/INDEX.md").write_text("# Memory\n", encoding="utf-8")

    pinned_harness = compute_harness_hash(ws / "trading/harness", ws / "config/risk_limits.yaml")
    pinned_risk = compute_risk_limits_hash(ws / "config/risk_limits.yaml")
    assert len(pinned_harness) == 16 and len(pinned_risk) == 16

    # Tamper 1 byte in config/risk_limits.yaml (e.g. flip live_capital_unlocked: false -> true)
    orig_risk_text = (ws / "config/risk_limits.yaml").read_text(encoding="utf-8")
    tampered_risk_text = orig_risk_text.replace("live_capital_unlocked: false", "live_capital_unlocked: true", 1)
    assert tampered_risk_text != orig_risk_text
    (ws / "config/risk_limits.yaml").write_text(tampered_risk_text, encoding="utf-8")

    after_risk_tamper = compute_harness_hash(ws / "trading/harness", ws / "config/risk_limits.yaml")
    assert after_risk_tamper != pinned_harness, "Tampering risk_limits.yaml MUST change harness_hash!"

    # Restore risk_limits.yaml -> hash returns exactly to pinned anchor
    (ws / "config/risk_limits.yaml").write_text(orig_risk_text, encoding="utf-8")
    assert compute_harness_hash(ws / "trading/harness", ws / "config/risk_limits.yaml") == pinned_harness

    # Tamper 1 byte in trading/harness/order_guard.py -> hash MUST change!
    og_file = ws / "trading/harness/order_guard.py"
    orig_og = og_file.read_bytes()
    og_file.write_bytes(orig_og + b"# tampered\n")
    after_code_tamper = compute_harness_hash(ws / "trading/harness", ws / "config/risk_limits.yaml")
    assert after_code_tamper != pinned_harness, "Tampering trading/harness/*.py MUST change harness_hash!"

    from rsi_core.memory import compute_memory_hash

    pinned_mem = compute_memory_hash(ws / "rsi_core/memory")

    # ReleaseChain.publish() against the tampered workspace MUST reject the stale pinned_harness anchor!
    locked_buckets = [f"2026-12-{1 + (i // 4):02d}_B{i % 4}" for i in range(40)]
    cand_r = [
        {
            "rollout_id": f"H-C-{i}",
            "symbol": "WIFUSDT" if i % 2 == 0 else "PEPEUSDT",
            "trade_date_utc": f"2026-12-{1 + (i // 4):02d}",
            "bucket_window_id": bid,
            "net_pnl_usdt": 1.10 if i % 2 == 0 else 1.30,
            "strategy_version": "v1.1.0",
            "harness_hash": pinned_harness,
            "memory_hash": pinned_mem,
        }
        for i, bid in enumerate(locked_buckets)
    ]
    inc_r = [
        {
            "rollout_id": f"H-I-{i}",
            "symbol": "WIFUSDT" if i % 2 == 0 else "PEPEUSDT",
            "trade_date_utc": f"2026-12-{1 + (i // 4):02d}",
            "bucket_window_id": bid,
            "net_pnl_usdt": -0.3,
            "strategy_version": "v1.0.0",
            "harness_hash": pinned_harness,
            "memory_hash": pinned_mem,
        }
        for i, bid in enumerate(locked_buckets)
    ]
    passing_gate = judge_paired_rollouts(
        cand_rollouts=cand_r,
        inc_rollouts=inc_r,
        locked_bucket_ids=locked_buckets,
        kind="improve",
        replay_latency_ms=250.0,
        real_latency_ms=250.0,
    )
    assert passing_gate.selected is True

    chain = ReleaseChain(
        record_path=ws / "rsi_core/commits.jsonl",
        harness_dir=ws / "trading/harness",
        risk_limits_path=ws / "config/risk_limits.yaml",
        memory_dir=ws / "rsi_core/memory",
    )
    genesis = chain.initialize(
        strategy_version="v1.0.0",
        harness_hash=after_code_tamper,
        risk_limits_hash=pinned_risk,
        memory_hash=pinned_mem,
        strategy_params={"bid_depth_atr_multiplier": 3.0},
    )
    with pytest.raises(ReleaseChainError, match="harness_hash"):
        chain.publish(
            parent_id=genesis.release_id,
            strategy_version="v1.1.0",
            harness_hash=pinned_harness,  # stale pre-tamper anchor != current tampered harness hash!
            risk_limits_hash=pinned_risk,
            memory_hash=pinned_mem,
            strategy_params={"bid_depth_atr_multiplier": 3.2},
            gate_summary=passing_gate,
        )


async def test_s8_3_discord_layer_rejects_approve_on_main_master_head(tmp_path: Path) -> None:
    """
    DiscordControlController MUST reject protected branches (`main`, `master`, `HEAD`,
    and flag-injection names) at BOTH ticket issuance and approval handling, never invoking
    `on_approve_branch` — even when a valid nonce from a legitimate branch is replayed.
    """
    invoked: list[str] = []
    ctrl = DiscordControlController(
        admin_user_id="999999",
        on_approve_branch=lambda b: invoked.append(b) or f"merged {b}",
        registry_path=tmp_path / "registry.json",
    )

    for forbidden in ("main", "master", "HEAD", "origin/main", "--force", "main;rm -rf /"):
        with pytest.raises(ValueError, match="unsafe branch"):
            ctrl.issue_approval_ticket(forbidden)

    # Even with a valid nonce minted for a real patch branch, attempting to approve `main` MUST fail closed!
    valid_ticket = ctrl.issue_approval_ticket("fix/valid-harness-patch", now_utc=datetime(2026, 12, 26, 1, 0, tzinfo=timezone.utc))
    for protected in ("main", "master", "HEAD"):
        resp = await ctrl.handle_approve_branch(
            "999999",
            protected,
            nonce=valid_ticket.nonce,
            now_utc=datetime(2026, 12, 26, 1, 1, tzinfo=timezone.utc),
        )
        assert resp.ok is False
        assert "FAIL-CLOSED" in resp.message or "受保護" in resp.message
    assert invoked == []
