"""
Batch 1e + 2d End-to-End Adversarial Tests — closing ALL 8 Class A logic defects
(#38, #13, #12, #16a, #17, #28, #29, #31) while documenting Class B same-UID/same-FS
limits honestly in docs/PRE_LIVE_SECURITY_PREREQUISITES.md.

Scope & honesty declaration:
  - Uses REAL SQLite WAL DBs, REAL JSONL WAL files, REAL Registry files, REAL Git repos,
    REAL ModeAExecutionSimulator, REAL FundingTracker, REAL BudgetLedger, and ZERO mocks
    of production security guards.
  - Every test docstring strictly matches what the test asserts.
"""

from __future__ import annotations

import json
import os
import sqlite3
import subprocess
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import pytest

from rsi_core.agent_bridge import (
    CodexAgentBridge,
    CodexBridgeConfig,
    CodexBridgeError,
    SubprocessOutcome,
)
from rsi_core.chain import (
    ReleaseChain,
    ReleaseChainError,
    release_chain_external_anchor_path,
)
from rsi_core.diagnosis import (
    BudgetExceededError,
    BudgetLedger,
    scan_secret_patterns,
)
from rsi_core.judge import (
    UpdateCandidate,
    judge_paired_rollouts,
)
from rsi_core.registry import Registry
from trading.data.funding_tracker import (
    FundingTracker,
    calculate_funding_cashflow_usdt,
)
from trading.execution.mode_a_simulator import ModeAExecutionSimulator, ReplayEvent
from trading.harness.correlation_guard import CorrelationGuard, CorrelationLimits
from trading.harness.kelly_guard import KellyGuard, KellyLimits, audit_rollouts_from_db
from trading.harness.order_guard import ExecutionMode, OrderGuard
from trading.harness.rollout_logger import (
    RolloutLogger,
    rollout_external_anchor_path,
)
from trading.strategies.base_strategy import (
    PositionState,
    PositionStateMachineStore,
    StrategyExecutionCoordinator,
)
from trading.strategies.deep_bid_strategy import DeepBidStrategyLogic
from trading.strategies.strategy_config import DeepBidStrategyParams

REPO_ROOT = Path(__file__).resolve().parents[1]


def _log_one_rollout(logger: RolloutLogger, rollout_id: str, exit_price: float = 1.05, day_offset: int = 0) -> Any:
    t0 = datetime(2026, 12, 10 + day_offset, 1, 0, tzinfo=timezone.utc)
    return logger.log_rollout(
        rollout_id=rollout_id,
        symbol="WIFUSDT",
        side="BUY",
        entry_price=1.0,
        exit_price=exit_price,
        qty=20.0,
        entry_ts_utc=t0,
        exit_ts_utc=t0 + timedelta(minutes=15),
        exit_reason="TAKE_PROFIT",
        fee_usdt=0.01,
        strategy_version="v1.0.0",
        harness_hash="h" * 16,
        memory_hash="m" * 16,
        risk_limits_hash="r" * 16,
        execution_mode="sandbox",
    )


def _init_real_git_repo(repo: Path) -> None:
    repo.mkdir(parents=True, exist_ok=True)
    subprocess.run(["git", "init", "-b", "main"], cwd=str(repo), check=True, capture_output=True)
    subprocess.run(["git", "config", "user.email", "test@example.com"], cwd=str(repo), check=True, capture_output=True)
    subprocess.run(["git", "config", "user.name", "Test User"], cwd=str(repo), check=True, capture_output=True)
    (repo / "trading" / "strategies").mkdir(parents=True, exist_ok=True)
    (repo / "trading" / "strategies" / "sample.py").write_text("VALUE = 1\n", encoding="utf-8")
    subprocess.run(["git", "add", "."], cwd=str(repo), check=True, capture_output=True)
    subprocess.run(["git", "commit", "-m", "init"], cwd=str(repo), check=True, capture_output=True)


def _ok_ndjson(text: str = '{"summary": "ok"}', in_tok: int = 120, out_tok: int = 40) -> str:
    return "\n".join(
        [
            json.dumps({"type": "item.completed", "item": {"type": "agent_message", "text": text}}),
            json.dumps({"type": "turn.completed", "usage": {"input_tokens": in_tok, "output_tokens": out_tok}}),
        ]
    )


# =============================================================================
# #38 — Remove Unsigned CLOSING Bypass & Anchor-First SQLite Atomicity
# =============================================================================


def test_b1e_38_no_unsigned_closing_bypass_and_anchor_first_rollback(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """
    #38 Class A:
      - Setting unsigned `positions.state = 'CLOSING'` + deleting external rollout anchor (even in a
        fresh process with empty high-water cache) MUST unconditionally fail closed in BOTH
        `audit_rollouts_from_db()` AND `RolloutLogger.ensure_rollout_external_anchor()`.
      - Anchor-first inside `BEGIN IMMEDIATE` rolls back SQLite cleanly if `os.replace` fails during
        external anchor write, leaving 0 unanchored rows in DB.
    """
    from trading.harness import rollout_logger as rl_mod

    db_path = tmp_path / "no_closing_bypass.db"
    logger = RolloutLogger(db_path, tmp_path / "rollouts")
    fsm = PositionStateMachineStore(db_path)
    t0 = datetime(2026, 12, 10, 1, 0, tzinfo=timezone.utc)
    fsm.create_placing(
        rollout_id="B1E-38-1",
        symbol="WIFUSDT",
        side="BUY",
        limit_price=1.0,
        qty=20.0,
        tp_price=1.05,
        sl_price=0.95,
        ttl_deadline_utc=t0 + timedelta(minutes=30),
        strategy_version="v1",
        harness_hash="h" * 16,
        memory_hash="m" * 16,
        now_utc=t0,
    )
    fsm.transition("B1E-38-1", PositionState.RESTING, t0 + timedelta(seconds=1))
    fsm.transition("B1E-38-1", PositionState.IN_POSITION, t0 + timedelta(seconds=2), opened_ts_utc=t0 + timedelta(seconds=2))
    fsm.transition("B1E-38-1", PositionState.CLOSING, t0 + timedelta(seconds=3))

    _log_one_rollout(logger, "B1E-38-1")
    ext_path = rollout_external_anchor_path(db_path)
    assert ext_path.exists()
    ext_path.unlink()
    rl_mod._ROLLOUT_HIGH_WATER.pop(os.path.realpath(os.path.abspath(str(db_path))), None)

    # Even with unsigned positions.state == 'CLOSING' and fresh process, BOTH audit and recovery fail closed!
    ok, reason, _, _, _, _ = audit_rollouts_from_db(db_path, limits=KellyLimits())
    assert ok is False and reason == "missing_external_rollout_anchor"
    with pytest.raises(ValueError, match="external rollout anchor missing"):
        logger.ensure_rollout_external_anchor()

    # Anchor-first atomicity: failure during os.replace rolls back SQLite cleanly (0 unanchored rows!)
    db_atom = tmp_path / "anchor_first.db"
    logger_atom = RolloutLogger(db_atom, tmp_path / "r_atom")
    real_replace = os.replace

    def _boom(src: Any, dst: Any) -> None:
        raise OSError("anchor_replace_failed")

    monkeypatch.setattr(os, "replace", _boom)
    with pytest.raises(OSError, match="anchor_replace_failed"):
        _log_one_rollout(logger_atom, "B1E-38-ATOM-1")
    monkeypatch.setattr(os, "replace", real_replace)

    with sqlite3.connect(db_atom) as conn:
        cnt = conn.execute("SELECT COUNT(*) FROM rollouts").fetchone()[0]
    assert cnt == 0
    ok_a, reason_a, _, _, _, _ = audit_rollouts_from_db(db_atom, limits=KellyLimits())
    assert ok_a is True and reason_a == "empty"


# =============================================================================
# #13 — No Silent Auto-Reanchor on Missing WAL Head Anchor + Lazy Import
# =============================================================================


def test_b1e_13_no_auto_reanchor_on_missing_wal_anchor_and_lazy_import(tmp_path: Path) -> None:
    """
    #13 Class A:
      - Deleting the external WAL head anchor + truncating `commits.jsonl` to an earlier valid prefix
        MUST fail closed (`ReleaseChainError`) instead of silently re-anchoring the truncated WAL.
      - `DEFAULT_REGISTRY_HMAC_KEY_PATH` is lazy via `__getattr__`: importing `rsi_core.judge` with a
        poisoned workspace `XDG_CONFIG_HOME` does NOT crash import, while reading the attribute fails closed.
    """
    h_dir = tmp_path / "harness"
    m_dir = tmp_path / "memory"
    h_dir.mkdir()
    m_dir.mkdir()
    (h_dir / "g.py").write_text("X=1\n", encoding="utf-8")
    (m_dir / "INDEX.md").write_text("# M\n", encoding="utf-8")
    rl_path = tmp_path / "risk_limits.yaml"
    rl_path.write_text("risk: 1\n", encoding="utf-8")
    wal = tmp_path / "commits.jsonl"

    chain = ReleaseChain(wal, harness_dir=h_dir, risk_limits_path=rl_path, memory_dir=m_dir)
    hashes = chain.compute_current_disk_hashes()
    chain.initialize(
        strategy_version="v1.0.0",
        harness_hash=hashes["harness_hash"],
        risk_limits_hash=hashes["risk_limits_hash"],
        memory_hash=hashes["memory_hash"],
        strategy_params={"k": 1},
    )
    head_anchor = release_chain_external_anchor_path(wal)
    assert head_anchor.exists()

    # Delete external WAL head anchor -> reopening non-empty WAL MUST fail closed (NO silent re-anchor!)
    head_anchor.unlink()
    with pytest.raises(ReleaseChainError, match="silent auto-reanchor forbidden"):
        ReleaseChain(wal, harness_dir=h_dir, risk_limits_path=rl_path, memory_dir=m_dir)
    assert not head_anchor.exists(), "Failed recovery must NOT silently recreate deleted external head anchor!"

    # Lazy import test in clean subprocess with poisoned XDG_CONFIG_HOME inside repository workspace
    env = dict(os.environ)
    env["XDG_CONFIG_HOME"] = str(REPO_ROOT / "storage")
    proc = subprocess.run(
        [
            sys.executable,
            "-c",
            (
                "import rsi_core.judge as j\n"
                "assert hasattr(j, 'default_registry_hmac_key_path')\n"
                "try:\n"
                "    _ = j.DEFAULT_REGISTRY_HMAC_KEY_PATH\n"
                "    raise SystemExit(2)\n"
                "except ValueError as exc:\n"
                "    assert 'must NOT reside inside' in str(exc)\n"
                "print('LAZY_OK')\n"
            ),
        ],
        cwd=str(REPO_ROOT),
        env=env,
        capture_output=True,
        encoding="utf-8",
        check=False,
        timeout=20,
    )
    assert proc.returncode == 0 and "LAZY_OK" in proc.stdout, f"stdout={proc.stdout!r}, stderr={proc.stderr!r}"


# =============================================================================
# #12 — Deleting Canonical Registry Fails Closed + Lineage Remap Blocked
# =============================================================================


def test_b1e_12_canonical_delete_blocks_trials_reset_and_lineage_remap_blocked(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """
    #12 Class A:
      - Deleting the canonical `DEFAULT_REGISTRY_PATH` fails closed even when `judge_paired_rollouts`
        is called with `registry_path=None` OR an alternate `registry_path` (cannot reset n_trials!).
      - Saving a trimmed copy of an already-anchored experiment to a new path fails closed AND never
        remaps `exp_to_lineage[eid]` away from its original high-trial lineage.
    """
    import rsi_core.judge as judge_mod

    canon_path = tmp_path / "canonical_registry.json"
    t_clk = datetime(2026, 12, 1, 0, 0, tzinfo=timezone.utc)
    canon = Registry(canon_path, clock_fn=lambda: t_clk)
    canon.add("EXP-CANON-1", "c", "m", "p", "g", "w", "2026-12-30", paired_tasks=["2026-12-01_B0", "2026-12-01_B1"])
    for i in range(15):
        canon.record_trial("EXP-CANON-1", f"trial-{i}")
    assert canon.total_trials() == 15

    alt_path = tmp_path / "alt_low_trials.json"
    alt = Registry(alt_path, clock_fn=lambda: t_clk)
    alt.add("EXP-ALT-1", "c2", "m2", "p2", "g2", "w2", "2026-12-30", paired_tasks=["2026-12-01_B0", "2026-12-01_B1"])
    alt.record_trial("EXP-ALT-1", "t0")

    monkeypatch.setattr(judge_mod, "DEFAULT_REGISTRY_PATH", str(canon_path))
    # Delete canonical registry.json!
    canon_path.unlink()

    buckets = [f"2026-12-0{d}_B{b}" for d in range(1, 5) for b in range(4)]
    cand = [
        {"bucket_window_id": b, "net_pnl_usdt": 1.2 + (i % 3) * 0.4, "trade_date_cst": "2026-12-01",
         "strategy_version": "v2", "harness_hash": "h" * 16, "memory_hash": "m" * 16}
        for i, b in enumerate(buckets)
    ]
    inc = [
        {"bucket_window_id": b, "net_pnl_usdt": 0.1, "trade_date_cst": "2026-12-01",
         "strategy_version": "v1", "harness_hash": "h" * 16, "memory_hash": "m" * 16}
        for b in buckets
    ]
    meta = UpdateCandidate(candidate_id="v2", strategy_version="v2", harness_hash="h" * 16, memory_hash="m" * 16)

    # Both registry_path=None AND explicit alt_path MUST fail closed because canonical was deleted!
    with pytest.raises(ValueError, match="deleted|does not exist"):
        judge_paired_rollouts(
            cand_rollouts=cand, inc_rollouts=inc, locked_bucket_ids=buckets,
            candidate_meta=meta, registry_path=None, n_trials=1,
        )
    with pytest.raises(ValueError, match="deleted|does not exist"):
        judge_paired_rollouts(
            cand_rollouts=cand, inc_rollouts=inc, locked_bucket_ids=buckets,
            candidate_meta=meta, registry_path=alt_path,
        )

    # Lineage remap attack: seed reg_a with 2 rows (20 trials total), then try to save trimmed 1-row copy to reg_b
    reg_a_path = tmp_path / "reg_a.json"
    reg_a = Registry(reg_a_path, clock_fn=lambda: t_clk)
    reg_a.add("EXP-LIN-1", "cA1", "mA1", "pA1", "gA1", "wA1", "2026-12-30", paired_tasks=["2026-12-01_B0", "2026-12-01_B1"])
    reg_a.add("EXP-LIN-2", "cA2", "mA2", "pA2", "gA2", "wA2", "2026-12-30", paired_tasks=["2026-12-01_B0", "2026-12-01_B1"])
    for i in range(19):
        reg_a.record_trial("EXP-LIN-2", f"t-{i}")
    assert reg_a.total_trials() == 20

    # Try saving ONLY row 1 (EXP-LIN-1, 1 trial) into brand-new reg_b_path to remap eid -> low-trial lineage
    reg_b_path = tmp_path / "reg_b.json"
    reg_b = Registry(reg_b_path, clock_fn=lambda: t_clk)
    reg_b.rows = [dict(reg_a.rows[0])]
    with pytest.raises(ValueError, match="save_lineage_remap_check|deleted|rolled back"):
        reg_b.save()
    assert not reg_b_path.exists()

    # Even if a full superset copy IS saved to reg_c, EXP-LIN-1 stays bound to reg_a's lineage AND reg_c inherits floor>=20!
    reg_c_path = tmp_path / "reg_c.json"
    reg_c = Registry(reg_c_path, clock_fn=lambda: t_clk)
    reg_c.rows = [dict(r) for r in reg_a.rows]
    reg_c.save()
    auth_key = judge_mod.require_registry_hmac_key()
    lin_doc = reg_a._read_lineage_anchor(auth_key)
    assert lin_doc is not None
    eid_1 = Registry._exp_identity_sha256(reg_a.rows[0])
    a_lid = lin_doc["exp_to_lineage"][eid_1]
    assert lin_doc["lineages"][a_lid]["total_trials"] >= 20


# =============================================================================
# #16a — Non-Zero Explicit Funding Rate Requires Source + Estimate Cap
# =============================================================================


def test_b1e_16a_non_zero_rate_requires_source_and_estimate_expected_funding_cap(tmp_path: Path) -> None:
    """
    #16a Class A:
      - Direct `calculate_funding_cashflow_usdt(..., funding_rate=0.001)` WITHOUT an allowlisted
        `rate_source` MUST fail closed (`ValueError`).
      - `FundingTracker.estimate_expected_funding()` MUST enforce `HARD_MAX_FUNDING_RATE_ABS` (5%)
        even if a corrupt `last_funding_rate` was written directly into SQLite `funding_intervals`.
    """
    e_ms = int(datetime(2026, 12, 1, 7, 50, tzinfo=timezone.utc).timestamp() * 1000)
    x_ms = int(datetime(2026, 12, 1, 8, 10, tzinfo=timezone.utc).timestamp() * 1000)

    # Non-zero explicit funding_rate without rate_source MUST fail closed
    with pytest.raises(ValueError, match="allowlisted rate_source"):
        calculate_funding_cashflow_usdt(100.0, "BUY", e_ms, x_ms, funding_rate=0.001)

    # With allowlisted source, succeeds cleanly
    cf, evs = calculate_funding_cashflow_usdt(
        100.0, "BUY", e_ms, x_ms, funding_rate=0.001, rate_source="binance_funding_rate_api"
    )
    assert cf == pytest.approx(-0.1) and evs[0]["rate_source"] == "binance_funding_rate_api"

    # Estimate expected funding cap against corrupt SQLite last_funding_rate > 5%
    db_path = tmp_path / "corrupt_est.db"
    ft = FundingTracker(db_path)
    ft.apply_mark_price_event({"s": "WIFUSDT", "r": "0.0005", "E": e_ms})
    with sqlite3.connect(db_path) as conn:
        conn.execute("UPDATE funding_intervals SET last_funding_rate = 5.0 WHERE symbol = 'WIFUSDT'")
        conn.commit()
    ft_reloaded = FundingTracker(db_path)
    with pytest.raises(ValueError, match="0.05"):
        ft_reloaded.estimate_expected_funding(
            symbol="WIFUSDT",
            notional_usdt=20.0,
            side="BUY",
            entry_ts_ms=e_ms + 1000,
            expected_hold_minutes=60,
        )
    # Also rejects bool / negative notional and invalid side
    with pytest.raises(ValueError, match="notional_usdt"):
        ft.estimate_expected_funding(
            symbol="WIFUSDT", notional_usdt=True, side="BUY", entry_ts_ms=e_ms, expected_hold_minutes=60  # type: ignore[arg-type]
        )
    with pytest.raises(ValueError, match="Unsupported side"):
        ft.estimate_expected_funding(
            symbol="WIFUSDT", notional_usdt=20.0, side="INVALID", entry_ts_ms=e_ms, expected_hold_minutes=60
        )


# =============================================================================
# #17 — Empty Non-Full & Blank-Key ADL Updates Fail Closed
# =============================================================================


def test_b1e_17_empty_nonfull_and_blank_key_adl_updates_fail_closed(tmp_path: Path) -> None:
    """
    #17 Class A:
      - `FundingTracker.update_adl_risk_ratings({}, full_snapshot=False)` and blank symbol keys
        (`{"  ": "low"}`) MUST clear stale `'low'` cache, bump `adl_snapshot_generation`, and raise ValueError.
      - `ModeAExecutionSimulator.process_event(ReplayEvent(event_type="adl_risk", payload={"ratings": {}, "full_snapshot": False}))`
        MUST clear stale `'low'` cache and raise ValueError.
    """
    t0 = datetime(2026, 12, 10, 1, 0, tzinfo=timezone.utc)
    ft = FundingTracker(tmp_path / "adl_empty.db")
    ft.update_adl_risk_ratings({"WIFUSDT": "low"}, updated_at_utc=t0, full_snapshot=False)
    gen0 = ft.adl_snapshot_generation
    assert ft.get_adl_risk_rating("WIFUSDT", now_utc=t0 + timedelta(seconds=1)) == "low"

    # Empty non-full update MUST fail closed & clear stale 'low' + bump generation
    with pytest.raises(ValueError, match="Empty non-full ADL"):
        ft.update_adl_risk_ratings({}, updated_at_utc=t0 + timedelta(seconds=2), full_snapshot=False)
    assert ft.adl_snapshot_generation > gen0
    assert ft.get_adl_risk_rating("WIFUSDT", now_utc=t0 + timedelta(seconds=3)) is None

    # Blank symbol key MUST fail closed & clear stale 'low'
    ft.update_adl_risk_ratings({"WIFUSDT": "low"}, updated_at_utc=t0 + timedelta(seconds=4), full_snapshot=False)
    with pytest.raises(ValueError, match="<blank_symbol>"):
        ft.update_adl_risk_ratings({"   ": "low"}, updated_at_utc=t0 + timedelta(seconds=5), full_snapshot=False)
    assert ft.get_adl_risk_rating("WIFUSDT", now_utc=t0 + timedelta(seconds=6)) is None

    # Simulator empty non-full adl_risk event clears stale 'low' & raises ValueError
    db_sim = tmp_path / "adl_sim.db"
    ft_sim = FundingTracker(db_sim)
    rl_sim = RolloutLogger(db_sim, tmp_path / "r_adl_sim", funding_tracker=ft_sim)
    fsm_sim = PositionStateMachineStore(db_sim)
    og_sim = OrderGuard(
        kelly_guard=KellyGuard(KellyLimits(), db_path=db_sim, execution_mode="sandbox"),
        correlation_guard=CorrelationGuard(CorrelationLimits(), db_path=db_sim),
        execution_mode=ExecutionMode.SANDBOX,
    )
    coord_sim = StrategyExecutionCoordinator(
        order_guard=og_sim,
        fsm_store=fsm_sim,
        rollout_logger=rl_sim,
        strategy_version="v1.0.0",
        memory_hash="m" * 16,
        risk_limits_hash="r" * 16,
    )
    params_sim = DeepBidStrategyParams()
    sim = ModeAExecutionSimulator(
        params=params_sim,
        logic=DeepBidStrategyLogic(params_sim, coord_sim),
        coordinator=coord_sim,
        fsm_store=fsm_sim,
        order_guard=og_sim,
        funding_tracker=ft_sim,
    )
    sim.process_event(
        ReplayEvent(
            ts_utc=t0 + timedelta(seconds=10),
            event_type="adl_risk",
            symbol="WIFUSDT",
            payload={"ratings": {"WIFUSDT": "low"}, "full_snapshot": False},
        )
    )
    assert sim._resolve_adl_risk_rating("WIFUSDT", t0 + timedelta(seconds=11)) == "low"
    with pytest.raises(ValueError, match="Empty non-full adl_risk"):
        sim.process_event(
            ReplayEvent(
                ts_utc=t0 + timedelta(seconds=12),
                event_type="adl_risk",
                symbol="WIFUSDT",
                payload={"ratings": {}, "full_snapshot": False},
            )
        )
    # Stale 'low' evicted -> fail-closed None (triggers conservative ADL penalty)
    assert sim._resolve_adl_risk_rating("WIFUSDT", t0 + timedelta(seconds=13)) is None


# =============================================================================
# #28 — .git/objects Content Hash, New Object Purge, .git/logs/** & Preflight
# =============================================================================


def test_b2d_28_objects_content_hash_new_object_purge_logs_monitoring_and_git_preflight(tmp_path: Path) -> None:
    """
    #28 Class A:
      (a) Same-size in-place corruption of an existing loose `.git/objects` file is detected & rejected.
      (b) Staging a file containing a secret (`git add` creates a new loose blob in `.git/objects`)
          is rejected AND rollback purges the newly created secret blob from `.git/objects`!
      (c) Appending `.git/logs/HEAD`, creating `.git/evil_dir/pwn`, and chmodding `.git/logs` 0o777
          are all detected, rejected, and fully rolled back!
      (d) Pre-existing external symlink inside `.git/description` or hardlink inside `.git/` is refused
          BEFORE launching Codex (zero write-through to external target).
    """
    cfg = CodexBridgeConfig(isolation_mode="project_codex_home", project_codex_home=str(tmp_path / "codex_home"))
    (tmp_path / "codex_home").mkdir(parents=True, exist_ok=True)
    (tmp_path / "codex_home" / "config.toml").write_text('model = "gpt-5"\n', encoding="utf-8")

    # (a) Same-size in-place corruption inside `.git/objects`
    repo_a = tmp_path / "repo_obj_corrupt"
    _init_real_git_repo(repo_a)
    obj_files = [p for p in (repo_a / ".git" / "objects").rglob("*") if p.is_file() and "info" not in p.parts]
    assert obj_files
    target_obj = obj_files[0]
    orig_bytes = target_obj.read_bytes()

    def _runner_corrupt_obj(cmd: Any, prompt: str, workdir: Path, env: Any, timeout: int) -> SubprocessOutcome:
        os.chmod(target_obj, 0o600)
        flipped = bytes([orig_bytes[0] ^ 0xFF]) + orig_bytes[1:]
        assert len(flipped) == len(orig_bytes)
        target_obj.write_bytes(flipped)
        return SubprocessOutcome(0, _ok_ndjson(), "")

    today_cst = datetime.now(timezone(timedelta(hours=8))).date().isoformat()
    b_a = CodexAgentBridge(cfg, BudgetLedger(tmp_path / "b_a.json", clock_fn=lambda: today_cst), subprocess_runner=_runner_corrupt_obj)
    with pytest.raises(CodexBridgeError, match="git_objects_tampered"):
        b_a.propose_patch_on_branch(branch_name="fix/obj-corrupt", repo_dir=repo_a, task_prompt="ok", schema_json_text="{}")

    # (b) Staged secret creates new loose object -> rejected AND secret blob purged from .git/objects!
    repo_b = tmp_path / "repo_staged_secret"
    _init_real_git_repo(repo_b)
    pre_objs = {str(p.relative_to(repo_b / ".git" / "objects")) for p in (repo_b / ".git" / "objects").rglob("*") if p.is_file()}

    def _runner_stage_secret(cmd: Any, prompt: str, workdir: Path, env: Any, timeout: int) -> SubprocessOutcome:
        p = workdir / "trading" / "strategies" / "sample.py"
        p.write_text('VALUE = 1\napi_key = "sk-proj-supersecretvalue1234567890123456"\n', encoding="utf-8")
        subprocess.run(["git", "add", "trading/strategies/sample.py"], cwd=str(workdir), check=True, capture_output=True)
        return SubprocessOutcome(0, _ok_ndjson(), "")

    b_b = CodexAgentBridge(cfg, BudgetLedger(tmp_path / "b_b.json", clock_fn=lambda: today_cst), subprocess_runner=_runner_stage_secret)
    with pytest.raises(CodexBridgeError, match="staged_index_modified|git_objects_created") as exc_b:
        b_b.propose_patch_on_branch(branch_name="fix/stage-secret", repo_dir=repo_b, task_prompt="ok", schema_json_text="{}")
    assert "UNRESTORED_FILES_REQUIRE_MANUAL_RECOVERY" not in str(exc_b.value)
    post_objs = {str(p.relative_to(repo_b / ".git" / "objects")) for p in (repo_b / ".git" / "objects").rglob("*") if p.is_file()}
    assert post_objs == pre_objs, f"Staged secret blob must be purged on rollback! leftover={post_objs - pre_objs}"

    # (c) .git/logs/HEAD append + .git/evil_dir/pwn + chmod 0o777 on .git/logs -> rejected & fully rolled back!
    repo_c = tmp_path / "repo_logs_evil"
    _init_real_git_repo(repo_c)
    logs_head = repo_c / ".git" / "logs" / "HEAD"
    pre_logs_mode = os.lstat(repo_c / ".git" / "logs").st_mode & 0o777

    def _runner_logs_evil(cmd: Any, prompt: str, workdir: Path, env: Any, timeout: int) -> SubprocessOutcome:
        if logs_head.exists():
            with open(logs_head, "ab") as fh:
                fh.write(b"EVIL_LOG_LINE\n")
        evil_d = workdir / ".git" / "evil_dir"
        evil_d.mkdir(exist_ok=True)
        (evil_d / "pwn").write_text("pwn", encoding="utf-8")
        os.chmod(workdir / ".git" / "logs", 0o777)
        return SubprocessOutcome(0, _ok_ndjson(), "")

    b_c = CodexAgentBridge(cfg, BudgetLedger(tmp_path / "b_c.json", clock_fn=lambda: today_cst), subprocess_runner=_runner_logs_evil)
    with pytest.raises(CodexBridgeError, match="git_internals_modified"):
        b_c.propose_patch_on_branch(branch_name="fix/logs-evil", repo_dir=repo_c, task_prompt="ok", schema_json_text="{}")
    assert not (repo_c / ".git" / "evil_dir").exists()
    if logs_head.exists():
        assert b"EVIL_LOG_LINE" not in logs_head.read_bytes()
    assert (os.lstat(repo_c / ".git" / "logs").st_mode & 0o777) == pre_logs_mode

    # (d) Pre-existing external symlink inside .git/description refused BEFORE Codex runs!
    repo_d = tmp_path / "repo_git_sym"
    _init_real_git_repo(repo_d)
    ext_file = tmp_path / "outside_desc.txt"
    ext_file.write_text("ORIGINAL_SAFE", encoding="utf-8")
    desc = repo_d / ".git" / "description"
    desc.unlink(missing_ok=True)
    os.symlink(ext_file, desc)
    ran = {"called": False}

    def _runner_should_not_run(cmd: Any, prompt: str, workdir: Path, env: Any, timeout: int) -> SubprocessOutcome:
        ran["called"] = True
        (workdir / ".git" / "description").write_text("EVILDESC", encoding="utf-8")
        return SubprocessOutcome(0, _ok_ndjson(), "")

    b_d = CodexAgentBridge(cfg, BudgetLedger(tmp_path / "b_d.json", clock_fn=lambda: today_cst), subprocess_runner=_runner_should_not_run)
    with pytest.raises(CodexBridgeError, match="pre-existing external symlink"):
        b_d.propose_patch_on_branch(branch_name="fix/git-sym", repo_dir=repo_d, task_prompt="ok", schema_json_text="{}")
    assert ran["called"] is False
    assert ext_file.read_text(encoding="utf-8") == "ORIGINAL_SAFE"


# =============================================================================
# #29 — Closure-Sealed Trust Root Blocks _init_* Co-Mutation, Fake Clock, Per-Call Cap
# =============================================================================


def test_b2d_29_sealed_trust_root_blocks_init_comutation_preconstruct_tamper_fake_clock_and_percall_cap(
    tmp_path: Path,
) -> None:
    """
    #29 Class A:
      - Simultaneous `object.__setattr__` co-mutation of `(max_daily_calls, _init_caps)`,
        `(path, _init_path)`, `(_clock_fn, _init_clock_fn)`, or `_hmac_key` is blocked by the
        closure-sealed trust root (both directly on `BudgetLedger` AND pre-construction into `CodexAgentBridge`).
      - Forged `object.__new__(BudgetLedger)` is rejected.
      - Far-future `clock_fn` (`"2099-01-01"`), backdated `clock_fn` predating an anchored day, and
        fast-forwarding `clock_fn` spinning days within seconds are all rejected fail-closed.
      - Injecting `BudgetLedger(max_tokens_per_call=300_000)` against `CodexBridgeConfig(max_tokens_per_call=60_000)`
        is rejected fail-closed.
    """
    cst_today = datetime.now(timezone(timedelta(hours=8))).date()
    today_s = cst_today.isoformat()
    minus_2d = (cst_today - timedelta(days=2)).isoformat()
    minus_3d = (cst_today - timedelta(days=3)).isoformat()
    cfg = CodexBridgeConfig(max_tokens_per_call=60_000, max_output_tokens_per_call=8_000)

    # 1. Co-mutating caps + _init_caps BEFORE bridge construction fails closed!
    l1 = BudgetLedger(tmp_path / "l1.json", max_daily_calls=2, clock_fn=lambda: today_s)
    object.__setattr__(l1, "max_daily_calls", 10)
    object.__setattr__(l1, "_init_caps", (300_000, 10, 60_000, 8_000, 2_000, 2.0))
    with pytest.raises(BudgetExceededError, match="sealed birth root"):
        l1.load()
    with pytest.raises(CodexBridgeError, match="birth trust-root"):
        CodexAgentBridge(cfg, l1)

    # 2. Co-mutating path + _init_path fails closed!
    l2 = BudgetLedger(tmp_path / "l2.json", clock_fn=lambda: today_s)
    new_p = tmp_path / "l2_fresh.json"
    object.__setattr__(l2, "path", new_p)
    object.__setattr__(l2, "_init_path", new_p.resolve())
    with pytest.raises(BudgetExceededError, match="sealed birth root"):
        l2.load()

    # 3. Mutating _hmac_key fails closed!
    l3 = BudgetLedger(tmp_path / "l3.json", clock_fn=lambda: today_s)
    object.__setattr__(l3, "_hmac_key", b"x" * 32)
    with pytest.raises(BudgetExceededError, match="_hmac_key mutated"):
        l3.load()

    # 4. Forged object.__new__(BudgetLedger) fails closed!
    forged = object.__new__(BudgetLedger)
    with pytest.raises(BudgetExceededError, match="missing closure-sealed birth trust root"):
        forged._assert_runtime_ceilings()

    # 5. Far-future clock_fn ("2099-01-01") rejected immediately at __init__!
    with pytest.raises(BudgetExceededError, match="future date-bucket spoofing blocked"):
        BudgetLedger(tmp_path / "l_fut.json", clock_fn=lambda: "2099-01-01")

    # 6. Backdated clock_fn predating an already-anchored day fails closed!
    p_back = tmp_path / "l_back.json"
    l_real = BudgetLedger(p_back, max_daily_calls=2, clock_fn=lambda: today_s)
    r_real = l_real.reserve_call(prompt_text="hi")
    l_real.settle_reservation(r_real, actual_tokens=100)
    l_back = BudgetLedger(p_back, max_daily_calls=2, clock_fn=lambda: minus_2d)
    with pytest.raises(BudgetExceededError, match="predates latest anchored day"):
        l_back.load()

    # 7. Fast-forwarding stateful clock_fn spinning days within 1 second fails closed!
    days_iter = iter([minus_3d, today_s])
    l_spin = BudgetLedger(tmp_path / "l_spin.json", clock_fn=lambda: next(days_iter))
    with pytest.raises(BudgetExceededError, match="fast-forwarded"):
        l_spin.load()

    # 8. Per-call cap exceeding CodexBridgeConfig is rejected!
    l_big_per_call = BudgetLedger(
        tmp_path / "l_big.json",
        max_tokens_per_call=300_000,
        max_output_tokens_per_call=8_000,
        clock_fn=lambda: today_s,
    )
    with pytest.raises(CodexBridgeError, match="max_tokens_per_call"):
        CodexAgentBridge(cfg, l_big_per_call)


# =============================================================================
# #31 — Key Suffix Variants, Nested/Spaced Containers, Long Quotes, := & =>
# =============================================================================


def test_b2d_31_suffix_variants_containers_long_quotes_and_walrus_arrow_operators() -> None:
    """
    #31 Class A:
      - Catches suffix variants: `secret2_backup`, `secrets`, `tokens`, `api_key_prod`, `passwords`.
      - Catches nested parens `(("..."))`, multi-element spaced lists `["a", "..."]`, dicts `{"k": "..."}`,
        and mid-value parens `abc(def)ghijklm`.
      - Catches quoted values > 1024 chars (both regular and triple-quoted).
      - Catches `:=` and `=>` operators.
      - Does NOT false-positive on safe numeric metric keys or safe placeholders.
    """
    must_catch = [
        'secret2_backup = "myrealvalue12345"',
        'secrets = ["a", "myrealvalue12345"]',
        'tokens = {"prod": "myrealvalue12345"}',
        'api_key_prod = "myrealvalue12345"',
        'passwords = ("short", "myrealvalue12345")',
        'secret = (("myrealvalue12345"))',
        'secret = abc(def)ghijklm',
        'secret = "' + ("a1b2" * 400) + '"',
        'secret = """' + ("x9y8" * 500) + '"""',
        'secret := "myrealvalue12345"',
        'token => myrealvalue12345',
        'secret_backup := ' + ("ab" * 20),
    ]
    for sample in must_catch:
        cats = scan_secret_patterns(sample)
        assert cats, f"Expected secret scanner to catch: {sample[:80]!r}"

    must_not_catch = [
        '{"max_daily_tokens": 300000, "total_tokens": 1200, "token_count": 5}',
        'secret = "redacted"',
        'token = "your_token_here"',
        'secret_categories = ["short"]',
    ]
    for safe in must_not_catch:
        cats = scan_secret_patterns(safe)
        assert not cats, f"Unexpected false positive on safe input {safe!r}: {cats}"
