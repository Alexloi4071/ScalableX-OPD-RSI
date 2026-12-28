"""
Batch 1d End-to-End Adversarial Tests — closing ALL 5 Batch 1c PARTIAL residuals
(#38 priority, #13, #12, #16a, #17).

Scope & honesty declaration:
  - Uses REAL SQLite WAL DBs, REAL JSONL WAL files, REAL Registry files, REAL ModeAExecutionSimulator,
    REAL FundingTracker, REAL StrategyExecutionCoordinator, and ZERO mocks of production security guards.
  - Every test docstring strictly matches what the test asserts.
"""

from __future__ import annotations

import asyncio
import json
import os
import shutil
import sqlite3
import stat
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import pytest

from rsi_core.chain import (
    ReleaseChain,
    ReleaseChainError,
    compute_risk_limits_hash,
    release_chain_external_anchor_path,
)
from rsi_core.judge import (
    DEFAULT_REGISTRY_PATH,
    _is_path_inside_workspace,
    default_registry_anchors_dir,
    default_registry_hmac_key_path,
    judge_paired_rollouts,
    provision_registry_hmac_key,
    resolve_registry_hmac_key,
)
from rsi_core.memory import compute_memory_hash
from rsi_core.registry import Registry
from trading.data.funding_tracker import (
    FundingTracker,
    calculate_funding_cashflow_usdt,
)
from trading.execution.mode_a_simulator import ModeAExecutionSimulator, ReplayEvent
from trading.harness.correlation_guard import CorrelationGuard, CorrelationLimits
from trading.harness.kelly_guard import KellyGuard, KellyLimits, audit_rollouts_from_db
from trading.harness.order_guard import (
    ExecutionMode,
    OrderGuard,
    compute_harness_hash,
)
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


def _seed_chain_dirs(base: Path) -> tuple[Path, Path, Path]:
    h_dir = base / "harness"
    m_dir = base / "memory"
    h_dir.mkdir(parents=True, exist_ok=True)
    m_dir.mkdir(parents=True, exist_ok=True)
    (h_dir / "guard.py").write_text("GUARD = 1\n", encoding="utf-8")
    (m_dir / "INDEX.md").write_text("# Memory\n", encoding="utf-8")
    rl_path = base / "risk_limits.yaml"
    rl_path.write_text("risk: 1\n", encoding="utf-8")
    return h_dir, rl_path, m_dir


def _log_simple_rollout(
    logger: RolloutLogger,
    *,
    rollout_id: str,
    exit_price: float,
    day_offset: int = 0,
    entry_price: float = 1.0,
    qty: float = 20.0,
) -> Any:
    entry_ts = datetime(2026, 12, 10 + day_offset, 1, 0, tzinfo=timezone.utc)
    exit_ts = entry_ts + timedelta(minutes=20)
    return logger.log_rollout(
        rollout_id=rollout_id,
        symbol="WIFUSDT",
        side="BUY",
        entry_price=entry_price,
        exit_price=exit_price,
        qty=qty,
        entry_ts_utc=entry_ts,
        exit_ts_utc=exit_ts,
        exit_reason="TAKE_PROFIT" if exit_price >= entry_price else "HARD_STOP",
        fee_usdt=0.01,
        strategy_version="v1.0.0",
        harness_hash="h" * 16,
        memory_hash="m" * 16,
        risk_limits_hash="r" * 16,
        execution_mode="sandbox",
    )


# =============================================================================
# #38 (PRIORITY) — Pre-Append Anchor/Chain Verification, Stale/Missing Anchor,
#                  In-Process Full Wipe, and DROP COLUMN exit_ts_utc
# =============================================================================


def test_b1d_38_1_log_rollout_blocks_tail_delete_unsigned_anchor_edit_laundering(
    tmp_path: Path,
) -> None:
    """
    #38(1) PRIORITY: Deleting a trailing losing rollout and editing `rollout_chain_anchor`
    without the external HMAC key MUST be caught inside `RolloutLogger.log_rollout()` BEFORE
    appending (blocking laundering of losing trades via the next legitimate append!).
    Also blocks appending after a table wipe or after deleting the external anchor.
    """
    db_path = tmp_path / "launder.db"
    logger = RolloutLogger(db_path, tmp_path / "rollouts")
    limits = KellyLimits()

    # Row 1 (+2.0), Row 2 (+2.0), Row 3 (-8.0 losing tail -> cumulative net ~ -4.03)
    _log_simple_rollout(logger, rollout_id="B1D-L-001", exit_price=1.10, day_offset=0)
    _log_simple_rollout(logger, rollout_id="B1D-L-002", exit_price=1.10, day_offset=1)
    _log_simple_rollout(logger, rollout_id="B1D-L-003", exit_price=0.60, day_offset=2)

    ok_pre, _, eq_pre, _, _, n_pre = audit_rollouts_from_db(db_path, limits=limits)
    assert ok_pre is True and n_pre == 3 and eq_pre < 1000.0

    # Read row 2's row_hmac so attacker can forge an unsigned anchor pointing back to row 2
    with sqlite3.connect(db_path) as conn:
        row2 = conn.execute(
            "SELECT row_seq, row_hmac, net_pnl_usdt FROM rollouts WHERE rollout_id = 'B1D-L-002'"
        ).fetchone()
        row1 = conn.execute("SELECT net_pnl_usdt FROM rollouts WHERE rollout_id = 'B1D-L-001'").fetchone()
        assert row2 is not None and row1 is not None
        # Attacker deletes trailing losing row 3 AND edits rollout_chain_anchor WITHOUT HMAC key
        conn.execute("DELETE FROM rollouts WHERE rollout_id = 'B1D-L-003'")
        conn.execute(
            "UPDATE rollout_chain_anchor SET row_count = 2, last_row_seq = ?, tail_row_hmac = ?, "
            "cumulative_net_pnl_usdt = ?, anchor_hmac = ? WHERE id = 1",
            (int(row2[0]), str(row2[1]), float(row1[0]) + float(row2[2]), "0" * 64),
        )
        conn.commit()

    # Next legitimate append MUST fail closed — CANNOT launder the chain!
    with pytest.raises(ValueError, match="Refusing rollout append"):
        _log_simple_rollout(logger, rollout_id="B1D-L-004", exit_price=1.10, day_offset=3)

    # Verify B1D-L-004 was NOT inserted and audit still fails closed
    with sqlite3.connect(db_path) as conn:
        cnt = conn.execute("SELECT COUNT(*) FROM rollouts WHERE rollout_id = 'B1D-L-004'").fetchone()[0]
    assert cnt == 0
    ok_after, reason_after, _, _, _, _ = audit_rollouts_from_db(db_path, limits=limits)
    assert ok_after is False and "anchor" in reason_after
    kg = KellyGuard(limits, db_path=db_path, execution_mode="sandbox")
    assert kg.current_cap_usdt == 0.0

    # Also test: wiping rollouts + DB anchor while external anchor exists -> append MUST fail closed
    with sqlite3.connect(db_path) as conn:
        conn.execute("DELETE FROM rollouts")
        conn.execute("DELETE FROM rollout_chain_anchor")
        conn.commit()
    with pytest.raises(ValueError, match="wiped while monotonic anchor exists"):
        _log_simple_rollout(logger, rollout_id="B1D-L-005", exit_price=1.10, day_offset=4)

    # Also test: deleting external anchor on a clean DB with rows -> next append MUST fail closed
    db_no_ext = tmp_path / "no_ext.db"
    logger2 = RolloutLogger(db_no_ext, tmp_path / "rollouts2")
    _log_simple_rollout(logger2, rollout_id="B1D-NE-001", exit_price=1.05, day_offset=0)
    ext_path = rollout_external_anchor_path(db_no_ext)
    assert ext_path.exists()
    ext_path.unlink()
    with pytest.raises(ValueError, match="external rollout anchor missing"):
        _log_simple_rollout(logger2, rollout_id="B1D-NE-002", exit_price=1.05, day_offset=1)


def test_b1d_38_2_stale_external_anchor_missing_external_anchor_and_inprocess_full_wipe_blocked(
    tmp_path: Path,
) -> None:
    """
    #38(2):
      - Missing external anchor while DB rows exist returns `ok=False` (`missing_external_rollout_anchor`).
      - A stale/forked external anchor (`row_count < len(rows)` whose tail_row_hmac is NOT an exact
        prefix of the DB chain) returns `ok=False` (`external_rollout_anchor_stale_or_fork_mismatch`).
      - Full in-process wipe (deleting rows + DB anchor + external anchor, or unlinking DB) is blocked
        by the in-process monotonic high-water mark.
    """
    limits = KellyLimits()

    # 2a: Missing external anchor fails audit (both in-process and simulated fresh process!)
    from trading.harness import rollout_logger as rl_mod

    db_missing = tmp_path / "missing_ext.db"
    l_missing = RolloutLogger(db_missing, tmp_path / "r_missing")
    _log_simple_rollout(l_missing, rollout_id="B1D-M-001", exit_price=1.05, day_offset=0)
    rollout_external_anchor_path(db_missing).unlink()
    ok_m, reason_m, _, _, _, _ = audit_rollouts_from_db(db_missing, limits=limits)
    assert ok_m is False and reason_m == "missing_external_rollout_anchor"
    # Even if in-process high-water cache is cleared (fresh process), non-CLOSING DB MUST fail closed
    rl_mod._ROLLOUT_HIGH_WATER.pop(os.path.realpath(os.path.abspath(str(db_missing))), None)
    ok_m_fresh, reason_m_fresh, _, _, _, _ = audit_rollouts_from_db(db_missing, limits=limits)
    assert ok_m_fresh is False and reason_m_fresh == "missing_external_rollout_anchor"

    # Multi-row DB with deleted external anchor in a fresh process also fails closed
    db_missing2 = tmp_path / "missing_ext2.db"
    l_missing2 = RolloutLogger(db_missing2, tmp_path / "r_missing2")
    _log_simple_rollout(l_missing2, rollout_id="B1D-M2-001", exit_price=1.05, day_offset=0)
    _log_simple_rollout(l_missing2, rollout_id="B1D-M2-002", exit_price=1.05, day_offset=1)
    rollout_external_anchor_path(db_missing2).unlink()
    rl_mod._ROLLOUT_HIGH_WATER.pop(os.path.realpath(os.path.abspath(str(db_missing2))), None)
    ok_m2, reason_m2, _, _, _, _ = audit_rollouts_from_db(db_missing2, limits=limits)
    assert ok_m2 is False and reason_m2 == "missing_external_rollout_anchor"

    # 2b: Stale/forked external anchor (row_count=2 < len(rows)=3, divergent row-2 HMAC) fails audit
    db_branch_a = tmp_path / "branch_a.db"
    l_a = RolloutLogger(db_branch_a, tmp_path / "r_a")
    _log_simple_rollout(l_a, rollout_id="B1D-A-001", exit_price=1.05, day_offset=0)
    _log_simple_rollout(l_a, rollout_id="B1D-A-002", exit_price=0.70, day_offset=1)
    stale_ext_bytes = rollout_external_anchor_path(db_branch_a).read_bytes()

    db_branch_b = tmp_path / "branch_b.db"
    l_b = RolloutLogger(db_branch_b, tmp_path / "r_b")
    _log_simple_rollout(l_b, rollout_id="B1D-B-001", exit_price=1.10, day_offset=0)
    _log_simple_rollout(l_b, rollout_id="B1D-B-002", exit_price=1.10, day_offset=1)
    _log_simple_rollout(l_b, rollout_id="B1D-B-003", exit_price=1.10, day_offset=2)
    # Plant branch_a's valid HMAC-signed 2-row external anchor onto branch_b (3 rows -> row_count < len(rows))
    rollout_external_anchor_path(db_branch_b).write_bytes(stale_ext_bytes)

    ok_s, reason_s, _, _, _, _ = audit_rollouts_from_db(db_branch_b, limits=limits)
    assert ok_s is False and reason_s == "external_rollout_anchor_stale_or_fork_mismatch"

    # 2c: Full in-process wipe (delete rows + DB anchor + external anchor, and delete DB file)
    db_wipe = tmp_path / "wipe.db"
    l_w = RolloutLogger(db_wipe, tmp_path / "r_w")
    _log_simple_rollout(l_w, rollout_id="B1D-W-001", exit_price=0.70, day_offset=0)
    with sqlite3.connect(db_wipe) as conn:
        conn.execute("DELETE FROM rollouts")
        conn.execute("DELETE FROM rollout_chain_anchor")
        conn.commit()
    rollout_external_anchor_path(db_wipe).unlink()
    ok_w1, reason_w1, _, _, _, _ = audit_rollouts_from_db(db_wipe, limits=limits)
    assert ok_w1 is False and reason_w1 == "rollout_rows_deleted_against_anchor"
    db_wipe.unlink()
    ok_w2, reason_w2, _, _, _, _ = audit_rollouts_from_db(db_wipe, limits=limits)
    assert ok_w2 is False and reason_w2 == "rollout_db_deleted_while_anchor_exists"


def test_b1d_38_3_drop_exit_ts_utc_column_returns_fail_closed_tuple_without_crashing(
    tmp_path: Path,
) -> None:
    """
    #38(3): Dropping `exit_ts_utc` from the `rollouts` table MUST NOT crash `audit_rollouts_from_db`
    with `sqlite3.OperationalError`; it MUST return a fail-closed tuple with
    `missing_required_integrity_columns:exit_ts_utc` and clamp `KellyGuard` cap to $0.0.
    """
    db_path = tmp_path / "drop_exit_ts.db"
    logger = RolloutLogger(db_path, tmp_path / "r_drop")
    _log_simple_rollout(logger, rollout_id="B1D-D-001", exit_price=1.05, day_offset=0)

    with sqlite3.connect(db_path) as conn:
        cols = [r[1] for r in conn.execute("PRAGMA table_info(rollouts)").fetchall() if r[1] != "exit_ts_utc"]
        col_csv = ", ".join(cols)
        conn.execute(f"CREATE TABLE rollouts_no_exit AS SELECT {col_csv} FROM rollouts")
        conn.execute("DROP TABLE rollouts")
        conn.execute("ALTER TABLE rollouts_no_exit RENAME TO rollouts")
        conn.commit()

    limits = KellyLimits()
    ok, reason, eq, wins, losses, cnt = audit_rollouts_from_db(db_path, limits=limits)
    assert ok is False
    assert "missing_required_integrity_columns" in reason and "exit_ts_utc" in reason
    assert eq == 0.0 and wins == [] and losses == [] and cnt == 1

    kg = KellyGuard(limits, db_path=db_path, execution_mode="sandbox")
    assert kg.current_cap_usdt == 0.0


# =============================================================================
# #13 — WAL External Head Anchor, O_EXCL Provision, Min Key Length,
#       XDG Workspace Check, and Case-Variant Workspace Check
# =============================================================================


def test_b1d_13_1_wal_truncation_deletion_and_genesis_replacement_blocked_by_external_head_anchor(
    tmp_path: Path,
) -> None:
    """
    #13(1): Truncating `commits.jsonl`, deleting `commits.jsonl`, or replacing genesis with a fresh
    HMAC-signed line MUST all fail closed on reload via the external HMAC WAL head anchor outside workspace.
    """
    h_dir, rl_path, m_dir = _seed_chain_dirs(tmp_path / "chain_env")
    wal = tmp_path / "commits.jsonl"
    chain = ReleaseChain(wal, harness_dir=h_dir, risk_limits_path=rl_path, memory_dir=m_dir)
    hashes = chain.compute_current_disk_hashes()
    chain.initialize(
        strategy_version="v1.0.0",
        harness_hash=hashes["harness_hash"],
        risk_limits_hash=hashes["risk_limits_hash"],
        memory_hash=hashes["memory_hash"],
        strategy_params={},
    )
    ext_anchor = release_chain_external_anchor_path(wal)
    assert ext_anchor.exists()
    assert not _is_path_inside_workspace(ext_anchor)

    # 1a: Truncate commits.jsonl -> reload MUST fail closed (cannot re-initialize v9 rel-0000!)
    wal.write_text("", encoding="utf-8")
    with pytest.raises(ReleaseChainError, match="WAL truncation/deletion detected"):
        ReleaseChain(wal, harness_dir=h_dir, risk_limits_path=rl_path, memory_dir=m_dir)

    # 1b: Delete commits.jsonl completely -> reload MUST fail closed
    wal.unlink()
    with pytest.raises(ReleaseChainError, match="WAL truncation/deletion detected"):
        ReleaseChain(wal, harness_dir=h_dir, risk_limits_path=rl_path, memory_dir=m_dir)

    # 1c: Write a freshly valid HMAC-signed genesis line (v9) -> reload MUST fail closed (genesis replacement!)
    wal_alt = tmp_path / "commits_alt.jsonl"
    alt_chain = ReleaseChain(wal_alt, harness_dir=h_dir, risk_limits_path=rl_path, memory_dir=m_dir)
    alt_chain.initialize(
        strategy_version="v9.0.0-evil",
        harness_hash=hashes["harness_hash"],
        risk_limits_hash=hashes["risk_limits_hash"],
        memory_hash=hashes["memory_hash"],
        strategy_params={},
    )
    wal.write_text(wal_alt.read_text(encoding="utf-8"), encoding="utf-8")
    with pytest.raises(ReleaseChainError, match="genesis replacement|tail diverged"):
        ReleaseChain(wal, harness_dir=h_dir, risk_limits_path=rl_path, memory_dir=m_dir)


def test_b1d_13_2_to_5_o_excl_provision_min_key_len_xdg_workspace_and_case_variant_blocked(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """
    #13(2)/(3)/(4)/(5):
      - Pre-planting a symlink at predictable `.{name}.{pid}.tmp` CANNOT hijack `provision_registry_hmac_key`
        because provisioning uses `O_EXCL` unpredictable temp filenames.
      - Explicit bytes/str and `RSI_REGISTRY_HMAC_KEY` env keys shorter than 16 bytes are rejected.
      - Pointing `XDG_CONFIG_HOME` into the repository workspace fails closed for both
        `default_registry_anchors_dir()` and `default_registry_hmac_key_path()`.
      - Case-variant workspace paths (e.g. uppercased repo root) are caught by `_is_path_inside_workspace`.
    """
    # 13(2): Predictable tmp symlink trap cannot be overwritten by provision_registry_hmac_key
    ext_dir = tmp_path / "ext_keys"
    ext_dir.mkdir(parents=True, exist_ok=True)
    sentinel = tmp_path / "sentinel.txt"
    sentinel.write_text("DO_NOT_OVERWRITE", encoding="utf-8")
    key_target = ext_dir / "registry_hmac.key"
    predictable_tmp = ext_dir / f".{key_target.name}.{os.getpid()}.tmp"
    os.symlink(sentinel, predictable_tmp)

    provisioned = provision_registry_hmac_key(key_target)
    assert provisioned == key_target and key_target.exists()
    assert sentinel.read_text(encoding="utf-8") == "DO_NOT_OVERWRITE"
    if os.name == "posix":
        assert stat.S_IMODE(os.lstat(key_target).st_mode) == 0o600

    # 13(3): Minimum 16-byte length enforced across explicit bytes, explicit str, and env var
    for short_key in (b"1", b"123456789012345", "1", "short15bytes123"):
        with pytest.raises(ValueError, match="at least 16 bytes"):
            resolve_registry_hmac_key(hmac_key=short_key)
    monkeypatch.setenv("RSI_REGISTRY_HMAC_KEY", "x")
    with pytest.raises(ValueError, match="at least 16 bytes"):
        resolve_registry_hmac_key()

    # 13(4): XDG_CONFIG_HOME pointing inside repository workspace rejected for anchors AND key path
    monkeypatch.delenv("RSI_REGISTRY_ANCHORS_DIR", raising=False)
    monkeypatch.setenv("XDG_CONFIG_HOME", str(REPO_ROOT / "storage"))
    with pytest.raises(ValueError, match="must NOT reside inside"):
        default_registry_anchors_dir()
    with pytest.raises(ValueError, match="must NOT reside inside"):
        default_registry_hmac_key_path()

    # 13(5): Case-variant workspace path rejected
    upper_inside = Path(str(REPO_ROOT).upper()) / "storage" / "fake.key"
    assert _is_path_inside_workspace(upper_inside) is True
    monkeypatch.delenv("RSI_REGISTRY_HMAC_KEY", raising=False)
    with pytest.raises(ValueError, match="inside repository workspace"):
        resolve_registry_hmac_key(key_path=upper_inside)


# =============================================================================
# #12 — Lineage Anchor Across Path Copy, Repo-Anchored DEFAULT_REGISTRY_PATH,
#       Missing External Anchor Fail-Closed, and Anchor-First Atomic Save
# =============================================================================


def test_b1d_12_lineage_anchor_blocks_trimmed_copy_absolute_default_path_and_anchor_first_save(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """
    #12(1)/(2)/(3)/(4):
      - Copying a trimmed subset of valid HMAC-signed rows to a brand-new path is caught by the
        path-independent external lineage anchor (`lineage_anchor`), blocking trials reset.
      - `DEFAULT_REGISTRY_PATH` is absolute (repo-anchored) and immune to `os.chdir()` into a
        directory containing a planted `rsi_core/registry.json`.
      - Loading HMAC-signed rows after wiping external anchors fails closed.
      - `Registry.save()` writes external monotonic anchors BEFORE replacing `registry.json`.
    """
    # 12(1): Trimmed valid HMAC copy to brand-new path blocked by lineage anchor
    orig_reg_path = tmp_path / "orig_registry.json"
    reg = Registry(orig_reg_path)
    reg.add(
        "EXP-B1D-01",
        change="c1",
        method="m1",
        prediction="p1",
        gate="g1",
        worst_case="w1",
        judge_by="2026-12-31",
    )
    for i in range(5):
        reg.record_trial("EXP-B1D-01", f"trial_a_{i}")
    reg.add(
        "EXP-B1D-02",
        change="c2",
        method="m2",
        prediction="p2",
        gate="g2",
        worst_case="w2",
        judge_by="2026-12-31",
    )
    for i in range(10):
        reg.record_trial("EXP-B1D-02", f"trial_b_{i}")
    assert reg.total_trials() == 15

    # Copy ONLY EXP-B1D-01 (valid HMAC!) to a brand-new path -> tries to reset total_trials 15 -> 5
    orig_rows = json.loads(orig_reg_path.read_text(encoding="utf-8"))
    trimmed_copy = tmp_path / "brand_new_trimmed_path.json"
    trimmed_copy.write_text(json.dumps([orig_rows[0]], indent=2), encoding="utf-8")
    with pytest.raises(ValueError, match="lineage_anchor"):
        Registry(trimmed_copy)

    # 12(2): DEFAULT_REGISTRY_PATH is absolute and immune to os.chdir() into a fake cwd
    assert Path(DEFAULT_REGISTRY_PATH).is_absolute()
    fake_cwd = tmp_path / "fake_cwd"
    (fake_cwd / "rsi_core").mkdir(parents=True, exist_ok=True)
    (fake_cwd / "rsi_core" / "registry.json").write_text("[]", encoding="utf-8")
    monkeypatch.chdir(fake_cwd)
    default_reg = Registry()
    assert default_reg.path.resolve() == (REPO_ROOT / "rsi_core" / "registry.json").resolve()
    assert default_reg.total_trials() >= 1

    # 12(3): Loading HMAC-signed rows when external anchors directory is empty/deleted fails closed
    fresh_anchor_dir = tmp_path / "empty_anchors"
    fresh_anchor_dir.mkdir(parents=True, exist_ok=True)
    monkeypatch.setenv("RSI_REGISTRY_ANCHORS_DIR", str(fresh_anchor_dir))
    with pytest.raises(ValueError, match="no external monotonic trials anchor"):
        Registry(orig_reg_path)

    # 12(4): Anchor-first ordering — if replacing registry.json fails (read-only parent dir on non-root),
    #        external anchor was persisted FIRST and registry.json is NOT mutated unanchored.
    if os.geteuid() != 0:
        ro_dir = tmp_path / "ro_reg_dir"
        ro_dir.mkdir(parents=True, exist_ok=True)
        ro_reg_path = ro_dir / "reg.json"
        ro_reg = Registry(ro_reg_path)
        ro_reg.add(
            "EXP-B1D-RO",
            change="c_ro",
            method="m_ro",
            prediction="p_ro",
            gate="g_ro",
            worst_case="w_ro",
            judge_by="2026-12-31",
        )
        os.chmod(ro_dir, 0o500)
        try:
            with pytest.raises(PermissionError):
                ro_reg.record_trial("EXP-B1D-RO", "trial_should_anchor_first")
            # External anchor MUST already reflect trial_count=1 even though registry.json replace failed!
            anchor_data = json.loads(ro_reg._trials_anchor_path().read_text(encoding="utf-8"))
            assert anchor_data["per_row_min_trials"]["EXP-B1D-RO"] == 1
        finally:
            os.chmod(ro_dir, 0o700)


# =============================================================================
# #16a — rates_by_ts_ms Allowlist, Direct rate_source Check,
#        apply_mark_price_event Cap, and metadata={"expected_funding_at_entry": None}
# =============================================================================


def test_b1d_16a_rates_by_ts_ms_validation_direct_rate_source_mark_cap_and_none_metadata_recovery(
    tmp_path: Path,
) -> None:
    """
    #16a(1)/(2)/(3)/(4):
      - `RolloutLogger.log_rollout(..., funding_rates_by_ts_ms=...)` rejects 0.0 (without
        `binance_funding_rate_verified_zero`), 10.0 (>5% ceiling), `True` (bool), and non-allowlisted
        `funding_rates_by_ts_ms_source`.
      - Direct `calculate_funding_cashflow_usdt` rejects arbitrary `rate_source="made_up"`, 0.0 without
        verified source, and |rate| > 5%.
      - `FundingTracker.apply_mark_price_event` rejects |rate| > 5% (e.g. 5.0) and bool.
      - `StrategyExecutionCoordinator.finalize_exit(..., metadata={"expected_funding_at_entry": None})`
        still restores SQLite `expected_funding_json` on crash recovery.
    """
    db_path = tmp_path / "funding16a.db"
    tracker = FundingTracker(db_path)
    logger = RolloutLogger(db_path, tmp_path / "r_16a", funding_tracker=tracker)

    entry_ts = datetime(2026, 12, 20, 7, 30, tzinfo=timezone.utc)
    exit_ts = datetime(2026, 12, 20, 8, 30, tzinfo=timezone.utc)
    t8_ms = int(datetime(2026, 12, 20, 8, 0, tzinfo=timezone.utc).timestamp() * 1000)

    # 16a(1): rates_by_ts_ms via RolloutLogger rejects 0.0, 10.0, True, and made_up source
    for bad_val, bad_src in (
        (0.0, None),
        (10.0, None),
        (True, None),
        (0.0001, "made_up_source"),
    ):
        with pytest.raises(ValueError):
            logger.log_rollout(
                rollout_id=f"B1D-16A-BAD-{abs(hash((bad_val, bad_src))) % 10000}",
                symbol="WIFUSDT",
                side="BUY",
                entry_price=1.0,
                exit_price=1.02,
                qty=20.0,
                entry_ts_utc=entry_ts,
                exit_ts_utc=exit_ts,
                exit_reason="TAKE_PROFIT",
                fee_usdt=0.01,
                strategy_version="v1.0.0",
                harness_hash="h" * 16,
                memory_hash="m" * 16,
                risk_limits_hash="r" * 16,
                funding_rates_by_ts_ms={t8_ms: bad_val},  # type: ignore[dict-item]
                funding_rates_by_ts_ms_source=bad_src,
            )

    # Verified-zero source explicitly allowed
    rec_zero = logger.log_rollout(
        rollout_id="B1D-16A-VZERO",
        symbol="WIFUSDT",
        side="BUY",
        entry_price=1.0,
        exit_price=1.02,
        qty=20.0,
        entry_ts_utc=entry_ts,
        exit_ts_utc=exit_ts,
        exit_reason="TAKE_PROFIT",
        fee_usdt=0.01,
        strategy_version="v1.0.0",
        harness_hash="h" * 16,
        memory_hash="m" * 16,
        risk_limits_hash="r" * 16,
        funding_rates_by_ts_ms={t8_ms: 0.0},
        funding_rates_by_ts_ms_source="binance_funding_rate_verified_zero",
    )
    assert rec_zero.funding_usdt == 0.0 and rec_zero.funding_source == "binance_funding_rate_verified_zero"

    # 16a(2): Direct calculate_funding_cashflow_usdt rejects made_up source, unverified 0.0, and 10.0
    e_ms = int(entry_ts.timestamp() * 1000)
    x_ms = int(exit_ts.timestamp() * 1000)
    with pytest.raises(ValueError, match="not allowed"):
        calculate_funding_cashflow_usdt(
            100.0, "BUY", e_ms, x_ms, funding_rate=0.0001, rate_source="made_up"
        )
    with pytest.raises(ValueError, match="0.0 is forbidden"):
        calculate_funding_cashflow_usdt(100.0, "BUY", e_ms, x_ms, funding_rate=0.0)
    with pytest.raises(ValueError, match="0.05"):
        calculate_funding_cashflow_usdt(100.0, "BUY", e_ms, x_ms, funding_rate=10.0)

    # 16a(3): apply_mark_price_event rejects |rate| > 5% (5.0) and bool
    with pytest.raises(ValueError, match="0.05"):
        tracker.apply_mark_price_event({"s": "WIFUSDT", "r": "5.0", "E": e_ms})
    with pytest.raises(ValueError, match="Boolean"):
        tracker.apply_mark_price_event({"s": "WIFUSDT", "r": True, "E": e_ms})

    # 16a(4): finalize_exit(..., metadata={"expected_funding_at_entry": None}) restores SQLite snapshot!
    db_rec = tmp_path / "crash_meta_none.db"
    ft_rec = FundingTracker(db_rec)
    rl_rec = RolloutLogger(db_rec, tmp_path / "r_crash", funding_tracker=ft_rec)
    fsm = PositionStateMachineStore(db_rec)
    kg = KellyGuard(KellyLimits(), db_path=db_rec, execution_mode="sandbox")
    cg = CorrelationGuard(CorrelationLimits(), db_path=db_rec)
    og = OrderGuard(kelly_guard=kg, correlation_guard=cg, execution_mode=ExecutionMode.SANDBOX)
    coord = StrategyExecutionCoordinator(
        order_guard=og,
        fsm_store=fsm,
        rollout_logger=rl_rec,
        strategy_version="v1.0.0",
        memory_hash="m" * 16,
        risk_limits_hash="r" * 16,
    )
    opened_ts = datetime(2026, 12, 20, 1, 0, tzinfo=timezone.utc)
    expected_snap = {
        "symbol": "WIFUSDT",
        "funding_rate": 0.0003,
        "funding_interval_hours": 8,
        "settlements_within_ttl": 0,
        "expected_settlement_funding_usdt": 0.0,
        "prorata_funding_usdt": -0.0005,
        "rate_source": "tracked_mark_price_ws",
    }
    fsm.create_placing(
        rollout_id="B1D-NONE-META",
        symbol="WIFUSDT",
        side="BUY",
        limit_price=1.0,
        qty=20.0,
        tp_price=1.02,
        sl_price=0.97,
        ttl_deadline_utc=opened_ts + timedelta(minutes=45),
        strategy_version="v1.0.0",
        harness_hash="h" * 16,
        memory_hash="m" * 16,
        now_utc=opened_ts,
    )
    fsm.transition("B1D-NONE-META", PositionState.RESTING, opened_ts + timedelta(milliseconds=100))
    fsm.transition("B1D-NONE-META", PositionState.IN_POSITION, opened_ts + timedelta(seconds=1))
    fsm.set_expected_funding("B1D-NONE-META", expected_snap, opened_ts + timedelta(seconds=1))
    rec_out = coord.finalize_exit(
        rollout_id="B1D-NONE-META",
        exit_price=1.02,
        exit_ts_utc=opened_ts + timedelta(minutes=10),
        exit_reason="TAKE_PROFIT",
        fee_usdt=0.01,
        metadata={"expected_funding_at_entry": None},
    )
    assert rec_out.metadata.get("expected_funding_at_entry") == expected_snap


# =============================================================================
# #17 — Non-Full ADL Generation Sync, Mixed Batch Apply+Evict,
#       Malformed Payload Cache Eviction, and Post-Init max_age Immutability
# =============================================================================


def test_b1d_17_nonfull_generation_sync_mixed_batch_malformed_payload_and_max_age_immutability(
    tmp_path: Path,
) -> None:
    """
    #17(1)/(2)/(3)/(4):
      - External non-full `tracker.update_adl_risk_ratings({"WIFUSDT": "high"}, full_snapshot=False)`
        bumps `adl_snapshot_generation` so `ModeAExecutionSimulator` immediately drops its stale local
        `"low"` and resolves `"high"`.
      - Mixed non-full batch `{"BTCUSDT": "high", "ETHUSDT": "BOGUS"}` applies `"BTCUSDT": "high"` AND
        evicts `"ETHUSDT"` to `None` before raising `ValueError` (in BOTH tracker and simulator).
      - Malformed payloads (`{"ratings": ["bad"]}`, missing rating `{}`, `{"adl_risk": None}`, and
        REST fetcher exception) evict/clear stale `"low"` before raising.
      - Post-init mutation of `sim.adl_risk_max_age_sec` (direct setter AND `object.__setattr__` on
        `_adl_risk_max_age_sec`) fails closed against the 3600s ceiling.
    """
    db_path = tmp_path / "adl17.db"
    tracker = FundingTracker(db_path)
    logger = RolloutLogger(db_path, tmp_path / "r_adl17", funding_tracker=tracker)
    fsm = PositionStateMachineStore(db_path)
    kg = KellyGuard(KellyLimits(), db_path=db_path, execution_mode="sandbox")
    cg = CorrelationGuard(CorrelationLimits(), db_path=db_path)
    og = OrderGuard(kelly_guard=kg, correlation_guard=cg, execution_mode=ExecutionMode.SANDBOX)
    coord = StrategyExecutionCoordinator(
        order_guard=og,
        fsm_store=fsm,
        rollout_logger=logger,
        strategy_version="v1.0.0",
        memory_hash="m" * 16,
        risk_limits_hash="r" * 16,
    )
    params = DeepBidStrategyParams()
    sim = ModeAExecutionSimulator(
        params=params,
        logic=DeepBidStrategyLogic(params, coord),
        coordinator=coord,
        fsm_store=fsm,
        order_guard=og,
        funding_tracker=tracker,
    )

    t0 = datetime(2026, 12, 20, 10, 0, tzinfo=timezone.utc)

    # 17(1): Seed local simulator cache with WIFUSDT="low", then external non-full tracker update to "high"
    sim.process_event(
        ReplayEvent(ts_utc=t0, event_type="adl_risk", symbol="WIFUSDT", payload={"adl_risk": "low"})
    )
    assert sim._resolve_adl_risk_rating("WIFUSDT", now_utc=t0) == "low"
    gen_before = tracker.adl_snapshot_generation
    tracker.update_adl_risk_ratings({"WIFUSDT": "high"}, updated_at_utc=t0 + timedelta(seconds=5), full_snapshot=False)
    assert tracker.adl_snapshot_generation > gen_before
    assert sim._resolve_adl_risk_rating("WIFUSDT", now_utc=t0 + timedelta(seconds=6)) == "high"

    # 17(2): Mixed non-full batch applies valid "high" AND evicts invalid symbol (tracker AND simulator)
    t1 = t0 + timedelta(seconds=10)
    tracker.update_adl_risk_ratings({"BTCUSDT": "low", "ETHUSDT": "low"}, updated_at_utc=t1, full_snapshot=False)
    with pytest.raises(ValueError, match="Invalid ADL rating"):
        tracker.update_adl_risk_ratings({"BTCUSDT": "high", "ETHUSDT": "BOGUS"}, updated_at_utc=t1, full_snapshot=False)
    assert tracker.get_adl_risk_rating("BTCUSDT", now_utc=t1) == "high"
    assert tracker.get_adl_risk_rating("ETHUSDT", now_utc=t1) is None

    # Same mixed non-full batch via simulator event
    t2 = t0 + timedelta(seconds=20)
    sim.process_event(
        ReplayEvent(
            ts_utc=t2,
            event_type="adl_risk",
            symbol="",
            payload={"ratings": {"BTCUSDT": "low", "ETHUSDT": "low"}, "full_snapshot": False},
        )
    )
    assert sim._resolve_adl_risk_rating("BTCUSDT", now_utc=t2) == "low"
    assert sim._resolve_adl_risk_rating("ETHUSDT", now_utc=t2) == "low"
    with pytest.raises(ValueError, match="Invalid adl_risk batch value"):
        sim.process_event(
            ReplayEvent(
                ts_utc=t2 + timedelta(seconds=1),
                event_type="adl_risk",
                symbol="",
                payload={"ratings": {"BTCUSDT": "high", "ETHUSDT": "BOGUS"}, "full_snapshot": False},
            )
        )
    assert sim._resolve_adl_risk_rating("BTCUSDT", now_utc=t2 + timedelta(seconds=2)) == "high"
    assert sim._resolve_adl_risk_rating("ETHUSDT", now_utc=t2 + timedelta(seconds=2)) is None

    # 17(3): Malformed payloads NEVER preserve stale "low"
    t3 = t0 + timedelta(seconds=30)
    for malformed_payload in (
        {"ratings": ["not-a-dict"]},
        {},
        {"adl_risk": None},
    ):
        sim.process_event(
            ReplayEvent(ts_utc=t3, event_type="adl_risk", symbol="SOLUSDT", payload={"adl_risk": "low"})
        )
        assert sim._resolve_adl_risk_rating("SOLUSDT", now_utc=t3) == "low"
        with pytest.raises(ValueError, match="Malformed adl_risk"):
            sim.process_event(
                ReplayEvent(
                    ts_utc=t3 + timedelta(seconds=1),
                    event_type="adl_risk",
                    symbol="SOLUSDT",
                    payload=malformed_payload,
                )
            )
        assert sim._resolve_adl_risk_rating("SOLUSDT", now_utc=t3 + timedelta(seconds=2)) is None

    # REST refresh exception (e.g. malformed row inside fetch_symbol_adl_risk) clears stale "low"
    tracker.update_adl_risk_ratings({"SOLUSDT": "low"}, updated_at_utc=t3, full_snapshot=False)
    assert tracker.get_adl_risk_rating("SOLUSDT", now_utc=t3) == "low"

    async def _bad_fetcher(**kwargs: Any) -> dict[str, str]:
        raise ValueError("malformed REST row")

    with pytest.raises(ValueError, match="malformed REST row"):
        asyncio.run(tracker.refresh_adl_risk_from_rest(fetcher=_bad_fetcher, now_utc=t3 + timedelta(seconds=5)))
    assert tracker.get_adl_risk_rating("SOLUSDT", now_utc=t3 + timedelta(seconds=6)) is None

    # 17(4): Post-init mutation of sim.adl_risk_max_age_sec blocked (setter AND object.__setattr__)
    with pytest.raises(ValueError, match="3600"):
        sim.adl_risk_max_age_sec = 999_999.0
    object.__setattr__(sim, "_adl_risk_max_age_sec", 999_999.0)
    with pytest.raises(ValueError, match="3600"):
        sim._resolve_adl_risk_rating("WIFUSDT", now_utc=t3)
