"""
Batch 1c End-to-End Adversarial Tests for All 6 Batch 1b PARTIAL Residuals
(#13, #38, #12, #16a, #17, #18).

Every test exercises genuine production code paths against real SQLite WAL databases,
real JSONL WAL files, real external keyfiles/anchors, and real simulator/coordinator
state transitions (zero mocked production guards, zero no-op tampers).
"""

from __future__ import annotations

import json
import os
import shutil
import sqlite3
import stat
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import pytest

from jobs.job_0310_recalc_size import run_job as run_0310_job
from rsi_core.chain import ReleaseChain, ReleaseChainError, compute_risk_limits_hash
from rsi_core.judge import (
    DEFAULT_REGISTRY_HMAC_KEY_PATH,
    GateEvaluationOutcome,
    REGISTRY_ANCHORS_DIR_ENV,
    REGISTRY_HMAC_KEY_ENV,
    REGISTRY_HMAC_KEY_PATH_ENV,
    judge_paired_rollouts,
    provision_registry_hmac_key,
    require_registry_hmac_key,
    resolve_registry_hmac_key,
    serialize_gate_summary,
    verify_persisted_gate_summary,
)
from rsi_core.memory import compute_memory_hash
from rsi_core.registry import Registry
from rsi_core.statistics import compute_deflated_sharpe_ratio
from trading.data.funding_tracker import (
    HARD_MAX_ADL_RISK_AGE_SEC,
    FundingTracker,
)
from trading.execution.mode_a_simulator import ModeAExecutionSimulator
from trading.harness.correlation_guard import CorrelationGuard, CorrelationLimits
from trading.harness.kelly_guard import (
    KellyGuard,
    KellyLimits,
    audit_rollouts_from_db,
    verify_canary_proof_from_sources,
    verify_registry_four_gates,
)
from trading.harness.order_guard import (
    ALLOWED_LIVE_BINANCE_FUTURES_REST_URLS,
    BinanceFuturesModeVerifier,
    ExecutionMode,
    OrderGuard,
    OrderGuardLimits,
    SandboxModeVerifier,
    compute_harness_hash,
)
from trading.harness.rollout_logger import (
    RolloutLogger,
    init_state_db,
    rollout_external_anchor_path,
)
from trading.nodes.run_backtest import ReplayEvent
from trading.strategies.base_strategy import (
    PositionState,
    PositionStateMachineStore,
    StrategyExecutionCoordinator,
)
from trading.strategies.strategy_config import DeepBidStrategyParams


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------
def _make_rollout_dicts(
    buckets: list[str],
    pnls: list[float],
    *,
    prefix: str,
    sv: str,
    hh: str = "h1",
    mh: str = "m1",
    rlh: str = "r1",
) -> list[dict[str, Any]]:
    return [
        {
            "rollout_id": f"{prefix}-{i}",
            "symbol": "WIFUSDT",
            "trade_date_utc": b.split("_")[0],
            "bucket_window_id": b,
            "net_pnl_usdt": float(pnls[i]),
            "strategy_version": sv,
            "harness_hash": hh,
            "memory_hash": mh,
            "risk_limits_hash": rlh,
        }
        for i, b in enumerate(buckets)
    ]


def _seed_valid_registry(reg_path: Path, buckets: list[str], *, exp_id: str = "EXP-B1C-01") -> GateEvaluationOutcome:
    reg = Registry(reg_path, clock_fn=lambda: datetime(2026, 12, 1, 0, 0, tzinfo=timezone.utc))
    reg.add(exp_id, "c", "m", "p", "g", "w", "2027-01-15", paired_tasks=buckets)
    cand = _make_rollout_dicts(buckets, [0.80 if i % 2 == 0 else 1.60 for i in range(len(buckets))], prefix="C", sv="v2.0.0")
    inc = _make_rollout_dicts(buckets, [-0.50 for _ in range(len(buckets))], prefix="I", sv="v1.0.0")
    outcome = judge_paired_rollouts(
        cand_rollouts=cand,
        inc_rollouts=inc,
        locked_bucket_ids=buckets,
        kind="improve",
        registry_path=reg_path,
    )
    assert outcome.selected is True
    reg.verdict(
        exp_id,
        "verified pass",
        True,
        evaluation_ts_utc=datetime(2026, 12, 20, 0, 0, tzinfo=timezone.utc),
        gate_outcome=outcome,
    )
    return outcome


def _seed_rollouts_db(
    db_path: Path,
    rollouts_dir: Path,
    *,
    count: int = 40,
    spread_days: int = 10,
    losing_indices: set[int] | None = None,
    win_exit: float = 0.210,
    loss_exit: float = 0.195,
    entry_price: float = 0.200,
    qty: float = 100.0,
) -> RolloutLogger:
    logger = RolloutLogger(db_path=db_path, rollouts_dir=rollouts_dir)
    losers = losing_indices if losing_indices is not None else set()
    base = datetime(2026, 12, 1, 1, 0, tzinfo=timezone.utc)
    for i in range(count):
        day_offset = i % spread_days
        entry_ts = base + timedelta(days=day_offset, minutes=(i // spread_days) * 15)
        exit_ts = entry_ts + timedelta(minutes=5)
        exit_px = loss_exit if i in losers else win_exit
        logger.log_rollout(
            rollout_id=f"B1C-R-{i:03d}",
            symbol="WIFUSDT",
            side="BUY",
            entry_price=entry_price,
            exit_price=exit_px,
            qty=qty,
            entry_ts_utc=entry_ts,
            exit_ts_utc=exit_ts,
            exit_reason="HARD_STOP" if i in losers else "TAKE_PROFIT",
            fee_usdt=0.008,
            strategy_version="v2.0.0",
            harness_hash="hh1",
            memory_hash="mh1",
            risk_limits_hash="rlh1",
            execution_mode="sandbox",
        )
    return logger


def _build_simulator(
    tmp_path: Path,
    *,
    funding_tracker: FundingTracker | None = None,
    adl_risk_max_age_sec: float = 3600.0,
) -> tuple[ModeAExecutionSimulator, PositionStateMachineStore, StrategyExecutionCoordinator, RolloutLogger, FundingTracker]:
    db_path = init_state_db(tmp_path / "sim_state.db")
    rollouts_dir = tmp_path / "rollouts"
    ft = funding_tracker or FundingTracker(db_path)
    logger = RolloutLogger(db_path=db_path, rollouts_dir=rollouts_dir, funding_tracker=ft)
    fsm_store = PositionStateMachineStore(db_path)
    kelly = KellyGuard(KellyLimits(), db_path=db_path, execution_mode="sandbox")
    corr = CorrelationGuard(CorrelationLimits(), db_path=db_path)
    order_guard = OrderGuard(
        limits=OrderGuardLimits(live_capital_unlocked=False),
        kelly_guard=kelly,
        correlation_guard=corr,
        execution_mode=ExecutionMode.SANDBOX,
        exchange_verifier=SandboxModeVerifier(),
    )
    coordinator = StrategyExecutionCoordinator(
        order_guard=order_guard,
        fsm_store=fsm_store,
        rollout_logger=logger,
        strategy_version="v1.0.0",
        memory_hash="mh_sim",
        risk_limits_hash="rlh_sim",
    )
    from trading.strategies.deep_bid_strategy import DeepBidStrategyLogic

    params = DeepBidStrategyParams(strategy_version="v1.0.0", bid_depth_atr_multiplier=2.5, take_profit_pct=0.02)
    sim = ModeAExecutionSimulator(
        params=params,
        logic=DeepBidStrategyLogic(params, coordinator),
        coordinator=coordinator,
        fsm_store=fsm_store,
        order_guard=order_guard,
        funding_tracker=ft,
        adl_risk_max_age_sec=adl_risk_max_age_sec,
    )
    return sim, fsm_store, coordinator, logger, ft


def _warmup_and_trigger_entry(sim: ModeAExecutionSimulator, base: datetime, *, trigger_offset_min: int = 20) -> None:
    for i in range(14):
        sim.process_event(
            ReplayEvent(
                base + timedelta(minutes=i),
                "bar",
                "WIFUSDT",
                {"high": 0.2010, "low": 0.1990, "close": 0.2000},
            )
        )
    t = base + timedelta(minutes=trigger_offset_min)
    sim.process_event(ReplayEvent(t, "btc_price", "BTCUSDT", {"price": 95_000.0}))
    sim.process_event(
        ReplayEvent(
            t,
            "depth",
            "WIFUSDT",
            {"best_bid": 0.2000, "top5_bid_notional_usdt": 150_000.0, "queue_ahead_qty_at_limit": 10.0},
        )
    )
    sim.process_event(
        ReplayEvent(
            t + timedelta(milliseconds=100),
            "force_order",
            "WIFUSDT",
            {"side": "SELL", "notional_usdt": 80_000.0},
        )
    )


# ---------------------------------------------------------------------------
# #13: External HMAC Key Outside Workspace, No Auto-Gen, Perms/Symlink, WAL HMAC
# ---------------------------------------------------------------------------
def test_batch1c_13_workspace_keyfile_and_silent_autogen_forbidden(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """
    Verify #13:
      - Default HMAC keyfile path resides strictly outside the repository workspace.
      - Planting a keyfile inside the repository workspace is rejected fail-closed by
        resolve_registry_hmac_key, provision_registry_hmac_key, Registry, verify_registry_four_gates,
        and ReleaseChain.
      - Silent auto-generation is unconditionally forbidden (create_if_missing=True raises;
        write paths fail closed when no external key is provisioned and create zero keyfiles).
    """
    repo_root = Path(__file__).resolve().parents[1]
    assert not str(Path(DEFAULT_REGISTRY_HMAC_KEY_PATH).resolve()).startswith(str(repo_root.resolve()))

    # 1. Plant a workspace-internal keyfile and verify EVERY consumer rejects it
    planted = repo_root / "storage" / f".pytest_planted_{os.getpid()}.key"
    planted.parent.mkdir(parents=True, exist_ok=True)
    try:
        planted.write_text("0" * 64 + "\n", encoding="utf-8")
        os.chmod(planted, 0o600)

        monkeypatch.delenv(REGISTRY_HMAC_KEY_ENV, raising=False)
        monkeypatch.setenv(REGISTRY_HMAC_KEY_PATH_ENV, str(planted))

        with pytest.raises(ValueError, match="inside repository workspace"):
            resolve_registry_hmac_key()
        with pytest.raises(ValueError, match="inside repository workspace"):
            provision_registry_hmac_key(planted, overwrite=True)

        reg_path = tmp_path / "reg_ws.json"
        with pytest.raises(ValueError, match="inside repository workspace"):
            Registry(reg_path).add("EXP-WS", "c", "m", "p", "g", "w", "2027-01-15")
        assert verify_registry_four_gates(reg_path) is False

        mem_dir = tmp_path / "mem_ws"
        mem_dir.mkdir()
        (mem_dir / "INDEX.md").write_text("# idx\n", encoding="utf-8")
        with pytest.raises(ReleaseChainError, match="inside repository workspace"):
            chain = ReleaseChain(tmp_path / "commits_ws.jsonl", memory_dir=mem_dir)
            chain.initialize(
                strategy_version="v1.0",
                harness_hash=compute_harness_hash("trading/harness", "config/risk_limits.yaml"),
                risk_limits_hash=compute_risk_limits_hash("config/risk_limits.yaml"),
                memory_hash=compute_memory_hash(mem_dir),
                strategy_params={},
            )
    finally:
        planted.unlink(missing_ok=True)

    # 2. Silent auto-generation is unconditionally forbidden when no key is provisioned
    empty_xdg = tmp_path / "empty_xdg"
    empty_xdg.mkdir()
    monkeypatch.delenv(REGISTRY_HMAC_KEY_ENV, raising=False)
    monkeypatch.delenv(REGISTRY_HMAC_KEY_PATH_ENV, raising=False)
    monkeypatch.setenv("XDG_CONFIG_HOME", str(empty_xdg))

    with pytest.raises(ValueError, match="unconditionally forbidden"):
        resolve_registry_hmac_key(create_if_missing=True)
    assert resolve_registry_hmac_key() is None
    with pytest.raises(ValueError, match="not provisioned"):
        require_registry_hmac_key()

    # Write paths fail closed and create ZERO keyfiles
    with pytest.raises(ValueError, match="not provisioned"):
        Registry(tmp_path / "no_key_reg.json").add("EXP-NOKEY", "c", "m", "p", "g", "w", "2027-01-15")

    buckets_s = [f"2026-12-{1 + (i // 4):02d}_B{i % 4}" for i in range(40)]
    cand_s = _make_rollout_dicts(buckets_s, [0.80 if i % 2 == 0 else 1.60 for i in range(40)], prefix="SC", sv="v2.0")
    inc_s = _make_rollout_dicts(buckets_s, [-0.50 for _ in range(40)], prefix="SI", sv="v1.0")
    real_outcome = judge_paired_rollouts(
        cand_rollouts=cand_s, inc_rollouts=inc_s, locked_bucket_ids=buckets_s, kind="improve"
    )
    assert real_outcome.selected is True
    with pytest.raises(ValueError, match="not provisioned"):
        serialize_gate_summary(real_outcome)

    rl = RolloutLogger(db_path=tmp_path / "nk.db", rollouts_dir=tmp_path / "nk_r")
    with pytest.raises(ValueError, match="not provisioned"):
        rl.log_rollout(
            rollout_id="NK-1",
            symbol="WIFUSDT",
            side="BUY",
            entry_price=0.20,
            exit_price=0.21,
            qty=100.0,
            entry_ts_utc=datetime(2026, 12, 1, 1, 0, tzinfo=timezone.utc),
            exit_ts_utc=datetime(2026, 12, 1, 1, 5, tzinfo=timezone.utc),
            exit_reason="TAKE_PROFIT",
            fee_usdt=0.008,
            strategy_version="v1",
            harness_hash="h",
            memory_hash="m",
        )

    mem_dir2 = tmp_path / "mem_nk"
    mem_dir2.mkdir()
    (mem_dir2 / "INDEX.md").write_text("# idx\n", encoding="utf-8")
    chain_nk = ReleaseChain(tmp_path / "commits_nk.jsonl", memory_dir=mem_dir2)
    with pytest.raises(ReleaseChainError, match="not provisioned"):
        chain_nk.initialize(
            strategy_version="v1.0",
            harness_hash=compute_harness_hash("trading/harness", "config/risk_limits.yaml"),
            risk_limits_hash=compute_risk_limits_hash("config/risk_limits.yaml"),
            memory_hash=compute_memory_hash(mem_dir2),
            strategy_params={},
        )
    assert list(empty_xdg.rglob("*")) == []


def test_batch1c_13_external_keyfile_permissions_and_symlink_rejected(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """
    Verify #13 external keyfile hardening:
      - Explicitly provisioned 0600 external keyfile works across Registry & verify_registry_four_gates.
      - Loose permissions (0644 / 0640), keyfile symlink, and symlinked parent directory are rejected fail-closed.
    """
    key_dir = tmp_path / "ext_cfg"
    key_path = key_dir / "registry_hmac.key"
    provisioned = provision_registry_hmac_key(key_path)
    assert provisioned == key_path
    assert stat.S_IMODE(os.lstat(key_path).st_mode) == 0o600

    monkeypatch.delenv(REGISTRY_HMAC_KEY_ENV, raising=False)
    monkeypatch.setenv(REGISTRY_HMAC_KEY_PATH_ENV, str(key_path))

    # Valid 0600 external keyfile succeeds end-to-end
    assert resolve_registry_hmac_key() is not None
    buckets = [f"2026-12-{1 + (i // 4):02d}_B{i % 4}" for i in range(40)]
    reg_path = tmp_path / "reg_ext.json"
    _seed_valid_registry(reg_path, buckets)
    assert verify_registry_four_gates(reg_path) is True

    # Loose group/other permissions (0644 and 0640) rejected fail-closed
    os.chmod(key_path, 0o644)
    with pytest.raises(ValueError, match="Insecure permissions"):
        resolve_registry_hmac_key()
    assert verify_registry_four_gates(reg_path) is False

    os.chmod(key_path, 0o640)
    with pytest.raises(ValueError, match="Insecure permissions"):
        resolve_registry_hmac_key()
    assert verify_registry_four_gates(reg_path) is False

    # Restore 0600 -> succeeds again
    os.chmod(key_path, 0o600)
    assert verify_registry_four_gates(reg_path) is True

    # Symlink keyfile rejected fail-closed
    sym_key = tmp_path / "symlink_key.key"
    sym_key.symlink_to(key_path)
    monkeypatch.setenv(REGISTRY_HMAC_KEY_PATH_ENV, str(sym_key))
    with pytest.raises(ValueError, match="symlink"):
        resolve_registry_hmac_key()
    with pytest.raises(ValueError, match="symlink"):
        provision_registry_hmac_key(sym_key, overwrite=True)
    assert verify_registry_four_gates(reg_path) is False

    # Symlink parent directory rejected fail-closed
    sym_dir = tmp_path / "symlink_dir"
    sym_dir.symlink_to(key_dir)
    monkeypatch.setenv(REGISTRY_HMAC_KEY_PATH_ENV, str(sym_dir / "registry_hmac.key"))
    with pytest.raises(ValueError, match="symlink"):
        resolve_registry_hmac_key()
    assert verify_registry_four_gates(reg_path) is False


def test_batch1c_13_release_chain_wal_hmac_blocks_edit_append_splice_and_gate_tamper(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """
    Verify #13 ReleaseChain commits.jsonl chained HMAC protection:
      - In-place field edit, forged appended JSON line, spliced/deleted middle line,
        tampered persisted gate_summary HMAC, and reload without key ALL raise ReleaseChainError.
    """
    mem_dir = tmp_path / "mem_wal"
    mem_dir.mkdir()
    (mem_dir / "INDEX.md").write_text("# mem\n", encoding="utf-8")
    hh = compute_harness_hash("trading/harness", "config/risk_limits.yaml")
    rlh = compute_risk_limits_hash("config/risk_limits.yaml")
    mh = compute_memory_hash(mem_dir)

    wal_path = tmp_path / "commits.jsonl"
    chain = ReleaseChain(wal_path, memory_dir=mem_dir)
    r0 = chain.initialize(
        strategy_version="v1.0.0",
        harness_hash=hh,
        risk_limits_hash=rlh,
        memory_hash=mh,
        strategy_params={"k": 2.5},
    )

    buckets = [f"2026-12-{1 + (i // 4):02d}_B{i % 4}" for i in range(40)]
    reg_path = tmp_path / "wal_reg.json"
    reg = Registry(reg_path, clock_fn=lambda: datetime(2026, 12, 1, 0, 0, tzinfo=timezone.utc))
    reg.add("EXP-WAL-1", "c", "m", "p", "g", "w", "2027-01-15", paired_tasks=buckets)
    cand = _make_rollout_dicts(
        buckets,
        [0.80 if i % 2 == 0 else 1.60 for i in range(40)],
        prefix="WC",
        sv="v1.1.0",
        hh=hh,
        mh=mh,
        rlh=rlh,
    )
    inc = _make_rollout_dicts(buckets, [-0.50 for _ in range(40)], prefix="WI", sv="v1.0.0", hh=hh, mh=mh, rlh=rlh)
    outcome = judge_paired_rollouts(
        cand_rollouts=cand, inc_rollouts=inc, locked_bucket_ids=buckets, kind="improve", registry_path=reg_path
    )
    assert outcome.selected is True
    r1 = chain.publish(
        parent_id=r0.release_id,
        strategy_version="v1.1.0",
        harness_hash=hh,
        risk_limits_hash=rlh,
        memory_hash=mh,
        strategy_params={"k": 3.0},
        gate_summary=outcome,
    )
    chain.record_reject(
        parent_id=r1.release_id,
        strategy_version="v1.2.0-bad",
        harness_hash=hh,
        risk_limits_hash=rlh,
        memory_hash=mh,
        reasons=["failed_gate"],
    )

    # Baseline clean reload succeeds
    reloaded = ReleaseChain(wal_path, memory_dir=mem_dir)
    assert reloaded.head_id == r1.release_id
    orig_lines = wal_path.read_text(encoding="utf-8").splitlines()
    assert len(orig_lines) == 3

    # Tamper 1: In-place edit on line 1
    t1 = tmp_path / "t1.jsonl"
    rec0 = json.loads(orig_lines[0])
    rec0["notes"] = "tampered_notes"
    assert json.dumps(rec0, sort_keys=True) != orig_lines[0]
    t1.write_text("\n".join([json.dumps(rec0, sort_keys=True), orig_lines[1], orig_lines[2]]) + "\n", encoding="utf-8")
    with pytest.raises(ReleaseChainError, match="wal_hmac"):
        ReleaseChain(t1, memory_dir=mem_dir)

    # Tamper 2: Append forged unauthenticated JSON line (must NOT be silently truncated as torn tail)
    t2 = tmp_path / "t2.jsonl"
    forged_tail = json.dumps({"action": "rollback", "target_release_id": r0.release_id, "reason": "forged"})
    t2.write_text("\n".join(orig_lines + [forged_tail]) + "\n", encoding="utf-8")
    with pytest.raises(ReleaseChainError, match="wal_prev_hmac"):
        ReleaseChain(t2, memory_dir=mem_dir)

    # Tamper 3: Delete middle line (splice) -> breaks wal_prev_hmac on line 3
    t3 = tmp_path / "t3.jsonl"
    t3.write_text("\n".join([orig_lines[0], orig_lines[2]]) + "\n", encoding="utf-8")
    with pytest.raises(ReleaseChainError, match="wal_prev_hmac"):
        ReleaseChain(t3, memory_dir=mem_dir)

    # Tamper 4: Tamper gate_summary inside line 2 and re-sign ONLY with wrong key -> rejected
    t4 = tmp_path / "t4.jsonl"
    rec1 = json.loads(orig_lines[1])
    rec1["gate_summary"]["decision_hmac"] = "0" * 64
    t4.write_text("\n".join([orig_lines[0], json.dumps(rec1, sort_keys=True), orig_lines[2]]) + "\n", encoding="utf-8")
    with pytest.raises(ReleaseChainError, match="wal_hmac"):
        ReleaseChain(t4, memory_dir=mem_dir)

    # Tamper 5: Reload valid WAL with missing external HMAC key -> fails closed
    empty_xdg = tmp_path / "empty_xdg_wal"
    empty_xdg.mkdir()
    monkeypatch.delenv(REGISTRY_HMAC_KEY_ENV, raising=False)
    monkeypatch.delenv(REGISTRY_HMAC_KEY_PATH_ENV, raising=False)
    monkeypatch.setenv("XDG_CONFIG_HOME", str(empty_xdg))
    with pytest.raises(ReleaseChainError, match="external HMAC key missing"):
        ReleaseChain(wal_path, memory_dir=mem_dir)


# ---------------------------------------------------------------------------
# #38: Deleted Losing Rows Anchor, Signed trade_date_cst, Unconditional row_hmac, Boot Clamp
# ---------------------------------------------------------------------------
def test_batch1c_38_deleted_losing_rows_caught_by_chain_and_external_anchor(tmp_path: Path) -> None:
    """
    Verify #38 deleted-row resistance across audit_rollouts_from_db, verify_canary_proof_from_sources,
    KellyGuard boot, and job_0310_recalc_size:
      - Deleting an interior losing row breaks (row_seq, prev_row_hmac) continuity.
      - Deleting a trailing losing row breaks SQLite rollout_chain_anchor.
      - Deleting trailing row + dropping SQLite rollout_chain_anchor is caught by external monotonic anchor.
      - Deleting ALL rows (even after wiping SQLite anchor) is caught by external monotonic anchor.
    """
    buckets = [f"2026-12-{1 + (i // 4):02d}_B{i % 4}" for i in range(40)]
    reg_path = tmp_path / "reg38.json"
    _seed_valid_registry(reg_path, buckets)

    limits = KellyLimits()

    # Attack A: Interior losing row deleted
    db_a = tmp_path / "db_interior.db"
    _seed_rollouts_db(db_a, tmp_path / "r_a", count=40, spread_days=10, losing_indices={5, 39})
    ok_pre, _, _, _, _, n_pre = audit_rollouts_from_db(db_a, limits=limits)
    assert ok_pre is True and n_pre == 40
    proof_pre, _, _ = verify_canary_proof_from_sources(db_a, reg_path, limits)
    assert proof_pre is True

    with sqlite3.connect(db_a) as conn:
        deleted = conn.execute("DELETE FROM rollouts WHERE rollout_id = 'B1C-R-005'").rowcount
        conn.commit()
    assert deleted == 1

    ok_a, reason_a, _, _, _, _ = audit_rollouts_from_db(db_a, limits=limits)
    assert ok_a is False and "rollout_chain_continuity_broken" in reason_a
    proof_a, _, _ = verify_canary_proof_from_sources(db_a, reg_path, limits)
    assert proof_a is False
    kg_a = KellyGuard(limits, db_path=db_a, registry_path=reg_path, execution_mode="sandbox")
    assert kg_a.current_cap_usdt == 0.0 and kg_a.canary_unlocked is False
    with pytest.raises(ValueError, match="tamper audit failed"):
        run_0310_job(
            db_path=db_a,
            registry_path=reg_path,
            now_utc=datetime(2026, 12, 26, 19, 10, tzinfo=timezone.utc),
        )

    # Attack B: Trailing losing row deleted
    db_b = tmp_path / "db_trailing.db"
    _seed_rollouts_db(db_b, tmp_path / "r_b", count=40, spread_days=10, losing_indices={39})
    with sqlite3.connect(db_b) as conn:
        deleted_b = conn.execute("DELETE FROM rollouts WHERE rollout_id = 'B1C-R-039'").rowcount
        conn.commit()
    assert deleted_b == 1
    ok_b, reason_b, _, _, _, _ = audit_rollouts_from_db(db_b, limits=limits)
    assert ok_b is False and "rollout_chain_anchor_mismatch_deleted_rows" in reason_b
    kg_b = KellyGuard(limits, db_path=db_b, registry_path=reg_path, execution_mode="sandbox")
    assert kg_b.current_cap_usdt == 0.0

    # Attack C: Trailing losing row deleted AND SQLite rollout_chain_anchor wiped -> external anchor catches it
    db_c = tmp_path / "db_ext_anchor.db"
    _seed_rollouts_db(db_c, tmp_path / "r_c", count=40, spread_days=10, losing_indices={39})
    ext_anchor_file = rollout_external_anchor_path(db_c)
    assert ext_anchor_file.exists()
    with sqlite3.connect(db_c) as conn:
        conn.execute("DELETE FROM rollouts WHERE rollout_id = 'B1C-R-039'")
        conn.execute("DELETE FROM rollout_chain_anchor")
        conn.commit()
    ok_c, reason_c, _, _, _, _ = audit_rollouts_from_db(db_c, limits=limits)
    assert ok_c is False and "missing_rollout_chain_anchor" in reason_c

    # Attack D: Delete ALL rows AND wipe SQLite anchor -> external monotonic anchor catches complete wipe
    with sqlite3.connect(db_c) as conn:
        conn.execute("DELETE FROM rollouts")
        conn.commit()
    ok_d, reason_d, _, _, _, _ = audit_rollouts_from_db(db_c, limits=limits)
    assert ok_d is False and "rollout_rows_deleted_against_anchor" in reason_d
    kg_d = KellyGuard(limits, db_path=db_c, registry_path=reg_path, execution_mode="sandbox")
    assert kg_d.current_cap_usdt == 0.0


def test_batch1c_38_trade_date_cst_tamper_drop_row_hmac_and_complete_boot_equity_clamp(tmp_path: Path) -> None:
    """
    Verify #38:
      - Rewriting trade_date_cst across 10 days (alone OR together with exit_ts_utc) fails audit & canary proof.
      - Rebuilding rollouts table without `row_hmac` column fails closed in non-live (`sandbox`) mode.
      - Boot equity clamp unconditionally clamps tampered account_state.equity_usdt & current_cap_usdt
        even when canary_unlocked=0 and cap <= $20U.
    """
    buckets = [f"2026-12-{1 + (i // 4):02d}_B{i % 4}" for i in range(40)]
    reg_path = tmp_path / "reg38_b.json"
    _seed_valid_registry(reg_path, buckets)
    limits = KellyLimits()

    # 1. trade_date_cst spoofing across 10 distinct days on a 1-day DB cannot unlock canary
    db_dt = tmp_path / "db_date_tamper.db"
    _seed_rollouts_db(db_dt, tmp_path / "r_dt", count=40, spread_days=1)
    proof_1day, prog_1day, reason_1day = verify_canary_proof_from_sources(db_dt, reg_path, limits)
    assert proof_1day is False and prog_1day.distinct_trade_days == 1 and "insufficient_distinct_days" in reason_1day

    with sqlite3.connect(db_dt) as conn:
        for i in range(40):
            new_day = f"2026-12-{1 + (i % 10):02d}"
            conn.execute("UPDATE rollouts SET trade_date_cst = ? WHERE rollout_id = ?", (new_day, f"B1C-R-{i:03d}"))
        conn.commit()
    ok_dt, reason_dt, _, _, _, _ = audit_rollouts_from_db(db_dt, limits=limits)
    assert ok_dt is False and "tampered_trade_date_cst_mismatch" in reason_dt
    proof_dt, _, _ = verify_canary_proof_from_sources(db_dt, reg_path, limits)
    assert proof_dt is False

    # Even if attacker updates trade_date_cst + trade_date_utc + exit_ts_utc consistently, row_hmac catches it!
    with sqlite3.connect(db_dt) as conn:
        for i in range(40):
            new_day = f"2026-12-{1 + (i % 10):02d}"
            new_exit = f"{new_day}T01:05:00+00:00"
            conn.execute(
                "UPDATE rollouts SET trade_date_cst = ?, trade_date_utc = ?, exit_ts_utc = ? WHERE rollout_id = ?",
                (new_day, new_day, new_exit, f"B1C-R-{i:03d}"),
            )
        conn.commit()
    ok_dt2, reason_dt2, _, _, _, _ = audit_rollouts_from_db(db_dt, limits=limits)
    assert ok_dt2 is False and "tampered_rollout_row_hmac_mismatch" in reason_dt2
    proof_dt2, _, _ = verify_canary_proof_from_sources(db_dt, reg_path, limits)
    assert proof_dt2 is False

    # 2. Dropping `row_hmac` column in NON-LIVE (`sandbox`) mode fails closed
    db_drop = tmp_path / "db_drop_hmac.db"
    _seed_rollouts_db(db_drop, tmp_path / "r_drop", count=5, spread_days=1)
    with sqlite3.connect(db_drop) as conn:
        cols = [r[1] for r in conn.execute("PRAGMA table_info(rollouts)").fetchall() if r[1] != "row_hmac"]
        col_list = ", ".join(cols)
        conn.execute(f"CREATE TABLE rollouts_no_hmac AS SELECT {col_list} FROM rollouts")
        conn.execute("DROP TABLE rollouts")
        conn.execute("ALTER TABLE rollouts_no_hmac RENAME TO rollouts")
        conn.commit()
    ok_drop, reason_drop, _, _, _, _ = audit_rollouts_from_db(db_drop, limits=limits, require_live_execution_mode=False)
    assert ok_drop is False and "missing_required_integrity_columns" in reason_drop and "row_hmac" in reason_drop
    kg_drop = KellyGuard(limits, db_path=db_drop, execution_mode="sandbox")
    assert kg_drop.current_cap_usdt == 0.0 and kg_drop.current_equity_usdt == 0.0

    # 3a. Complete boot equity clamp when NOT unlocked (0 trades, inflated account_state.equity_usdt=999999)
    db_eq0 = init_state_db(tmp_path / "db_eq0.db")
    with sqlite3.connect(db_eq0) as conn:
        conn.execute(
            "INSERT INTO account_state (ts_utc, equity_usdt, allowed_order_cap_usdt, canary_unlocked) "
            "VALUES (?, ?, ?, ?)",
            ("2026-12-26T00:00:00+00:00", 999_999.0, 20.0, 0),
        )
        conn.commit()
    kg_eq0 = KellyGuard(limits, db_path=db_eq0, execution_mode="sandbox")
    assert kg_eq0.current_equity_usdt == pytest.approx(1000.0)
    assert kg_eq0.current_cap_usdt == pytest.approx(20.0)
    with sqlite3.connect(db_eq0) as conn:
        persisted = conn.execute("SELECT equity_usdt, allowed_order_cap_usdt FROM account_state ORDER BY id DESC LIMIT 1").fetchone()
    assert persisted is not None and float(persisted[0]) == pytest.approx(1000.0)

    # 3b. Complete boot equity clamp when NOT unlocked & real losses drop true equity to ~$8 (< $20 canary cap)
    db_eq_loss = tmp_path / "db_eq_loss.db"
    # 10 losing trades each losing ~$99.2 -> total loss ~$992 -> true equity ~$8.0
    _seed_rollouts_db(
        db_eq_loss,
        tmp_path / "r_loss",
        count=10,
        spread_days=2,
        losing_indices=set(range(10)),
        entry_price=1.00,
        loss_exit=0.504,  # -0.496 * 200 = -99.20 gross - 0.008 fee = -99.208/trade
        qty=200.0,
    )
    ok_l, _, recomp_eq, _, _, _ = audit_rollouts_from_db(db_eq_loss, limits=limits)
    assert ok_l is True and 7.0 <= recomp_eq <= 8.5
    with sqlite3.connect(db_eq_loss) as conn:
        conn.execute(
            "INSERT INTO account_state (ts_utc, equity_usdt, allowed_order_cap_usdt, canary_unlocked) "
            "VALUES (?, ?, ?, ?)",
            ("2026-12-26T00:00:00+00:00", 1000.0, 20.0, 0),
        )
        conn.commit()
    kg_loss = KellyGuard(limits, db_path=db_eq_loss, execution_mode="sandbox")
    assert kg_loss.current_equity_usdt == pytest.approx(recomp_eq, abs=1e-4)
    assert kg_loss.current_cap_usdt == pytest.approx(recomp_eq, abs=1e-4)
    assert kg_loss.current_cap_usdt < 20.0


# ---------------------------------------------------------------------------
# #12: DSR CV/SR Caps, Kurtosis Floor, Default registry_path, Legacy Trials Reset
# ---------------------------------------------------------------------------
def test_batch1c_12_dsr_cv_sr_caps_kurtosis_floor_default_registry_and_legacy_trials_reset(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """
    Verify #12:
      - Near-constant series (CV=1.01% SR~96.5, CV=5% SR~20, CV=15% SR~6.67) fail DSR even at n_trials=1.
      - compute_deflated_sharpe_ratio floors kurtosis at Gaussian 3.0 (kurtosis=1.0 cannot shrink sr_std).
      - judge_paired_rollouts default registry_path binds to DEFAULT_REGISTRY_PATH (never silently n_trials=1),
        rejects registry_path=None without n_trials, and rejects weakening below default registry trials.
      - Stripping row_integrity_hmac to reset trials_count on a non-selected row raises ValueError;
        deleting a failed row or rolling back trials_count even with valid HMAC is caught by external anchor.
    """
    import rsi_core.judge as judge_mod

    # 1. Kurtosis floor in statistics.py
    r_k1 = compute_deflated_sharpe_ratio(observed_sr=2.0, n_obs=40, n_trials=5, skewness=0.0, kurtosis=1.0)
    r_k3 = compute_deflated_sharpe_ratio(observed_sr=2.0, n_obs=40, n_trials=5, skewness=0.0, kurtosis=3.0)
    assert r_k1.sr_std == pytest.approx(r_k3.sr_std)
    assert r_k1.dsr == pytest.approx(r_k3.dsr)

    # 2. CV = 1.01% (SR~96.5), CV = 5%, CV = 15% ALL fail DSR fail-closed even at n_trials=1
    buckets = [f"2026-12-{1 + (i // 4):02d}_B{i % 4}" for i in range(40)]
    inc = _make_rollout_dicts(buckets, [-0.50 for _ in range(40)], prefix="DI", sv="v1.0.0")
    reg_1 = tmp_path / "reg_1trial.json"
    Registry(reg_1, clock_fn=lambda: datetime(2026, 12, 1, 0, 0, tzinfo=timezone.utc)).add(
        "EXP-DSR-1", "c", "m", "p", "g", "w", "2027-01-15", paired_tasks=buckets
    )

    for delta in (0.0101, 0.05, 0.15):
        cand_narrow = _make_rollout_dicts(
            buckets,
            [1.0 - delta if i % 2 == 0 else 1.0 + delta for i in range(40)],
            prefix=f"DC-{delta}",
            sv="v2.0.0",
        )
        out_narrow = judge_paired_rollouts(
            cand_rollouts=cand_narrow,
            inc_rollouts=inc,
            locked_bucket_ids=buckets,
            kind="improve",
            registry_path=reg_1,
        )
        assert out_narrow.gates["deflated_sharpe_passed"] is False
        assert out_narrow.selected is False

    # 3. Default registry_path fail-closed binding (never silently falls back to n_trials=1)
    reg_60 = tmp_path / "reg_60trials.json"
    r60 = Registry(reg_60, clock_fn=lambda: datetime(2026, 12, 1, 0, 0, tzinfo=timezone.utc))
    r60.add("EXP-60", "c", "m", "p", "g", "w", "2027-01-15", paired_tasks=buckets)
    for k in range(60):
        r60.record_trial("EXP-60", f"t{k}")

    cand_real = _make_rollout_dicts(buckets, [0.80 if i % 2 == 0 else 1.60 for i in range(40)], prefix="DR", sv="v2.0.0")
    monkeypatch.setattr(judge_mod, "DEFAULT_REGISTRY_PATH", str(reg_60))

    # Omitting registry_path automatically reads DEFAULT_REGISTRY_PATH (n_trials=60)
    out_default = judge_paired_rollouts(cand_rollouts=cand_real, inc_rollouts=inc, locked_bucket_ids=buckets)
    assert out_default.selector_details["deflated_sharpe"]["n_trials"] == 60

    # registry_path=None without explicit n_trials raises ValueError
    with pytest.raises(ValueError, match="registry_path=None"):
        judge_paired_rollouts(cand_rollouts=cand_real, inc_rollouts=inc, locked_bucket_ids=buckets, registry_path=None)

    # registry_path=None with n_trials=1 < authoritative default registry (60) raises ValueError
    with pytest.raises(ValueError, match="cannot weaken authoritative"):
        judge_paired_rollouts(
            cand_rollouts=cand_real,
            inc_rollouts=inc,
            locked_bucket_ids=buckets,
            registry_path=None,
            n_trials=1,
        )

    # Missing DEFAULT_REGISTRY_PATH fails closed (never defaults to n_trials=1)
    monkeypatch.setattr(judge_mod, "DEFAULT_REGISTRY_PATH", str(tmp_path / "nonexistent_registry.json"))
    with pytest.raises(ValueError, match="Default registry_path does not exist"):
        judge_paired_rollouts(cand_rollouts=cand_real, inc_rollouts=inc, locked_bucket_ids=buckets)

    # 4. Legacy-downgrade trials reset & row deletion blocked by HMAC + external monotonic anchor
    reg_hist = tmp_path / "reg_hist.json"
    rh = Registry(reg_hist, clock_fn=lambda: datetime(2026, 12, 1, 0, 0, tzinfo=timezone.utc))
    rh.add("EXP-FAIL-1", "c", "m", "p", "g", "w", "2027-01-15")
    for k in range(15):
        rh.record_trial("EXP-FAIL-1", f"trial_{k}")
    rh.add("EXP-FAIL-2", "c", "m", "p", "g", "w", "2027-01-15")
    assert Registry(reg_hist).total_trials() == 16

    # 4a. Strip row_integrity_hmac + reset trials_count=0 on non-selected row -> rejected
    raw_rows = json.loads(reg_hist.read_text(encoding="utf-8"))
    t_strip = json.loads(json.dumps(raw_rows))
    t_strip[0]["trials_count"] = 0
    t_strip[0]["trials_log"] = []
    t_strip[0].pop("row_integrity_hmac", None)
    t_strip[0]["row_integrity_sha256"] = Registry._row_integrity_sha256(t_strip[0])
    reg_hist.write_text(json.dumps(t_strip, indent=2), encoding="utf-8")
    with pytest.raises(ValueError, match="missing keyed row_integrity_hmac"):
        Registry(reg_hist)

    # 4b. Even with validly re-signed row_integrity_hmac, rolling back trials_count is caught by external anchor!
    key = require_registry_hmac_key()
    t_rollback = json.loads(json.dumps(raw_rows))
    t_rollback[0]["trials_count"] = 1
    t_rollback[0]["trials_log"] = t_rollback[0]["trials_log"][:1]
    h_rb = Registry._row_integrity_sha256(t_rollback[0])
    t_rollback[0]["row_integrity_sha256"] = h_rb
    t_rollback[0]["row_integrity_hmac"] = Registry._row_integrity_hmac(h_rb, hmac_key=key)
    reg_hist.write_text(json.dumps(t_rollback, indent=2), encoding="utf-8")
    with pytest.raises(ValueError, match="rolled back|trials history reset"):
        Registry(reg_hist)

    # 4c. Deleting EXP-FAIL-2 from registry.json (even though remaining row is intact) is caught by external anchor!
    t_del = [raw_rows[0]]
    reg_hist.write_text(json.dumps(t_del, indent=2), encoding="utf-8")
    with pytest.raises(ValueError, match="historical experiment rows deleted"):
        Registry(reg_hist)


# ---------------------------------------------------------------------------
# #16a: Allowlist for explicit/fallback 0.0, Bounded max_rate_age_ms, Crash-Resilient expected_funding
# ---------------------------------------------------------------------------
def test_batch1c_16a_funding_allowlist_max_age_and_crash_resilient_expected_funding(tmp_path: Path) -> None:
    """
    Verify #16a:
      - Arbitrary fallback_rate_source/explicit_rate_source AND unverified 0.0 rate raise ValueError;
        only `binance_funding_rate_verified_zero` permits 0.0.
      - Unbounded max_rate_age_ms (> 1 funding interval) raises ValueError in both compute_position_funding
        and estimate_expected_funding.
      - expected_funding_usdt & expected_funding_json are persisted to SQLite `positions` at entry and
        survive a process crash + recover_open_positions() before finalize_exit_with_status().
    """
    db_path = init_state_db(tmp_path / "f16a.db")
    ft = FundingTracker(db_path)
    entry_ts = datetime(2026, 12, 1, 7, 50, tzinfo=timezone.utc)
    exit_ts = datetime(2026, 12, 1, 8, 10, tzinfo=timezone.utc)
    entry_ms = int(entry_ts.timestamp() * 1000)
    exit_ms = int(exit_ts.timestamp() * 1000)

    # 1. Non-allowlisted source and unverified 0.0 rejected in BOTH compute & estimate
    with pytest.raises(ValueError, match="ALLOWED_FUNDING_RATE_FALLBACK_SOURCES"):
        ft.compute_position_funding(
            symbol="WIFUSDT",
            side="BUY",
            notional_usdt=20.0,
            entry_ts_ms=entry_ms,
            exit_ts_ms=exit_ms,
            fallback_rate=0.0001,
            fallback_rate_source="arbitrary_made_up_source",
        )
    with pytest.raises(ValueError, match="binance_funding_rate_verified_zero"):
        ft.compute_position_funding(
            symbol="WIFUSDT",
            side="BUY",
            notional_usdt=20.0,
            entry_ts_ms=entry_ms,
            exit_ts_ms=exit_ms,
            fallback_rate=0.0,
            fallback_rate_source="binance_funding_rate_api",
        )
    with pytest.raises(ValueError, match="ALLOWED_FUNDING_RATE_FALLBACK_SOURCES"):
        ft.estimate_expected_funding(
            symbol="WIFUSDT",
            side="BUY",
            notional_usdt=20.0,
            entry_ts_ms=entry_ms,
            expected_hold_minutes=30,
            explicit_rate=0.0,
            explicit_rate_source="custom_bypass_name",
        )
    with pytest.raises(ValueError, match="binance_funding_rate_verified_zero"):
        ft.estimate_expected_funding(
            symbol="WIFUSDT",
            side="BUY",
            notional_usdt=20.0,
            entry_ts_ms=entry_ms,
            expected_hold_minutes=30,
            explicit_rate=0.0,
            explicit_rate_source="binance_funding_rate_api",
        )

    # Verified zero source is explicitly permitted
    cf_zero, _ = ft.compute_position_funding(
        symbol="WIFUSDT",
        side="BUY",
        notional_usdt=20.0,
        entry_ts_ms=entry_ms,
        exit_ts_ms=exit_ms,
        fallback_rate=0.0,
        fallback_rate_source="binance_funding_rate_verified_zero",
    )
    assert cf_zero == 0.0

    # 2. Unbounded max_rate_age_ms rejected in BOTH compute & estimate
    with pytest.raises(ValueError, match="max_rate_age_ms"):
        ft.compute_position_funding(
            symbol="WIFUSDT",
            side="BUY",
            notional_usdt=20.0,
            entry_ts_ms=entry_ms,
            exit_ts_ms=exit_ms,
            max_rate_age_ms=10**12,
        )
    with pytest.raises(ValueError, match="max_rate_age_ms"):
        ft.estimate_expected_funding(
            symbol="WIFUSDT",
            side="BUY",
            notional_usdt=20.0,
            entry_ts_ms=entry_ms,
            expected_hold_minutes=30,
            max_rate_age_ms=(8 * 3_600_000) + 1,
        )

    # 3. Crash-before-exit persistence: expected_funding survives simulator destruction & FSM recovery
    sim_dir = tmp_path / "crash_sim"
    sim, fsm1, _coord1, _logger1, ft1 = _build_simulator(sim_dir)
    base = datetime(2026, 12, 1, 7, 30, tzinfo=timezone.utc)
    # Seed mark_price with non-zero funding rate + fresh low ADL risk before entry
    sim.process_event(ReplayEvent(base + timedelta(minutes=15), "adl_risk", "WIFUSDT", {"adl_risk": "low"}))
    sim.process_event(
        ReplayEvent(
            base + timedelta(minutes=19),
            "mark_price",
            "WIFUSDT",
            {"mark_price": 0.2000, "funding_rate": 0.0005, "event_time_ms": int((base + timedelta(minutes=19)).timestamp() * 1000)},
        )
    )
    _warmup_and_trigger_entry(sim, base, trigger_offset_min=20)
    # Strict Mode A fill after 250ms latency
    t_fill = base + timedelta(minutes=20, milliseconds=500)
    sim.process_event(
        ReplayEvent(
            t_fill,
            "agg_trade",
            "WIFUSDT",
            {"price": 0.1940, "qty": 500.0, "is_buyer_maker": True},
        )
    )
    assert len(sim._open_positions) == 1
    rid = next(iter(sim._open_positions))
    pre_crash_pos = fsm1.get_fresh(rid)
    assert pre_crash_pos is not None
    assert pre_crash_pos.state == PositionState.IN_POSITION
    assert pre_crash_pos.expected_funding_usdt is not None
    assert pre_crash_pos.expected_funding_usdt < 0.0  # LONG crosses 08:00 UTC with +0.05% funding
    assert pre_crash_pos.expected_funding_json != ""
    pre_crash_exp = pre_crash_pos.expected_funding_usdt

    # Simulate abrupt process crash: destroy simulator & in-memory coordinator completely
    sim_db = fsm1.db_path
    sim_rdir = sim_dir / "rollouts"
    del sim, fsm1, _coord1, _logger1, ft1

    # Restart fresh process from the same SQLite DB
    ft2 = FundingTracker(sim_db)
    fsm2 = PositionStateMachineStore(sim_db)
    logger2 = RolloutLogger(db_path=sim_db, rollouts_dir=sim_rdir, funding_tracker=ft2)
    kg2 = KellyGuard(KellyLimits(), db_path=sim_db, execution_mode="sandbox")
    cg2 = CorrelationGuard(CorrelationLimits(), db_path=sim_db)
    og2 = OrderGuard(
        limits=OrderGuardLimits(live_capital_unlocked=False),
        kelly_guard=kg2,
        correlation_guard=cg2,
        execution_mode=ExecutionMode.SANDBOX,
        exchange_verifier=SandboxModeVerifier(),
    )
    coord2 = StrategyExecutionCoordinator(
        order_guard=og2,
        fsm_store=fsm2,
        rollout_logger=logger2,
        strategy_version="v1.0.0",
        memory_hash="mh_sim",
        risk_limits_hash="rlh_sim",
    )
    t_recover = base + timedelta(minutes=25)
    recov = fsm2.recover_open_positions(now_utc=t_recover)
    assert any(p.rollout_id == rid for p in recov.recovered_positions)
    recovered_pos = fsm2.get(rid)
    assert recovered_pos is not None
    assert recovered_pos.expected_funding_usdt == pytest.approx(pre_crash_exp)

    # Finalize exit AFTER recovery WITHOUT passing expected_funding in metadata -> auto-restored!
    rec, _ = coord2.finalize_exit_with_status(
        rollout_id=rid,
        exit_price=0.2010,
        exit_ts_utc=t_recover + timedelta(minutes=1),
        exit_reason="TAKE_PROFIT",
        fee_usdt=0.008,
        metadata={},
    )
    assert "expected_funding_at_entry" in rec.metadata
    assert float(rec.metadata["expected_funding_at_entry"]["expected_settlement_funding_usdt"]) == pytest.approx(pre_crash_exp)
    with sqlite3.connect(sim_db) as conn:
        row = conn.execute(
            "SELECT expected_funding_usdt, expected_funding_json FROM rollouts WHERE rollout_id = ?",
            (rid,),
        ).fetchone()
    assert row is not None
    assert float(row[0]) == pytest.approx(pre_crash_exp)
    assert json.loads(str(row[1]))["expected_settlement_funding_usdt"] == pytest.approx(pre_crash_exp)


# ---------------------------------------------------------------------------
# #17: Simulator ADL Cache Sync, Invalid Eviction, and Bounded max_age_sec
# ---------------------------------------------------------------------------
def test_batch1c_17_simulator_adl_cache_sync_invalid_eviction_and_max_age_cap(tmp_path: Path) -> None:
    """
    Verify #17:
      - Simulator local ADL cache clears in lockstep when full_snapshot=True arrives via adl_risk event
        OR when funding_tracker.update_adl_risk_ratings(..., full_snapshot=True) clears externally.
      - Invalid ADL ratings ('extreme') in funding_tracker, adl_risk single/batch events, and mark_price
        events immediately evict any prior cached 'low' rating so subsequent entry is blocked fail-closed.
      - Unbounded max_age_sec (> 3600s) raises ValueError in FundingTracker.get_adl_risk_rating and
        ModeAExecutionSimulator.__init__.
    """
    base = datetime(2026, 12, 1, 0, 0, tzinfo=timezone.utc)

    # 1. max_age_sec hard ceiling enforced in both FundingTracker and ModeAExecutionSimulator
    ft_cap = FundingTracker(init_state_db(tmp_path / "adl_cap.db"))
    ft_cap.update_adl_risk_ratings({"WIFUSDT": "low"}, updated_at_utc=base)
    with pytest.raises(ValueError, match="max_age_sec"):
        ft_cap.get_adl_risk_rating("WIFUSDT", now_utc=base, max_age_sec=1e9)
    with pytest.raises(ValueError, match="max_age_sec"):
        ft_cap.get_adl_risk_rating("WIFUSDT", now_utc=base, max_age_sec=HARD_MAX_ADL_RISK_AGE_SEC + 1.0)
    with pytest.raises(ValueError, match="max_age_sec"):
        _build_simulator(tmp_path / "sim_bad_age", adl_risk_max_age_sec=1e9)

    def _assert_adl_blocked(sim: ModeAExecutionSimulator) -> None:
        assert len(sim._resting_orders) == 0
        assert any(
            "perpetual_tail_risk_blocked" in b["reason"]
            and "adl" in b["reason"].lower()
            and b["adl_risk_rating"] is None
            for b in sim.blocked_tail_risk_entries
        ), f"Expected ADL fail-closed block, got {sim.blocked_tail_risk_entries}"

    # 2a. full_snapshot=True via adl_risk event clears simulator local cache -> entry blocked
    sim1, _, _, _, _ = _build_simulator(tmp_path / "sim1")
    sim1.process_event(ReplayEvent(base + timedelta(minutes=15), "adl_risk", "WIFUSDT", {"adl_risk": "low"}))
    sim1.process_event(
        ReplayEvent(base + timedelta(minutes=16), "adl_risk", "ALL", {"ratings": {}, "full_snapshot": True})
    )
    _warmup_and_trigger_entry(sim1, base, trigger_offset_min=20)
    _assert_adl_blocked(sim1)

    # 2b. External funding_tracker full_snapshot=True clears simulator local cache in lockstep!
    sim2, _, _, _, ft2 = _build_simulator(tmp_path / "sim2")
    sim2.process_event(ReplayEvent(base + timedelta(minutes=15), "adl_risk", "WIFUSDT", {"adl_risk": "low"}))
    assert "WIFUSDT" in sim2._adl_risk_by_symbol
    ft2.update_adl_risk_ratings({}, updated_at_utc=base + timedelta(minutes=16), full_snapshot=True)
    _warmup_and_trigger_entry(sim2, base, trigger_offset_min=20)
    assert "WIFUSDT" not in sim2._adl_risk_by_symbol
    _assert_adl_blocked(sim2)

    # 3a. Invalid rating in funding_tracker.update_adl_risk_ratings evicts prior cached 'low'
    ft_ev = FundingTracker(init_state_db(tmp_path / "adl_ev.db"))
    ft_ev.update_adl_risk_ratings({"WIFUSDT": "low"}, updated_at_utc=base)
    assert ft_ev.get_adl_risk_rating("WIFUSDT", now_utc=base) == "low"
    with pytest.raises(ValueError, match="Invalid ADL rating"):
        ft_ev.update_adl_risk_ratings({"WIFUSDT": "extreme"}, updated_at_utc=base + timedelta(minutes=1))
    assert ft_ev.get_adl_risk_rating("WIFUSDT", now_utc=base + timedelta(minutes=1)) is None

    # 3b. Invalid rating in single adl_risk event evicts prior cached 'low' -> entry blocked
    sim3, _, _, _, _ = _build_simulator(tmp_path / "sim3")
    sim3.process_event(ReplayEvent(base + timedelta(minutes=15), "adl_risk", "WIFUSDT", {"adl_risk": "low"}))
    with pytest.raises(ValueError, match="evicted fail-closed"):
        sim3.process_event(ReplayEvent(base + timedelta(minutes=16), "adl_risk", "WIFUSDT", {"adl_risk": "extreme"}))
    _warmup_and_trigger_entry(sim3, base, trigger_offset_min=20)
    _assert_adl_blocked(sim3)

    # 3c. Invalid rating in batch adl_risk event evicts prior cached 'low' -> entry blocked
    sim4, _, _, _, _ = _build_simulator(tmp_path / "sim4")
    sim4.process_event(ReplayEvent(base + timedelta(minutes=15), "adl_risk", "WIFUSDT", {"adl_risk": "low"}))
    with pytest.raises(ValueError, match="evicted fail-closed"):
        sim4.process_event(
            ReplayEvent(
                base + timedelta(minutes=16),
                "adl_risk",
                "ALL",
                {"ratings": {"WIFUSDT": "extreme"}, "full_snapshot": False},
            )
        )
    _warmup_and_trigger_entry(sim4, base, trigger_offset_min=20)
    _assert_adl_blocked(sim4)

    # 3d. Invalid rating in mark_price event evicts prior cached 'low' -> entry blocked
    sim5, _, _, _, _ = _build_simulator(tmp_path / "sim5")
    sim5.process_event(ReplayEvent(base + timedelta(minutes=15), "adl_risk", "WIFUSDT", {"adl_risk": "low"}))
    sim5.process_event(
        ReplayEvent(
            base + timedelta(minutes=16),
            "mark_price",
            "WIFUSDT",
            {"mark_price": 0.2000, "adl_risk": "extreme"},
        )
    )
    _warmup_and_trigger_entry(sim5, base, trigger_offset_min=20)
    _assert_adl_blocked(sim5)


# ---------------------------------------------------------------------------
# #18: Live OrderGuard Rejects testnet.binancefuture.com Verifier
# ---------------------------------------------------------------------------
def test_batch1c_18_live_order_guard_rejects_testnet_binance_url(tmp_path: Path) -> None:
    """
    Verify #18:
      - ALLOWED_LIVE_BINANCE_FUTURES_REST_URLS contains ONLY https://fapi.binance.com.
      - BinanceFuturesModeVerifier pointed at https://testnet.binancefuture.com has
        uses_authoritative_transport=False and is rejected by OrderGuard in BOTH LIVE_CANARY
        and LIVE_PRODUCTION modes.
      - Mainnet verifier (https://fapi.binance.com) with default transport is accepted.
    """
    assert ALLOWED_LIVE_BINANCE_FUTURES_REST_URLS == frozenset({"https://fapi.binance.com"})

    testnet_verifier = BinanceFuturesModeVerifier(
        api_key="test_key",
        api_secret="test_secret",
        base_url="https://testnet.binancefuture.com",
    )
    assert testnet_verifier.uses_authoritative_transport is False

    mainnet_verifier = BinanceFuturesModeVerifier(
        api_key="live_key",
        api_secret="live_secret",
        base_url="https://fapi.binance.com",
    )
    assert mainnet_verifier.uses_authoritative_transport is True

    db_path = init_state_db(tmp_path / "og18.db")
    for live_mode in (ExecutionMode.LIVE_CANARY, ExecutionMode.LIVE_PRODUCTION):
        kg = KellyGuard(KellyLimits(), db_path=db_path, execution_mode=live_mode.value)
        cg = CorrelationGuard(CorrelationLimits(), db_path=db_path)
        with pytest.raises(ValueError, match="mainnet"):
            OrderGuard(
                limits=OrderGuardLimits(live_capital_unlocked=True),
                kelly_guard=kg,
                correlation_guard=cg,
                execution_mode=live_mode,
                exchange_verifier=testnet_verifier,
            )

        # Mainnet verifier with authoritative transport constructs cleanly
        og_ok = OrderGuard(
            limits=OrderGuardLimits(live_capital_unlocked=True),
            kelly_guard=kg,
            correlation_guard=cg,
            execution_mode=live_mode,
            exchange_verifier=mainnet_verifier,
        )
        assert og_ok.execution_mode == live_mode
