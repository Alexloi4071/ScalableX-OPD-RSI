"""
R10 Adversarial Red->Green tests for Operational Hardening:
  1. PurePythonScheduler: exception isolation (1 failing job doesn't kill other jobs or crash tick),
     mark-done-only-after-success (failed daily job retries), persistent dedup across restarts,
     and missed-minute catch-up window.
  2. job_bad_rollout_review: persistent invalid-attempt quarantine + cooldown stops the 5-minute
     Codex budget-burning loop and alerts humans.
  3. job_0310_recalc_size: automatically resolves real four_gates_passed from registry/commits
     (never stuck permanently False when called by scheduler) and alerts when canary count/days
     are met but gates are still unmet.
  4. scripts/backup_state.py: restore rejects non-allowlisted repo code paths (.py / .env / .git),
     rejects overwrite of existing state.db without confirm_overwrite=True, rejects restore while
     engine PID lock is active, rejects symlinks, and verifies optional HMAC signature.
  5. ops/systemd/*.service: recorder has ZERO .env secret distribution, and all 5 systemd units
     have security hardening directives (NoNewPrivileges, ProtectSystem, PrivateTmp, UMask).
  6. PROGRESS.md honestly separates unit-tested R1-R10 completion from live-pending A2/C2/F1/F2.
"""

from __future__ import annotations

import hashlib
import json
import os
import tarfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from ops.scheduler import CST, PurePythonScheduler, SchedulerConfig


@pytest.mark.asyncio
async def test_r10_scheduler_exception_isolation_persistent_dedup_and_catchup(tmp_path: Path) -> None:
    state_file = tmp_path / "scheduler_state.json"
    calls: list[str] = []
    fail_universe = True

    def _universe():
        calls.append("universe_attempt")
        if fail_universe:
            raise RuntimeError("transient_network_error")
        calls.append("universe_ok")

    def _infra():
        calls.append("infra_ok")

    cfg = SchedulerConfig(
        universe_refresh_utc="00:05",
        infra_watch_cst="08:05",  # same instant as 00:05 UTC!
    )
    sched1 = PurePythonScheduler.from_config(
        cfg,
        handlers={"universe_refresh": _universe, "infra_watch": _infra},
        state_path=state_file,
        catch_up_window_minutes=10,
    )

    # 1. universe_refresh throws -> MUST NOT crash tick, MUST still run infra_watch!
    t0 = datetime(2026, 12, 25, 0, 5, tzinfo=timezone.utc)
    fired1 = await sched1.tick(t0)
    assert "infra_watch" in fired1
    assert "universe_refresh" not in fired1  # failed, NOT marked succeeded!
    assert "infra_ok" in calls
    assert "universe_refresh" in sched1.last_errors

    # 2. Restart scheduler 3 minutes later (00:08 UTC, missed 00:05 exact minute):
    #    - infra_watch MUST NOT double-fire (loaded from persistent state_file!)
    #    - universe_refresh MUST catch up and succeed now that transient error cleared!
    fail_universe = False
    sched2 = PurePythonScheduler.from_config(
        cfg,
        handlers={"universe_refresh": _universe, "infra_watch": _infra},
        state_path=state_file,
        catch_up_window_minutes=10,
    )
    fired2 = await sched2.tick(t0 + timedelta(minutes=3))
    assert fired2 == ["universe_refresh"]
    assert calls.count("infra_ok") == 1
    assert calls.count("universe_ok") == 1

    # 3. Another restart 1 minute later -> NEITHER fires again!
    sched3 = PurePythonScheduler.from_config(
        cfg,
        handlers={"universe_refresh": _universe, "infra_watch": _infra},
        state_path=state_file,
        catch_up_window_minutes=10,
    )
    assert await sched3.tick(t0 + timedelta(minutes=4)) == []


def test_r10_bad_rollout_invalid_quarantines_after_limit_stopping_budget_burn(tmp_path: Path) -> None:
    from jobs import job_bad_rollout_review
    from rsi_core.diagnosis import DiagnosisResult
    from trading.harness.rollout_logger import RolloutLogger

    db_path = tmp_path / "state.db"
    rollouts_dir = tmp_path / "rollouts"
    rl = RolloutLogger(db_path=db_path, rollouts_dir=rollouts_dir)
    rl.log_rollout(
        rollout_id="RO-INVALID-LOOP",
        symbol="WIFUSDT",
        side="BUY",
        entry_price=1.0,
        exit_price=0.95,
        qty=20.0,  # -$1.00 -> bad bucket
        entry_ts_utc=datetime(2026, 12, 24, 1, 0, tzinfo=timezone.utc),
        exit_ts_utc=datetime(2026, 12, 24, 1, 20, tzinfo=timezone.utc),
        exit_reason="HARD_STOP",
        fee_usdt=0.02,
        strategy_version="v1.0.0",
        harness_hash="h1",
        memory_hash="m1",
    )

    bridge_calls = 0

    class _AlwaysInvalidBridge:
        def diagnose_bad_rollout(self, **kwargs):
            nonlocal bridge_calls
            bridge_calls += 1
            return DiagnosisResult(
                episode_id=str(kwargs.get("episode_id", "RO-INVALID-LOOP")),
                status="invalid",
                diagnosis=None,
                attempts=2,
                input_tokens=500,
                output_tokens=500,
                cost_usd="unrecorded",
                prompt_sha256="a",
                schema_sha256="b",
                input_sha256="c",
                raw_reply="not valid json",
            )

    t0 = datetime(2026, 12, 24, 2, 0, tzinfo=timezone.utc)
    # Run 1: invalid attempt 1 recorded
    out1 = job_bad_rollout_review.run_job(
        bridge=_AlwaysInvalidBridge(),  # type: ignore[arg-type]
        db_path=db_path,
        rollouts_dir=rollouts_dir,
        postmortems_dir=tmp_path / "pm",
        memory_dir=tmp_path / "mem",
        distill_out=tmp_path / "distill.jsonl",
        now_utc=t0,
        max_invalid_attempts=2,
        invalid_retry_cooldown_sec=3600,
    )
    assert out1[0].status == "invalid"
    assert bridge_calls == 1

    # Run 2 (5 minutes later, inside 1h cooldown): MUST SKIP without calling Codex!
    out2 = job_bad_rollout_review.run_job(
        bridge=_AlwaysInvalidBridge(),  # type: ignore[arg-type]
        db_path=db_path,
        rollouts_dir=rollouts_dir,
        postmortems_dir=tmp_path / "pm",
        memory_dir=tmp_path / "mem",
        distill_out=tmp_path / "distill.jsonl",
        now_utc=t0 + timedelta(minutes=5),
        max_invalid_attempts=2,
        invalid_retry_cooldown_sec=3600,
    )
    assert out2 == []
    assert bridge_calls == 1, "Invalid rollout burned Codex budget again within 5-minute cooldown!"

    # Run 3 (after cooldown): attempt 2 fails -> quarantined (reviewed=-1), NEVER retried again!
    out3 = job_bad_rollout_review.run_job(
        bridge=_AlwaysInvalidBridge(),  # type: ignore[arg-type]
        db_path=db_path,
        rollouts_dir=rollouts_dir,
        postmortems_dir=tmp_path / "pm",
        memory_dir=tmp_path / "mem",
        distill_out=tmp_path / "distill.jsonl",
        now_utc=t0 + timedelta(hours=2),
        max_invalid_attempts=2,
        invalid_retry_cooldown_sec=3600,
    )
    assert out3[0].status == "quarantined"
    assert bridge_calls == 2

    # Run 4 (next day): quarantined rollout is no longer re-queued -> 0 calls!
    out4 = job_bad_rollout_review.run_job(
        bridge=_AlwaysInvalidBridge(),  # type: ignore[arg-type]
        db_path=db_path,
        rollouts_dir=rollouts_dir,
        postmortems_dir=tmp_path / "pm",
        memory_dir=tmp_path / "mem",
        distill_out=tmp_path / "distill.jsonl",
        now_utc=t0 + timedelta(days=1),
        max_invalid_attempts=2,
        invalid_retry_cooldown_sec=3600,
    )
    assert out4 == []
    assert bridge_calls == 2


def test_r10_job_0310_resolves_real_four_gates_from_registry(tmp_path: Path) -> None:
    from jobs import job_0310_recalc_size
    from trading.harness.rollout_logger import RolloutLogger

    db_path = tmp_path / "state.db"
    rl = RolloutLogger(db_path=db_path, rollouts_dir=tmp_path / "ro")
    base_dt = datetime(2026, 12, 1, 1, 0, tzinfo=timezone.utc)
    # 50 trades across 12+ days with 74% win rate (+0.61% win, -1.64% loss -> positive Kelly > $20)
    for i in range(50):
        dt_e = base_dt + timedelta(hours=6 * i)
        is_win = i < 37
        rl.log_rollout(
            rollout_id=f"R-GATE-{i}",
            symbol="WIFUSDT",
            side="BUY",
            entry_price=1.0,
            exit_price=1.0065 if is_win else 0.9850,
            qty=20.0,
            entry_ts_utc=dt_e,
            exit_ts_utc=dt_e + timedelta(minutes=10),
            exit_reason="TAKE_PROFIT" if is_win else "HARD_STOP",
            fee_usdt=20.0 * (0.0004 if is_win else 0.0014),
            strategy_version="v1.1.0",
            harness_hash="h1",
            memory_hash="m1",
        )

    from rsi_core.judge import judge_paired_rollouts
    from rsi_core.registry import Registry

    # S8-2: Produce an authentic judge_paired_rollouts() GateEvaluationOutcome and persist via Registry
    locked_buckets = [f"2026-12-{1 + (i // 4):02d}_B{i % 4}" for i in range(40)]
    cand_rollouts = [
        {
            "rollout_id": f"C-{i}",
            "symbol": "WIFUSDT" if i % 2 == 0 else "PEPEUSDT",
            "trade_date_utc": f"2026-12-{1 + (i // 4):02d}",
            "bucket_window_id": bid,
            "net_pnl_usdt": 1.10 if i % 2 == 0 else 1.30,
            "strategy_version": "v1.1.0",
            "harness_hash": "h1",
            "memory_hash": "m1",
        }
        for i, bid in enumerate(locked_buckets)
    ]
    inc_rollouts = [
        {
            "rollout_id": f"I-{i}",
            "symbol": "WIFUSDT" if i % 2 == 0 else "PEPEUSDT",
            "trade_date_utc": f"2026-12-{1 + (i // 4):02d}",
            "bucket_window_id": bid,
            "net_pnl_usdt": -0.30,
            "strategy_version": "v1.0.0",
            "harness_hash": "h1",
            "memory_hash": "m1",
        }
        for i, bid in enumerate(locked_buckets)
    ]
    genuine_outcome = judge_paired_rollouts(
        cand_rollouts=cand_rollouts,
        inc_rollouts=inc_rollouts,
        locked_bucket_ids=locked_buckets,
        kind="improve",
        replay_latency_ms=250.0,
        real_latency_ms=250.0,
    )
    assert genuine_outcome.selected is True

    reg_path = tmp_path / "registry.json"
    t_lock = datetime(2026, 12, 23, 0, 0, tzinfo=timezone.utc)
    reg = Registry(reg_path, clock_fn=lambda: t_lock)
    reg.add(
        "EXP-PASS",
        change="v1.1.0 authentic gate test",
        method="16 paired 6h buckets",
        prediction="beat incumbent across 4 gates",
        gate="4 gates + split half",
        worst_case="stay at $20U canary",
        judge_by="2026-12-31",
        paired_tasks=locked_buckets,
    )
    reg.verdict(
        "EXP-PASS",
        "Passed all four gates with authentic digest",
        selected=True,
        evaluation_ts_utc=t_lock + timedelta(hours=1),
        gate_outcome=genuine_outcome,
    )

    t_0310 = datetime(2026, 12, 24, 3, 10, tzinfo=CST).astimezone(timezone.utc)
    # Without passing four_gates_passed explicitly (default None -> resolves authentic gate from registry!)
    summary = job_0310_recalc_size.run_job(
        db_path=db_path,
        registry_path=reg_path,
        now_utc=t_0310,
    )
    assert summary.four_gates_passed is True
    assert summary.decision.canary_unlocked is True
    assert summary.decision.effective_cap_usdt > 20.0

    # S8-2: A hand-forged shape-only gate_summary dict (missing authentic decision_digest) MUST be REJECTED!
    forged_reg = tmp_path / "forged_registry.json"
    forged_reg.write_text(
        json.dumps(
            [
                {
                    "id": "EXP-FORGED",
                    "verdict": "selected",
                    "gate_summary": {
                        "approved": True,
                        "selector_selected": True,
                        "mean_pnl_not_worse": True,
                        "worst_rollout_not_worse": True,
                        "worst_day_not_worse": True,
                        "split_half_positive": True,
                    },
                }
            ]
        ),
        encoding="utf-8",
    )
    assert job_0310_recalc_size._resolve_four_gates_passed(forged_reg) is False

    # S8-1: When canary count/days are met (>= 40 trades, >= 10 days) BUT registry has NO passing 4-gates,
    # job_0310 MUST keep cap at $20U AND send an explicit alert to notifier!
    empty_reg = tmp_path / "empty_registry.json"
    empty_reg.write_text("[]", encoding="utf-8")
    unmet_alerts: list[tuple[str, str]] = []

    class _SpyNotifier:
        def send_sync(self, channel: str, title: str, description: str, **_kw) -> None:
            unmet_alerts.append((channel, title))

    db_unmet = tmp_path / "state_unmet.db"
    rl_u = RolloutLogger(db_path=db_unmet, rollouts_dir=tmp_path / "ro_u")
    for i in range(50):
        dt_e = base_dt + timedelta(hours=6 * i)
        is_win = i < 37
        rl_u.log_rollout(
            rollout_id=f"R-UNMET-{i}",
            symbol="WIFUSDT",
            side="BUY",
            entry_price=1.0,
            exit_price=1.0065 if is_win else 0.9850,
            qty=20.0,
            entry_ts_utc=dt_e,
            exit_ts_utc=dt_e + timedelta(minutes=10),
            exit_reason="TAKE_PROFIT" if is_win else "HARD_STOP",
            fee_usdt=20.0 * (0.0004 if is_win else 0.0014),
            strategy_version="v1.1.0",
            harness_hash="h1",
            memory_hash="m1",
        )
    summary_unmet = job_0310_recalc_size.run_job(
        db_path=db_unmet,
        registry_path=empty_reg,
        now_utc=t_0310,
        notifier=_SpyNotifier(),  # type: ignore[arg-type]
    )
    assert summary_unmet.four_gates_passed is False
    assert summary_unmet.decision.canary_unlocked is False
    assert summary_unmet.decision.effective_cap_usdt == pytest.approx(20.0)
    assert any(ch == "alerts" and "四道門檻未通過" in title for ch, title in unmet_alerts)


def test_r10_backup_restore_enforces_allowlist_overwrite_confirm_and_engine_lock(tmp_path: Path) -> None:
    from scripts.backup_state import BackupIntegrityError, create_backup, restore_backup

    # 1. Malicious archive trying to overwrite repo Python code (ops/supervisor.py) MUST be rejected!
    evil_stage = tmp_path / "evil_stage"
    (evil_stage / "ops").mkdir(parents=True)
    evil_py = evil_stage / "ops/supervisor.py"
    evil_py.write_text("print('pwned')\n", encoding="utf-8")
    evil_sha = hashlib.sha256(evil_py.read_bytes()).hexdigest()
    (evil_stage / "manifest.json").write_text(
        json.dumps({"files": {"ops/supervisor.py": evil_sha}, "git_commit": "abc"}),
        encoding="utf-8",
    )
    evil_tar = tmp_path / "evil.tar.gz"
    with tarfile.open(evil_tar, "w:gz") as tf:
        tf.add(evil_stage / "manifest.json", arcname="manifest.json")
        tf.add(evil_py, arcname="ops/supervisor.py")

    with pytest.raises(BackupIntegrityError, match="allowlist|Disallowed"):
        restore_backup(evil_tar, tmp_path / "target_clean")

    # 1b. S8-1: Archive containing a symlink member MUST be rejected!
    sym_tar = tmp_path / "symlink.tar.gz"
    with tarfile.open(sym_tar, "w:gz") as tf:
        ti = tarfile.TarInfo(name="storage/rollouts/evil_link")
        ti.type = tarfile.SYMTYPE
        ti.linkname = "/etc/passwd"
        tf.addfile(ti)
    with pytest.raises(BackupIntegrityError, match="Symlink"):
        restore_backup(sym_tar, tmp_path / "target_sym")

    # 2. Valid backup created -> cannot overwrite existing state.db without confirm_overwrite=True
    src = tmp_path / "src"
    (src / "storage").mkdir(parents=True)
    (src / "storage/state.db").write_bytes(b"")  # will initialize via sqlite
    import sqlite3
    with sqlite3.connect(src / "storage/state.db") as c:
        c.execute("CREATE TABLE t (x INT)")
        c.execute("INSERT INTO t VALUES (1)")
        c.commit()
    bak = create_backup(project_root=src, out_dir=tmp_path / "baks", hmac_key="secret-k")

    target_existing = tmp_path / "target_existing"
    (target_existing / "storage").mkdir(parents=True)
    (target_existing / "storage/state.db").write_bytes(b"existing_live_db")
    with pytest.raises(BackupIntegrityError, match="confirm_overwrite"):
        restore_backup(bak.archive_path, target_existing, hmac_key="secret-k")

    # 3. Wrong HMAC key rejected
    with pytest.raises(BackupIntegrityError, match="HMAC"):
        restore_backup(bak.archive_path, tmp_path / "target_bad_hmac", hmac_key="wrong-k")

    # 4. Active engine PID lock in target blocks restore even with confirm_overwrite=True!
    lock_file = target_existing / "storage/logs/engine.pid.lock"
    lock_file.parent.mkdir(parents=True, exist_ok=True)
    lock_file.write_text(json.dumps({"pid": os.getpid()}), encoding="utf-8")
    with pytest.raises(BackupIntegrityError, match="running|PID"):
        restore_backup(bak.archive_path, target_existing, confirm_overwrite=True, hmac_key="secret-k")

    # 5. Once lock removed + confirm_overwrite=True + valid HMAC -> succeeds!
    lock_file.unlink()
    res = restore_backup(bak.archive_path, target_existing, confirm_overwrite=True, hmac_key="secret-k")
    assert res.verified_sha256 is True


def test_r10_systemd_units_hardened_and_recorder_has_no_secrets() -> None:
    systemd_dir = Path("ops/systemd")
    units = sorted(systemd_dir.glob("nautilus-rsi-*.service"))
    assert len(units) == 5

    # Recorder MUST NOT load .env secrets!
    recorder_txt = (systemd_dir / "nautilus-rsi-recorder.service").read_text(encoding="utf-8")
    assert "EnvironmentFile=" not in recorder_txt, "Recorder unit must not receive .env secrets!"

    # All 5 units MUST include baseline systemd hardening
    for u in units:
        txt = u.read_text(encoding="utf-8")
        assert "NoNewPrivileges=true" in txt, f"{u.name} missing NoNewPrivileges=true"
        assert "PrivateTmp=true" in txt, f"{u.name} missing PrivateTmp=true"
        assert "ProtectSystem=strict" in txt, f"{u.name} missing ProtectSystem=strict"
        assert "UMask=0077" in txt, f"{u.name} missing UMask=0077"


def test_r10_progress_md_honestly_separates_unit_tested_from_live_pending() -> None:
    text = Path("PROGRESS.md").read_text(encoding="utf-8")
    assert "R10" in text
    assert "待實機" in text or "尚未於實機" in text
    # Must explicitly keep A2/C2/F1/F2 unchecked (never [x]) pending live execution
    for code in ("A2", "C2", "F1", "F2"):
        assert f"\\[ \\] **{code}" in text or f"[ ] **{code}" in text
        assert f"[x] **{code}" not in text and f"\\[x\\] **{code}" not in text
