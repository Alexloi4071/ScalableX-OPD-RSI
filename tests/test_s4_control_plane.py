"""
Stage S4 Adversarial Red->Green Tests — Control Plane Hardening (S4-1 .. S4-4).

Covers REPAIR_SPEC_138e9d1_2026-12-26-0gw0cv.md:
  - S4-1: Atomic OS flock before spawn (concurrent launch -> max 1 alive), honest stop_engine()
          on dead/missing process and verified process exit.
  - S4-2: Watchdog locks kill switch persistently on ANY emergency flatten, repeats flatten when
          new positions/orders appear during ongoing fault, honest local-SQLite broker wording,
          and webhook failure recorded honestly (never claims "紅燈已送出").
  - S4-3: PatchApprovalView production send entrypoint, commit-hash bound approval tickets
          (rejects mutated branch), concurrent approve mutex (only 1 executes), git merge --abort
          failure triggers red-light and refuses merge, ticket TTL eviction, systemd unit
          ReadWritePaths covers repo working tree + polkit/sudoers permissions documented.
  - S4-4: Scheduler exponential backoff with cap (stops 15s retry storm), persistent dedup across
          restarts, missed-window catch-up or explicit skip record, and pre-execution in-flight
          write never treated as succeeded after crash.
"""

from __future__ import annotations

import asyncio
import json
import subprocess
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import pytest

from ops.emergency import EmergencyExecutor, SandboxFsmBrokerAdapter
from ops.notifier_discord import (
    DiscordControlBot,
    DiscordControlController,
    DiscordWebhookNotifier,
    NotificationResult,
    PatchApprovalView,
    build_runtime_discord_controller,
)
from ops.scheduler import PurePythonScheduler, SchedulerConfig
from ops.supervisor import CommandOutcome, EngineSupervisor, SingleEngineViolationError
from ops.watchdog import EngineWatchdog
from trading.harness.correlation_guard import CorrelationGuard, CorrelationLimits
from trading.nodes.run_sandbox import write_heartbeat
from trading.strategies.base_strategy import PositionState, PositionStateMachineStore


def _git(repo: Path, *args: str) -> str:
    res = subprocess.run(
        ["git", *args],
        cwd=str(repo),
        capture_output=True,
        text=True,
        check=True,
    )
    return res.stdout.strip()


def _init_git_repo(repo: Path) -> str:
    repo.mkdir(parents=True, exist_ok=True)
    _git(repo, "init", "-b", "main")
    _git(repo, "config", "user.email", "s4@test.local")
    _git(repo, "config", "user.name", "S4 Tester")
    (repo / ".gitignore").write_text("__pycache__/\n.pytest_cache/\n", encoding="utf-8")
    (repo / "app.py").write_text("VALUE = 1\n", encoding="utf-8")
    (repo / "test_app.py").write_text("from app import VALUE\n\ndef test_ok():\n    assert VALUE == 1\n", encoding="utf-8")
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "init")
    return _git(repo, "rev-parse", "HEAD")


# ==============================================================================
# S4-1: Atomic OS flock before spawn + honest verified stop_engine()
# ==============================================================================


def test_s4_1_atomic_flock_concurrent_start_and_honest_stop(tmp_path: Path) -> None:
    lock_file = tmp_path / "engine.pid.lock"
    barrier = threading.Barrier(4)
    supervisors = [
        EngineSupervisor(
            repo_dir=tmp_path,
            engine_cmd=[sys.executable, "-c", "import time; time.sleep(30)"],
            pid_lock_path=lock_file,
            engine_log_path=tmp_path / f"engine_{i}.log",
            startup_verify_sec=0.05,
        )
        for i in range(4)
    ]

    winners: list[tuple[EngineSupervisor, int]] = []
    violations: list[Exception] = []
    mu = threading.Lock()

    def _race(sup: EngineSupervisor) -> None:
        barrier.wait()
        try:
            pid = sup.start_engine()
            with mu:
                winners.append((sup, pid))
        except SingleEngineViolationError as exc:
            with mu:
                violations.append(exc)

    try:
        with ThreadPoolExecutor(max_workers=4) as pool:
            futs = [pool.submit(_race, s) for s in supervisors]
            for f in futs:
                f.result()

        assert len(winners) == 1, f"Expected exactly 1 concurrent winner, got {len(winners)}"
        assert len(violations) == 3, f"Expected 3 SingleEngineViolationErrors, got {len(violations)}"

        winner_sup, winner_pid = winners[0]
        assert winner_pid > 0
        assert winner_sup.is_running() is True

        # Stopping a supervisor that never started MUST return False (no fake success)
        idle_sup = EngineSupervisor(
            repo_dir=tmp_path,
            engine_cmd=[sys.executable, "-c", "import time; time.sleep(1)"],
            pid_lock_path=tmp_path / "idle.pid.lock",
        )
        assert idle_sup.stop_engine() is False

        # Stopping the live winner MUST terminate it, verify dead, and return True
        assert winner_sup.stop_engine() is True
        assert winner_sup.is_running() is False
    finally:
        for sup, _ in winners:
            try:
                sup.stop_engine()
            except Exception:
                pass

    # Stopping an ALREADY DEAD child process MUST report False (true state, no fake success)
    short_sup = EngineSupervisor(
        repo_dir=tmp_path,
        engine_cmd=[sys.executable, "-c", "import time; time.sleep(0.25)"],
        pid_lock_path=tmp_path / "short.pid.lock",
        engine_log_path=tmp_path / "short.log",
        startup_verify_sec=0.05,
    )
    short_pid = short_sup.start_engine()
    assert short_pid > 0
    # Wait for natural exit so child is dead before stop_engine() is invoked
    time.sleep(0.5)
    assert short_sup.stop_engine() is False
    assert short_sup.is_running() is False

    # True multi-process OS flock race: two independent Python processes racing on the same lock
    mp_lock = tmp_path / "mp.pid.lock"
    child_code = (
        "import os, sys, time\n"
        "from pathlib import Path\n"
        "from ops.supervisor import acquire_single_engine_pid_lock, SingleEngineViolationError\n"
        f"p = Path({str(mp_lock)!r})\n"
        "try:\n"
        "    h = acquire_single_engine_pid_lock(p, os.getpid())\n"
        "    print('ACQUIRED', flush=True)\n"
        "    time.sleep(0.8)\n"
        "    h.release()\n"
        "except SingleEngineViolationError:\n"
        "    print('REJECTED', flush=True)\n"
    )
    p1 = subprocess.Popen([sys.executable, "-c", child_code], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    p2 = subprocess.Popen([sys.executable, "-c", child_code], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    out1, err1 = p1.communicate(timeout=10)
    out2, err2 = p2.communicate(timeout=10)
    assert p1.returncode == 0 and p2.returncode == 0, f"stderrs: {err1!r}, {err2!r}"
    outcomes = sorted([out1.strip(), out2.strip()])
    assert outcomes == ["ACQUIRED", "REJECTED"], f"Expected 1 ACQUIRED + 1 REJECTED across processes, got {outcomes}"


# ==============================================================================
# S4-2: Watchdog persistent lock, repeat flatten, honest broker & webhook failure
# ==============================================================================


@dataclass
class _ReopeningMockBroker:
    open_orders: dict[str, str] = field(default_factory=dict)
    open_positions: dict[str, float] = field(default_factory=dict)
    flatten_calls: int = 0
    cancel_calls: int = 0
    fail_flatten: bool = False

    def cancel_all_orders(self, reason: str = "") -> list[str]:
        self.cancel_calls += 1
        ids = list(self.open_orders.keys())
        self.open_orders.clear()
        return ids

    def flatten_all_positions(self, reason: str = "") -> list[str]:
        self.flatten_calls += 1
        if self.fail_flatten:
            raise RuntimeError("mock_flatten_503")
        syms = list(self.open_positions.keys())
        self.open_positions.clear()
        return syms

    def get_open_order_count(self) -> int:
        return len(self.open_orders)

    def get_open_position_count(self) -> int:
        return len(self.open_positions)


class _FailingWebhookNotifier(DiscordWebhookNotifier):
    def __init__(self) -> None:
        super().__init__(webhooks={"alerts": "https://discord.invalid/alerts"})
        self.calls: list[dict[str, Any]] = []

    async def send(
        self,
        channel: str,
        title: str,
        description: str,
        severity: str = "info",
        fields: Any = None,
        content: str | None = None,
        session: Any = None,
    ) -> NotificationResult:
        self.calls.append({"channel": channel, "title": title, "description": description, "severity": severity})
        return NotificationResult(
            channel=channel,
            ok=False,
            status_code=503,
            reason="http_503: service_unavailable",
            attempts=3,
        )


@pytest.mark.asyncio
async def test_s4_2_watchdog_locks_kill_switch_repeats_flatten_and_honest_wording_and_webhook_failure(
    tmp_path: Path,
) -> None:
    db_path = tmp_path / "state.db"
    hb_path = tmp_path / "heartbeat.json"
    write_heartbeat(hb_path)

    # (a) & (b): Watchdog flattens, locks kill switch persistently, AND repeats flatten if engine reopens!
    broker = _ReopeningMockBroker(open_positions={"WIFUSDT": 20.0})
    failing_notifier = _FailingWebhookNotifier()
    guard = CorrelationGuard(CorrelationLimits(), db_path=db_path)
    executor = EmergencyExecutor(
        broker=broker,
        correlation_guard=guard,
        db_path=db_path,
        notifier=failing_notifier,
    )

    wd = EngineWatchdog(
        heartbeat_path=hb_path,
        notifier=failing_notifier,
        timeout_sec=30.0,
        emergency_cancel_fn=lambda reason: executor.execute_flatten_and_cancel(
            reason=f"watchdog:{reason}",
            lock_kill_switch=True,
        ),
        db_path=db_path,
    )
    now = time.time()
    st1 = await wd.check_once(now_unix_ts=now + 45.0, ws_connected=True, kill_switch_locked=False)
    assert st1.healthy is False
    assert broker.flatten_calls == 1
    assert broker.get_open_position_count() == 0
    # (c) Webhook failure MUST be recorded honestly on WatchdogStatus!
    assert st1.alert_sent is False
    assert st1.alert_error is not None and "503" in st1.alert_error

    # (b) Kill switch MUST be persistently locked across restart (not auto-unlocked)!
    guard_after_restart = CorrelationGuard(CorrelationLimits(), db_path=db_path)
    assert guard_after_restart.is_kill_switch_locked(datetime.now(timezone.utc)) is True

    # (a) Engine reopens a position while heartbeat fault persists -> Watchdog MUST flatten AGAIN!
    broker.open_positions["DOGEUSDT"] = 50.0
    st2 = await wd.check_once(now_unix_ts=now + 55.0, ws_connected=True, kill_switch_locked=False)
    assert st2.healthy is False
    assert broker.flatten_calls >= 2
    assert broker.get_open_position_count() == 0

    # (c) EmergencyExecutor red-light failure when webhook fails MUST NOT claim "紅燈已送出"
    broker.open_positions["SUIUSDT"] = 10.0
    broker.fail_flatten = True
    fail_res = await executor.execute_flatten_and_cancel("test_webhook_fail", lock_kill_switch=True)
    assert fail_res.ok is False
    assert fail_res.alert_sent is False
    assert fail_res.alert_error is not None
    assert "紅燈已送出" not in fail_res.message
    assert "失敗" in fail_res.message

    # Honest broker wording: SandboxFsmBrokerAdapter ONLY edits SQLite, must NOT claim exchange cancel/flatten
    fsm_db = tmp_path / "fsm_only.db"
    fsm_store = PositionStateMachineStore(fsm_db)
    t_now = datetime.now(timezone.utc)
    fsm_store.create_placing(
        rollout_id="RO-FSM-1",
        symbol="WIFUSDT",
        side="BUY",
        limit_price=1.0,
        qty=20.0,
        tp_price=1.01,
        sl_price=0.985,
        ttl_deadline_utc=t_now + timedelta(minutes=30),
        strategy_version="v1.0.0",
        harness_hash="h1",
        memory_hash="m1",
        now_utc=t_now,
    )
    fsm_store.transition("RO-FSM-1", PositionState.RESTING, t_now)
    fsm_broker = SandboxFsmBrokerAdapter(db_path=fsm_db, fsm_store=fsm_store)
    fsm_guard = CorrelationGuard(CorrelationLimits(), db_path=fsm_db)
    fsm_exec = EmergencyExecutor(
        broker=fsm_broker,
        correlation_guard=fsm_guard,
        db_path=fsm_db,
        notifier=failing_notifier,
    )
    fsm_res = await fsm_exec.execute_flatten_and_cancel("fsm_only_test", lock_kill_switch=True)
    assert fsm_res.ok is True
    assert "SQLite" in fsm_res.message or "本地" in fsm_res.message
    assert "未向交易所" in fsm_res.message or "僅更新本地" in fsm_res.message
    assert "已完成全撤單" not in fsm_res.message

    # Verify ops/watchdog.py main() does NOT gate lock_kill_switch on daily_kill_switch_locked only
    wd_src = Path("ops/watchdog.py").read_text(encoding="utf-8")
    assert "lock_kill_switch=(reason == \"daily_kill_switch_locked\")" not in wd_src
    assert "lock_kill_switch=True" in wd_src


# ==============================================================================
# S4-3: Discord approval chain (PatchApprovalView wiring, commit hash binding,
#       approve mutex, abort failure red-light, ticket pruning, systemd unit)
# ==============================================================================


@pytest.mark.asyncio
async def test_s4_3_commit_hash_binding_approve_mutex_abort_redlight_ticket_cleanup_and_systemd(
    tmp_path: Path,
) -> None:
    repo = tmp_path / "repo"
    _init_git_repo(repo)
    _git(repo, "checkout", "-b", "fix/s4-patch")
    (repo / "extra.py").write_text("X = 1\n", encoding="utf-8")
    _git(repo, "add", "extra.py")
    _git(repo, "commit", "-m", "patch commit 1")
    commit_v1 = _git(repo, "rev-parse", "HEAD")
    _git(repo, "checkout", "main")

    # (a) Ticket bound to commit hash -> mutating branch commit MUST reject approval!
    sup = EngineSupervisor(
        repo_dir=repo,
        pytest_cmd=[sys.executable, "-m", "pytest", "-q"],
        pid_lock_path=tmp_path / "sup.pid.lock",
    )
    ctrl = build_runtime_discord_controller(
        admin_user_id="999999",
        repo_dir=repo,
        db_path=tmp_path / "state.db",
        registry_path=tmp_path / "registry.json",
        notifier=_FailingWebhookNotifier(),
    )
    ticket = ctrl.issue_approval_ticket("fix/s4-patch", ttl_sec=600)
    assert ticket.expected_commit_sha == commit_v1

    # Mutate branch commit AFTER ticket was issued!
    _git(repo, "checkout", "fix/s4-patch")
    (repo / "extra.py").write_text("X = 999\n", encoding="utf-8")
    _git(repo, "add", "extra.py")
    _git(repo, "commit", "-m", "sneaky commit 2")
    _git(repo, "checkout", "main")

    mutated_res = await ctrl.handle_approve_branch("999999", "fix/s4-patch", nonce=ticket.nonce)
    assert mutated_res.ok is False
    assert "commit" in mutated_res.message.lower() or "hash" in mutated_res.message.lower()

    # Also EngineSupervisor itself rejects mismatched expected_commit_sha directly
    direct_mismatch = sup.approve_merge_and_restart(
        "fix/s4-patch",
        perform_restart=False,
        expected_commit_sha=commit_v1,
    )
    assert direct_mismatch.ok is False
    assert direct_mismatch.stage_failed == "commit_hash_mismatch"

    # (b) Concurrent two approve calls -> ONLY ONE executes, second rejected by mutex!
    started = threading.Event()
    release = threading.Event()
    exec_count = 0

    def _slow_approve(br: str) -> str:
        nonlocal exec_count
        exec_count += 1
        started.set()
        release.wait(timeout=3.0)
        return f"merged {br}"

    ctrl_mutex = DiscordControlController(
        admin_user_id="999999",
        on_approve_branch=_slow_approve,
        registry_path=tmp_path / "reg2.json",
    )
    t_a = ctrl_mutex.issue_approval_ticket("fix/a", ttl_sec=600)
    t_b = ctrl_mutex.issue_approval_ticket("fix/b", ttl_sec=600)

    task1 = asyncio.create_task(ctrl_mutex.handle_approve_branch("999999", "fix/a", nonce=t_a.nonce))
    # Wait until task1 is inside _slow_approve
    for _ in range(100):
        if started.is_set():
            break
        await asyncio.sleep(0.01)
    assert started.is_set()

    res2 = await ctrl_mutex.handle_approve_branch("999999", "fix/b", nonce=t_b.nonce)
    release.set()
    res1 = await task1

    assert res1.ok is True
    assert res2.ok is False
    assert exec_count == 1

    # (c) git merge --abort failure MUST trigger red-light and NOT merge!
    red_notifier = _FailingWebhookNotifier()

    def _abort_fail_runner(cmd: Any, _cwd: Path) -> CommandOutcome:
        cmd_l = list(cmd)
        if "pytest" in " ".join(cmd_l):
            return CommandOutcome(returncode=1, stdout="1 failed", stderr="")
        if "merge" in cmd_l and "--abort" in cmd_l:
            return CommandOutcome(returncode=128, stdout="", stderr="fatal: MERGE_HEAD corrupt")
        return CommandOutcome(returncode=0, stdout="", stderr="")

    sup_abort = EngineSupervisor(
        repo_dir=tmp_path,
        command_runner=_abort_fail_runner,
        pid_lock_path=tmp_path / "abort.pid.lock",
        alert_notifier=red_notifier,
    )
    abort_res = sup_abort.approve_merge_and_restart("fix/bad-abort", perform_restart=False)
    assert abort_res.ok is False
    assert abort_res.merged is False
    assert abort_res.stage_failed == "git_merge_abort_failed"
    assert abort_res.red_light_triggered is True
    assert len(red_notifier.calls) >= 1
    assert any("abort" in (c["title"] + c["description"]).lower() for c in red_notifier.calls)

    # Ticket TTL cleanup prevents unbounded memory growth
    ctrl_ttl = DiscordControlController(
        admin_user_id="999999",
        on_approve_branch=lambda br: f"merged {br}",
        registry_path=tmp_path / "reg_ttl.json",
    )
    t0 = datetime(2026, 12, 26, 1, 0, tzinfo=timezone.utc)
    for i in range(10):
        ctrl_ttl.issue_approval_ticket(f"fix/old-{i}", ttl_sec=60, now_utc=t0)
    ctrl_ttl.issue_approval_ticket("fix/fresh", ttl_sec=600, now_utc=t0 + timedelta(minutes=5))
    assert len(ctrl_ttl._approval_tickets) == 1

    # Production PatchApprovalView send entrypoint exists on DiscordControlBot and wires View
    sent_payloads: list[dict[str, Any]] = []

    class _FakeChannel:
        async def send(self, *, content: str | None = None, embed: Any = None, view: Any = None) -> dict[str, Any]:
            sent_payloads.append({"content": content, "embed": embed, "view": view})
            return {"ok": True}

    bot = DiscordControlBot(controller=ctrl, guild_id="123456")
    # Patch get_channel to return fake channel without real Discord network
    bot.get_channel = lambda _cid: _FakeChannel()  # type: ignore[method-assign]
    card_ticket = await bot.send_patch_approval_card(
        channel_id=777,
        branch_name="fix/s4-patch",
        summary="S4 production card test",
        ttl_sec=600,
    )
    assert card_ticket.branch_name == "fix/s4-patch"
    assert card_ticket.expected_commit_sha is not None and len(card_ticket.expected_commit_sha) == 40
    assert len(sent_payloads) == 1
    assert isinstance(sent_payloads[0]["view"], PatchApprovalView)

    # (d) Static check of systemd unit + polkit/sudoers docs
    discord_unit = Path("ops/systemd/nautilus-rsi-discord.service").read_text(encoding="utf-8")
    assert "ProtectSystem=strict" in discord_unit
    assert "NoNewPrivileges=true" in discord_unit
    # Working tree root MUST be writable so git merge/checkout/commit can update trading/ops/tests/etc.
    assert "ReadWritePaths=/home/ubuntu/ScalableX-OPD-RSI\n" in discord_unit or (
        "ReadWritePaths=/home/ubuntu/ScalableX-OPD-RSI " in discord_unit
    )
    polkit_example = Path("ops/systemd/50-nautilus-rsi-discord.rules.example")
    assert polkit_example.exists(), "Missing polkit rule example for non-interactive systemctl restart"
    polkit_txt = polkit_example.read_text(encoding="utf-8")
    assert "nautilus-rsi-engine.service" in polkit_txt
    assert "org.freedesktop.systemd1.manage-units" in polkit_txt

    readme_txt = Path("README.md").read_text(encoding="utf-8")
    assert "polkit" in readme_txt.lower()
    assert "50-nautilus-rsi-discord.rules" in readme_txt


# ==============================================================================
# S4-4: Scheduler backoff with cap, persistent dedup, missed-window skip log,
#       and pre-execution in-flight state never treated as succeeded
# ==============================================================================


@pytest.mark.asyncio
async def test_s4_4_scheduler_backoff_cap_persistent_dedup_missed_skip_and_inflight_crash(
    tmp_path: Path,
) -> None:
    state_file = tmp_path / "scheduler_state.json"
    attempt_times: list[datetime] = []
    skipped_events: list[tuple[str, dict[str, Any]]] = []

    def _always_fail() -> None:
        raise RuntimeError("upstream_down")

    def _recording_fail() -> None:
        attempt_times.append(current_t)
        raise RuntimeError("boom")

    cfg = SchedulerConfig(
        universe_refresh_utc="00:05",
        kelly_recalc_cst="03:10",
    )
    sched = PurePythonScheduler.from_config(
        cfg,
        handlers={
            "universe_refresh": _recording_fail,
            "bad_rollout_review": _always_fail,
        },
        state_path=state_file,
        catch_up_window_minutes=10,
        retry_base_backoff_sec=60.0,
        retry_max_backoff_sec=240.0,
        on_skip=lambda name, info: skipped_events.append((name, info)),
    )

    # 1. Backoff prevents 15-second retry storm and caps at retry_max_backoff_sec (240s)
    t0 = datetime(2026, 12, 26, 0, 5, 0, tzinfo=timezone.utc)
    # Simulate ticks every 15 seconds for 9 minutes (within 10m catch-up window)
    for step in range(0, 36):
        current_t = t0 + timedelta(seconds=15 * step)
        await sched.tick(current_t)

    # Without backoff, 36 ticks would fire 36 times! With 60s -> 120s -> 240s -> 240s cap, at most 5!
    assert 3 <= len(attempt_times) <= 5, f"Retry storm detected: {len(attempt_times)} attempts"
    gaps = [(attempt_times[i] - attempt_times[i - 1]).total_seconds() for i in range(1, len(attempt_times))]
    assert gaps[0] >= 60.0
    assert gaps[1] >= 120.0
    if len(gaps) >= 3:
        assert gaps[2] >= 240.0
        # Verify cap: next gap does NOT exceed cap + tick granularity
        assert gaps[2] <= 255.0

    # 2. Pre-execution in-flight record written before crash MUST NOT be treated as succeeded!
    crash_state_file = tmp_path / "crash_state.json"
    in_flight_seen_on_disk = False
    ok_runs = 0

    def _crash_first_then_ok() -> None:
        nonlocal in_flight_seen_on_disk, ok_runs
        if crash_state_file.exists():
            raw = json.loads(crash_state_file.read_text(encoding="utf-8"))
            if "universe_refresh" in raw.get("in_flight", {}):
                in_flight_seen_on_disk = True
        if ok_runs == 0:
            ok_runs = -1
            raise KeyboardInterrupt("simulated_mid_run_crash")
        ok_runs += 1

    sched_crash = PurePythonScheduler.from_config(
        SchedulerConfig(universe_refresh_utc="00:05"),
        handlers={"universe_refresh": _crash_first_then_ok},
        state_path=crash_state_file,
        catch_up_window_minutes=10,
    )
    with pytest.raises(KeyboardInterrupt):
        await sched_crash.tick(t0)

    assert in_flight_seen_on_disk is True
    raw_after_crash = json.loads(crash_state_file.read_text(encoding="utf-8"))
    assert "universe_refresh" not in raw_after_crash.get("last_daily_run", {})
    assert "universe_refresh" in raw_after_crash.get("in_flight", {})

    # Restart scheduler 2 minutes later -> MUST NOT treat crashed in-flight as succeeded; MUST catch up!
    ok_runs = 1
    sched_recover = PurePythonScheduler.from_config(
        SchedulerConfig(universe_refresh_utc="00:05"),
        handlers={"universe_refresh": _crash_first_then_ok},
        state_path=crash_state_file,
        catch_up_window_minutes=10,
    )
    fired_recover = await sched_recover.tick(t0 + timedelta(minutes=2))
    assert fired_recover == ["universe_refresh"]
    assert ok_runs == 2

    # Another restart same day -> MUST NOT double-fire (persistent dedup)
    sched_dedup = PurePythonScheduler.from_config(
        SchedulerConfig(universe_refresh_utc="00:05"),
        handlers={"universe_refresh": _crash_first_then_ok},
        state_path=crash_state_file,
        catch_up_window_minutes=10,
    )
    assert await sched_dedup.tick(t0 + timedelta(minutes=3)) == []
    assert ok_runs == 2

    # 3. Missed catch-up window (> 10 minutes late) MUST record explicit skip (never silent all day!)
    miss_state = tmp_path / "miss_state.json"
    miss_skips: list[tuple[str, dict[str, Any]]] = []
    sched_miss = PurePythonScheduler.from_config(
        SchedulerConfig(universe_refresh_utc="00:05"),
        handlers={"universe_refresh": lambda: None},
        state_path=miss_state,
        catch_up_window_minutes=10,
        on_skip=lambda n, info: miss_skips.append((n, info)),
    )
    # First tick at 00:30 UTC (25 minutes after 00:05, past 10m window)
    fired_late = await sched_miss.tick(datetime(2026, 12, 26, 0, 30, tzinfo=timezone.utc))
    assert fired_late == []
    assert len(miss_skips) == 1
    assert miss_skips[0][0] == "universe_refresh"
    assert miss_skips[0][1]["day"] == "2026-12-26"
    assert miss_skips[0][1]["reason"] == "missed_catch_up_window"
    persisted = json.loads(miss_state.read_text(encoding="utf-8"))
    assert "universe_refresh" in persisted.get("skipped_daily_runs", {})
