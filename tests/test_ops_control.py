"""Unit tests for ops/supervisor.py, ops/watchdog.py, and DiscordControlController (Acceptance Criteria E1, E2)."""

from __future__ import annotations

import json
import sys
import time
from pathlib import Path
from typing import Any

from ops.notifier_discord import DiscordControlController, DiscordWebhookNotifier
from ops.supervisor import CommandOutcome, EngineSupervisor
from ops.watchdog import EngineWatchdog
from trading.nodes.run_sandbox import write_heartbeat


def test_supervisor_blocks_merge_when_pytest_fails_and_approves_when_pytest_passes(tmp_path: Path) -> None:
    calls: list[list[str]] = []

    # Case 1: post-merge pytest fails -> MUST run git merge --abort and MUST NOT commit or restart
    def runner_fail(cmd: Any, _cwd: Path) -> CommandOutcome:
        cmd_list = list(cmd)
        calls.append(cmd_list)
        if "pytest" in " ".join(cmd_list):
            return CommandOutcome(returncode=1, stdout="1 failed", stderr="")
        return CommandOutcome(returncode=0, stdout="", stderr="")

    sup_fail = EngineSupervisor(
        tmp_path,
        engine_cmd=[sys.executable, "-c", "import time; time.sleep(5)"],
        command_runner=runner_fail,
        pid_lock_path=tmp_path / "fail.pid.lock",
        engine_log_path=tmp_path / "fail.log",
    )
    res_fail = sup_fail.approve_merge_and_restart("fix/bad-patch", perform_restart=True)
    assert res_fail.ok is False
    assert res_fail.stage_failed == "pytest"
    assert res_fail.merged is False
    assert res_fail.restarted is False
    # Verify exact sequence: status -> checkout -> merge --no-commit -> pytest -> merge --abort (NO commit!)
    assert any("merge" in c and "--no-commit" in c for c in calls)
    assert any("merge" in c and "--abort" in c for c in calls)
    assert not any("commit" in c for c in calls)

    # Case 2: post-merge pytest passes -> commits merge and gracefully restarts single managed process
    calls.clear()

    def runner_ok(cmd: Any, _cwd: Path) -> CommandOutcome:
        calls.append(list(cmd))
        return CommandOutcome(returncode=0, stdout="", stderr="")

    sup_ok = EngineSupervisor(
        tmp_path,
        engine_cmd=[sys.executable, "-c", "import time; time.sleep(30)"],
        command_runner=runner_ok,
        pid_lock_path=tmp_path / "ok.pid.lock",
        engine_log_path=tmp_path / "ok.log",
    )
    pid1 = sup_ok.start_engine()
    assert sup_ok.is_running() is True
    try:
        res_ok = sup_ok.approve_merge_and_restart("fix/good-patch", perform_restart=True)
        assert res_ok.ok is True
        assert res_ok.pytest_passed is True
        assert res_ok.merged is True
        assert res_ok.restarted is True
        pid2 = sup_ok.pid
        assert pid2 is not None and pid2 != pid1
        assert any("commit" in c for c in calls)
    finally:
        sup_ok.stop_engine()
        assert sup_ok.is_running() is False


async def test_watchdog_triggers_emergency_cancel_and_webhook_on_30s_timeout(tmp_path: Path) -> None:
    hb_path = tmp_path / "heartbeat.json"
    write_heartbeat(hb_path)

    sent_alerts: list[tuple[str, str]] = []

    class _FakeNotifier(DiscordWebhookNotifier):
        async def send(self, channel: str, title: str, description: str, **_kwargs: Any) -> Any:
            sent_alerts.append((channel, title))
            return None

    canceled_reasons: list[str] = []

    async def emergency_cancel(reason: str) -> None:
        canceled_reasons.append(reason)

    wd = EngineWatchdog(
        heartbeat_path=hb_path,
        notifier=_FakeNotifier({}),
        timeout_sec=30.0,
        emergency_cancel_fn=emergency_cancel,
    )

    now = time.time()
    healthy = await wd.check_once(now_unix_ts=now + 5.0, ws_connected=True, kill_switch_locked=False)
    assert healthy.healthy is True
    assert canceled_reasons == []

    # Simulate 35 seconds elapsed without heartbeat -> MUST trigger cancel + alerts webhook
    stale = await wd.check_once(now_unix_ts=now + 35.0, ws_connected=True, kill_switch_locked=False)
    assert stale.healthy is False
    assert "heartbeat_timeout" in stale.alerts_triggered
    assert "heartbeat_timeout" in canceled_reasons
    assert any(ch == "alerts" for ch, _ in sent_alerts)


async def test_discord_controller_enforces_admin_id_and_handles_commands(tmp_path: Path) -> None:
    reg_path = tmp_path / "registry.json"
    reg_path.write_text(
        json.dumps([{"id": "EXP-20261224-01", "change": "test", "judge_by": "2026-12-31", "verdict": None}]),
        encoding="utf-8",
    )
    events: list[str] = []

    ctrl = DiscordControlController(
        admin_user_id="999999",
        on_status=lambda: {"equity_usdt": 1000.0, "positions": 0},
        on_pause=lambda: (events.append("pause") or "paused"),
        on_kill=lambda: (events.append("kill") or "killed"),
        on_approve_branch=lambda b: (events.append(f"approve:{b}") or f"merged {b}"),
        registry_path=reg_path,
    )

    # Unauthorized user rejected on every command
    unauth = await ctrl.handle_kill("111111")
    assert unauth.ok is False and unauth.authorized is False
    assert events == []

    # Authorized admin executes /status, /pause, /kill, /registry, and nonce-gated approve
    st = await ctrl.handle_status("999999")
    assert st.ok is True and "1000.0" in st.message

    ps = await ctrl.handle_pause("999999")
    assert ps.ok is True and "pause" in events

    kl = await ctrl.handle_kill("999999")
    assert kl.ok is True and "kill" in events

    rg = await ctrl.handle_registry("999999")
    assert rg.ok is True and "EXP-20261224-01" in rg.message

    ticket = ctrl.issue_approval_ticket("fix/harness-01")
    # S8-3: Protected branch 'main' MUST be rejected at Discord layer
    bad_main = await ctrl.handle_approve_branch("999999", "main", nonce=ticket.nonce)
    assert bad_main.ok is False
    assert "approve:main" not in events

    ap = await ctrl.handle_approve_branch("999999", "fix/harness-01", nonce=ticket.nonce)
    assert ap.ok is True and "approve:fix/harness-01" in events
