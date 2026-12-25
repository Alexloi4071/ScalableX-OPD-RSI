"""
R2 紅隊攻擊與真實整合測試：單一引擎鎖 ＋ 真 Git 合併後 pytest 閘門 ＋ Discord 一次性 Nonce 審批
(tests/test_r2_single_engine_and_gate.py)

嚴格對齊審計報告 R2 驗收門：
  1. 用真實暫存 Git 倉庫（零 mock）證明：壞補丁分支在 merge 前（對 merge 後樹跑真實 pytest）被攔截且 main 毫髮無傷；
  2. 好補丁分支通過 merge 後樹真實 pytest 才 commit 至 main；
  3. 髒工作樹與不合法分支名（含 main / 旗標注入 / 路徑穿越）一律拒絕；
  4. 雙引擎不可能（PID 鎖攔截第二個引擎；systemd 模式改呼叫 systemctl 不另起子進程；新進程秒崩必報錯）；
  5. Discord 審批按鈕強制一次性 nonce、過期失效、駁回後永久作廢、防重放。
"""

from __future__ import annotations

import subprocess
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import pytest

from ops.notifier_discord import DiscordControlController
from ops.supervisor import CommandOutcome, EngineSupervisor


def _git(repo: Path, *args: str) -> str:
    res = subprocess.run(
        ["git", *args],
        cwd=str(repo),
        capture_output=True,
        text=True,
        check=True,
    )
    return res.stdout.strip()


def _init_real_git_repo(repo: Path) -> str:
    repo.mkdir(parents=True, exist_ok=True)
    _git(repo, "init", "-b", "main")
    _git(repo, "config", "user.email", "audit@test.local")
    _git(repo, "config", "user.name", "Audit Tester")
    (repo / ".gitignore").write_text("__pycache__/\n.pytest_cache/\n", encoding="utf-8")
    (repo / "app.py").write_text("VALUE = 42\n", encoding="utf-8")
    (repo / "test_app.py").write_text(
        "from app import VALUE\n\ndef test_value():\n    assert VALUE == 42\n",
        encoding="utf-8",
    )
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "init main")
    return _git(repo, "rev-parse", "HEAD")


def test_r2_real_git_bad_patch_branch_blocked_and_main_untouched(tmp_path: Path):
    repo = tmp_path / "repo"
    main_head_before = _init_real_git_repo(repo)

    # Create bad patch branch that breaks test_app.py (while main itself STILL passes!)
    _git(repo, "checkout", "-b", "fix/bad-patch")
    (repo / "app.py").write_text("VALUE = 999\n", encoding="utf-8")
    _git(repo, "add", "app.py")
    _git(repo, "commit", "-m", "break VALUE")
    _git(repo, "checkout", "main")

    sup = EngineSupervisor(
        repo_dir=repo,
        pytest_cmd=[sys.executable, "-m", "pytest", "-q"],
        pid_lock_path=tmp_path / "engine.pid.lock",
    )
    res = sup.approve_merge_and_restart("fix/bad-patch", target_branch="main", perform_restart=False)

    assert res.ok is False
    assert res.stage_failed == "pytest"
    assert res.pytest_passed is False
    assert res.merged is False
    # main HEAD MUST NOT have moved, and working tree MUST be clean (merge aborted)!
    assert _git(repo, "rev-parse", "HEAD") == main_head_before
    assert _git(repo, "status", "--porcelain") == ""


def test_r2_real_git_good_patch_branch_passes_post_merge_pytest_and_commits(tmp_path: Path):
    repo = tmp_path / "repo"
    main_head_before = _init_real_git_repo(repo)

    _git(repo, "checkout", "-b", "fix/good-patch")
    (repo / "extra.py").write_text("EXTRA = 7\n", encoding="utf-8")
    (repo / "test_app.py").write_text(
        "from app import VALUE\nfrom extra import EXTRA\n\n"
        "def test_value():\n    assert VALUE == 42 and EXTRA == 7\n",
        encoding="utf-8",
    )
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "add valid extra")
    _git(repo, "checkout", "main")

    sup = EngineSupervisor(
        repo_dir=repo,
        pytest_cmd=[sys.executable, "-m", "pytest", "-q"],
        pid_lock_path=tmp_path / "engine.pid.lock",
    )
    res = sup.approve_merge_and_restart("fix/good-patch", target_branch="main", perform_restart=False)

    assert res.ok is True
    assert res.pytest_passed is True
    assert res.merged is True
    assert _git(repo, "rev-parse", "HEAD") != main_head_before
    assert _git(repo, "status", "--porcelain") == ""
    assert (repo / "extra.py").exists()


def test_r2_dirty_working_tree_and_invalid_branch_names_rejected(tmp_path: Path):
    repo = tmp_path / "repo"
    _init_real_git_repo(repo)
    sup = EngineSupervisor(
        repo_dir=repo,
        pytest_cmd=[sys.executable, "-m", "pytest", "-q"],
        pid_lock_path=tmp_path / "engine.pid.lock",
    )

    for bad_branch in ("", "main", "master", "--option-injection", "fix/../escape", "unprefixed"):
        res = sup.approve_merge_and_restart(bad_branch, perform_restart=False)
        assert res.ok is False
        assert res.stage_failed == "validate_branch"

    # Dirty tree MUST be refused before touching git checkout/merge
    (repo / "app.py").write_text("VALUE = 123\n", encoding="utf-8")
    dirty_res = sup.approve_merge_and_restart("fix/valid-name", perform_restart=False)
    assert dirty_res.ok is False
    assert dirty_res.stage_failed == "dirty_working_tree"


def test_r2_single_engine_lock_blocks_dual_engine_and_systemd_mode_never_spawns_child(tmp_path: Path):
    from ops.supervisor import SingleEngineViolationError

    lock_file = tmp_path / "engine.pid.lock"
    sup1 = EngineSupervisor(
        repo_dir=tmp_path,
        engine_cmd=[sys.executable, "-c", "import time; time.sleep(30)"],
        pid_lock_path=lock_file,
        engine_log_path=tmp_path / "engine.log",
    )
    sup2 = EngineSupervisor(
        repo_dir=tmp_path,
        engine_cmd=[sys.executable, "-c", "import time; time.sleep(30)"],
        pid_lock_path=lock_file,
        engine_log_path=tmp_path / "engine.log",
    )

    try:
        pid1 = sup1.start_engine()
        assert pid1 > 0
        assert sup1.is_running() is True

        # Second supervisor MUST NOT be able to start a duplicate engine!
        with pytest.raises(SingleEngineViolationError):
            sup2.start_engine()
    finally:
        sup1.stop_engine()
        assert sup1.is_running() is False

    # Immediate crash detection on restart/start
    sup_crash = EngineSupervisor(
        repo_dir=tmp_path,
        engine_cmd=[sys.executable, "-c", "import sys; sys.exit(1)"],
        pid_lock_path=lock_file,
        engine_log_path=tmp_path / "engine.log",
        startup_verify_sec=0.2,
    )
    with pytest.raises(RuntimeError, match="exited immediately"):
        sup_crash.start_engine()

    # systemd control mode delegates restart to systemctl and NEVER spawns a child process
    cmds: list[list[str]] = []

    def fake_runner(cmd: Any, _cwd: Path) -> CommandOutcome:
        cmds.append(list(cmd))
        return CommandOutcome(returncode=0, stdout="active", stderr="")

    sup_sysd = EngineSupervisor(
        repo_dir=tmp_path,
        control_mode="systemd",
        systemd_service_name="nautilus-rsi-engine",
        command_runner=fake_runner,
        pid_lock_path=lock_file,
    )
    assert sup_sysd.is_running() is True
    sup_sysd.restart_engine()
    assert sup_sysd.pid is None
    assert any("systemctl" in c and "restart" in c and "nautilus-rsi-engine" in c for c in cmds)


@pytest.mark.asyncio
async def test_r2_approval_nonce_single_use_expiry_and_reject_invalidation(tmp_path: Path):
    approved_branches: list[str] = []
    ctrl = DiscordControlController(
        admin_user_id="999999",
        on_approve_branch=lambda br: (approved_branches.append(br) or f"merged {br}"),
        registry_path=tmp_path / "reg.json",
    )

    t0 = datetime(2026, 12, 25, 10, 0, tzinfo=timezone.utc)

    # 1. Missing or forged nonce MUST be rejected
    no_nonce = await ctrl.handle_approve_branch("999999", "fix/a")
    assert no_nonce.ok is False

    forged = await ctrl.handle_approve_branch("999999", "fix/a", nonce="forged_nonce", now_utc=t0)
    assert forged.ok is False

    # 2. Valid ticket works ONCE, then replay is BLOCKED
    ticket1 = ctrl.issue_approval_ticket("fix/a", ttl_sec=600, now_utc=t0)
    # Wrong branch for ticket1 -> rejected
    mismatch = await ctrl.handle_approve_branch("999999", "fix/other", nonce=ticket1.nonce, now_utc=t0)
    assert mismatch.ok is False

    ok1 = await ctrl.handle_approve_branch("999999", "fix/a", nonce=ticket1.nonce, now_utc=t0 + timedelta(seconds=10))
    assert ok1.ok is True
    assert approved_branches == ["fix/a"]

    replay = await ctrl.handle_approve_branch("999999", "fix/a", nonce=ticket1.nonce, now_utc=t0 + timedelta(seconds=20))
    assert replay.ok is False
    assert approved_branches == ["fix/a"]

    # 3. Rejected ticket CANNOT be approved afterwards
    ticket2 = ctrl.issue_approval_ticket("fix/b", ttl_sec=600, now_utc=t0)
    rej = await ctrl.handle_reject_branch("999999", "fix/b", nonce=ticket2.nonce)
    assert rej.ok is True
    after_rej = await ctrl.handle_approve_branch("999999", "fix/b", nonce=ticket2.nonce, now_utc=t0 + timedelta(seconds=5))
    assert after_rej.ok is False
    assert approved_branches == ["fix/a"]

    # 4. Expired ticket CANNOT be approved
    ticket3 = ctrl.issue_approval_ticket("fix/c", ttl_sec=60, now_utc=t0)
    expired = await ctrl.handle_approve_branch("999999", "fix/c", nonce=ticket3.nonce, now_utc=t0 + timedelta(seconds=120))
    assert expired.ok is False
    assert approved_branches == ["fix/a"]
