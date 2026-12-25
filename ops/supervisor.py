"""
跨平台單一引擎進程管家與 Discord 一鍵批准自動重啟 (ops/supervisor.py) — R2 安全強化版

R2 核心防線（對齊審計報告 P0 #2 / #3 與 P1 PIPE 塞爆修復）：
  1. 嚴格分支白名單 + 髒工作樹檢查（fail-closed）：拒絕 main/master、旗標注入、路徑穿越與未提交修改。
  2. 先合併進暫存樹再測 pytest，100% 通過才推進 main：
       git status --porcelain (必須乾淨)
       -> git checkout <target>
       -> git merge --no-commit --no-ff <branch>
       -> 喺【merge 後真實工作樹】跑 pytest（含 timeout 保護）
       -> 失敗立即 git merge --abort（main HEAD 零變動、工作樹完全復原）
       -> 100% 通過先 git commit 推進 main！
  3. 雙引擎結構性不可能（二選一控制面 + PID 鎖檔）：
       - control_mode="systemd"（GCP/Linux）：統一呼叫 systemctl is-active/restart，絕不另起子進程；
       - control_mode="subprocess"（本地 Windows）：持有原子 engine.pid.lock，若已有存活 PID 強制拋出
         SingleEngineViolationError；子進程輸出重導向至日誌檔（消除 64KB PIPE 塞爆假死），
         啟動後立即驗證未秒崩。
"""

from __future__ import annotations

import os
import re
import subprocess
import sys
import time
from dataclasses import dataclass
from pathlib import Path
from typing import IO, Callable, Sequence

import psutil


ALLOWED_BRANCH_RE = re.compile(r"^(?:fix|feat|patch|harness|rsi)/[A-Za-z0-9._-]+(?:/[A-Za-z0-9._-]+)*$")
PROTECTED_BRANCHES = frozenset({"main", "master"})


class SingleEngineViolationError(RuntimeError):
    """Raised when attempting to launch a second engine while a live engine PID holds the lock."""


@dataclass(frozen=True)
class CommandOutcome:
    returncode: int
    stdout: str
    stderr: str

    @property
    def ok(self) -> bool:
        return self.returncode == 0


@dataclass(frozen=True)
class ApprovalDeployResult:
    ok: bool
    stage_failed: str | None
    pytest_passed: bool
    merged: bool
    restarted: bool
    message: str


CommandRunner = Callable[[Sequence[str], Path], CommandOutcome]


def validate_patch_branch_name(branch_name: str, target_branch: str = "main") -> tuple[bool, str]:
    """Strict allowlist validation preventing flag injection, traversal, and protected branch merges."""
    branch = branch_name.strip()
    if not branch:
        return False, "branch_name cannot be empty"
    if branch in PROTECTED_BRANCHES or branch == target_branch:
        return False, f"branch_name {branch!r} is protected"
    if branch.startswith("-") or ".." in branch or "\\" in branch or any(c.isspace() for c in branch):
        return False, f"unsafe characters in branch_name {branch!r}"
    if not ALLOWED_BRANCH_RE.fullmatch(branch):
        return (
            False,
            f"branch_name {branch!r} does not match allowlist (fix|feat|patch|harness|rsi)/<name>",
        )
    return True, "ok"


def _is_pid_alive(pid: int) -> bool:
    if pid <= 0 or not psutil.pid_exists(pid):
        return False
    try:
        proc = psutil.Process(pid)
        return proc.is_running() and proc.status() != psutil.STATUS_ZOMBIE
    except psutil.Error:
        return False


def acquire_single_engine_pid_lock(lock_path: Path, pid: int) -> None:
    """Ensure no other live engine PID holds `lock_path`, then atomically write `pid`."""
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    if lock_path.exists():
        raw = lock_path.read_text(encoding="utf-8").strip()
        if raw.isdigit():
            existing_pid = int(raw)
            if existing_pid != pid and _is_pid_alive(existing_pid):
                raise SingleEngineViolationError(
                    f"Another trading engine process (pid={existing_pid}) already holds lock {lock_path}"
                )
    tmp = lock_path.with_name(f".{lock_path.name}.tmp")
    tmp.write_text(f"{pid}\n", encoding="utf-8")
    os.replace(tmp, lock_path)


def release_single_engine_pid_lock(lock_path: Path, expected_pid: int | None = None) -> None:
    if not lock_path.exists():
        return
    if expected_pid is not None:
        raw = lock_path.read_text(encoding="utf-8").strip()
        if raw.isdigit() and int(raw) != expected_pid:
            return
    try:
        lock_path.unlink()
    except OSError:
        pass


def default_command_runner(
    cmd: Sequence[str],
    cwd: Path,
    timeout_sec: float = 300.0,
) -> CommandOutcome:
    try:
        proc = subprocess.run(
            list(cmd),
            cwd=str(cwd),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout_sec,
        )
        return CommandOutcome(returncode=proc.returncode, stdout=proc.stdout, stderr=proc.stderr)
    except subprocess.TimeoutExpired as exc:
        out = exc.stdout if isinstance(exc.stdout, str) else (exc.stdout.decode("utf-8", "replace") if exc.stdout else "")
        err = exc.stderr if isinstance(exc.stderr, str) else (exc.stderr.decode("utf-8", "replace") if exc.stderr else "")
        return CommandOutcome(
            returncode=124,
            stdout=out,
            stderr=f"Command timed out after {timeout_sec}s: {err}",
        )


class EngineSupervisor:
    """
    Cross-platform single-engine supervisor supporting:
      - post-merge pytest gating (`git merge --no-commit` -> `pytest` -> `git commit` or `git merge --abort`)
      - single-engine enforcement (`control_mode="subprocess"` with PID lock OR `control_mode="systemd"`).
    """

    def __init__(
        self,
        repo_dir: Path | str,
        engine_cmd: Sequence[str] | None = None,
        pytest_cmd: Sequence[str] | None = None,
        command_runner: CommandRunner | None = None,
        graceful_stop_timeout_sec: float = 10.0,
        *,
        control_mode: str = "subprocess",
        systemd_service_name: str = "nautilus-rsi-engine",
        pid_lock_path: Path | str | None = None,
        engine_log_path: Path | str | None = None,
        startup_verify_sec: float = 0.15,
        command_timeout_sec: float = 300.0,
    ) -> None:
        if control_mode not in ("subprocess", "systemd"):
            raise ValueError(f"Unsupported control_mode={control_mode!r}; expected 'subprocess' or 'systemd'")
        self.repo_dir = Path(repo_dir).resolve()
        self.control_mode = control_mode
        self.systemd_service_name = systemd_service_name
        self.engine_cmd = list(engine_cmd) if engine_cmd is not None else [
            sys.executable,
            "-m",
            "trading.nodes.run_sandbox",
        ]
        self.pytest_cmd = list(pytest_cmd) if pytest_cmd is not None else [
            sys.executable,
            "-m",
            "pytest",
            "-q",
        ]
        self.command_timeout_sec = float(command_timeout_sec)
        self._run_cmd: CommandRunner = command_runner or (
            lambda cmd, cwd: default_command_runner(cmd, cwd, timeout_sec=self.command_timeout_sec)
        )
        self.graceful_stop_timeout_sec = float(graceful_stop_timeout_sec)
        self.pid_lock_path = Path(pid_lock_path) if pid_lock_path is not None else (
            self.repo_dir / "storage" / "logs" / "engine.pid.lock"
        )
        self.engine_log_path = Path(engine_log_path) if engine_log_path is not None else (
            self.repo_dir / "storage" / "logs" / "engine_child.log"
        )
        self.startup_verify_sec = max(0.0, float(startup_verify_sec))
        self._process: subprocess.Popen[str] | None = None
        self._log_fh: IO[str] | None = None

    @property
    def pid(self) -> int | None:
        if self.control_mode == "systemd":
            return None
        return self._process.pid if self._process is not None else None

    def is_running(self) -> bool:
        if self.control_mode == "systemd":
            res = self._run_cmd(["systemctl", "is-active", "--quiet", self.systemd_service_name], self.repo_dir)
            return res.ok
        if self._process is not None and self._process.poll() is None:
            return True
        if self.pid_lock_path.exists():
            raw = self.pid_lock_path.read_text(encoding="utf-8").strip()
            if raw.isdigit() and _is_pid_alive(int(raw)):
                return True
        return False

    def _close_log_handle(self) -> None:
        if self._log_fh is not None:
            try:
                self._log_fh.close()
            except OSError:
                pass
            self._log_fh = None

    def start_engine(self) -> int:
        if self.control_mode == "systemd":
            res = self._run_cmd(["systemctl", "start", self.systemd_service_name], self.repo_dir)
            if not res.ok:
                raise RuntimeError(f"systemctl start {self.systemd_service_name} failed: {res.stderr[:300]}")
            return 0

        if self._process is not None and self._process.poll() is None:
            return self._process.pid

        # Enforce single-engine PID lock across supervisors / standalone launches
        if self.pid_lock_path.exists():
            raw = self.pid_lock_path.read_text(encoding="utf-8").strip()
            if raw.isdigit() and _is_pid_alive(int(raw)):
                raise SingleEngineViolationError(
                    f"Another trading engine process (pid={int(raw)}) already holds lock {self.pid_lock_path}"
                )

        self.engine_log_path.parent.mkdir(parents=True, exist_ok=True)
        self._close_log_handle()
        self._log_fh = self.engine_log_path.open("a", encoding="utf-8")

        # Redirect stdout/stderr to log file (NEVER subprocess.PIPE without reader -> prevents 64KB buffer deadlock!)
        self._process = subprocess.Popen(
            self.engine_cmd,
            cwd=str(self.repo_dir),
            stdout=self._log_fh,
            stderr=subprocess.STDOUT,
            text=True,
        )
        acquire_single_engine_pid_lock(self.pid_lock_path, self._process.pid)

        if self.startup_verify_sec > 0:
            time.sleep(self.startup_verify_sec)
        rc = self._process.poll()
        if rc is not None:
            dead_pid = self._process.pid
            self._process = None
            self._close_log_handle()
            release_single_engine_pid_lock(self.pid_lock_path, expected_pid=dead_pid)
            raise RuntimeError(f"Engine child (pid={dead_pid}) exited immediately with returncode={rc}")

        return self._process.pid

    def stop_engine(self) -> bool:
        """Gracefully terminate the single managed trading engine."""
        if self.control_mode == "systemd":
            res = self._run_cmd(["systemctl", "stop", self.systemd_service_name], self.repo_dir)
            return res.ok

        if self._process is None:
            self._close_log_handle()
            return True

        target_pid = self._process.pid
        if self._process.poll() is not None:
            self._process = None
            self._close_log_handle()
            release_single_engine_pid_lock(self.pid_lock_path, expected_pid=target_pid)
            return True

        try:
            parent = psutil.Process(target_pid)
            children = parent.children(recursive=True)
            for child in children:
                try:
                    child.terminate()
                except psutil.NoSuchProcess:
                    pass
            parent.terminate()
            _, alive = psutil.wait_procs(children + [parent], timeout=self.graceful_stop_timeout_sec)
            for proc in alive:
                try:
                    proc.kill()
                except psutil.NoSuchProcess:
                    pass
        except psutil.NoSuchProcess:
            pass
        finally:
            try:
                self._process.wait(timeout=2.0)
            except Exception:
                pass
            self._process = None
            self._close_log_handle()
            release_single_engine_pid_lock(self.pid_lock_path, expected_pid=target_pid)
        return True

    def restart_engine(self) -> int:
        if self.control_mode == "systemd":
            res = self._run_cmd(["systemctl", "restart", self.systemd_service_name], self.repo_dir)
            if not res.ok:
                raise RuntimeError(f"systemctl restart {self.systemd_service_name} failed: {res.stderr[:300]}")
            return 0
        self.stop_engine()
        time.sleep(0.05)
        return self.start_engine()

    def run_pytest(self) -> CommandOutcome:
        return self._run_cmd(self.pytest_cmd, self.repo_dir)

    def approve_merge_and_restart(
        self,
        branch_name: str,
        target_branch: str = "main",
        perform_restart: bool = True,
    ) -> ApprovalDeployResult:
        """
        Execute the R2 fail-closed [批准合併並重啟] pipeline:
          1. Validate branch_name against strict allowlist.
          2. Verify working tree is clean (`git status --porcelain` empty).
          3. `git checkout <target_branch>`
          4. `git merge --no-commit --no-ff <branch>` (stages exact post-merge tree without moving HEAD)
          5. Run `pytest` on the MERGED tree (100% pass mandatory; on failure -> `git merge --abort`!)
          6. `git commit -m "merge: approve <branch>"` (advances main ONLY after post-merge pytest passes!)
          7. Restart the single trading engine (via systemd or PID-locked subprocess).
        """
        valid_branch, branch_reason = validate_patch_branch_name(branch_name, target_branch=target_branch)
        if not valid_branch:
            return ApprovalDeployResult(
                ok=False,
                stage_failed="validate_branch",
                pytest_passed=False,
                merged=False,
                restarted=False,
                message=branch_reason,
            )
        branch = branch_name.strip()

        # Step 1: Fail-closed dirty working tree check
        status_res = self._run_cmd(["git", "status", "--porcelain"], self.repo_dir)
        if not status_res.ok or status_res.stdout.strip():
            return ApprovalDeployResult(
                ok=False,
                stage_failed="dirty_working_tree",
                pytest_passed=False,
                merged=False,
                restarted=False,
                message=f"Working tree is dirty or unreadable; refusing merge: {status_res.stdout[:200] or status_res.stderr[:200]}",
            )

        # Step 2: Checkout target branch
        co_res = self._run_cmd(["git", "checkout", target_branch], self.repo_dir)
        if not co_res.ok:
            return ApprovalDeployResult(
                ok=False,
                stage_failed="git_checkout",
                pytest_passed=False,
                merged=False,
                restarted=False,
                message=f"git checkout {target_branch} failed: {co_res.stderr[:300]}",
            )

        # Step 3: Stage exact post-merge tree WITHOUT advancing target HEAD
        merge_res = self._run_cmd(["git", "merge", "--no-commit", "--no-ff", branch], self.repo_dir)
        if not merge_res.ok:
            self._run_cmd(["git", "merge", "--abort"], self.repo_dir)
            return ApprovalDeployResult(
                ok=False,
                stage_failed="git_merge",
                pytest_passed=False,
                merged=False,
                restarted=False,
                message=f"git merge --no-commit {branch} failed (aborted): {merge_res.stderr[:300]}",
            )

        # Step 4: Run pytest ON THE MERGED TREE before committing!
        test_res = self.run_pytest()
        if not test_res.ok:
            self._run_cmd(["git", "merge", "--abort"], self.repo_dir)
            return ApprovalDeployResult(
                ok=False,
                stage_failed="pytest",
                pytest_passed=False,
                merged=False,
                restarted=False,
                message=(
                    f"Post-merge pytest failed (rc={test_res.returncode}); "
                    f"git merge --abort executed, {target_branch} untouched: {test_res.stdout[-300:]}"
                ),
            )

        # Step 5: Commit verified merge to target_branch
        commit_res = self._run_cmd(["git", "commit", "-m", f"merge: approve {branch}"], self.repo_dir)
        if not commit_res.ok:
            self._run_cmd(["git", "merge", "--abort"], self.repo_dir)
            return ApprovalDeployResult(
                ok=False,
                stage_failed="git_commit",
                pytest_passed=True,
                merged=False,
                restarted=False,
                message=f"git commit after pytest failed: {commit_res.stderr[:300]}",
            )

        # Step 6: Graceful single-engine restart
        restarted = False
        if perform_restart:
            try:
                self.restart_engine()
                restarted = True
            except Exception as exc:
                return ApprovalDeployResult(
                    ok=False,
                    stage_failed="restart",
                    pytest_passed=True,
                    merged=True,
                    restarted=False,
                    message=f"Merged {branch} -> {target_branch}, but engine restart failed: {exc}",
                )

        return ApprovalDeployResult(
            ok=True,
            stage_failed=None,
            pytest_passed=True,
            merged=True,
            restarted=restarted,
            message=f"Post-merge pytest 100% passed, merged {branch} -> {target_branch}, restarted={restarted}",
        )
