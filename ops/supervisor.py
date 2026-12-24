"""
跨平台進程管家與 Discord 一鍵批准自動重啟 (ops/supervisor.py)
相容 Windows 本地原生效能環境與 Linux / GCP Ubuntu systemd。

核心閉環（驗收標準 E2）：
  點擊 Discord [批准合併並重啟] ->
    1. 執行 pytest (必須 100% 通過，returncode == 0；失敗即中止，絕不合併或重啟)
    2. 執行 git merge --no-ff <branch> 合併補丁分支
    3. 優雅停機目前交易引擎子進程（psutil 跨平台終止 + 超時強殺保護）
    4. 重新啟動交易引擎並回報結果
"""

from __future__ import annotations

import subprocess
import sys
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Sequence

import psutil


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


def default_command_runner(cmd: Sequence[str], cwd: Path) -> CommandOutcome:
    proc = subprocess.run(
        list(cmd),
        cwd=str(cwd),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
    )
    return CommandOutcome(returncode=proc.returncode, stdout=proc.stdout, stderr=proc.stderr)


class EngineSupervisor:
    """Cross-platform trading engine supervisor supporting pytest-gated branch merge & graceful restart."""

    def __init__(
        self,
        repo_dir: Path | str,
        engine_cmd: Sequence[str] | None = None,
        pytest_cmd: Sequence[str] | None = None,
        command_runner: CommandRunner | None = None,
        graceful_stop_timeout_sec: float = 10.0,
    ) -> None:
        self.repo_dir = Path(repo_dir).resolve()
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
        self._run_cmd = command_runner or default_command_runner
        self.graceful_stop_timeout_sec = graceful_stop_timeout_sec
        self._process: subprocess.Popen[str] | None = None

    @property
    def pid(self) -> int | None:
        return self._process.pid if self._process is not None else None

    def is_running(self) -> bool:
        if self._process is None:
            return False
        return self._process.poll() is None

    def start_engine(self) -> int:
        if self.is_running():
            assert self._process is not None
            return self._process.pid
        self._process = subprocess.Popen(
            self.engine_cmd,
            cwd=str(self.repo_dir),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        return self._process.pid

    def stop_engine(self) -> bool:
        """Gracefully terminate the managed trading engine and its child processes."""
        if self._process is None:
            return True
        if self._process.poll() is not None:
            self._process = None
            return True

        try:
            parent = psutil.Process(self._process.pid)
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
        return True

    def restart_engine(self) -> int:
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
        Execute the locked Discord [批准合併並重啟] pipeline:
          1. Run pytest (100% pass required)
          2. Checkout target_branch and `git merge --no-ff <branch_name>`
          3. Gracefully restart the trading engine (when perform_restart=True)
        """
        branch = branch_name.strip()
        if not branch:
            return ApprovalDeployResult(
                ok=False,
                stage_failed="validate_branch",
                pytest_passed=False,
                merged=False,
                restarted=False,
                message="branch_name cannot be empty",
            )

        # Step 1: pytest gate (100% pass mandatory)
        test_res = self.run_pytest()
        if not test_res.ok:
            return ApprovalDeployResult(
                ok=False,
                stage_failed="pytest",
                pytest_passed=False,
                merged=False,
                restarted=False,
                message=f"pytest failed (rc={test_res.returncode}); merge & restart aborted: {test_res.stdout[-300:]}",
            )

        # Step 2: git checkout & merge --no-ff
        co_res = self._run_cmd(["git", "checkout", target_branch], self.repo_dir)
        if not co_res.ok:
            return ApprovalDeployResult(
                ok=False,
                stage_failed="git_checkout",
                pytest_passed=True,
                merged=False,
                restarted=False,
                message=f"git checkout {target_branch} failed: {co_res.stderr[:300]}",
            )

        merge_res = self._run_cmd(["git", "merge", "--no-ff", branch, "-m", f"merge: approve {branch}"], self.repo_dir)
        if not merge_res.ok:
            # Clean up failed merge state
            self._run_cmd(["git", "merge", "--abort"], self.repo_dir)
            return ApprovalDeployResult(
                ok=False,
                stage_failed="git_merge",
                pytest_passed=True,
                merged=False,
                restarted=False,
                message=f"git merge {branch} failed: {merge_res.stderr[:300]}",
            )

        # Step 3: graceful restart
        restarted = False
        if perform_restart:
            self.restart_engine()
            restarted = True

        return ApprovalDeployResult(
            ok=True,
            stage_failed=None,
            pytest_passed=True,
            merged=True,
            restarted=restarted,
            message=f"Approved, merged {branch} -> {target_branch}, restarted={restarted}",
        )
