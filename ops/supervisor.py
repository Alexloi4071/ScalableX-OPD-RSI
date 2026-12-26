"""
跨平台單一引擎進程管家與 Discord 一鍵批准自動重啟 (ops/supervisor.py) — S4 安全強化版

S4-1 / S4-3 核心防線：
  1. 原子 OS 檔案鎖（POSIX `fcntl.flock(LOCK_EX|LOCK_NB)` / Windows `msvcrt.locking(LK_NBLCK)`）：
     先取得核心互斥鎖再 spawn 子進程，徹底消除 check-then-write TOCTOU 競態（不使用 sleep/retry 假裝原子性）。
  2. 誠實 `stop_engine()`：若無受管進程或進程早已死亡一律回傳 `False`（不扮成功）；活進程必確認已真退出才釋放鎖並回傳 `True`。
  3. 嚴格分支白名單 + 髒工作樹檢查 + Commit SHA 綁定核驗 + Approve 並發互斥鎖（in-process + `.git` OS 鎖）。
  4. `git merge --abort` 結果必查：若 abort 失敗立即觸發紅燈警報並回傳 `stage_failed="git_merge_abort_failed"`（絕不靜默吞掉）。
  5. `control_mode="systemd"` 統一呼叫 `systemctl`（需安裝 polkit 規則 `ops/systemd/50-nautilus-rsi-discord.rules.example`），絕不另起子進程。
"""

from __future__ import annotations

import json
import logging
import os
import re
import subprocess
import sys
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import IO, Any, Callable, Sequence

import psutil

if os.name == "nt":  # pragma: no cover - Windows branch
    import msvcrt
else:
    import fcntl


logger = logging.getLogger(__name__)

ALLOWED_BRANCH_RE = re.compile(r"^(?:fix|feat|patch|harness|rsi)/[A-Za-z0-9._-]+(?:/[A-Za-z0-9._-]+)*$")
PROTECTED_BRANCHES = frozenset({"main", "master"})
COMMIT_SHA_RE = re.compile(r"^[0-9a-fA-F]{7,40}$")


class SingleEngineViolationError(RuntimeError):
    """Raised when attempting to launch a second engine while an active OS lock is held."""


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
    red_light_triggered: bool = False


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


def _parse_pid_from_text(raw: str) -> int | None:
    txt = raw.strip()
    if not txt:
        return None
    if txt.isdigit():
        val = int(txt)
        return val if val > 0 else None
    try:
        data = json.loads(txt)
        if isinstance(data, dict):
            val = int(data.get("pid", 0))
            return val if val > 0 else None
    except Exception:
        return None
    return None


def _try_os_lock_fd(fd: int) -> bool:
    """Acquire non-blocking exclusive OS lock on `fd` (atomic kernel primitive, zero sleep/retry)."""
    if os.name == "nt":  # pragma: no cover - Windows branch
        try:
            os.lseek(fd, 0, os.SEEK_SET)
            if os.fstat(fd).st_size == 0:
                os.write(fd, b" ")
                os.lseek(fd, 0, os.SEEK_SET)
            msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
            return True
        except OSError:
            return False
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        return True
    except (BlockingIOError, OSError):
        return False


def _os_unlock_fd(fd: int) -> None:
    if os.name == "nt":  # pragma: no cover - Windows branch
        try:
            os.lseek(fd, 0, os.SEEK_SET)
            msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
        except OSError:
            pass
    else:
        try:
            fcntl.flock(fd, fcntl.LOCK_UN)
        except OSError:
            pass


def _write_lock_payload(fd: int, payload: dict[str, Any]) -> None:
    encoded = (json.dumps(payload, sort_keys=True) + "\n").encode("utf-8")
    os.lseek(fd, 0, os.SEEK_SET)
    os.ftruncate(fd, 0)
    os.write(fd, encoded)
    os.fsync(fd)


class SingleEngineLockHandle:
    """Held OS-level flock descriptor representing exclusive ownership of a single trading engine."""

    def __init__(self, path: Path, fd: int, pid: int) -> None:
        self.path = path.resolve()
        self._fd: int | None = fd
        self.pid = int(pid)
        self._lock = threading.Lock()

    @property
    def active(self) -> bool:
        return self._fd is not None

    def update_pid(self, new_pid: int) -> None:
        with self._lock:
            if self._fd is None:
                raise RuntimeError("Cannot update PID on a released lock handle")
            self.pid = int(new_pid)
            _write_lock_payload(
                self._fd,
                {"pid": self.pid, "owner_pid": os.getpid(), "state": "locked"},
            )

    def release(self, expected_pid: int | None = None) -> None:
        with self._lock:
            if self._fd is None:
                return
            if expected_pid is not None and self.pid != int(expected_pid):
                return
            fd = self._fd
            self._fd = None
            try:
                _write_lock_payload(fd, {"pid": 0, "owner_pid": 0, "state": "released"})
            except OSError:
                pass
            _os_unlock_fd(fd)
            try:
                os.close(fd)
            except OSError:
                pass
        with _HELD_LOCKS_GUARD:
            if _HELD_LOCKS.get(self.path) is self:
                _HELD_LOCKS.pop(self.path, None)


_HELD_LOCKS_GUARD = threading.Lock()
_HELD_LOCKS: dict[Path, SingleEngineLockHandle] = {}


def acquire_single_engine_pid_lock(lock_path: Path, pid: int) -> SingleEngineLockHandle:
    """
    Atomically acquire an exclusive OS-level flock on `lock_path` and write `pid`.
    Raises SingleEngineViolationError immediately if another handle/process holds the lock.
    NEVER uses check-then-write or sleep/retry.
    """
    resolved = Path(lock_path).resolve()
    resolved.parent.mkdir(parents=True, exist_ok=True)

    flags = os.O_CREAT | os.O_RDWR
    if hasattr(os, "O_CLOEXEC"):
        flags |= os.O_CLOEXEC
    fd = os.open(str(resolved), flags, 0o600)

    if not _try_os_lock_fd(fd):
        existing_pid: int | None = None
        try:
            raw = resolved.read_text(encoding="utf-8")
            existing_pid = _parse_pid_from_text(raw)
        except OSError:
            pass
        try:
            os.close(fd)
        except OSError:
            pass
        pid_desc = f"pid={existing_pid}" if existing_pid is not None else "active_holder"
        raise SingleEngineViolationError(
            f"Another trading engine process ({pid_desc}) already holds OS lock {resolved}"
        )

    # Extra in-process guard for platforms where per-process locking semantics differ
    with _HELD_LOCKS_GUARD:
        existing_handle = _HELD_LOCKS.get(resolved)
        if existing_handle is not None and existing_handle.active:
            _os_unlock_fd(fd)
            try:
                os.close(fd)
            except OSError:
                pass
            raise SingleEngineViolationError(
                f"Another trading engine process (pid={existing_handle.pid}) already holds lock {resolved}"
            )
        _write_lock_payload(fd, {"pid": int(pid), "owner_pid": os.getpid(), "state": "locked"})
        handle = SingleEngineLockHandle(path=resolved, fd=fd, pid=int(pid))
        _HELD_LOCKS[resolved] = handle
        return handle


def release_single_engine_pid_lock(
    lock_path: Path,
    expected_pid: int | None = None,
    *,
    lock_handle: SingleEngineLockHandle | None = None,
) -> None:
    resolved = Path(lock_path).resolve()
    if lock_handle is not None:
        lock_handle.release(expected_pid=expected_pid)
        return
    with _HELD_LOCKS_GUARD:
        handle = _HELD_LOCKS.get(resolved)
    if handle is not None:
        handle.release(expected_pid=expected_pid)


def _probe_lock_held(lock_path: Path) -> bool:
    """Return True if an OS flock is currently held on `lock_path` or a live PID is recorded."""
    resolved = Path(lock_path).resolve()
    with _HELD_LOCKS_GUARD:
        handle = _HELD_LOCKS.get(resolved)
        if handle is not None and handle.active:
            return True
    if not resolved.exists():
        return False
    flags = os.O_RDWR
    if hasattr(os, "O_CLOEXEC"):
        flags |= os.O_CLOEXEC
    try:
        fd = os.open(str(resolved), flags)
    except OSError:
        return False
    try:
        if not _try_os_lock_fd(fd):
            return True
        _os_unlock_fd(fd)
    finally:
        try:
            os.close(fd)
        except OSError:
            pass
    try:
        pid = _parse_pid_from_text(resolved.read_text(encoding="utf-8"))
    except OSError:
        return False
    return pid is not None and _is_pid_alive(pid)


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
      - atomic OS flock-before-spawn & honest exit verification (`stop_engine`)
      - post-merge pytest gating with commit-SHA pinning, approve mutex, and checked `git merge --abort`
      - single-engine enforcement (`control_mode="subprocess"` with OS flock OR `control_mode="systemd"`).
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
        alert_notifier: Any | None = None,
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
        self.alert_notifier = alert_notifier
        self._process: subprocess.Popen[str] | None = None
        self._lock_handle: SingleEngineLockHandle | None = None
        self._log_fh: IO[str] | None = None
        self._merge_lock = threading.Lock()

    @property
    def pid(self) -> int | None:
        if self.control_mode == "systemd":
            return None
        return self._process.pid if self._process is not None else None

    def is_running(self) -> bool:
        if self.control_mode == "systemd":
            res = self._run_cmd(["systemctl", "is-active", "--quiet", self.systemd_service_name], self.repo_dir)
            return res.ok
        if self._process is not None:
            if self._process.poll() is None:
                return True
            # Managed child already died; clean up stale handle honestly
            dead_pid = self._process.pid
            self._process = None
            self._close_log_handle()
            if self._lock_handle is not None:
                self._lock_handle.release(expected_pid=dead_pid)
                self._lock_handle = None
            return False
        return _probe_lock_held(self.pid_lock_path)

    def _close_log_handle(self) -> None:
        if self._log_fh is not None:
            try:
                self._log_fh.close()
            except OSError:
                pass
            self._log_fh = None

    def _format_systemd_error(self, action: str, res: CommandOutcome) -> str:
        err = (res.stderr or res.stdout).strip()[:300]
        if any(tok in err.lower() for tok in ("interactive authentication", "access denied", "not authorized", "permission denied")):
            return (
                f"systemctl {action} {self.systemd_service_name} permission denied: {err} "
                "(請安裝 ops/systemd/50-nautilus-rsi-discord.rules.example 至 /etc/polkit-1/rules.d/)"
            )
        return f"systemctl {action} {self.systemd_service_name} failed (rc={res.returncode}): {err}"

    def start_engine(self) -> int:
        if self.control_mode == "systemd":
            res = self._run_cmd(["systemctl", "start", self.systemd_service_name], self.repo_dir)
            if not res.ok:
                raise RuntimeError(self._format_systemd_error("start", res))
            return 0

        if self._process is not None and self._process.poll() is None:
            return self._process.pid

        # Clean up any previously exited child before reacquiring lock
        if self._process is not None and self._process.poll() is not None:
            dead_pid = self._process.pid
            self._process = None
            self._close_log_handle()
            if self._lock_handle is not None:
                self._lock_handle.release(expected_pid=dead_pid)
                self._lock_handle = None

        # S4-1: Acquire atomic OS flock BEFORE spawning child process!
        handle = acquire_single_engine_pid_lock(self.pid_lock_path, os.getpid())
        try:
            self.engine_log_path.parent.mkdir(parents=True, exist_ok=True)
            self._close_log_handle()
            self._log_fh = self.engine_log_path.open("a", encoding="utf-8")

            # Redirect stdout/stderr to log file (NEVER subprocess.PIPE without reader)
            proc = subprocess.Popen(
                self.engine_cmd,
                cwd=str(self.repo_dir),
                stdout=self._log_fh,
                stderr=subprocess.STDOUT,
                text=True,
            )
        except Exception:
            self._close_log_handle()
            handle.release()
            raise

        self._process = proc
        self._lock_handle = handle
        handle.update_pid(proc.pid)

        if self.startup_verify_sec > 0:
            time.sleep(self.startup_verify_sec)
        rc = self._process.poll()
        if rc is not None:
            dead_pid = self._process.pid
            self._process = None
            self._close_log_handle()
            handle.release(expected_pid=dead_pid)
            self._lock_handle = None
            raise RuntimeError(f"Engine child (pid={dead_pid}) exited immediately with returncode={rc}")

        return self._process.pid

    def stop_engine(self) -> bool:
        """
        Gracefully terminate the single managed trading engine and VERIFY actual exit.
        Returns True ONLY when a running process/service was genuinely stopped and verified dead.
        Returns False when no managed process was running, the process was already dead, or exit could not be confirmed.
        """
        if self.control_mode == "systemd":
            res = self._run_cmd(["systemctl", "stop", self.systemd_service_name], self.repo_dir)
            if not res.ok:
                logger.error("%s", self._format_systemd_error("stop", res))
                return False
            active_check = self._run_cmd(
                ["systemctl", "is-active", "--quiet", self.systemd_service_name],
                self.repo_dir,
            )
            return not active_check.ok

        if self._process is None:
            self._close_log_handle()
            if self._lock_handle is not None:
                self._lock_handle.release()
                self._lock_handle = None
            return False

        target_pid = self._process.pid
        if self._process.poll() is not None:
            # Already dead before stop_engine() was called -> clean up, report False (no fake success)
            self._process = None
            self._close_log_handle()
            if self._lock_handle is not None:
                self._lock_handle.release(expected_pid=target_pid)
                self._lock_handle = None
            return False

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
            if alive:
                psutil.wait_procs(alive, timeout=2.0)
        except psutil.NoSuchProcess:
            pass

        try:
            self._process.wait(timeout=2.0)
        except Exception:
            pass

        exited = (self._process.poll() is not None) and (not _is_pid_alive(target_pid))
        if not exited:
            logger.error("stop_engine failed to verify exit of pid=%s; keeping lock held", target_pid)
            return False

        self._process = None
        self._close_log_handle()
        if self._lock_handle is not None:
            self._lock_handle.release(expected_pid=target_pid)
            self._lock_handle = None
        return True

    def restart_engine(self) -> int:
        if self.control_mode == "systemd":
            res = self._run_cmd(["systemctl", "restart", self.systemd_service_name], self.repo_dir)
            if not res.ok:
                raise RuntimeError(self._format_systemd_error("restart", res))
            return 0
        was_alive = self._process is not None and self._process.poll() is None
        stopped = self.stop_engine()
        if was_alive and not stopped:
            raise RuntimeError("Failed to stop existing live engine before restart; refusing dual launch")
        return self.start_engine()

    def run_pytest(self) -> CommandOutcome:
        return self._run_cmd(self.pytest_cmd, self.repo_dir)

    def resolve_branch_commit(self, branch_name: str, target_branch: str = "main") -> str:
        """Resolve exact 40-char commit SHA of a validated patch branch (fail-closed)."""
        valid_branch, branch_reason = validate_patch_branch_name(branch_name, target_branch=target_branch)
        if not valid_branch:
            raise ValueError(branch_reason)
        branch = branch_name.strip()
        res = self._run_cmd(["git", "rev-parse", "--verify", f"{branch}^{{commit}}"], self.repo_dir)
        sha = res.stdout.strip()
        if not res.ok or not COMMIT_SHA_RE.fullmatch(sha):
            raise RuntimeError(
                f"Unable to resolve commit SHA for branch {branch!r}: {res.stderr.strip() or res.stdout.strip()}"
            )
        return sha

    def _emit_red_light(self, title: str, description: str) -> tuple[bool, str | None]:
        logger.critical("%s: %s", title, description)
        if self.alert_notifier is None:
            return False, "alert_notifier_not_configured"
        try:
            res = self.alert_notifier.send_sync(
                channel="alerts",
                title=title,
                description=description,
                severity="critical",
            )
            if res is not None and hasattr(res, "ok"):
                if not bool(res.ok):
                    err = str(getattr(res, "reason", None) or f"http_{getattr(res, 'status_code', None)}")
                    logger.critical("Red-light webhook delivery failed: %s", err)
                    return False, err
            return True, None
        except Exception as exc:
            err = f"{type(exc).__name__}: {exc}"
            logger.critical("Red-light webhook exception: %s", err)
            return False, err

    def _abort_merge_and_check(self, context: str, *, pytest_passed: bool) -> ApprovalDeployResult | None:
        """Run `git merge --abort` and verify rc==0; on failure emit red-light and return critical result."""
        abort_res = self._run_cmd(["git", "merge", "--abort"], self.repo_dir)
        if abort_res.ok:
            return None
        abort_err = (abort_res.stderr or abort_res.stdout).strip()[:300]
        alert_ok, alert_err = self._emit_red_light(
            "[CRITICAL 紅燈] git merge --abort 失敗",
            f"在 {context} 後執行 `git merge --abort` 失敗（rc={abort_res.returncode}），"
            f"工作樹可能處於半合併損壞狀態，必須人工檢查：{abort_err}",
        )
        alert_note = "紅燈警報已送出" if alert_ok else f"紅燈警報送出失敗：{alert_err}"
        return ApprovalDeployResult(
            ok=False,
            stage_failed="git_merge_abort_failed",
            pytest_passed=pytest_passed,
            merged=False,
            restarted=False,
            message=f"[CRITICAL] {context} 後 git merge --abort 失敗（{alert_note}）：{abort_err}",
            red_light_triggered=True,
        )

    def _acquire_repo_merge_os_lock(self) -> int | None:
        git_dir = self.repo_dir / ".git"
        if not git_dir.is_dir():
            return None
        lock_file = git_dir / "nautilus_approve_merge.lock"
        flags = os.O_CREAT | os.O_RDWR
        if hasattr(os, "O_CLOEXEC"):
            flags |= os.O_CLOEXEC
        fd = os.open(str(lock_file), flags, 0o600)
        if not _try_os_lock_fd(fd):
            try:
                os.close(fd)
            except OSError:
                pass
            raise BlockingIOError(f"Another process holds merge lock {lock_file}")
        return fd

    def approve_merge_and_restart(
        self,
        branch_name: str,
        target_branch: str = "main",
        perform_restart: bool = True,
        *,
        expected_commit_sha: str | None = None,
    ) -> ApprovalDeployResult:
        """
        Execute the S4 fail-closed [批准合併並重啟] pipeline with approve mutex,
        optional commit-SHA pinning, and checked `git merge --abort`:
          0. Acquire non-blocking approve mutex (in-process + `.git` OS flock).
          1. Validate branch_name against strict allowlist.
          2. Verify working tree is clean (`git status --porcelain` empty).
          3. If `expected_commit_sha` provided, verify `git rev-parse <branch>^{commit}` matches exactly.
          4. `git checkout <target_branch>`
          5. `git merge --no-commit --no-ff <branch>`
          6. Run `pytest` on the MERGED tree (100% pass mandatory; on failure -> checked `git merge --abort`)
          7. `git commit -m "merge: approve <branch>"`
          8. Restart the single trading engine (via systemd or OS-flocked subprocess).
        """
        if not self._merge_lock.acquire(blocking=False):
            return ApprovalDeployResult(
                ok=False,
                stage_failed="approve_mutex_busy",
                pytest_passed=False,
                merged=False,
                restarted=False,
                message="Another merge/approval operation is already in progress; refusing concurrent merge.",
            )

        os_lock_fd: int | None = None
        try:
            try:
                os_lock_fd = self._acquire_repo_merge_os_lock()
            except BlockingIOError as exc:
                return ApprovalDeployResult(
                    ok=False,
                    stage_failed="approve_mutex_busy",
                    pytest_passed=False,
                    merged=False,
                    restarted=False,
                    message=str(exc),
                )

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

            # Step 1.5 (S4-3): Verify pinned commit SHA before touching working tree
            if expected_commit_sha is not None:
                pinned = expected_commit_sha.strip()
                if not COMMIT_SHA_RE.fullmatch(pinned):
                    return ApprovalDeployResult(
                        ok=False,
                        stage_failed="commit_hash_mismatch",
                        pytest_passed=False,
                        merged=False,
                        restarted=False,
                        message=f"Invalid expected_commit_sha format: {pinned!r}",
                    )
                rev_res = self._run_cmd(["git", "rev-parse", "--verify", f"{branch}^{{commit}}"], self.repo_dir)
                actual_sha = rev_res.stdout.strip()
                if not rev_res.ok or actual_sha != pinned:
                    return ApprovalDeployResult(
                        ok=False,
                        stage_failed="commit_hash_mismatch",
                        pytest_passed=False,
                        merged=False,
                        restarted=False,
                        message=(
                            f"Branch {branch!r} commit hash changed since approval card was issued "
                            f"(expected={pinned}, actual={actual_sha or 'unresolved'}); refusing merge."
                        ),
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
                abort_fail = self._abort_merge_and_check("git_merge", pytest_passed=False)
                if abort_fail is not None:
                    return abort_fail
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
                abort_fail = self._abort_merge_and_check("pytest", pytest_passed=False)
                if abort_fail is not None:
                    return abort_fail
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
                abort_fail = self._abort_merge_and_check("git_commit", pytest_passed=True)
                if abort_fail is not None:
                    return abort_fail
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
        finally:
            if os_lock_fd is not None:
                _os_unlock_fd(os_lock_fd)
                try:
                    os.close(os_lock_fd)
                except OSError:
                    pass
            self._merge_lock.release()

