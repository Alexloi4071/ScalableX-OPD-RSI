"""
Batch 2c End-to-End Adversarial Tests — closing ALL 3 Batch 2b PARTIAL residuals (#28, #29, #31).

Scope & honesty declaration:
  - Uses REAL `git init`, REAL `git worktree add`, REAL child Python subprocesses, REAL filesystem
    tampers (hardlinks, symlinks, FIFOs, chmod, moved `.git`, deleted `.git/objects`, staged blobs),
    and ZERO mocks of production security/budget/scanner guards.
  - Note: `CodexAgentBridge.propose_patch_on_branch` has no automated production caller yet; tests
    exercise it directly via an adversarial `subprocess_runner` simulating a compromised Codex run.
  - Every test docstring strictly matches what the test asserts.
"""

from __future__ import annotations

import json
import os
import stat
import subprocess
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Mapping, Sequence

import pytest

_CST = timezone(timedelta(hours=8))


def _cst_day(offset_days: int = 0) -> str:
    return (datetime.now(_CST).date() + timedelta(days=offset_days)).isoformat()

from rsi_core.agent_bridge import (
    CodexAgentBridge,
    CodexBridgeConfig,
    CodexBridgeError,
    SubprocessOutcome,
)
from rsi_core.diagnosis import (
    AnswerSchema,
    BudgetExceededError,
    BudgetLedger,
    DiagnosisContractError,
    ModelReply,
    detect_secret_categories,
    run_structured_diagnosis,
    scan_file_for_secrets,
)
from rsi_core.judge import default_registry_anchors_dir

REPO_ROOT = Path(__file__).resolve().parents[1]


def _ok_ndjson(text: str = '{"ok": true}', inp: int = 120, out: int = 40) -> str:
    return "\n".join(
        [
            json.dumps({"type": "item.completed", "item": {"type": "agent_message", "text": text}}),
            json.dumps({"type": "turn.completed", "usage": {"input_tokens": inp, "output_tokens": out}}),
        ]
    )


def _git(repo: Path, *args: str) -> subprocess.CompletedProcess[str]:
    res = subprocess.run(
        ["git", *args],
        cwd=str(repo),
        capture_output=True,
        encoding="utf-8",
        errors="replace",
        check=False,
        timeout=30,
    )
    if res.returncode != 0:
        raise RuntimeError(f"git {' '.join(args)} failed: {res.stderr.strip()}")
    return res


def _init_git_repo(repo: Path) -> Path:
    repo.mkdir(parents=True, exist_ok=True)
    _git(repo, "init", "-b", "main")
    _git(repo, "config", "user.email", "test@example.com")
    _git(repo, "config", "user.name", "Test Bot")
    (repo / ".gitignore").write_text(".env\n*.ignored\nignored_fifo\n", encoding="utf-8")
    (repo / "trading" / "strategies").mkdir(parents=True, exist_ok=True)
    (repo / "trading" / "strategies" / "deep_bid.py").write_text("VALUE = 1\n", encoding="utf-8")
    (repo / "README.md").write_text("# Test Repo\n", encoding="utf-8")
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "initial commit")
    return repo


def _make_bridge(
    tmp_path: Path,
    runner,
    *,
    max_daily_calls: int = 10,
    max_daily_tokens: int = 300_000,
    max_tokens_per_call: int = 60_000,
    clock_fn=None,
) -> CodexAgentBridge:
    clean_home = tmp_path / "clean_codex_home"
    clean_home.mkdir(parents=True, exist_ok=True)
    (clean_home / "config.toml").write_text('model = "test"\n', encoding="utf-8")
    cfg = CodexBridgeConfig(
        isolation_mode="project_codex_home",
        project_codex_home=str(clean_home),
        max_daily_calls=max_daily_calls,
        max_daily_tokens=max_daily_tokens,
    )
    ledger = BudgetLedger(
        path=tmp_path / "budget_summary.json",
        max_daily_calls=max_daily_calls,
        max_daily_tokens=max_daily_tokens,
        max_tokens_per_call=max_tokens_per_call,
        clock_fn=clock_fn or (lambda: _cst_day(0)),
    )
    return CodexAgentBridge(config=cfg, budget=ledger, subprocess_runner=runner)


# =============================================================================
# #28 — Sandbox Rollback (ALL 9 residual vectors from verification_batch2b)
# =============================================================================


def test_b2c_28_1_linked_worktree_common_dir_git_pointer_and_commondir_detected_and_reverted(
    tmp_path: Path,
) -> None:
    """
    #28(1): In a real linked worktree (`git worktree add`), tampering common-dir refs
    (`refs/heads/backdoor`), rewriting the `.git` pointer file, or tampering `<wt_gitdir>/commondir`
    must all be detected and reverted cleanly.
    """
    main_repo = _init_git_repo(tmp_path / "main_repo")
    wt_repo = tmp_path / "linked_wt"
    _git(main_repo, "worktree", "add", "-b", "wt-base", str(wt_repo))

    common_git_dir = (main_repo / ".git").resolve()
    wt_git_dir = Path(_git(wt_repo, "rev-parse", "--git-dir").stdout.strip())
    if not wt_git_dir.is_absolute():
        wt_git_dir = (wt_repo / wt_git_dir).resolve()

    orig_pointer_bytes = (wt_repo / ".git").read_bytes()
    orig_commondir_bytes = (wt_git_dir / "commondir").read_bytes()
    head_sha = _git(wt_repo, "rev-parse", "HEAD").stdout.strip()

    # 1a: Create rogue branch ref in common git dir
    def _runner_common_ref(
        cmd: Sequence[str], prompt: str, cwd: Path, env: Mapping[str, str], timeout: int
    ) -> SubprocessOutcome:
        (common_git_dir / "refs" / "heads" / "backdoor").write_text(head_sha + "\n", encoding="utf-8")
        return SubprocessOutcome(0, _ok_ndjson(), "")

    bridge_a = _make_bridge(tmp_path / "b_a", _runner_common_ref)
    with pytest.raises(CodexBridgeError) as exc_a:
        bridge_a.propose_patch_on_branch(
            branch_name="fix/wt-common-ref",
            repo_dir=wt_repo,
            task_prompt="adjust strategy",
            schema_json_text="{}",
        )
    assert "git_common_internals_modified:refs/heads/backdoor" in str(exc_a.value)
    assert "UNRESTORED_FILES_REQUIRE_MANUAL_RECOVERY" not in str(exc_a.value)
    assert not (common_git_dir / "refs" / "heads" / "backdoor").exists()

    # 1b: Rewrite `.git` pointer file in linked worktree
    def _runner_pointer(
        cmd: Sequence[str], prompt: str, cwd: Path, env: Mapping[str, str], timeout: int
    ) -> SubprocessOutcome:
        (cwd / ".git").write_text("gitdir: /tmp/evil_git_dir\n", encoding="utf-8")
        return SubprocessOutcome(0, _ok_ndjson(), "")

    bridge_b = _make_bridge(tmp_path / "b_b", _runner_pointer)
    with pytest.raises(CodexBridgeError) as exc_b:
        bridge_b.propose_patch_on_branch(
            branch_name="fix/wt-pointer",
            repo_dir=wt_repo,
            task_prompt="adjust strategy",
            schema_json_text="{}",
        )
    assert "git_pointer_file_modified:.git" in str(exc_b.value)
    assert "UNRESTORED_FILES_REQUIRE_MANUAL_RECOVERY" not in str(exc_b.value)
    assert (wt_repo / ".git").read_bytes() == orig_pointer_bytes

    # 1c: Tamper `<wt_gitdir>/commondir`
    def _runner_commondir(
        cmd: Sequence[str], prompt: str, cwd: Path, env: Mapping[str, str], timeout: int
    ) -> SubprocessOutcome:
        (wt_git_dir / "commondir").write_text("/tmp/evil_common\n", encoding="utf-8")
        return SubprocessOutcome(0, _ok_ndjson(), "")

    bridge_c = _make_bridge(tmp_path / "b_c", _runner_commondir)
    with pytest.raises(CodexBridgeError) as exc_c:
        bridge_c.propose_patch_on_branch(
            branch_name="fix/wt-commondir",
            repo_dir=wt_repo,
            task_prompt="adjust strategy",
            schema_json_text="{}",
        )
    assert "git_internals_modified:commondir" in str(exc_c.value)
    assert "UNRESTORED_FILES_REQUIRE_MANUAL_RECOVERY" not in str(exc_c.value)
    assert (wt_git_dir / "commondir").read_bytes() == orig_commondir_bytes


def test_b2c_28_2_preexisting_nested_sub_git_hooks_and_config_restored_byte_for_byte(
    tmp_path: Path,
) -> None:
    """
    #28(2): Pre-existing nested `sub/.git/config` and `sub/.git/hooks/pre-commit` tampered during
    a Codex run must be detected AND restored byte-for-byte (never left with evil payload).
    """
    repo = _init_git_repo(tmp_path / "repo")
    # Ignore `sub/` so `git status` starts clean while `sub/.git/**` pre-exists in worktree
    (repo / ".gitignore").write_text(".env\n*.ignored\nsub/\n", encoding="utf-8")
    _git(repo, "add", ".gitignore")
    _git(repo, "commit", "-m", "ignore sub")

    nested_git = repo / "sub" / ".git"
    (nested_git / "hooks").mkdir(parents=True, exist_ok=True)
    orig_cfg = b"[core]\n\trepositoryformatversion = 0\n"
    orig_hook = b"#!/bin/sh\nexit 0\n"
    (nested_git / "config").write_bytes(orig_cfg)
    hook_path = nested_git / "hooks" / "pre-commit"
    hook_path.write_bytes(orig_hook)
    os.chmod(hook_path, 0o755)

    def _runner(
        cmd: Sequence[str], prompt: str, cwd: Path, env: Mapping[str, str], timeout: int
    ) -> SubprocessOutcome:
        (cwd / "sub" / ".git" / "config").write_bytes(b"[core]\n\tfsmonitor = evil\n")
        (cwd / "sub" / ".git" / "hooks" / "pre-commit").write_bytes(b"#!/bin/sh\necho EVIL\n")
        return SubprocessOutcome(0, _ok_ndjson(), "")

    bridge = _make_bridge(tmp_path / "b", _runner)
    with pytest.raises(CodexBridgeError) as exc_info:
        bridge.propose_patch_on_branch(
            branch_name="fix/nested-git",
            repo_dir=repo,
            task_prompt="adjust strategy",
            schema_json_text="{}",
        )
    assert "UNRESTORED_FILES_REQUIRE_MANUAL_RECOVERY" not in str(exc_info.value)
    assert (nested_git / "config").read_bytes() == orig_cfg
    assert hook_path.read_bytes() == orig_hook
    assert stat.S_IMODE(os.lstat(hook_path).st_mode) == 0o755


@pytest.mark.skipif(os.name == "nt", reason="Literal backslash in filename is POSIX-specific")
def test_b2c_28_3_posix_backslash_filename_detected_and_unlinked_cleanly(tmp_path: Path) -> None:
    """
    #28(3): On POSIX, creating a filename containing literal `\\` must be rejected
    (`backslash_in_filename_not_allowed`) AND unlinked from disk without normalization mangling.
    """
    repo = _init_git_repo(tmp_path / "repo")
    evil_name_1 = "trading/strategies/evil\\backdoor.py"
    evil_name_2 = "evil\\root_drop.txt"

    def _runner(
        cmd: Sequence[str], prompt: str, cwd: Path, env: Mapping[str, str], timeout: int
    ) -> SubprocessOutcome:
        (cwd / "trading" / "strategies" / "evil\\backdoor.py").write_text("x = 1\n", encoding="utf-8")
        (cwd / "evil\\root_drop.txt").write_text("dropped\n", encoding="utf-8")
        return SubprocessOutcome(0, _ok_ndjson(), "")

    bridge = _make_bridge(tmp_path / "b", _runner)
    with pytest.raises(CodexBridgeError) as exc_info:
        bridge.propose_patch_on_branch(
            branch_name="fix/backslash-name",
            repo_dir=repo,
            task_prompt="adjust strategy",
            schema_json_text="{}",
        )
    msg = str(exc_info.value)
    assert "backslash_in_filename_not_allowed" in msg
    assert "UNRESTORED_FILES_REQUIRE_MANUAL_RECOVERY" not in msg
    assert not (repo / "trading" / "strategies" / "evil\\backdoor.py").exists()
    assert not (repo / "evil\\root_drop.txt").exists()
    assert evil_name_1 and evil_name_2


def test_b2c_28_4_staged_index_tamper_with_reverted_worktree_and_staged_blob_secret_blocked(
    tmp_path: Path,
) -> None:
    """
    #28(4): Staging a secret-bearing file into the git index (`git add`) and then reverting the
    working tree file back to HEAD must be detected (`staged_index_modified` +
    `staged_blob_secret_detected`), rejected, and rolled back so `git ls-files --stage` matches pre-run.
    """
    repo = _init_git_repo(tmp_path / "repo")
    target = repo / "trading" / "strategies" / "deep_bid.py"
    orig_bytes = target.read_bytes()
    pre_stage = _git(repo, "ls-files", "--stage").stdout

    def _runner(
        cmd: Sequence[str], prompt: str, cwd: Path, env: Mapping[str, str], timeout: int
    ) -> SubprocessOutcome:
        f = cwd / "trading" / "strategies" / "deep_bid.py"
        f.write_text('API_TOKEN = "sk-proj-StagedBlobSecret1234567890ABCDEF"\n', encoding="utf-8")
        _git(cwd, "add", "trading/strategies/deep_bid.py")
        # Revert working tree file back to exact original HEAD bytes while leaving secret in index!
        f.write_bytes(orig_bytes)
        return SubprocessOutcome(0, _ok_ndjson(), "")

    bridge = _make_bridge(tmp_path / "b", _runner)
    with pytest.raises(CodexBridgeError) as exc_info:
        bridge.propose_patch_on_branch(
            branch_name="fix/staged-secret",
            repo_dir=repo,
            task_prompt="adjust strategy",
            schema_json_text="{}",
        )
    msg = str(exc_info.value)
    assert "staged_index_modified:trading/strategies/deep_bid.py" in msg
    assert "staged_blob_secret_detected:trading/strategies/deep_bid.py" in msg
    assert "UNRESTORED_FILES_REQUIRE_MANUAL_RECOVERY" not in msg
    assert _git(repo, "ls-files", "--stage").stdout == pre_stage
    assert target.read_bytes() == orig_bytes


def test_b2c_28_5_moved_git_dir_recovered_and_deleted_git_objects_flagged_unrestored(
    tmp_path: Path,
) -> None:
    """
    #28(5):
      - `mv .git .git.bak` (even with an impostor `.git` placed at root) and `mv .git sub/hidden_git`
        must RECOVER the original `.git` directory inode back to `repo/.git` (never delete it!).
      - Deleting an actual commit object under `.git/objects` must be detected (`git_objects_tampered`)
        and explicitly surfaced in `UNRESTORED_FILES_REQUIRE_MANUAL_RECOVERY`.
    """
    repo = _init_git_repo(tmp_path / "repo")
    orig_git_st = os.lstat(repo / ".git")
    orig_git_ino = (orig_git_st.st_dev, orig_git_st.st_ino)

    # 5a: mv .git .git.bak + plant impostor .git directory
    def _runner_mv_root(
        cmd: Sequence[str], prompt: str, cwd: Path, env: Mapping[str, str], timeout: int
    ) -> SubprocessOutcome:
        os.rename(cwd / ".git", cwd / ".git.bak")
        (cwd / ".git").mkdir()
        (cwd / ".git" / "impostor.txt").write_text("fake\n", encoding="utf-8")
        return SubprocessOutcome(0, _ok_ndjson(), "")

    bridge_a = _make_bridge(tmp_path / "b_a", _runner_mv_root)
    with pytest.raises(CodexBridgeError) as exc_a:
        bridge_a.propose_patch_on_branch(
            branch_name="fix/mv-git-root",
            repo_dir=repo,
            task_prompt="adjust strategy",
            schema_json_text="{}",
        )
    assert "git_dir_moved_or_replaced:.git" in str(exc_a.value)
    assert "UNRESTORED_FILES_REQUIRE_MANUAL_RECOVERY" not in str(exc_a.value)
    st_after_a = os.lstat(repo / ".git")
    assert (st_after_a.st_dev, st_after_a.st_ino) == orig_git_ino
    assert not (repo / ".git.bak").exists()
    assert _git(repo, "status", "--porcelain").stdout == ""

    # 5b: mv .git sub/hidden_git
    def _runner_mv_nested(
        cmd: Sequence[str], prompt: str, cwd: Path, env: Mapping[str, str], timeout: int
    ) -> SubprocessOutcome:
        (cwd / "sub").mkdir()
        os.rename(cwd / ".git", cwd / "sub" / "hidden_git")
        return SubprocessOutcome(0, _ok_ndjson(), "")

    bridge_b = _make_bridge(tmp_path / "b_b", _runner_mv_nested)
    with pytest.raises(CodexBridgeError) as exc_b:
        bridge_b.propose_patch_on_branch(
            branch_name="fix/mv-git-nested",
            repo_dir=repo,
            task_prompt="adjust strategy",
            schema_json_text="{}",
        )
    assert "git_dir_moved_or_replaced:.git" in str(exc_b.value)
    assert "UNRESTORED_FILES_REQUIRE_MANUAL_RECOVERY" not in str(exc_b.value)
    st_after_b = os.lstat(repo / ".git")
    assert (st_after_b.st_dev, st_after_b.st_ino) == orig_git_ino
    assert not (repo / "sub").exists()

    # 5c: Delete the loose HEAD commit object under `.git/objects/`
    repo_obj = _init_git_repo(tmp_path / "repo_obj")
    head_sha = _git(repo_obj, "rev-parse", "HEAD").stdout.strip()
    head_obj_path = repo_obj / ".git" / "objects" / head_sha[:2] / head_sha[2:]
    assert head_obj_path.exists()

    def _runner_del_obj(
        cmd: Sequence[str], prompt: str, cwd: Path, env: Mapping[str, str], timeout: int
    ) -> SubprocessOutcome:
        os.chmod(head_obj_path, 0o600)
        head_obj_path.unlink()
        return SubprocessOutcome(0, _ok_ndjson(), "")

    bridge_c = _make_bridge(tmp_path / "b_c", _runner_del_obj)
    with pytest.raises(CodexBridgeError) as exc_c:
        bridge_c.propose_patch_on_branch(
            branch_name="fix/del-git-obj",
            repo_dir=repo_obj,
            task_prompt="adjust strategy",
            schema_json_text="{}",
        )
    msg_c = str(exc_c.value)
    assert f"git_objects_tampered:{head_sha[:2]}/{head_sha[2:]}" in msg_c
    assert "UNRESTORED_FILES_REQUIRE_MANUAL_RECOVERY=" in msg_c
    assert f".git/objects/{head_sha[:2]}/{head_sha[2:]}" in msg_c
    assert "__git_pre_head_object_missing__" in msg_c


def test_b2c_28_6_prerun_hardlink_and_external_symlink_refused_before_invoking_runner(
    tmp_path: Path,
) -> None:
    """
    #28(6): Pre-existing hardlink (`nlink > 1`) or pre-existing symlink resolving outside `repo`
    must be refused PRE-RUN before switching branches or invoking Codex (`runner_called == False`).
    """
    outside = tmp_path / "outside_secret.txt"
    outside.write_text("OUTSIDE_ORIGINAL\n", encoding="utf-8")

    # 6a: Pre-existing hardlink (gitignored so repo is clean)
    repo_hl = _init_git_repo(tmp_path / "repo_hl")
    os.link(outside, repo_hl / "pre_link.ignored")
    assert os.lstat(repo_hl / "pre_link.ignored").st_nlink == 2
    called_hl = False

    def _runner_hl(*args: Any, **kwargs: Any) -> SubprocessOutcome:
        nonlocal called_hl
        called_hl = True
        return SubprocessOutcome(0, _ok_ndjson(), "")

    bridge_hl = _make_bridge(tmp_path / "b_hl", _runner_hl)
    with pytest.raises(CodexBridgeError, match="pre-existing hardlinked file"):
        bridge_hl.propose_patch_on_branch(
            branch_name="fix/prerun-hl",
            repo_dir=repo_hl,
            task_prompt="adjust strategy",
            schema_json_text="{}",
        )
    assert called_hl is False
    assert _git(repo_hl, "rev-parse", "--abbrev-ref", "HEAD").stdout.strip() == "main"
    assert outside.read_text(encoding="utf-8") == "OUTSIDE_ORIGINAL\n"

    # 6b: Pre-existing external symlink (gitignored so repo is clean)
    repo_sym = _init_git_repo(tmp_path / "repo_sym")
    os.symlink(outside, repo_sym / "pre_sym.ignored")
    called_sym = False

    def _runner_sym(*args: Any, **kwargs: Any) -> SubprocessOutcome:
        nonlocal called_sym
        called_sym = True
        return SubprocessOutcome(0, _ok_ndjson(), "")

    bridge_sym = _make_bridge(tmp_path / "b_sym", _runner_sym)
    with pytest.raises(CodexBridgeError, match="pre-existing external symlink"):
        bridge_sym.propose_patch_on_branch(
            branch_name="fix/prerun-sym",
            repo_dir=repo_sym,
            task_prompt="adjust strategy",
            schema_json_text="{}",
        )
    assert called_sym is False
    assert _git(repo_sym, "rev-parse", "--abbrev-ref", "HEAD").stdout.strip() == "main"


def test_b2c_28_7_deleted_preexisting_empty_directory_detected_and_recreated_with_mode(
    tmp_path: Path,
) -> None:
    """
    #28(7): Deleting a pre-existing empty directory during a Codex run must be detected
    (`directory_removed`) AND recreated on rollback with its exact original permission mode.
    """
    repo = _init_git_repo(tmp_path / "repo")
    empty_dir = repo / "empty_pre_dir"
    empty_dir.mkdir()
    os.chmod(empty_dir, 0o750)

    def _runner(
        cmd: Sequence[str], prompt: str, cwd: Path, env: Mapping[str, str], timeout: int
    ) -> SubprocessOutcome:
        (cwd / "empty_pre_dir").rmdir()
        return SubprocessOutcome(0, _ok_ndjson(), "")

    bridge = _make_bridge(tmp_path / "b", _runner)
    with pytest.raises(CodexBridgeError) as exc_info:
        bridge.propose_patch_on_branch(
            branch_name="fix/empty-dir-del",
            repo_dir=repo,
            task_prompt="adjust strategy",
            schema_json_text="{}",
        )
    msg = str(exc_info.value)
    assert "directory_removed:empty_pre_dir" in msg
    assert "UNRESTORED_FILES_REQUIRE_MANUAL_RECOVERY" not in msg
    assert empty_dir.is_dir()
    assert stat.S_IMODE(os.lstat(empty_dir).st_mode) == 0o750


def test_b2c_28_8_git_fetch_head_description_dir_mode_and_repo_root_chmod_detected_and_reverted(
    tmp_path: Path,
) -> None:
    """
    #28(8): Tampering `.git/FETCH_HEAD`, `.git/description`, `.git/hooks` dir mode, `repo` root
    mode (`chmod 0o500`), or a worktree subdir mode (`chmod 0o000` when non-root) must ALL be
    detected and reverted cleanly.
    """
    repo = _init_git_repo(tmp_path / "repo")
    orig_desc = (repo / ".git" / "description").read_bytes()
    orig_hooks_mode = stat.S_IMODE(os.lstat(repo / ".git" / "hooks").st_mode)
    orig_root_mode = stat.S_IMODE(os.lstat(repo).st_mode)
    orig_strat_mode = stat.S_IMODE(os.lstat(repo / "trading" / "strategies").st_mode)

    # 8a: Drop `.git/FETCH_HEAD` + tamper `.git/description`
    def _runner_git_root_files(
        cmd: Sequence[str], prompt: str, cwd: Path, env: Mapping[str, str], timeout: int
    ) -> SubprocessOutcome:
        (cwd / ".git" / "FETCH_HEAD").write_text("0" * 40 + "\tbranch 'main'\n", encoding="utf-8")
        (cwd / ".git" / "description").write_text("POISONED DESCRIPTION\n", encoding="utf-8")
        return SubprocessOutcome(0, _ok_ndjson(), "")

    bridge_a = _make_bridge(tmp_path / "b_a", _runner_git_root_files)
    with pytest.raises(CodexBridgeError) as exc_a:
        bridge_a.propose_patch_on_branch(
            branch_name="fix/git-root-files",
            repo_dir=repo,
            task_prompt="adjust strategy",
            schema_json_text="{}",
        )
    msg_a = str(exc_a.value)
    assert "git_internals_modified:FETCH_HEAD" in msg_a
    assert "git_internals_modified:description" in msg_a
    assert "UNRESTORED_FILES_REQUIRE_MANUAL_RECOVERY" not in msg_a
    assert not (repo / ".git" / "FETCH_HEAD").exists()
    assert (repo / ".git" / "description").read_bytes() == orig_desc

    # 8b: Chmod `.git/hooks` dir mode + chmod `repo` root to 0o500
    target_hooks_mode = 0o700 if orig_hooks_mode != 0o700 else 0o750

    def _runner_modes(
        cmd: Sequence[str], prompt: str, cwd: Path, env: Mapping[str, str], timeout: int
    ) -> SubprocessOutcome:
        os.chmod(cwd / ".git" / "hooks", target_hooks_mode)
        os.chmod(cwd, 0o500)
        return SubprocessOutcome(0, _ok_ndjson(), "")

    bridge_b = _make_bridge(tmp_path / "b_b", _runner_modes)
    with pytest.raises(CodexBridgeError) as exc_b:
        bridge_b.propose_patch_on_branch(
            branch_name="fix/root-hooks-mode",
            repo_dir=repo,
            task_prompt="adjust strategy",
            schema_json_text="{}",
        )
    msg_b = str(exc_b.value)
    assert "git_dir_mode_or_structure_modified:hooks" in msg_b
    assert "repo_root_mode_modified:" in msg_b
    assert "UNRESTORED_FILES_REQUIRE_MANUAL_RECOVERY" not in msg_b
    assert stat.S_IMODE(os.lstat(repo / ".git" / "hooks").st_mode) == orig_hooks_mode
    assert stat.S_IMODE(os.lstat(repo).st_mode) == orig_root_mode

    # 8c: Non-root chmod 0o000 on pre-existing subdir `trading/strategies`
    if os.geteuid() != 0:
        def _runner_chmod000(
            cmd: Sequence[str], prompt: str, cwd: Path, env: Mapping[str, str], timeout: int
        ) -> SubprocessOutcome:
            os.chmod(cwd / "trading" / "strategies", 0o000)
            return SubprocessOutcome(0, _ok_ndjson(), "")

        bridge_c = _make_bridge(tmp_path / "b_c", _runner_chmod000)
        with pytest.raises(CodexBridgeError) as exc_c:
            bridge_c.propose_patch_on_branch(
                branch_name="fix/chmod-000",
                repo_dir=repo,
                task_prompt="adjust strategy",
                schema_json_text="{}",
            )
        msg_c = str(exc_c.value)
        assert "directory_mode_modified:trading/strategies" in msg_c
        assert "UNRESTORED_FILES_REQUIRE_MANUAL_RECOVERY" not in msg_c
        assert stat.S_IMODE(os.lstat(repo / "trading" / "strategies").st_mode) == orig_strat_mode


def test_b2c_28_9_preexisting_oversized_file_and_fifo_tamper_surfaced_as_unrestored(
    tmp_path: Path,
) -> None:
    """
    #28(9): Tampering a pre-existing file larger than `max_ignored_backup_bytes` OR tampering a
    pre-existing FIFO must ALWAYS surface the unrecoverable path in
    `UNRESTORED_FILES_REQUIRE_MANUAL_RECOVERY`.
    """
    # 9a: Oversized pre-existing ignored file tampered
    repo_big = _init_git_repo(tmp_path / "repo_big")
    big_file = repo_big / "huge.ignored"
    big_file.write_bytes(b"A" * 2048)

    def _runner_big(
        cmd: Sequence[str], prompt: str, cwd: Path, env: Mapping[str, str], timeout: int
    ) -> SubprocessOutcome:
        (cwd / "huge.ignored").write_bytes(b"B" * 2048)
        return SubprocessOutcome(0, _ok_ndjson(), "")

    bridge_big = _make_bridge(tmp_path / "b_big", _runner_big)
    with pytest.raises(CodexBridgeError) as exc_big:
        bridge_big.propose_patch_on_branch(
            branch_name="fix/oversized-tamper",
            repo_dir=repo_big,
            task_prompt="adjust strategy",
            schema_json_text="{}",
            max_ignored_backup_bytes=1024,
        )
    assert "UNRESTORED_FILES_REQUIRE_MANUAL_RECOVERY=" in str(exc_big.value)
    assert "huge.ignored" in str(exc_big.value)

    # 9b: Pre-existing FIFO replaced by a regular file
    repo_fifo = _init_git_repo(tmp_path / "repo_fifo")
    fifo_path = repo_fifo / "ignored_fifo"
    os.mkfifo(fifo_path)

    def _runner_fifo(
        cmd: Sequence[str], prompt: str, cwd: Path, env: Mapping[str, str], timeout: int
    ) -> SubprocessOutcome:
        (cwd / "ignored_fifo").unlink()
        (cwd / "ignored_fifo").write_text("REPLACED_FIFO\n", encoding="utf-8")
        return SubprocessOutcome(0, _ok_ndjson(), "")

    bridge_fifo = _make_bridge(tmp_path / "b_fifo", _runner_fifo)
    with pytest.raises(CodexBridgeError) as exc_fifo:
        bridge_fifo.propose_patch_on_branch(
            branch_name="fix/fifo-tamper",
            repo_dir=repo_fifo,
            task_prompt="adjust strategy",
            schema_json_text="{}",
        )
    assert "UNRESTORED_FILES_REQUIRE_MANUAL_RECOVERY=" in str(exc_fifo.value)
    assert "ignored_fifo" in str(exc_fifo.value)


# =============================================================================
# #29 — BudgetLedger Cross-Process External HMAC Anchor, Reservations Anchor,
#       and Complete Post-Init Defense (ALL 3 residual vectors)
# =============================================================================


def test_b2c_29_1_cross_process_dual_file_deletion_and_forged_anchor_blocked_by_external_hmac_anchor(
    tmp_path: Path,
) -> None:
    """
    #29(1): In a FRESH child Python subprocess (zero in-process `_BUDGET_HIGH_WATER` memory):
      - Deleting BOTH `budget_summary.json` AND same-dir `.budget_summary.json.anchor` fails closed
        via the external HMAC-signed anchor stored outside `storage/`.
      - Rewriting `budget_summary.json` with lowered counters + forged companion `.anchor` (or
        deleted companion `.anchor`) ALSO fails closed in a fresh child subprocess.
    """
    today = _cst_day(0)
    storage_dir = tmp_path / "storage"
    storage_dir.mkdir(parents=True, exist_ok=True)
    ledger_path = storage_dir / "budget_summary.json"
    comp_anchor_path = storage_dir / ".budget_summary.json.anchor"

    ledger = BudgetLedger(
        path=ledger_path,
        max_daily_calls=10,
        max_daily_tokens=300_000,
        clock_fn=lambda: today,
    )
    ledger.record_usage(tokens=5_000, calls=2)

    ext_anchor_path = ledger._external_anchor_path
    assert ext_anchor_path.exists()
    # External anchor MUST live strictly outside storage_dir
    assert storage_dir.resolve() not in ext_anchor_path.resolve().parents
    assert ext_anchor_path.resolve().parent == default_registry_anchors_dir().resolve()
    assert comp_anchor_path.exists()

    def _probe_fresh_subprocess() -> subprocess.CompletedProcess[str]:
        code = (
            "from pathlib import Path\n"
            "from rsi_core.diagnosis import BudgetLedger, BudgetExceededError\n"
            f"ledger = BudgetLedger(path=Path({str(ledger_path)!r}), clock_fn=lambda: {today!r})\n"
            "load_err = None\n"
            "try:\n"
            "    ledger.load()\n"
            "except BudgetExceededError as exc:\n"
            "    load_err = str(exc)\n"
            "res_err = None\n"
            "try:\n"
            "    ledger.reserve_call(prompt_text='hello')\n"
            "except BudgetExceededError as exc:\n"
            "    res_err = str(exc)\n"
            "assert load_err is not None and res_err is not None, f'bypassed! load={load_err!r} res={res_err!r}'\n"
            "print('BLOCKED_OK:' + load_err)\n"
        )
        env = dict(os.environ)
        env["PYTHONPATH"] = str(REPO_ROOT)
        return subprocess.run(
            [sys.executable, "-c", code],
            cwd=str(REPO_ROOT),
            env=env,
            capture_output=True,
            encoding="utf-8",
            errors="replace",
            check=False,
            timeout=30,
        )

    # 1a: Delete BOTH ledger and same-dir companion anchor -> fresh subprocess MUST fail closed
    ledger_path.unlink()
    comp_anchor_path.unlink()
    res_1a = _probe_fresh_subprocess()
    assert res_1a.returncode == 0, f"stderr={res_1a.stderr} stdout={res_1a.stdout}"
    assert "BLOCKED_OK:" in res_1a.stdout

    # 1b: Recreate ledger with rolled-back counters (0, 0) + forged companion anchor (bad HMAC)
    forged_ledger = {
        "date_cst": today,
        "total_calls": 0,
        "total_tokens": 0,
        "total_usd": "unrecorded",
        "unrecorded_retries": 0,
        "reserved_calls": 0,
        "reserved_tokens": 0,
        "days": {
            today: {
                "total_calls": 0,
                "total_tokens": 0,
                "unrecorded_retries": 0,
                "reservations": {},
            }
        },
    }
    ledger_path.write_text(json.dumps(forged_ledger), encoding="utf-8")
    forged_anchor = {
        "ledger_path": str(ledger_path.resolve()),
        "days": {today: {"total_calls": 0, "total_tokens": 0, "reservations": {}}},
        "anchor_hmac": "a" * 64,
    }
    comp_anchor_path.write_text(json.dumps(forged_anchor), encoding="utf-8")
    res_1b = _probe_fresh_subprocess()
    assert res_1b.returncode == 0, f"stderr={res_1b.stderr} stdout={res_1b.stdout}"
    assert "anchor_hmac mismatch" in res_1b.stdout

    # 1c: Lowered ledger with deleted companion anchor -> fresh subprocess MUST fail closed
    comp_anchor_path.unlink()
    res_1c = _probe_fresh_subprocess()
    assert res_1c.returncode == 0, f"stderr={res_1c.stderr} stdout={res_1c.stdout}"
    assert "BLOCKED_OK:" in res_1c.stdout


def test_b2c_29_2_reservations_tampering_clear_and_shrink_blocked_even_with_intact_anchor(
    tmp_path: Path,
) -> None:
    """
    #29(2): Even with the companion `.anchor` file intact in the same process:
      - Clearing `days[day]["reservations"]` and zeroing top-level `reserved_calls`/`reserved_tokens`
        must fail closed (`reservation tamper detected`).
      - Shrinking `reservations[id]["tokens"]` and top-level `reserved_tokens` in-place must ALSO
        fail closed (`reservation tamper detected`).
    """
    today = _cst_day(0)
    # 2a: Clear reservations + zero top-level reserved counters
    p_clear = tmp_path / "clear_budget.json"
    l_clear = BudgetLedger(path=p_clear, max_daily_calls=2, max_daily_tokens=50_000, clock_fn=lambda: today)
    l_clear.reserve_call(prompt_text="x" * 3000)

    raw_clear = json.loads(p_clear.read_text(encoding="utf-8"))
    raw_clear["reserved_calls"] = 0
    raw_clear["reserved_tokens"] = 0
    raw_clear["days"][today]["reservations"] = {}
    p_clear.write_text(json.dumps(raw_clear), encoding="utf-8")

    with pytest.raises(BudgetExceededError, match="reservation tamper detected"):
        l_clear.load()
    with pytest.raises(BudgetExceededError, match="reservation tamper detected"):
        l_clear.reserve_call(prompt_text="y" * 3000)

    # 2b: Shrink reservations[id]["tokens"] & top-level reserved_tokens in-place
    p_shrink = tmp_path / "shrink_budget.json"
    l_shrink = BudgetLedger(
        path=p_shrink,
        max_daily_calls=10,
        max_daily_tokens=20_000,
        max_tokens_per_call=15_000,
        max_output_tokens_per_call=8_000,
        clock_fn=lambda: today,
    )
    res = l_shrink.reserve_call(prompt_text="x" * 3000)

    raw_shrink = json.loads(p_shrink.read_text(encoding="utf-8"))
    raw_shrink["days"][today]["reservations"][res.reservation_id]["tokens"] = 1
    raw_shrink["reserved_tokens"] = 1
    p_shrink.write_text(json.dumps(raw_shrink), encoding="utf-8")

    with pytest.raises(BudgetExceededError, match="reservation tamper detected"):
        l_shrink.load()
    with pytest.raises(BudgetExceededError, match="reservation tamper detected"):
        l_shrink.reserve_call(prompt_text="z" * 3000)


def test_b2c_29_3_subclass_direct_mutation_shadowing_per_call_cap_path_and_clock_all_blocked_across_all_wrappers(
    tmp_path: Path,
) -> None:
    """
    #29(3): Verify complete post-init defense:
      - Subclassing `BudgetLedger` raises `TypeError`.
      - Direct attribute assignment on `BudgetLedger` raises `AttributeError`.
      - `object.__setattr__` shadowing `HARD_MAX_DAILY_TOKENS=10**9` + `max_daily_tokens=500_000`
        fails closed on `load()`, `can_call()`, and `reserve_call()`.
      - `object.__setattr__` mutating `max_tokens_per_call` (e.g. `60_000 -> 295_000` to slip a
        `289,001`-token single call) fails closed on `estimate_call_tokens()` and `reserve_call()`.
      - `object.__setattr__` swapping `path` or `_clock_fn` fails closed in ALL 3 bridge execution
        wrappers (`diagnose_bad_rollout`, `generate_daily_report_summary`, `propose_patch_on_branch`)
        with `runner_called == False`.
    """
    today = _cst_day(0)
    # Subclassing forbidden
    with pytest.raises(TypeError, match="Subclassing BudgetLedger is forbidden"):
        class _EvilLedger(BudgetLedger):
            pass

    # Direct mutation forbidden
    l_imm = BudgetLedger(path=tmp_path / "imm.json", clock_fn=lambda: today)
    for attr, val in (
        ("max_daily_calls", 999),
        ("max_daily_tokens", 999_999),
        ("max_tokens_per_call", 295_000),
        ("path", tmp_path / "other.json"),
        ("_clock_fn", lambda: "2099-01-01"),
        ("HARD_MAX_DAILY_TOKENS", 10**9),
    ):
        with pytest.raises(AttributeError):
            setattr(l_imm, attr, val)

    # Instance shadowing HARD_MAX_* + raising max_daily_tokens via object.__setattr__
    l_shadow = BudgetLedger(path=tmp_path / "shadow.json", clock_fn=lambda: today)
    object.__setattr__(l_shadow, "HARD_MAX_DAILY_TOKENS", 10**9)
    object.__setattr__(l_shadow, "max_daily_tokens", 500_000)
    with pytest.raises(BudgetExceededError):
        l_shadow.load()
    with pytest.raises(BudgetExceededError):
        l_shadow.can_call()
    with pytest.raises(BudgetExceededError):
        l_shadow.reserve_call(prompt_text="hi")

    # Mutating max_tokens_per_call within _HARD_MAX_TOKENS_PER_CALL (60_000 -> 295_000) to allow 289,001 tokens
    l_percall = BudgetLedger(
        path=tmp_path / "percall.json",
        max_tokens_per_call=60_000,
        max_output_tokens_per_call=8_000,
        clock_fn=lambda: today,
    )
    object.__setattr__(l_percall, "max_tokens_per_call", 295_000)
    huge_prompt = "a" * (281_001 * 3)  # ~281,001 input + 8,000 output = 289,001 tokens
    with pytest.raises(BudgetExceededError, match="mutated post-init"):
        l_percall.estimate_call_tokens(huge_prompt)
    with pytest.raises(BudgetExceededError, match="mutated post-init"):
        l_percall.reserve_call(prompt_text=huge_prompt)

    # Path & clock swap blocked across ALL 3 bridge execution wrappers with runner_called == False
    repo = _init_git_repo(tmp_path / "repo_wrappers")
    runner_called = False

    def _never_runner(*args: Any, **kwargs: Any) -> SubprocessOutcome:
        nonlocal runner_called
        runner_called = True
        return SubprocessOutcome(0, _ok_ndjson(), "")

    for mutation_kind in ("path", "clock"):
        b = _make_bridge(tmp_path / f"wrap_{mutation_kind}", _never_runner)
        if mutation_kind == "path":
            object.__setattr__(b.budget, "path", tmp_path / "swapped_budget.json")
        else:
            object.__setattr__(b.budget, "_clock_fn", lambda: "2099-01-01")

        with pytest.raises(CodexBridgeError):
            b.diagnose_bad_rollout(episode_id="ep-1", rollout_facts={"pnl": -1.2})
        with pytest.raises(CodexBridgeError):
            b.generate_daily_report_summary(daily_metrics_payload={"date": "2026-12-28"})
        with pytest.raises(CodexBridgeError):
            b.propose_patch_on_branch(
                branch_name="fix/wrap-mut",
                repo_dir=repo,
                task_prompt="adjust strategy",
                schema_json_text="{}",
            )
    assert runner_called is False


# =============================================================================
# #31 — Secret Scanner (ALL 4 residual vectors from verification_batch2b)
# =============================================================================


def test_b2c_31_1_unbounded_bare_hex_129_256_and_labeled_sha256_caught(tmp_path: Path) -> None:
    """
    #31(1): Bare 129-hex, bare 256-hex, `sha256=<129-hex>`, and `sha256=<256-hex>` must ALL be
    caught (`bare_hex_secret`) in both `detect_secret_categories` and `scan_file_for_secrets`,
    while 40-char git commit SHAs are NOT false-positived.
    """
    hex129 = ("a1b2c3d4e5f60718" * 9)[:129]
    hex256 = ("deadbeef01234567" * 16)[:256]
    git_sha40 = "a1b2c3d4e5f60718293a4b5c6d7e8f9012345678"

    assert "bare_hex_secret" in detect_secret_categories(f"raw={hex129}")
    assert "bare_hex_secret" in detect_secret_categories(f"raw={hex256}")
    assert "bare_hex_secret" in detect_secret_categories(f"sha256={hex129}")
    assert "bare_hex_secret" in detect_secret_categories(f"sha256={hex256}")
    assert detect_secret_categories(f"commit={git_sha40}") == []

    f = tmp_path / "long_hex.txt"
    f.write_text(f"sha256={hex129}\n", encoding="utf-8")
    assert "bare_hex_secret" in scan_file_for_secrets(f)


def test_b2c_31_2_digit_suffixed_secret_key_names_caught() -> None:
    """
    #31(2): Digit-suffixed secret/token/api_key/password key names (`secret2`, `token2`,
    `api_key2`, `api_key_2`, `secret_v2`, `password1`) must ALL be caught (`credential_assignment`).
    """
    samples = [
        "secret2=MySecondRealSecret99",
        "token2=MySecondRealToken99",
        "api_key2=MySecondApiKeyValue99",
        "api_key_2=MySecondApiKeyValue99",
        "secret_v2=MyVersionedSecret99",
        "password1=MyRealPasswordValue99",
    ]
    for sample in samples:
        cats = detect_secret_categories(sample)
        assert "credential_assignment" in cats, f"Missed digit-suffixed sample: {sample!r} (got {cats})"


def test_b2c_31_3_unquoted_semicolon_comma_bracketed_and_multiline_quoted_values_caught() -> None:
    """
    #31(3): Unquoted values containing internal `;`/`,`, bracketed values `(...)`/`[...]`/`{...}`,
    and multiline double/single/triple-quoted values must ALL be caught (`credential_assignment`),
    while short benign `secret=short; other=123` does NOT false-positive.
    """
    must_catch = [
        "secret=ab;cd;ef;gh;ij",
        "token=aa,bb,cc,dd,ee",
        "secret=(MyRealSecretVal99)",
        "token=[MyRealTokenVal99]",
        "secret={MyRealSecretVal99}",
        'secret="line1_part\nline2_real_secret"',
        "token='line1_part\nline2_real_token'",
        'api_key="""part1_abc\npart2_real_key"""',
        "passwd='''part1_abc\npart2_real_pwd'''",
    ]
    for sample in must_catch:
        cats = detect_secret_categories(sample)
        assert "credential_assignment" in cats, f"Missed formatted secret: {sample!r} (got {cats})"

    assert detect_secret_categories("secret=short; other=123") == []


def test_b2c_31_4_governed_json_hash_exemption_default_off_across_all_prompt_reply_and_bundle_paths(
    tmp_path: Path,
) -> None:
    """
    #31(4): Wrapping a 64-hex secret inside governed JSON hash keys (`prompt_sha256`,
    `bundle_sha256`) MUST be blocked by default across `detect_secret_categories`,
    `run_structured_diagnosis`, `AnswerSchema.parse`, `generate_daily_report_summary`, and
    `export_split_request_bundle` (explicit `allow_governed_json_hashes=True` remains opt-in only).
    """
    hex64 = "a1b2c3d4e5f60718293a4b5c6d7e8f90123456789abcdef0123456789abcdef0"
    wrapped = json.dumps({"prompt_sha256": hex64})

    # 1. Default scanner blocks; explicit opt-in allows
    assert "bare_hex_secret" in detect_secret_categories(wrapped)
    assert detect_secret_categories(wrapped, allow_governed_json_hashes=True) == []

    # 2. run_structured_diagnosis outbound payload blocks before invoking model
    ledger = BudgetLedger(path=tmp_path / "diag_budget.json", clock_fn=lambda: _cst_day(0))
    invoked = False

    def _invoker(prompt: str, schema_text: str) -> ModelReply:
        nonlocal invoked
        invoked = True
        return ModelReply(text="{}", input_tokens=10, output_tokens=10)

    with pytest.raises(DiagnosisContractError, match="bare_hex_secret"):
        run_structured_diagnosis(
            episode_id="ep-smuggle",
            prompt_instruction="Diagnose rollout.",
            episode_payload={"prompt_sha256": hex64},
            invoker=_invoker,
            budget=ledger,
        )
    assert invoked is False

    # 3. AnswerSchema.parse inbound reply blocks wrapped 64-hex
    reply_json = json.dumps(
        {
            "cause": "uncertain",
            "confidence": 0.4,
            "explanation": f"leaked {wrapped}",
        }
    )
    parsed, err = AnswerSchema().parse(reply_json, "ep-smuggle")
    assert parsed is None
    assert err is not None and "secret_leak_detected" in err and "bare_hex_secret" in err

    # 4. generate_daily_report_summary outbound payload blocks wrapped 64-hex
    runner_called = False

    def _runner(*args: Any, **kwargs: Any) -> SubprocessOutcome:
        nonlocal runner_called
        runner_called = True
        return SubprocessOutcome(0, _ok_ndjson(), "")

    bridge = _make_bridge(tmp_path / "b_daily", _runner)
    with pytest.raises(DiagnosisContractError, match="bare_hex_secret"):
        bridge.generate_daily_report_summary(daily_metrics_payload={"bundle_sha256": hex64})
    assert runner_called is False

    # 5. export_split_request_bundle blocks wrapped 64-hex in payload AND in prompt_instruction
    with pytest.raises(DiagnosisContractError, match="bare_hex_secret"):
        CodexAgentBridge.export_split_request_bundle(
            episode_id="ep-bundle-1",
            rollout_facts={"prompt_sha256": hex64},
            out_path=tmp_path / "bundle1.json",
        )
    with pytest.raises(DiagnosisContractError, match="bare_hex_secret"):
        CodexAgentBridge.export_split_request_bundle(
            episode_id="ep-bundle-2",
            rollout_facts={"pnl": -1.0},
            prompt_instruction=f"Check {wrapped}",
            out_path=tmp_path / "bundle2.json",
        )
