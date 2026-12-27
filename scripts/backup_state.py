"""
SQLite + Parquet + Git 一鍵備份與還原腳本 (scripts/backup_state.py)

專為 GEMINI.md §1.2「GCP $300 90 天試用到期 10 分鐘遷移至平價 VPS」退路設計：
  1. 使用 SQLite 官方線上熱備份 API (`sqlite3.Connection.backup`) 複製 WAL 模式的 storage/state.db，
     即使交易引擎運行中亦不損毀帳本。
  2. 同步打包 storage/catalog/ (Parquet)、storage/rollouts/、storage/budget_summary.json、
     storage/distill.jsonl、config/ 與 rsi_core/ 輕量文本治理檔案，加上 Git HEAD/branch 資訊。
  3. 產出含全量檔案 SHA-256 校驗清單 (`manifest.json`) 的單一 `.tar.gz` 壓縮檔。
  4. `restore_backup()` 強制校驗路徑防穿越 (`..`) 與每個檔案的 SHA-256，確保零損毀還原。
"""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import hmac
import json
import os
import shutil
import sqlite3
import subprocess
import tarfile
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import psutil


CST = dt.timezone(dt.timedelta(hours=8))

DEFAULT_INCLUDE_PATHS: tuple[str, ...] = (
    "storage/catalog",
    "storage/rollouts",
    "storage/budget_summary.json",
    "storage/distill.jsonl",
    "rsi_core/registry.json",
    "rsi_core/PLAN.md",
    "rsi_core/commits.jsonl",
    "rsi_core/memory",
    "rsi_core/memos",
    "rsi_core/postmortems",
    "rsi_core/infra_snap",
    "config/settings.yaml",
    "config/risk_limits.yaml",
    "config/universe.yaml",
)

ALLOWED_RESTORE_EXACT: frozenset[str] = frozenset(
    {
        "storage/state.db",
        "storage/budget_summary.json",
        "storage/distill.jsonl",
        "storage/universe.json",
        "rsi_core/registry.json",
        "rsi_core/PLAN.md",
        "rsi_core/commits.jsonl",
        "config/settings.yaml",
        "config/risk_limits.yaml",
        "config/universe.yaml",
    }
)

ALLOWED_RESTORE_PREFIXES: tuple[str, ...] = (
    "storage/catalog/",
    "storage/rollouts/",
    "rsi_core/memory/",
    "rsi_core/memos/",
    "rsi_core/postmortems/",
    "rsi_core/infra_snap/",
)


def is_allowed_restore_path(rel_path: str) -> bool:
    """Strict allowlist preventing backup archives from overwriting repo Python code, .git, or .env."""
    norm = Path(rel_path).as_posix().lstrip("./")
    if not norm or norm.startswith("/") or ".." in Path(norm).parts:
        return False
    if norm in ALLOWED_RESTORE_EXACT:
        return True
    if norm.endswith(".py") or norm.startswith(".git") or norm.endswith(".env"):
        return False
    return any(norm.startswith(prefix) for prefix in ALLOWED_RESTORE_PREFIXES)


PROTECTED_RISK_PATHS: frozenset[str] = frozenset({"config/risk_limits.yaml"})


class BackupIntegrityError(RuntimeError):
    """Raised on checksum/HMAC mismatch, missing manifest, unsafe/disallowed path, or active engine lock."""


class StaleEngineLockError(BackupIntegrityError):
    """Raised when engine.pid.lock exists for a dead/unlocked process (never silently auto-deleted)."""


@dataclass(frozen=True)
class BackupResult:
    archive_path: Path
    file_count: int
    total_bytes: int
    git_commit: str
    git_branch: str
    manifest_sha256: str


@dataclass(frozen=True)
class RestoreResult:
    target_dir: Path
    restored_files: int
    verified_sha256: bool
    git_commit: str


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def _manifest_hmac(files_map: dict[str, str], git_commit: str, hmac_key: str) -> str:
    canonical = json.dumps(
        {"files": files_map, "git_commit": git_commit},
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")
    return hmac.new(hmac_key.encode("utf-8"), canonical, hashlib.sha256).hexdigest()


def _inspect_engine_lock(lock_file: Path) -> tuple[str, int | None]:
    """
    S7-6 unified lock inspector aligned with ops/supervisor.py:
      - Probes OS-level flock (`_probe_lock_held`) first.
      - Parses both canonical JSON (`{"pid": ..., "owner_pid": ..., "state": "locked"}`) and legacy int PID.
      - Returns (status, pid): "absent" | "active" | "stale".
    """
    if not lock_file.exists():
        return "absent", None

    from ops.supervisor import _parse_pid_from_text, _probe_lock_held

    try:
        raw = lock_file.read_text(encoding="utf-8")
    except Exception:
        return "stale", None

    pid = _parse_pid_from_text(raw)
    if _probe_lock_held(lock_file):
        return "active", pid
    if pid is not None and pid > 0 and psutil.pid_exists(pid):
        try:
            proc = psutil.Process(pid)
            if proc.is_running() and proc.status() != psutil.STATUS_ZOMBIE:
                return "active", pid
        except psutil.NoSuchProcess:
            pass
    return "stale", pid


def _assert_no_running_engine(target_root: Path) -> None:
    """
    S7-6: Refuse to overwrite live SQLite state while engine lock is active,
    AND explicitly report stale locks via StaleEngineLockError without auto-deleting!
    """
    lock_file = target_root / "storage/logs/engine.pid.lock"
    status, pid = _inspect_engine_lock(lock_file)
    if status == "absent":
        return
    if status == "active":
        raise BackupIntegrityError(
            f"Cannot restore while trading engine is running (active PID {pid} / flock held on {lock_file})."
        )
    raise StaleEngineLockError(
        f"Stale engine PID lock detected at {lock_file} (dead/unheld pid={pid}); "
        f"refusing automatic deletion. After verifying no engine is running, operator must explicitly "
        f"run clear_stale_engine_lock(target, approve_clear=True) or pass --clear-stale-lock."
    )


def clear_stale_engine_lock(target_root: Path | str, *, approve_clear: bool = False) -> bool:
    """
    S7-6 Operator-approved safe stale lock cleanup:
      - Requires explicit `approve_clear=True` (never auto-runs silently).
      - Refuses if OS flock is held or recorded PID is still alive.
      - Returns True if a stale lock was removed, False if no lock existed.
    """
    if not approve_clear:
        raise BackupIntegrityError(
            "Refusing to clear stale engine lock without explicit operator approval (approve_clear=True)."
        )
    lock_file = Path(target_root).resolve() / "storage/logs/engine.pid.lock"
    status, pid = _inspect_engine_lock(lock_file)
    if status == "absent":
        return False
    if status == "active":
        raise BackupIntegrityError(
            f"Cannot clear lock {lock_file}: trading engine is actively running (pid={pid})."
        )
    lock_file.unlink(missing_ok=True)
    return True


def _git_info(project_root: Path) -> tuple[str, str]:
    try:
        commit = subprocess.check_output(
            ["git", "rev-parse", "HEAD"],
            cwd=str(project_root),
            text=True,
            stderr=subprocess.DEVNULL,
        ).strip()
        branch = subprocess.check_output(
            ["git", "rev-parse", "--abbrev-ref", "HEAD"],
            cwd=str(project_root),
            text=True,
            stderr=subprocess.DEVNULL,
        ).strip()
        return commit, branch
    except Exception:
        return "unknown", "unknown"


def _online_sqlite_backup(src_db: Path, dst_db: Path) -> None:
    dst_db.parent.mkdir(parents=True, exist_ok=True)
    src_conn = sqlite3.connect(src_db)
    try:
        dst_conn = sqlite3.connect(dst_db)
        try:
            src_conn.backup(dst_conn)
        finally:
            dst_conn.close()
    finally:
        src_conn.close()


def create_backup(
    project_root: Path | str = ".",
    out_dir: Path | str = "storage/backups",
    *,
    state_db_rel: str = "storage/state.db",
    include_paths: tuple[str, ...] = DEFAULT_INCLUDE_PATHS,
    archive_name: str | None = None,
    hmac_key: str | None = None,
) -> BackupResult:
    """Create a self-verifying .tar.gz backup (never follows symlinks; optional HMAC-SHA256 signing)."""
    root = Path(project_root).resolve()
    dest_dir = Path(out_dir)
    if not dest_dir.is_absolute():
        dest_dir = root / dest_dir
    dest_dir.mkdir(parents=True, exist_ok=True)

    stamp = dt.datetime.now(CST).strftime("%Y%m%d_%H%M%S")
    filename = archive_name or f"nautilus_rsi_backup_{stamp}.tar.gz"
    archive_path = dest_dir / filename

    git_commit, git_branch = _git_info(root)

    with tempfile.TemporaryDirectory(prefix="nautilus-backup-") as stage_str:
        stage = Path(stage_str)
        manifest_files: dict[str, str] = {}
        total_bytes = 0

        # 1. Safe online SQLite WAL backup
        src_db = root / state_db_rel
        if src_db.is_symlink():
            raise BackupIntegrityError(f"Refusing to follow symlink for state DB: {src_db}")
        if src_db.exists():
            dst_db = stage / state_db_rel
            _online_sqlite_backup(src_db, dst_db)
            manifest_files[state_db_rel] = _sha256_file(dst_db)
            total_bytes += dst_db.stat().st_size

        # 2. Copy included files and directories (strictly skip symlinks!)
        for rel in include_paths:
            src = root / rel
            if not src.exists() or src.is_symlink():
                continue
            if src.is_file():
                rel_posix = Path(rel).as_posix()
                if not is_allowed_restore_path(rel_posix):
                    continue
                dst = stage / rel_posix
                dst.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(src, dst)
                manifest_files[rel_posix] = _sha256_file(dst)
                total_bytes += dst.stat().st_size
            elif src.is_dir():
                for child in sorted(src.rglob("*")):
                    if child.is_symlink() or not child.is_file():
                        continue
                    rel_child = child.relative_to(root).as_posix()
                    if not is_allowed_restore_path(rel_child):
                        continue
                    if child.name.startswith(".") and child.name.endswith(".tmp"):
                        continue
                    dst = stage / rel_child
                    dst.parent.mkdir(parents=True, exist_ok=True)
                    shutil.copy2(child, dst)
                    manifest_files[rel_child] = _sha256_file(dst)
                    total_bytes += dst.stat().st_size

        manifest: dict[str, Any] = {
            "created_at_cst": dt.datetime.now(CST).isoformat(),
            "git_commit": git_commit,
            "git_branch": git_branch,
            "file_count": len(manifest_files),
            "files": manifest_files,
        }
        if hmac_key:
            manifest["manifest_hmac_sha256"] = _manifest_hmac(manifest_files, git_commit, hmac_key)
        manifest_path = stage / "manifest.json"
        manifest_text = json.dumps(manifest, indent=2, ensure_ascii=False, sort_keys=True) + "\n"
        manifest_path.write_text(manifest_text, encoding="utf-8")
        manifest_digest = hashlib.sha256(manifest_text.encode("utf-8")).hexdigest()

        tmp_archive = dest_dir / f".{filename}.tmp"
        with tarfile.open(tmp_archive, mode="w:gz") as tf:
            tf.add(manifest_path, arcname="manifest.json")
            for rel_path in sorted(manifest_files):
                tf.add(stage / rel_path, arcname=rel_path)
        os.replace(tmp_archive, archive_path)

    return BackupResult(
        archive_path=archive_path,
        file_count=len(manifest_files),
        total_bytes=total_bytes,
        git_commit=git_commit,
        git_branch=git_branch,
        manifest_sha256=manifest_digest,
    )


def _safe_member_path(target_root: Path, member_name: str) -> Path:
    resolved_root = target_root.resolve()
    candidate = (resolved_root / member_name).resolve()
    if resolved_root != candidate and resolved_root not in candidate.parents:
        raise BackupIntegrityError(f"Unsafe path traversal detected in archive member: {member_name!r}")
    return candidate


def restore_backup(
    archive_path: Path | str,
    target_dir: Path | str,
    *,
    confirm_overwrite: bool = False,
    hmac_key: str | None = None,
    expected_manifest_sha256: str | None = None,
) -> RestoreResult:
    """
    Extract archive into target_dir with:
      1. Unified active/stale engine lock check (refuses active engine AND raises StaleEngineLockError on stale lock without auto-delete).
      2. Strict path allowlist (blocks overwriting repo Python code / .env / .git / symlinks / unlisted files).
      3. Full SHA-256 + external trust anchor (HMAC or expected_manifest_sha256 REQUIRED before restoring/overwriting protected risk files).
      4. Overwrite confirmation guard when target_dir already contains storage/state.db.
    """
    archive = Path(archive_path)
    if not archive.exists():
        raise FileNotFoundError(f"Backup archive not found: {archive}")

    dest = Path(target_dir).resolve()
    _assert_no_running_engine(dest)
    if (dest / "storage/state.db").exists() and not confirm_overwrite:
        raise BackupIntegrityError(
            f"Refusing to overwrite existing {dest / 'storage/state.db'} without confirm_overwrite=True"
        )
    dest.mkdir(parents=True, exist_ok=True)

    with tempfile.TemporaryDirectory(prefix="nautilus-restore-") as tmp_str:
        tmp_dir = Path(tmp_str)
        extracted_members: set[str] = set()
        with tarfile.open(archive, mode="r:gz") as tf:
            for member in tf.getmembers():
                if member.issym() or member.islnk():
                    raise BackupIntegrityError(f"Symlink/hardlink rejected in archive: {member.name!r}")
                if not member.isfile():
                    continue
                norm_name = Path(member.name).as_posix().lstrip("./")
                if norm_name != "manifest.json" and not is_allowed_restore_path(norm_name):
                    raise BackupIntegrityError(
                        f"Disallowed restore path (outside allowlist): {member.name!r}"
                    )
                out_file = _safe_member_path(tmp_dir, norm_name)
                out_file.parent.mkdir(parents=True, exist_ok=True)
                extracted = tf.extractfile(member)
                if extracted is None:
                    continue
                with extracted, out_file.open("wb") as fh:
                    shutil.copyfileobj(extracted, fh)
                if norm_name != "manifest.json":
                    extracted_members.add(norm_name)

        manifest_file = tmp_dir / "manifest.json"
        if not manifest_file.exists():
            raise BackupIntegrityError("Backup archive is missing manifest.json")
        manifest_bytes = manifest_file.read_bytes()
        actual_manifest_sha256 = hashlib.sha256(manifest_bytes).hexdigest()
        manifest = json.loads(manifest_bytes.decode("utf-8"))
        files_map: dict[str, str] = manifest.get("files") or {}
        git_commit = str(manifest.get("git_commit", "unknown"))

        # Verify external manifest SHA-256 trust anchor if provided
        manifest_hash_verified = False
        if expected_manifest_sha256 is not None:
            exp_norm = str(expected_manifest_sha256).strip().lower()
            if not hmac.compare_digest(actual_manifest_sha256, exp_norm):
                raise BackupIntegrityError(
                    f"Manifest SHA-256 mismatch: expected={exp_norm}, actual={actual_manifest_sha256}"
                )
            manifest_hash_verified = True

        # Verify HMAC if key provided or archive carries an HMAC signature
        hmac_verified = False
        stored_hmac = manifest.get("manifest_hmac_sha256")
        if hmac_key is not None or stored_hmac is not None:
            if not hmac_key or not stored_hmac:
                raise BackupIntegrityError("HMAC signature verification failed: missing key or manifest HMAC")
            expected_hmac = _manifest_hmac(files_map, git_commit, hmac_key)
            if not hmac.compare_digest(str(stored_hmac), expected_hmac):
                raise BackupIntegrityError("Manifest HMAC-SHA256 verification failed")
            hmac_verified = True

        # Reject any smuggled unmanifested file in archive
        unlisted = extracted_members - set(files_map.keys())
        if unlisted:
            raise BackupIntegrityError(f"Archive contains unlisted files not in manifest: {sorted(unlisted)}")

        # S7-6: Protected risk files (e.g. config/risk_limits.yaml) or overwriting existing config/*
        # MUST be authenticated by HMAC signature OR external expected_manifest_sha256!
        touches_risk = any(
            (Path(rel).as_posix().lstrip("./") in PROTECTED_RISK_PATHS)
            or (Path(rel).as_posix().lstrip("./").startswith("config/") and (dest / rel).exists())
            for rel in files_map
        )
        if touches_risk and not (hmac_verified or manifest_hash_verified):
            raise BackupIntegrityError(
                "Refusing to restore/overwrite protected risk/config file from unsigned archive: "
                "provide a valid hmac_key or expected_manifest_sha256 trust anchor."
            )

        # Verify every single file allowlist + checksum BEFORE touching target_dir
        for rel_path, expected_sha in files_map.items():
            if not is_allowed_restore_path(rel_path):
                raise BackupIntegrityError(f"Disallowed restore path in manifest (outside allowlist): {rel_path!r}")
            staged_file = _safe_member_path(tmp_dir, rel_path)
            if not staged_file.exists():
                raise BackupIntegrityError(f"Missing archived file listed in manifest: {rel_path}")
            actual_sha = _sha256_file(staged_file)
            if actual_sha != expected_sha:
                raise BackupIntegrityError(
                    f"SHA-256 mismatch for {rel_path}: expected={expected_sha}, actual={actual_sha}"
                )

        # Copy verified files into target_dir atomically
        for rel_path in sorted(files_map):
            src = _safe_member_path(tmp_dir, rel_path)
            dst = _safe_member_path(dest, rel_path)
            dst.parent.mkdir(parents=True, exist_ok=True)
            tmp_dst = dst.with_name(f".{dst.name}.restore.tmp")
            shutil.copy2(src, tmp_dst)
            os.replace(tmp_dst, dst)

    return RestoreResult(
        target_dir=dest,
        restored_files=len(files_map),
        verified_sha256=True,
        git_commit=git_commit,
    )


def main() -> None:
    parser = argparse.ArgumentParser(description="One-click SQLite + Parquet + Git backup & restore.")
    sub = parser.add_subparsers(dest="command", required=True)

    p_bak = sub.add_parser("backup", help="Create a verified .tar.gz backup archive.")
    p_bak.add_argument("--root", default=".", help="Project root directory")
    p_bak.add_argument("--out-dir", default="storage/backups", help="Output backup directory")
    p_bak.add_argument("--hmac-env", default=None, help="Optional env var name holding backup HMAC signing key")

    p_res = sub.add_parser("restore", help="Verify SHA-256/allowlist and restore backup into target directory.")
    p_res.add_argument("archive", help="Path to .tar.gz backup archive")
    p_res.add_argument("--target", default=".", help="Target project root directory")
    p_res.add_argument("--confirm-restore", action="store_true", help="Required confirmation flag to execute restore")
    p_res.add_argument("--hmac-env", default=None, help="Optional env var name holding backup HMAC signing key")
    p_res.add_argument(
        "--expected-manifest-sha256",
        default=None,
        help="External manifest SHA-256 digest required for unsigned archives touching risk/config files",
    )
    p_res.add_argument(
        "--clear-stale-lock",
        action="store_true",
        help="Explicit operator approval to clear a verified stale (non-running) engine.pid.lock before restore",
    )

    args = parser.parse_args()
    hmac_key = os.environ.get(args.hmac_env) if getattr(args, "hmac_env", None) else None

    if args.command == "backup":
        res = create_backup(project_root=args.root, out_dir=args.out_dir, hmac_key=hmac_key)
        print(
            json.dumps(
                {
                    "archive": str(res.archive_path),
                    "file_count": res.file_count,
                    "total_bytes": res.total_bytes,
                    "git_commit": res.git_commit,
                    "git_branch": res.git_branch,
                    "manifest_sha256": res.manifest_sha256,
                },
                indent=2,
                ensure_ascii=False,
            )
        )
    elif args.command == "restore":
        if not args.confirm_restore:
            raise SystemExit("Refusing restore without explicit --confirm-restore flag.")
        if args.clear_stale_lock:
            clear_stale_engine_lock(args.target, approve_clear=True)
        res = restore_backup(
            archive_path=args.archive,
            target_dir=args.target,
            confirm_overwrite=True,
            hmac_key=hmac_key,
            expected_manifest_sha256=args.expected_manifest_sha256,
        )
        print(
            json.dumps(
                {
                    "target_dir": str(res.target_dir),
                    "restored_files": res.restored_files,
                    "verified_sha256": res.verified_sha256,
                    "git_commit": res.git_commit,
                },
                indent=2,
                ensure_ascii=False,
            )
        )


if __name__ == "__main__":
    main()
