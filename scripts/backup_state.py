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
    "config",
)


class BackupIntegrityError(RuntimeError):
    """Raised on checksum mismatch, missing manifest, or unsafe archive path."""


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
) -> BackupResult:
    """Create a self-verifying .tar.gz backup containing hot-copied SQLite WAL, Parquet, and RSI state."""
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
        if src_db.exists():
            dst_db = stage / state_db_rel
            _online_sqlite_backup(src_db, dst_db)
            manifest_files[state_db_rel] = _sha256_file(dst_db)
            total_bytes += dst_db.stat().st_size

        # 2. Copy included files and directories
        for rel in include_paths:
            src = root / rel
            if not src.exists():
                continue
            if src.is_file():
                dst = stage / rel
                dst.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(src, dst)
                manifest_files[Path(rel).as_posix()] = _sha256_file(dst)
                total_bytes += dst.stat().st_size
            elif src.is_dir():
                for child in sorted(src.rglob("*")):
                    if not child.is_file():
                        continue
                    rel_child = child.relative_to(root).as_posix()
                    # Skip temporary hidden swap files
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
) -> RestoreResult:
    """Extract archive into target_dir with strict path-traversal guard and full SHA-256 verification."""
    archive = Path(archive_path)
    if not archive.exists():
        raise FileNotFoundError(f"Backup archive not found: {archive}")

    dest = Path(target_dir).resolve()
    dest.mkdir(parents=True, exist_ok=True)

    with tempfile.TemporaryDirectory(prefix="nautilus-restore-") as tmp_str:
        tmp_dir = Path(tmp_str)
        with tarfile.open(archive, mode="r:gz") as tf:
            for member in tf.getmembers():
                if not member.isfile():
                    continue
                out_file = _safe_member_path(tmp_dir, member.name)
                out_file.parent.mkdir(parents=True, exist_ok=True)
                extracted = tf.extractfile(member)
                if extracted is None:
                    continue
                with extracted, out_file.open("wb") as fh:
                    shutil.copyfileobj(extracted, fh)

        manifest_file = tmp_dir / "manifest.json"
        if not manifest_file.exists():
            raise BackupIntegrityError("Backup archive is missing manifest.json")
        manifest = json.loads(manifest_file.read_text(encoding="utf-8"))
        files_map: dict[str, str] = manifest.get("files") or {}

        # Verify every single file checksum BEFORE touching target_dir
        for rel_path, expected_sha in files_map.items():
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
        git_commit=str(manifest.get("git_commit", "unknown")),
    )


def main() -> None:
    parser = argparse.ArgumentParser(description="One-click SQLite + Parquet + Git backup & restore.")
    sub = parser.add_subparsers(dest="command", required=True)

    p_bak = sub.add_parser("backup", help="Create a verified .tar.gz backup archive.")
    p_bak.add_argument("--root", default=".", help="Project root directory")
    p_bak.add_argument("--out-dir", default="storage/backups", help="Output backup directory")

    p_res = sub.add_parser("restore", help="Verify SHA-256 and restore backup into target directory.")
    p_res.add_argument("archive", help="Path to .tar.gz backup archive")
    p_res.add_argument("--target", default=".", help="Target project root directory")

    args = parser.parse_args()
    if args.command == "backup":
        res = create_backup(project_root=args.root, out_dir=args.out_dir)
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
        res = restore_backup(archive_path=args.archive, target_dir=args.target)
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
