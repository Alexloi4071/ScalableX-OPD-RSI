"""
發布版本鏈、fsync 寫前日誌、自寫啟動恢復與整體原子回滾 (rsi_core/chain.py)

設計溯源與改寫邊界（對齊 GEMINI.md §6.2 & PROGRESS.md §1）：
  - 借鑑 HectorHHZ/llm-honing (honing/release/chain.py) 之 WAL 不變量：
      1. 每次 publish / reject / rollback 必先寫入 rsi_core/commits.jsonl 並執行 flush() + os.fsync()，
         確認落盤後才移動記憶體 head。
      2. 強制校驗 candidate.parent_id == incumbent.release_id，防止過時回測結果覆蓋較新版本。
  - 與上游之兩大差異（非 1:1 搬運 ML 權重）：
      1. Release 改綁「策略版本＋策略參數快照＋風控雜湊＋記憶快照」整體原子版本（Joint Snapshot）。
      2. 上游 docstring 明文註明「從記錄檔恢復鏈條尚未實作」，本模組**完整自寫啟動恢復邏輯
         (`_recover_from_record`)** 並透過 test_chain_recovery.py 驗證跨重啟還原與整體原子回滾。
"""

from __future__ import annotations

import copy
import json
import os
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Mapping


class ReleaseChainError(RuntimeError):
    """Raised on illegal chain state, parent_id mismatch, or corrupt WAL record."""


@dataclass(frozen=True)
class TradingReleaseSnapshot:
    release_id: str
    parent_id: str | None
    strategy_version: str
    harness_hash: str
    risk_limits_hash: str
    memory_hash: str
    strategy_params: dict[str, Any] = field(default_factory=dict)
    memory_snapshot: dict[str, str] = field(default_factory=dict)
    ts_utc: str = ""
    notes: str = ""


RestoreHook = Callable[[TradingReleaseSnapshot], None]


class ReleaseChain:
    """
    Append-only fsync-backed release chain with startup WAL recovery and joint atomic rollback.
    WAL file defaults to `rsi_core/commits.jsonl` (Git-tracked lightweight governance text).
    """

    RECORD_FILE_NAME = "commits.jsonl"

    def __init__(self, record_path: Path | str = "rsi_core/commits.jsonl") -> None:
        self._record_path = Path(record_path)
        self._record_path.parent.mkdir(parents=True, exist_ok=True)
        self._releases: dict[str, TradingReleaseSnapshot] = {}
        self._order: list[str] = []
        self._head: str | None = None
        self._next_seq: int = 0
        self._recover_from_record()

    @property
    def record_path(self) -> Path:
        return self._record_path

    @property
    def head_id(self) -> str | None:
        return self._head

    @property
    def head(self) -> TradingReleaseSnapshot | None:
        return self._releases.get(self._head) if self._head is not None else None

    @property
    def history(self) -> list[str]:
        return list(self._order)

    def get_release(self, release_id: str) -> TradingReleaseSnapshot:
        if release_id not in self._releases:
            raise ReleaseChainError(f"Unknown release_id: {release_id!r}")
        return self._releases[release_id]

    def _next_release_id(self) -> str:
        rid = f"rel-{self._next_seq:04d}"
        self._next_seq += 1
        return rid

    def _append_wal(self, entry: Mapping[str, Any]) -> None:
        """Write one immutable JSON line with strict flush() + os.fsync() before moving head."""
        line = json.dumps(dict(entry), ensure_ascii=False, sort_keys=True) + "\n"
        with open(self._record_path, "a", encoding="utf-8", newline="\n") as f:
            f.write(line)
            f.flush()
            os.fsync(f.fileno())

    def _recover_from_record(self) -> None:
        """Self-implemented crash/restart recovery replaying commits.jsonl in strict order."""
        if not self._record_path.exists():
            return

        raw_lines = self._record_path.read_text(encoding="utf-8").splitlines()
        for line_no, raw in enumerate(raw_lines, start=1):
            stripped = raw.strip()
            if not stripped:
                continue
            try:
                rec = json.loads(stripped)
            except json.JSONDecodeError as exc:
                raise ReleaseChainError(
                    f"Corrupt JSON in {self._record_path} at line {line_no}: {exc}"
                ) from exc

            action = rec.get("action")
            if action == "publish":
                snap = TradingReleaseSnapshot(
                    release_id=str(rec["release_id"]),
                    parent_id=rec.get("parent_id"),
                    strategy_version=str(rec["strategy_version"]),
                    harness_hash=str(rec["harness_hash"]),
                    risk_limits_hash=str(rec.get("risk_limits_hash", "")),
                    memory_hash=str(rec["memory_hash"]),
                    strategy_params=copy.deepcopy(rec.get("strategy_params", {})),
                    memory_snapshot=copy.deepcopy(rec.get("memory_snapshot", {})),
                    ts_utc=str(rec.get("ts_utc", "")),
                    notes=str(rec.get("notes", "")),
                )
                self._releases[snap.release_id] = snap
                self._order.append(snap.release_id)
                self._head = snap.release_id
                self._bump_seq_from_id(snap.release_id)
            elif action == "rollback":
                target = str(rec["target_release_id"])
                if target not in self._releases:
                    raise ReleaseChainError(
                        f"WAL line {line_no} rolls back to unknown release {target!r}"
                    )
                self._head = target
            elif action == "reject":
                # Rejected candidates never move head; keep audit trail only
                continue
            else:
                raise ReleaseChainError(f"Unknown WAL action {action!r} at line {line_no}")

    def _bump_seq_from_id(self, release_id: str) -> None:
        if release_id.startswith("rel-"):
            try:
                num = int(release_id.split("-", 1)[1])
                self._next_seq = max(self._next_seq, num + 1)
            except ValueError:
                pass

    def initialize(
        self,
        *,
        strategy_version: str,
        harness_hash: str,
        risk_limits_hash: str,
        memory_hash: str,
        strategy_params: Mapping[str, Any],
        memory_snapshot: Mapping[str, str] | None = None,
        notes: str = "initial_release",
        now_utc: datetime | None = None,
    ) -> TradingReleaseSnapshot:
        """Publish genesis release rel-0000."""
        if self._head is not None:
            raise ReleaseChainError("ReleaseChain already initialized")
        ts = (now_utc or datetime.now(timezone.utc)).isoformat()
        snap = TradingReleaseSnapshot(
            release_id=self._next_release_id(),
            parent_id=None,
            strategy_version=strategy_version,
            harness_hash=harness_hash,
            risk_limits_hash=risk_limits_hash,
            memory_hash=memory_hash,
            strategy_params=copy.deepcopy(dict(strategy_params)),
            memory_snapshot=copy.deepcopy(dict(memory_snapshot or {})),
            ts_utc=ts,
            notes=notes,
        )
        self._append_wal({"action": "publish", **asdict(snap)})
        self._releases[snap.release_id] = snap
        self._order.append(snap.release_id)
        self._head = snap.release_id
        return snap

    def publish(
        self,
        *,
        parent_id: str,
        strategy_version: str,
        harness_hash: str,
        risk_limits_hash: str,
        memory_hash: str,
        strategy_params: Mapping[str, Any],
        memory_snapshot: Mapping[str, str] | None = None,
        gate_summary: Mapping[str, Any] | None = None,
        notes: str = "",
        now_utc: datetime | None = None,
    ) -> TradingReleaseSnapshot:
        """Publish a new release strictly checking parent_id == current head."""
        if self._head is None:
            raise ReleaseChainError("Cannot publish before initialize()")
        if parent_id != self._head:
            raise ReleaseChainError(
                f"Stale candidate parent_id={parent_id!r} != current head {self._head!r}"
            )
        ts = (now_utc or datetime.now(timezone.utc)).isoformat()
        snap = TradingReleaseSnapshot(
            release_id=self._next_release_id(),
            parent_id=parent_id,
            strategy_version=strategy_version,
            harness_hash=harness_hash,
            risk_limits_hash=risk_limits_hash,
            memory_hash=memory_hash,
            strategy_params=copy.deepcopy(dict(strategy_params)),
            memory_snapshot=copy.deepcopy(dict(memory_snapshot or {})),
            ts_utc=ts,
            notes=notes,
        )
        wal_entry: dict[str, Any] = {"action": "publish", **asdict(snap)}
        if gate_summary is not None:
            wal_entry["gate_summary"] = dict(gate_summary)
        self._append_wal(wal_entry)
        self._releases[snap.release_id] = snap
        self._order.append(snap.release_id)
        self._head = snap.release_id
        return snap

    def record_reject(
        self,
        *,
        parent_id: str,
        strategy_version: str,
        harness_hash: str,
        risk_limits_hash: str,
        memory_hash: str,
        reasons: list[str],
        now_utc: datetime | None = None,
    ) -> None:
        """Append an immutable rejection audit entry without moving head."""
        ts = (now_utc or datetime.now(timezone.utc)).isoformat()
        self._append_wal(
            {
                "action": "reject",
                "release_id": None,
                "parent_id": parent_id,
                "strategy_version": strategy_version,
                "harness_hash": harness_hash,
                "risk_limits_hash": risk_limits_hash,
                "memory_hash": memory_hash,
                "reasons": list(reasons),
                "ts_utc": ts,
            }
        )

    def rollback(
        self,
        target_release_id: str,
        *,
        reason: str = "",
        restore_hook: RestoreHook | None = None,
        now_utc: datetime | None = None,
    ) -> TradingReleaseSnapshot:
        """
        Joint atomic rollback restoring strategy params, risk fingerprint, and memory snapshot.
        Writes & fsyncs the rollback WAL entry BEFORE updating in-memory head.
        """
        if self._head is None:
            raise ReleaseChainError("Cannot rollback an empty chain")
        if target_release_id not in self._releases:
            raise ReleaseChainError(f"Unknown rollback target_release_id={target_release_id!r}")

        target = self._releases[target_release_id]
        ts = (now_utc or datetime.now(timezone.utc)).isoformat()
        self._append_wal(
            {
                "action": "rollback",
                "release_id": target.release_id,
                "parent_id": self._head,
                "target_release_id": target.release_id,
                "strategy_version": target.strategy_version,
                "harness_hash": target.harness_hash,
                "risk_limits_hash": target.risk_limits_hash,
                "memory_hash": target.memory_hash,
                "reason": reason,
                "ts_utc": ts,
            }
        )
        if restore_hook is not None:
            restore_hook(target)
        self._head = target.release_id
        return target
