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
import hashlib
import json
import os
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Mapping


class ReleaseChainError(RuntimeError):
    """Raised on illegal chain state, gate/hash forgery, parent_id mismatch, or corrupt WAL record."""


def compute_risk_limits_hash(risk_limits_path: Path | str = "config/risk_limits.yaml") -> str:
    """Compute canonical 16-hex SHA-256 fingerprint of config/risk_limits.yaml."""
    p = Path(risk_limits_path)
    if not p.exists():
        raise ReleaseChainError(f"risk_limits.yaml not found at {p}")
    return hashlib.sha256(p.read_bytes()).hexdigest()[:16]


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


def _validate_passing_gate_summary(gate_summary: Any) -> dict[str, Any]:
    """Strictly verify gate_summary proves selected=True and every individual gate passed."""
    if gate_summary is None:
        raise ReleaseChainError("publish() requires a verified passing gate_summary (cannot be None)")
    if hasattr(gate_summary, "selected") and hasattr(gate_summary, "gates"):
        summary_dict: dict[str, Any] = {
            "selected": bool(gate_summary.selected),
            "gates": dict(gate_summary.gates),
        }
    elif isinstance(gate_summary, Mapping):
        summary_dict = dict(gate_summary)
    else:
        raise ReleaseChainError(f"Invalid gate_summary type: {type(gate_summary).__name__}")

    if summary_dict.get("selected") is not True:
        raise ReleaseChainError("Refusing publish(): gate_summary.selected is not True")
    gates = summary_dict.get("gates")
    if not isinstance(gates, Mapping) or not gates:
        raise ReleaseChainError("Refusing publish(): gate_summary.gates must be a non-empty mapping")
    failed = [k for k, v in gates.items() if v is not True]
    if failed:
        raise ReleaseChainError(f"Refusing publish(): failed gates {failed}")
    return summary_dict


class ReleaseChain:
    """
    Append-only fsync-backed release chain with strict WAL recovery, gate/hash verification,
    and atomic rollback (restore_hook executes BEFORE WAL commit so failed restores never fork head).
    """

    RECORD_FILE_NAME = "commits.jsonl"

    def __init__(
        self,
        record_path: Path | str = "rsi_core/commits.jsonl",
        *,
        harness_dir: Path | str | None = None,
        risk_limits_path: Path | str | None = None,
        memory_dir: Path | str | None = None,
        recover_torn_tail: bool = False,
    ) -> None:
        self._record_path = Path(record_path)
        self._record_path.parent.mkdir(parents=True, exist_ok=True)
        self._harness_dir = Path(harness_dir) if harness_dir is not None else None
        self._risk_limits_path = Path(risk_limits_path) if risk_limits_path is not None else None
        self._memory_dir = Path(memory_dir) if memory_dir is not None else None
        self._recover_torn_tail = bool(recover_torn_tail)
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

    def _verify_artifact_hashes(
        self,
        *,
        strategy_version: str,
        harness_hash: str,
        risk_limits_hash: str,
        memory_hash: str,
    ) -> None:
        if not strategy_version.strip():
            raise ReleaseChainError("strategy_version must be non-empty")
        if not harness_hash.strip():
            raise ReleaseChainError("harness_hash must be non-empty")
        if not risk_limits_hash.strip():
            raise ReleaseChainError("risk_limits_hash must be non-empty")
        if not memory_hash.strip():
            raise ReleaseChainError("memory_hash must be non-empty")

        if self._harness_dir is not None:
            from trading.harness.order_guard import compute_harness_hash

            rl = self._risk_limits_path or Path("config/risk_limits.yaml")
            expected_hh = compute_harness_hash(self._harness_dir, rl)
            if harness_hash != expected_hh:
                raise ReleaseChainError(
                    f"Forged or stale harness_hash: got {harness_hash!r}, recomputed {expected_hh!r}"
                )
        if self._risk_limits_path is not None:
            expected_rlh = compute_risk_limits_hash(self._risk_limits_path)
            if risk_limits_hash != expected_rlh:
                raise ReleaseChainError(
                    f"Forged or stale risk_limits_hash: got {risk_limits_hash!r}, recomputed {expected_rlh!r}"
                )
        if self._memory_dir is not None:
            from rsi_core.memory import compute_memory_hash

            expected_mh = compute_memory_hash(self._memory_dir)
            if memory_hash != expected_mh:
                raise ReleaseChainError(
                    f"Forged or stale memory_hash: got {memory_hash!r}, recomputed {expected_mh!r}"
                )

    def _append_wal(self, entry: Mapping[str, Any]) -> None:
        """Write one immutable JSON line with strict flush() + os.fsync() before moving head."""
        line = json.dumps(dict(entry), ensure_ascii=False, sort_keys=True) + "\n"
        with open(self._record_path, "a", encoding="utf-8", newline="\n") as f:
            f.write(line)
            f.flush()
            os.fsync(f.fileno())

    def _recover_from_record(self) -> None:
        """
        Strict crash/restart WAL recovery replaying commits.jsonl:
          - Rejects duplicate release_id, missing risk_limits_hash, or broken parent_id linkage.
          - Mid-file corrupt JSON always raises ReleaseChainError.
          - When recover_torn_tail=True, an incomplete trailing line (crash mid-append) is safely
            truncated and ignored without bricking the chain.
        """
        if not self._record_path.exists():
            return

        raw_text = self._record_path.read_text(encoding="utf-8")
        raw_lines = raw_text.splitlines()
        valid_lines: list[str] = []
        torn_tail_detected = False

        for idx, raw in enumerate(raw_lines):
            line_no = idx + 1
            is_last_line = idx == len(raw_lines) - 1
            stripped = raw.strip()
            if not stripped:
                continue
            try:
                rec = json.loads(stripped)
            except json.JSONDecodeError as exc:
                if is_last_line and self._recover_torn_tail:
                    torn_tail_detected = True
                    break
                raise ReleaseChainError(
                    f"Corrupt JSON in {self._record_path} at line {line_no}: {exc}"
                ) from exc

            action = rec.get("action")
            if action == "publish":
                rid = str(rec.get("release_id", "")).strip()
                if not rid:
                    raise ReleaseChainError(f"WAL line {line_no} publish missing release_id")
                if rid in self._releases:
                    raise ReleaseChainError(f"WAL line {line_no} duplicate release_id {rid!r}")
                parent_id = rec.get("parent_id")
                if self._head is None:
                    if parent_id is not None:
                        raise ReleaseChainError(
                            f"WAL line {line_no} genesis release must have parent_id=None, got {parent_id!r}"
                        )
                else:
                    if parent_id != self._head:
                        raise ReleaseChainError(
                            f"WAL line {line_no} broken parent_id chain: got {parent_id!r}, expected {self._head!r}"
                        )
                rlh = str(rec.get("risk_limits_hash", "")).strip()
                if not rlh:
                    raise ReleaseChainError(f"WAL line {line_no} publish missing risk_limits_hash")
                snap = TradingReleaseSnapshot(
                    release_id=rid,
                    parent_id=parent_id,
                    strategy_version=str(rec["strategy_version"]),
                    harness_hash=str(rec["harness_hash"]),
                    risk_limits_hash=rlh,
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
                pass
            else:
                raise ReleaseChainError(f"Unknown WAL action {action!r} at line {line_no}")
            valid_lines.append(stripped)

        if torn_tail_detected:
            tmp = self._record_path.with_name(f".{self._record_path.name}.repair.tmp")
            with open(tmp, "w", encoding="utf-8", newline="\n") as fh:
                if valid_lines:
                    fh.write("\n".join(valid_lines) + "\n")
                fh.flush()
                os.fsync(fh.fileno())
            os.replace(tmp, self._record_path)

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
        """Publish genesis release rel-0000 after verifying artifact hashes."""
        if self._head is not None:
            raise ReleaseChainError("ReleaseChain already initialized")
        self._verify_artifact_hashes(
            strategy_version=strategy_version,
            harness_hash=harness_hash,
            risk_limits_hash=risk_limits_hash,
            memory_hash=memory_hash,
        )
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
        gate_summary: Any = None,
        notes: str = "",
        now_utc: datetime | None = None,
    ) -> TradingReleaseSnapshot:
        """
        Publish a new release strictly checking:
          1. parent_id == current head
          2. gate_summary proves selected=True and every gate passed
          3. artifact hashes match recomputed disk hashes (when paths configured)
        """
        if self._head is None:
            raise ReleaseChainError("Cannot publish before initialize()")
        if parent_id != self._head:
            raise ReleaseChainError(
                f"Stale candidate parent_id={parent_id!r} != current head {self._head!r}"
            )
        verified_gate = _validate_passing_gate_summary(gate_summary)
        self._verify_artifact_hashes(
            strategy_version=strategy_version,
            harness_hash=harness_hash,
            risk_limits_hash=risk_limits_hash,
            memory_hash=memory_hash,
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
        wal_entry: dict[str, Any] = {
            "action": "publish",
            **asdict(snap),
            "gate_summary": verified_gate,
        }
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
        Atomic joint rollback (R6 P0 #24):
          1. Execute restore_hook(target) FIRST so failed disk/config restoration NEVER pollutes WAL or head.
          2. Only AFTER restore_hook succeeds, write & fsync rollback WAL entry.
          3. Move in-memory head to target.release_id.
        """
        if self._head is None:
            raise ReleaseChainError("Cannot rollback an empty chain")
        if target_release_id not in self._releases:
            raise ReleaseChainError(f"Unknown rollback target_release_id={target_release_id!r}")

        target = self._releases[target_release_id]
        if restore_hook is not None:
            restore_hook(target)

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
        self._head = target.release_id
        return target
