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
import hmac
import json
import os
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Mapping


from rsi_core.judge import (
    REQUIRED_GATE_NAMES,
    GateEvaluationOutcome,
    atomic_write_exclusive_file,
    default_registry_anchors_dir,
    require_registry_hmac_key,
    resolve_registry_hmac_key,
    serialize_gate_summary,
    verify_gate_outcome_seal,
    verify_persisted_gate_summary,
)


class ReleaseChainError(RuntimeError):
    """Raised on illegal chain state, gate/hash forgery, parent_id mismatch, reverse fork, or corrupt WAL record."""


def _compute_wal_entry_hmac(entry: Mapping[str, Any], *, hmac_key: bytes) -> str:
    """Compute external-keyed chained HMAC-SHA256 over a canonical WAL record (#13)."""
    core = {k: v for k, v in entry.items() if k != "wal_hmac"}
    raw = json.dumps(core, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode("utf-8")
    return hmac.new(hmac_key, b"release_chain_wal|" + raw, hashlib.sha256).hexdigest()


def _compute_wal_head_anchor_hmac(payload: Mapping[str, Any], *, hmac_key: bytes) -> str:
    """Compute external-keyed HMAC-SHA256 over the monotonic external WAL head anchor (#13)."""
    core = {k: v for k, v in payload.items() if k != "anchor_hmac"}
    raw = json.dumps(core, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode("utf-8")
    return hmac.new(hmac_key, b"release_chain_head_anchor|" + raw, hashlib.sha256).hexdigest()


def release_chain_external_anchor_path(record_path: Path | str) -> Path:
    """Return the external HMAC WAL head anchor path STRICTLY outside the repository workspace (#13)."""
    key = hashlib.sha256(str(Path(record_path).resolve()).encode("utf-8")).hexdigest()[:24]
    return default_registry_anchors_dir() / f"chain_head_{key}.json"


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


def _validate_passing_gate_summary(
    gate_summary: Any,
    *,
    strategy_version: str,
    harness_hash: str,
    risk_limits_hash: str,
    memory_hash: str,
    hmac_key: bytes | str | None = None,
) -> dict[str, Any]:
    """
    S3-3 / #13: Strictly verify `gate_summary` authenticity (NOT shape-only!):
      1. MUST be a genuine `GateEvaluationOutcome` issued by `judge_paired_rollouts()` whose
         cryptographic `decision_digest` AND runtime HMAC `_judge_seal` verify cleanly.
      2. `selected` MUST be True, `candidate_trade_count > 0`, `candidate_covered_buckets >= 1`.
      3. ALL mandatory `REQUIRED_GATE_NAMES` MUST be present and True.
      4. Candidate version & artifact hashes bound in the outcome MUST match `publish()` arguments
         whenever present (prevents replaying another candidate's passing gate).
      5. Serializes with external-keyed `decision_hmac` for WAL recovery verification (#13).
    """
    if gate_summary is None:
        raise ReleaseChainError("publish() requires a verified passing gate_summary (GateEvaluationOutcome cannot be None)")
    if not isinstance(gate_summary, GateEvaluationOutcome):
        raise ReleaseChainError(
            f"Refusing publish(): gate_summary must be an authentic GateEvaluationOutcome from "
            f"judge_paired_rollouts(), got forged/unverified {type(gate_summary).__name__}"
        )
    if not verify_gate_outcome_seal(gate_summary):
        raise ReleaseChainError(
            "Refusing publish(): forged or tampered GateEvaluationOutcome (invalid judge seal or decision_digest)"
        )
    if gate_summary.selected is not True:
        raise ReleaseChainError(
            f"Refusing publish(): gate_summary.selected is not True (reasons={gate_summary.gate_reasons})"
        )
    if gate_summary.candidate_trade_count <= 0 or gate_summary.candidate_covered_buckets <= 0:
        raise ReleaseChainError(
            f"Refusing publish(): zero-trade or zero-coverage candidate cannot be published "
            f"(trades={gate_summary.candidate_trade_count}, covered_buckets={gate_summary.candidate_covered_buckets})"
        )
    gates = dict(gate_summary.gates)
    missing_gates = [g for g in REQUIRED_GATE_NAMES if g not in gates]
    if missing_gates:
        raise ReleaseChainError(f"Refusing publish(): missing required gates {missing_gates}")
    failed = [k for k, v in gates.items() if v is not True]
    if failed:
        raise ReleaseChainError(f"Refusing publish(): failed gates {failed}")

    if gate_summary.candidate_strategy_version and gate_summary.candidate_strategy_version != strategy_version:
        raise ReleaseChainError(
            f"Refusing publish(): gate outcome bound to strategy_version={gate_summary.candidate_strategy_version!r}, "
            f"cannot publish {strategy_version!r}"
        )
    if gate_summary.candidate_harness_hash and gate_summary.candidate_harness_hash != harness_hash:
        raise ReleaseChainError(
            f"Refusing publish(): gate outcome harness_hash={gate_summary.candidate_harness_hash!r} != {harness_hash!r}"
        )
    if gate_summary.candidate_risk_limits_hash and gate_summary.candidate_risk_limits_hash != risk_limits_hash:
        raise ReleaseChainError(
            f"Refusing publish(): gate outcome risk_limits_hash={gate_summary.candidate_risk_limits_hash!r} != {risk_limits_hash!r}"
        )
    if gate_summary.candidate_memory_hash and gate_summary.candidate_memory_hash != memory_hash:
        raise ReleaseChainError(
            f"Refusing publish(): gate outcome memory_hash={gate_summary.candidate_memory_hash!r} != {memory_hash!r}"
        )

    try:
        return serialize_gate_summary(gate_summary, hmac_key=hmac_key)
    except ValueError as exc:
        raise ReleaseChainError(f"Refusing publish(): failed to authenticate gate_summary ({exc})") from None


class ReleaseChain:
    """
    Append-only fsync-backed release chain with:
      - Mandatory disk hash recomputation by default (NO caller-trust bypass)
      - Authentic judge-sealed GateEvaluationOutcome verification on publish()
      - Chained external-keyed HMAC-SHA256 authentication on EVERY `commits.jsonl` WAL line (#13)
      - External-keyed HMAC monotonic WAL head anchor stored STRICTLY OUTSIDE the workspace (#13),
        blocking `commits.jsonl` deletion, truncation, rollback, or genesis replacement!
      - Default torn-tail crash recovery (`recover_torn_tail=True`)
      - Atomic rollback with mandatory `restore_hook` AND durable rollback intent journal
        so a crash AFTER `restore_hook` but BEFORE WAL append is detected as a reverse fork
        on next startup and blocks continuation until explicit `repair_pending_rollback()`.
    """

    RECORD_FILE_NAME = "commits.jsonl"

    def __init__(
        self,
        record_path: Path | str = "rsi_core/commits.jsonl",
        *,
        harness_dir: Path | str = "trading/harness",
        risk_limits_path: Path | str = "config/risk_limits.yaml",
        memory_dir: Path | str = "rsi_core/memory",
        recover_torn_tail: bool = True,
        hmac_key: bytes | str | None = None,
        _allow_pending_fork_for_repair: bool = False,
    ) -> None:
        if harness_dir is None or not str(harness_dir).strip():
            raise ReleaseChainError("harness_dir is mandatory and cannot be None (disk hash recomputation required)")
        if risk_limits_path is None or not str(risk_limits_path).strip():
            raise ReleaseChainError("risk_limits_path is mandatory and cannot be None (disk hash recomputation required)")
        if memory_dir is None or not str(memory_dir).strip():
            raise ReleaseChainError("memory_dir is mandatory and cannot be None (disk hash recomputation required)")

        h_path = Path(harness_dir)
        rl_path = Path(risk_limits_path)
        m_path = Path(memory_dir)
        if not h_path.exists():
            raise ReleaseChainError(f"harness_dir not found on disk: {h_path}")
        if not rl_path.exists():
            raise ReleaseChainError(f"risk_limits_path not found on disk: {rl_path}")
        if not m_path.exists():
            raise ReleaseChainError(f"memory_dir not found on disk: {m_path}")

        self._record_path = Path(record_path)
        self._record_path.parent.mkdir(parents=True, exist_ok=True)
        self._intent_path = self._record_path.with_name(f".{self._record_path.name}.rollback_intent.json")
        self._harness_dir = h_path
        self._risk_limits_path = rl_path
        self._memory_dir = m_path
        self._recover_torn_tail = bool(recover_torn_tail)
        self._hmac_key: bytes | str | None = hmac_key
        self._last_wal_hmac: str = "GENESIS"
        self._genesis_wal_hmac: str = ""
        self._wal_line_count: int = 0
        self._releases: dict[str, TradingReleaseSnapshot] = {}
        self._order: list[str] = []
        self._head: str | None = None
        self._next_seq: int = 0
        self._recover_from_record(allow_pending_fork=_allow_pending_fork_for_repair)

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

    def compute_current_disk_hashes(self) -> dict[str, str]:
        """Recompute authoritative (harness_hash, risk_limits_hash, memory_hash) directly from disk."""
        from rsi_core.memory import compute_memory_hash
        from trading.harness.order_guard import compute_harness_hash

        return {
            "harness_hash": compute_harness_hash(self._harness_dir, self._risk_limits_path),
            "risk_limits_hash": compute_risk_limits_hash(self._risk_limits_path),
            "memory_hash": compute_memory_hash(self._memory_dir),
        }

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

        disk = self.compute_current_disk_hashes()
        if harness_hash != disk["harness_hash"]:
            raise ReleaseChainError(
                f"Forged or stale harness_hash: got {harness_hash!r}, recomputed {disk['harness_hash']!r}"
            )
        if risk_limits_hash != disk["risk_limits_hash"]:
            raise ReleaseChainError(
                f"Forged or stale risk_limits_hash: got {risk_limits_hash!r}, recomputed {disk['risk_limits_hash']!r}"
            )
        if memory_hash != disk["memory_hash"]:
            raise ReleaseChainError(
                f"Forged or stale memory_hash: got {memory_hash!r}, recomputed {disk['memory_hash']!r}"
            )

    def _read_external_head_anchor(self, auth_key: bytes | None) -> dict[str, Any] | None:
        ap = release_chain_external_anchor_path(self._record_path)
        if not ap.exists():
            return None
        if auth_key is None:
            raise ReleaseChainError(
                f"Cannot verify external WAL head anchor {ap}: external HMAC key missing (fail-closed, #13)"
            )
        try:
            anchor = json.loads(ap.read_text(encoding="utf-8"))
        except Exception as exc:
            raise ReleaseChainError(f"Corrupt external WAL head anchor at {ap}: {exc}") from None
        if not isinstance(anchor, dict):
            raise ReleaseChainError(f"Corrupt external WAL head anchor at {ap}")
        stored_hmac = str(anchor.get("anchor_hmac", "")).strip()
        expected_hmac = _compute_wal_head_anchor_hmac(anchor, hmac_key=auth_key)
        if len(stored_hmac) != 64 or not hmac.compare_digest(stored_hmac, expected_hmac):
            raise ReleaseChainError(f"External WAL head anchor HMAC mismatch at {ap} (fail-closed, #13)")
        return anchor

    def _write_external_head_anchor(
        self,
        *,
        line_count: int,
        head_id: str | None,
        last_wal_hmac: str,
        genesis_wal_hmac: str,
        hmac_key: bytes,
    ) -> None:
        ap = release_chain_external_anchor_path(self._record_path)
        payload: dict[str, Any] = {
            "record_path": str(self._record_path.resolve()),
            "line_count": int(line_count),
            "head_id": head_id,
            "last_wal_hmac": str(last_wal_hmac),
            "genesis_wal_hmac": str(genesis_wal_hmac),
        }
        payload["anchor_hmac"] = _compute_wal_head_anchor_hmac(payload, hmac_key=hmac_key)
        raw = (json.dumps(payload, indent=2, ensure_ascii=False, sort_keys=True) + "\n").encode("utf-8")
        atomic_write_exclusive_file(ap, raw, mode=0o600)

    def _append_wal(self, entry: Mapping[str, Any], *, next_head_id: str | None = None) -> None:
        """
        Write one immutable chained-HMAC JSON line with strict flush() + os.fsync() AND update
        the external-keyed HMAC WAL head anchor outside the workspace (#13).
        Verifies the external anchor BEFORE appending so a truncated/wiped WAL can never be re-anchored.
        """
        try:
            key = require_registry_hmac_key(hmac_key=self._hmac_key)
        except ValueError as exc:
            raise ReleaseChainError(f"Cannot append WAL record without external HMAC key: {exc}") from None

        ext_anchor = self._read_external_head_anchor(key)
        if ext_anchor is None:
            if self._wal_line_count > 0:
                raise ReleaseChainError(
                    f"Missing external HMAC WAL head anchor before append for non-empty WAL "
                    f"(in-memory lines={self._wal_line_count}; deleted anchor blocked, fail-closed, #13)"
                )
        else:
            anc_lines = int(ext_anchor.get("line_count", 0))
            anc_tail = str(ext_anchor.get("last_wal_hmac", ""))
            anc_gen = str(ext_anchor.get("genesis_wal_hmac", ""))
            if self._wal_line_count < anc_lines or (
                self._wal_line_count == anc_lines
                and (
                    not hmac.compare_digest(self._last_wal_hmac, anc_tail)
                    or (anc_gen and not hmac.compare_digest(self._genesis_wal_hmac, anc_gen))
                )
            ):
                raise ReleaseChainError(
                    f"WAL tamper/truncation detected before append: in-memory lines={self._wal_line_count} "
                    f"vs external anchor lines={anc_lines} (fail-closed, #13)"
                )

        sealed = dict(entry)
        sealed["wal_prev_hmac"] = self._last_wal_hmac
        wal_hmac = _compute_wal_entry_hmac(sealed, hmac_key=key)
        sealed["wal_hmac"] = wal_hmac
        line = json.dumps(sealed, ensure_ascii=False, sort_keys=True) + "\n"
        with open(self._record_path, "a", encoding="utf-8", newline="\n") as f:
            f.write(line)
            f.flush()
            os.fsync(f.fileno())
        self._last_wal_hmac = wal_hmac
        self._wal_line_count += 1
        if self._wal_line_count == 1:
            self._genesis_wal_hmac = wal_hmac
        effective_head = next_head_id if next_head_id is not None else self._head
        if entry.get("action") == "publish":
            effective_head = str(entry.get("release_id", effective_head or ""))
        elif entry.get("action") == "rollback":
            effective_head = str(entry.get("target_release_id", effective_head or ""))
        self._write_external_head_anchor(
            line_count=self._wal_line_count,
            head_id=effective_head,
            last_wal_hmac=self._last_wal_hmac,
            genesis_wal_hmac=self._genesis_wal_hmac,
            hmac_key=key,
        )

    def _write_rollback_intent(self, target: TradingReleaseSnapshot, reason: str) -> None:
        payload = {
            "state": "rollback_in_progress",
            "from_head": self._head,
            "target_release_id": target.release_id,
            "target_strategy_version": target.strategy_version,
            "target_harness_hash": target.harness_hash,
            "target_risk_limits_hash": target.risk_limits_hash,
            "target_memory_hash": target.memory_hash,
            "reason": reason,
            "started_at_utc": datetime.now(timezone.utc).isoformat(),
        }
        raw = (json.dumps(payload, indent=2, ensure_ascii=False, sort_keys=True) + "\n").encode("utf-8")
        atomic_write_exclusive_file(self._intent_path, raw)

    def _clear_rollback_intent(self) -> None:
        if self._intent_path.exists():
            self._intent_path.unlink()

    def _recover_from_record(self, *, allow_pending_fork: bool = False) -> None:
        """
        Strict crash/restart WAL recovery replaying commits.jsonl:
          - Verifies external-keyed chained HMAC (`wal_prev_hmac` + `wal_hmac`) on EVERY record (#13).
          - Verifies persisted `gate_summary` HMAC on every non-genesis `publish` record (#13).
          - Verifies against external HMAC monotonic WAL head anchor outside workspace (#13(1)),
            blocking `commits.jsonl` deletion, truncation, rollback, or genesis replacement!
          - Rejects duplicate release_id, missing risk_limits_hash, or broken parent_id linkage.
          - Mid-file corrupt JSON always raises ReleaseChainError.
          - When recover_torn_tail=True (default), an incomplete trailing line (JSONDecodeError mid-append)
            is safely truncated without bricking the chain; valid JSON with bad/missing HMAC ALWAYS fails closed!
          - Detects lingering `rollback_in_progress` intent file (reverse fork where restore_hook ran
            before crash prior to WAL append) and refuses normal startup until repaired.
        """
        try:
            auth_key = resolve_registry_hmac_key(hmac_key=self._hmac_key, create_if_missing=False)
        except ValueError as exc:
            raise ReleaseChainError(f"Invalid external HMAC key for WAL verification: {exc}") from None

        ext_anchor = self._read_external_head_anchor(auth_key)
        wal_hmac_by_line: dict[int, str] = {}
        valid_lines: list[str] = []

        if self._record_path.exists():
            raw_text = self._record_path.read_text(encoding="utf-8")
            raw_lines = raw_text.splitlines()
            torn_tail_detected = False

            expected_prev_hmac = "GENESIS"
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

                if not isinstance(rec, dict):
                    raise ReleaseChainError(f"WAL line {line_no} must be a JSON object")

                # #13: Mandatory external-keyed chained HMAC check on EVERY WAL record
                if auth_key is None:
                    raise ReleaseChainError(
                        f"Cannot verify WAL line {line_no} in {self._record_path}: external HMAC key missing (fail-closed, #13)"
                    )
                stored_prev = rec.get("wal_prev_hmac")
                stored_hmac = rec.get("wal_hmac")
                if stored_prev != expected_prev_hmac:
                    raise ReleaseChainError(
                        f"WAL tamper detected at line {line_no}: wal_prev_hmac mismatch "
                        f"(got {stored_prev!r}, expected {expected_prev_hmac!r}; #13)"
                    )
                if not isinstance(stored_hmac, str) or len(stored_hmac.strip()) != 64:
                    raise ReleaseChainError(
                        f"WAL tamper detected at line {line_no}: missing or malformed wal_hmac (#13)"
                    )
                recomputed_hmac = _compute_wal_entry_hmac(rec, hmac_key=auth_key)
                if not hmac.compare_digest(stored_hmac.strip(), recomputed_hmac):
                    raise ReleaseChainError(
                        f"WAL tamper detected at line {line_no}: wal_hmac verification failed (forged disk write blocked, #13)"
                    )
                expected_prev_hmac = stored_hmac.strip()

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
                        if not verify_persisted_gate_summary(rec.get("gate_summary"), hmac_key=auth_key):
                            raise ReleaseChainError(
                                f"WAL line {line_no} publish failed persisted gate_summary HMAC verification (#13)"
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
                wal_hmac_by_line[len(valid_lines)] = expected_prev_hmac

            self._last_wal_hmac = expected_prev_hmac
            self._wal_line_count = len(valid_lines)
            self._genesis_wal_hmac = wal_hmac_by_line.get(1, "")

            if torn_tail_detected:
                repaired = ("\n".join(valid_lines) + "\n") if valid_lines else ""
                atomic_write_exclusive_file(self._record_path, repaired.encode("utf-8"))

        # #13(1): Verify recovered WAL against external monotonic HMAC head anchor outside workspace!
        if ext_anchor is not None:
            anc_lines = int(ext_anchor.get("line_count", 0))
            anc_tail = str(ext_anchor.get("last_wal_hmac", "")).strip()
            anc_gen = str(ext_anchor.get("genesis_wal_hmac", "")).strip()
            anc_head = ext_anchor.get("head_id")
            if anc_lines > 0 and self._wal_line_count < anc_lines:
                raise ReleaseChainError(
                    f"WAL truncation/deletion detected against external HMAC head anchor: "
                    f"persisted lines={self._wal_line_count} < anchored={anc_lines} (fail-closed, #13)"
                )
            if anc_lines > 0 and anc_gen and not hmac.compare_digest(self._genesis_wal_hmac, anc_gen):
                raise ReleaseChainError(
                    "WAL genesis replacement detected against external HMAC head anchor (fail-closed, #13)"
                )
            if anc_lines > 0:
                if self._wal_line_count == anc_lines:
                    if not hmac.compare_digest(self._last_wal_hmac, anc_tail) or self._head != anc_head:
                        raise ReleaseChainError(
                            f"WAL tail diverged from external HMAC head anchor "
                            f"(head={self._head!r} vs anchored={anc_head!r}; fail-closed, #13)"
                        )
                else:
                    # Crash between WAL fsync and external anchor update: anchored line MUST be exact prefix
                    prefix_hmac = wal_hmac_by_line.get(anc_lines, "")
                    if not prefix_hmac or not hmac.compare_digest(prefix_hmac, anc_tail):
                        raise ReleaseChainError(
                            "WAL history fork detected against external HMAC head anchor (fail-closed, #13)"
                        )
        elif self._wal_line_count > 0:
            # #13: NEVER silently auto-reanchor a non-empty WAL when external head anchor is missing
            # (blocks deleting external anchor + truncating WAL to an earlier valid prefix!).
            raise ReleaseChainError(
                f"Missing external HMAC WAL head anchor for non-empty WAL {self._record_path} "
                f"(persisted lines={self._wal_line_count}; silent auto-reanchor forbidden, fail-closed, #13)"
            )

        if self._intent_path.exists() and not allow_pending_fork:
            try:
                intent = json.loads(self._intent_path.read_text(encoding="utf-8"))
            except Exception:
                intent = {"state": "corrupt_rollback_intent"}
            raise ReleaseChainError(
                f"Reverse-fork detected: lingering rollback_in_progress intent ({intent}) "
                f"while WAL head is {self._head!r}; refusing startup until "
                "ReleaseChain.repair_pending_rollback() completes recovery"
            )

    @classmethod
    def repair_pending_rollback(
        cls,
        record_path: Path | str = "rsi_core/commits.jsonl",
        *,
        restore_hook: RestoreHook,
        harness_dir: Path | str = "trading/harness",
        risk_limits_path: Path | str = "config/risk_limits.yaml",
        memory_dir: Path | str = "rsi_core/memory",
        hmac_key: bytes | str | None = None,
        now_utc: datetime | None = None,
    ) -> "ReleaseChain":
        """
        Explicit recovery entrypoint for a reverse-fork crash (crash after restore_hook succeeded
        before rollback WAL line was persisted):
          1. Loads WAL & pending rollback intent.
          2. Re-runs idempotent `restore_hook(target)` to guarantee disk matches target snapshot.
          3. Appends & fsyncs the `action="rollback"` WAL line if WAL head != target.
          4. Removes intent marker and returns the healthy recovered ReleaseChain.
        """
        if restore_hook is None:
            raise ReleaseChainError("repair_pending_rollback() requires a non-None restore_hook")
        chain = cls(
            record_path,
            harness_dir=harness_dir,
            risk_limits_path=risk_limits_path,
            memory_dir=memory_dir,
            recover_torn_tail=True,
            hmac_key=hmac_key,
            _allow_pending_fork_for_repair=True,
        )
        if not chain._intent_path.exists():
            return chain
        intent = json.loads(chain._intent_path.read_text(encoding="utf-8"))
        target_id = str(intent.get("target_release_id", "")).strip()
        if not target_id or target_id not in chain._releases:
            raise ReleaseChainError(f"Cannot repair pending rollback: unknown target_release_id={target_id!r}")
        target = chain._releases[target_id]
        restore_hook(target)
        if chain._head != target.release_id:
            ts = (now_utc or datetime.now(timezone.utc)).isoformat()
            chain._append_wal(
                {
                    "action": "rollback",
                    "release_id": target.release_id,
                    "parent_id": chain._head,
                    "target_release_id": target.release_id,
                    "strategy_version": target.strategy_version,
                    "harness_hash": target.harness_hash,
                    "risk_limits_hash": target.risk_limits_hash,
                    "memory_hash": target.memory_hash,
                    "reason": f"repaired_reverse_fork: {intent.get('reason', '')}",
                    "ts_utc": ts,
                }
            )
            chain._head = target.release_id
        chain._clear_rollback_intent()
        return chain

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
        """Publish genesis release rel-0000 after verifying recomputed disk hashes."""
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
          2. gate_summary is an authentic judge-sealed GateEvaluationOutcome proving selected=True,
             non-zero trades, all required gates passed, and matching candidate identity
          3. artifact hashes match recomputed disk hashes (always enforced)
        """
        if self._head is None:
            raise ReleaseChainError("Cannot publish before initialize()")
        if parent_id != self._head:
            raise ReleaseChainError(
                f"Stale candidate parent_id={parent_id!r} != current head {self._head!r}"
            )
        verified_gate = _validate_passing_gate_summary(
            gate_summary,
            strategy_version=strategy_version,
            harness_hash=harness_hash,
            risk_limits_hash=risk_limits_hash,
            memory_hash=memory_hash,
            hmac_key=self._hmac_key,
        )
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
        if not risk_limits_hash.strip():
            raise ReleaseChainError("record_reject() requires non-empty risk_limits_hash")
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
        Two-phase atomic joint rollback (R6 P0 #24 + S3-3 reverse-fork detection):
          1. Require non-None `restore_hook` (head-only rollback is unconditionally forbidden).
          2. Write & fsync durable `rollback_in_progress` intent marker BEFORE invoking `restore_hook`.
          3. Execute `restore_hook(target)`. If hook fails, clear intent marker cleanly & re-raise
             (WAL and head stay untouched).
          4. After hook succeeds, append & fsync `action="rollback"` WAL line.
             (If process crashes between step 3 and step 4, lingering intent marker triggers
             fail-closed reverse-fork detection on next startup until `repair_pending_rollback()`.)
          5. Clear intent marker and move in-memory head to `target.release_id`.
        """
        if self._head is None:
            raise ReleaseChainError("Cannot rollback an empty chain")
        if target_release_id not in self._releases:
            raise ReleaseChainError(f"Unknown rollback target_release_id={target_release_id!r}")
        if restore_hook is None:
            raise ReleaseChainError(
                "rollback() requires a non-None restore_hook (head-only rollback without restoring disk state is forbidden)"
            )

        target = self._releases[target_release_id]
        self._write_rollback_intent(target, reason=reason)
        try:
            restore_hook(target)
        except Exception:
            # Hook failed before mutating/committing WAL -> clean up intent and leave head untouched
            self._clear_rollback_intent()
            raise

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
        self._clear_rollback_intent()
        self._head = target.release_id
        return target
