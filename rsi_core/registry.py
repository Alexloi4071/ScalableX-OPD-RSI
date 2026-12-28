"""
實驗登記表 (rsi_core/registry.py)

對齊 ChokepointPT/agent-rsi 10 欄位契約 ＋ 事前鎖定配對任務清單（GEMINI.md §6.2）：
  [{"id", "change", "method", "prediction", "gate", "worst_case", "judge_by",
    "added", "progress": [], "verdict", "paired_tasks": []}]

鐵律：
  1. 前 7 欄建立時強制必填且不可為空（事前承諾防事後改門檻）。
  2. 失敗實驗永久保留不刪（提供反過擬合歷史審計）。
  3. paired_tasks 必須於評分前鎖死不重疊 6h/8h 時間桶數量與順序，鎖定後不得竄改。
"""

from __future__ import annotations

import datetime as dt
import hashlib
import json
import logging
import os
from pathlib import Path
from typing import Any, Callable, Mapping, Sequence

logger = logging.getLogger(__name__)

CST = dt.timezone(dt.timedelta(hours=8))
REQUIRED_CREATE_FIELDS = ("id", "change", "method", "prediction", "gate", "worst_case", "judge_by")
# Maximum allowed clock jitter when caller passes an explicit locked_at_utc
_MAX_LOCK_BACKDATE_SKEW_SEC = 5.0


def _today_cst(today: str | None = None) -> str:
    return today or dt.datetime.now(CST).date().isoformat()


def _canonical_json(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False)


class Registry:
    """
    Manages rsi_core/registry.json with:
      - Pre-registration (7 core fields required) & permanent failure retention
      - Authoritative system-clock `paired_tasks_locked_at` (blocks backdating)
      - Automatic lock stamping when `paired_tasks` is supplied in `add()`
      - Mandatory `evaluation_ts_utc` on `verdict()`
      - On-read SHA-256 verification of both `paired_tasks_sha256` and `row_integrity_sha256`
        (legacy pre-S3 rows load backward-compatibly flagged as unverified without mutating history).
    """

    def __init__(
        self,
        path: Path | str = "rsi_core/registry.json",
        *,
        clock_fn: Callable[[], dt.datetime] | None = None,
        hmac_key: bytes | str | None = None,
    ) -> None:
        self.path = Path(path)
        self._clock_fn: Callable[[], dt.datetime] = clock_fn or (lambda: dt.datetime.now(dt.timezone.utc))
        self._hmac_key: bytes | str | None = hmac_key
        self.legacy_unverified_ids: set[str] = set()
        if self.path.exists():
            raw = self.path.read_text(encoding="utf-8").strip()
            loaded: list[dict[str, Any]] = json.loads(raw) if raw else []
            self._verify_rows_on_load(loaded)
            self.rows = loaded
        else:
            self.rows = []

    @staticmethod
    def _validate_paired_tasks(task_ids: Sequence[str]) -> list[str]:
        cleaned = [str(t).strip() for t in task_ids]
        if any(not t for t in cleaned):
            raise ValueError("paired_tasks must not contain empty task IDs")
        if len(set(cleaned)) != len(cleaned):
            raise ValueError("paired_tasks must not contain duplicate task IDs")
        return cleaned

    @staticmethod
    def _tasks_sha256(task_ids: Sequence[str]) -> str:
        raw = json.dumps(list(task_ids), separators=(",", ":"), ensure_ascii=False)
        return hashlib.sha256(raw.encode("utf-8")).hexdigest()

    @staticmethod
    def _row_integrity_sha256(row: Mapping[str, Any]) -> str:
        """Compute canonical SHA-256 over all immutable/governed fields of a registry row."""
        core: dict[str, Any] = {
            "id": row.get("id"),
            "change": row.get("change"),
            "method": row.get("method"),
            "prediction": row.get("prediction"),
            "gate": row.get("gate"),
            "worst_case": row.get("worst_case"),
            "judge_by": row.get("judge_by"),
            "added": row.get("added"),
            "progress": row.get("progress", []),
            "verdict": row.get("verdict"),
            "paired_tasks": row.get("paired_tasks", []),
            "paired_tasks_locked_at": row.get("paired_tasks_locked_at"),
            "paired_tasks_sha256": row.get("paired_tasks_sha256"),
        }
        # Include append-only multiple-testing trial counter and gate_summary when present
        # (preserves existing historical row hashes such as EXP-20261224-01 that predate these fields)
        if "trials_count" in row:
            core["trials_count"] = int(row.get("trials_count") or 0)
        if "trials_log" in row:
            core["trials_log"] = row.get("trials_log", [])
        if "gate_summary" in row:
            core["gate_summary"] = row.get("gate_summary")
        return hashlib.sha256(_canonical_json(core).encode("utf-8")).hexdigest()

    @staticmethod
    def _row_integrity_hmac(row_integrity_sha256: str, *, hmac_key: bytes) -> str:
        """Compute external-keyed HMAC-SHA256 over a row's integrity digest (#13)."""
        import hmac as _hmac

        msg = f"registry_row|{row_integrity_sha256}".encode("utf-8")
        return _hmac.new(hmac_key, msg, hashlib.sha256).hexdigest()

    def _verify_rows_on_load(self, rows: Sequence[dict[str, Any]]) -> None:
        import hmac as _hmac

        from rsi_core.judge import resolve_registry_hmac_key

        if not isinstance(rows, list):
            raise ValueError("registry.json root must be a JSON array")
        auth_key = resolve_registry_hmac_key(hmac_key=self._hmac_key, create_if_missing=False)
        for idx, row in enumerate(rows):
            if not isinstance(row, dict):
                raise ValueError(f"registry.json row[{idx}] must be a JSON object")
            rid = str(row.get("id", f"row[{idx}]"))
            tasks = row.get("paired_tasks") or []
            stored_tasks_hash = row.get("paired_tasks_sha256")
            if stored_tasks_hash is not None:
                expected_tasks_hash = self._tasks_sha256(tasks)
                if str(stored_tasks_hash) != expected_tasks_hash:
                    raise ValueError(
                        f"Registry tamper detected for {rid!r}: paired_tasks_sha256 mismatch "
                        f"(stored={stored_tasks_hash!r}, recomputed={expected_tasks_hash!r})"
                    )
            elif tasks:
                # Legacy row locked before S3 without SHA-256 proof: allow read, mark unverified
                self.legacy_unverified_ids.add(rid)

            verdict = row.get("verdict")
            is_selected_or_gated = row.get("gate_summary") is not None or (
                isinstance(verdict, Mapping) and verdict.get("selected") is True
            )

            stored_row_hash = row.get("row_integrity_sha256")
            if stored_row_hash is not None:
                expected_row_hash = self._row_integrity_sha256(row)
                if str(stored_row_hash) != expected_row_hash:
                    raise ValueError(
                        f"Registry tamper detected for {rid!r}: row_integrity_sha256 mismatch "
                        f"(stored={stored_row_hash!r}, recomputed={expected_row_hash!r})"
                    )
            else:
                if is_selected_or_gated:
                    raise ValueError(
                        f"Registry tamper detected for {rid!r}: missing row_integrity_sha256 on selected/gated row "
                        "(legacy downgrade blocked)"
                    )
                self.legacy_unverified_ids.add(rid)

            # #13: Keyed HMAC authentication so recomputing unkeyed SHA-256 hashes on disk CANNOT forge a row!
            stored_row_hmac = row.get("row_integrity_hmac")
            if stored_row_hmac is not None:
                if auth_key is None or not isinstance(stored_row_hmac, str) or len(stored_row_hmac.strip()) != 64:
                    raise ValueError(
                        f"Registry tamper detected for {rid!r}: invalid or unverifiable row_integrity_hmac "
                        "(missing external HMAC key or malformed tag)"
                    )
                expected_hmac = self._row_integrity_hmac(str(stored_row_hash), hmac_key=auth_key)
                if not _hmac.compare_digest(stored_row_hmac.strip(), expected_hmac):
                    raise ValueError(
                        f"Registry tamper detected for {rid!r}: row_integrity_hmac mismatch (forged disk write blocked)"
                    )
            elif is_selected_or_gated:
                raise ValueError(
                    f"Registry tamper detected for {rid!r}: missing keyed row_integrity_hmac on selected/gated row "
                    "(unkeyed SHA-256 forgery blocked)"
                )

    def _now_utc(self) -> dt.datetime:
        ts = self._clock_fn()
        if ts.tzinfo is None:
            ts = ts.replace(tzinfo=dt.timezone.utc)
        return ts.astimezone(dt.timezone.utc)

    def save(self) -> None:
        from rsi_core.judge import resolve_registry_hmac_key

        self.path.parent.mkdir(parents=True, exist_ok=True)
        key = resolve_registry_hmac_key(hmac_key=self._hmac_key, create_if_missing=True)
        assert key is not None
        for row in self.rows:
            rid = str(row.get("id", ""))
            # Preserve legacy unverified rows untouched unless they were explicitly modified via Registry API
            if rid not in self.legacy_unverified_ids:
                row_hash = self._row_integrity_sha256(row)
                row["row_integrity_sha256"] = row_hash
                row["row_integrity_hmac"] = self._row_integrity_hmac(row_hash, hmac_key=key)
        tmp = self.path.with_name(f".{self.path.name}.tmp")
        with open(tmp, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(json.dumps(self.rows, indent=2, ensure_ascii=False) + "\n")
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, self.path)

    def get(self, rid: str) -> dict[str, Any] | None:
        return next((r for r in self.rows if r["id"] == rid), None)

    def add(
        self,
        rid: str,
        change: str,
        method: str,
        prediction: str,
        gate: str,
        worst_case: str,
        judge_by: str,
        *,
        paired_tasks: Sequence[str] | None = None,
        added: str | None = None,
    ) -> dict[str, Any]:
        """Pre-register an experiment before it runs. All 7 core fields are strictly required."""
        values = {
            "id": rid,
            "change": change,
            "method": method,
            "prediction": prediction,
            "gate": gate,
            "worst_case": worst_case,
            "judge_by": judge_by,
        }
        for key in REQUIRED_CREATE_FIELDS:
            val = values[key]
            if not isinstance(val, str) or not val.strip():
                raise ValueError(f"Registry field {key!r} is required and must be non-empty")

        # Validate ISO date format for judge_by (YYYY-MM-DD)
        dt.date.fromisoformat(judge_by.strip())

        if self.get(rid) is not None:
            raise ValueError(f"Experiment {rid!r} already registered")

        locked_tasks = self._validate_paired_tasks(paired_tasks) if paired_tasks else []
        row: dict[str, Any] = {
            "id": rid.strip(),
            "change": change.strip(),
            "method": method.strip(),
            "prediction": prediction.strip(),
            "gate": gate.strip(),
            "worst_case": worst_case.strip(),
            "judge_by": judge_by.strip(),
            "added": _today_cst(added),
            "progress": [],
            "verdict": None,
            "paired_tasks": locked_tasks,
            "trials_count": 0,
            "trials_log": [],
        }
        # S3-4: Direct paired_tasks passed to add() MUST be stamped immediately with system clock & SHA-256!
        if locked_tasks:
            row["paired_tasks_locked_at"] = self._now_utc().isoformat()
            row["paired_tasks_sha256"] = self._tasks_sha256(locked_tasks)

        self.legacy_unverified_ids.discard(row["id"])
        self.rows.append(row)
        self.save()
        return row

    def lock_paired_tasks(
        self,
        rid: str,
        task_ids: Sequence[str],
        *,
        locked_at_utc: dt.datetime | None = None,
    ) -> list[str]:
        """
        Lock paired task IDs and order prior to scoring with authoritative UTC system-clock
        timestamp & SHA-256 proof; immutable once locked or judged.
        S3-4: Caller-supplied backdated `locked_at_utc` (< system clock - 5s) is strictly REJECTED.
        """
        row = self.get(rid)
        if row is None:
            raise KeyError(f"Experiment {rid!r} not found")
        if row.get("verdict") is not None:
            raise ValueError(f"Cannot lock paired_tasks for {rid!r}: verdict already recorded")
        existing = row.get("paired_tasks") or []
        cleaned = self._validate_paired_tasks(task_ids)
        if not cleaned:
            raise ValueError("paired_tasks must be non-empty when locking")
        if existing:
            if list(existing) == cleaned:
                return list(existing)
            raise ValueError(f"paired_tasks for {rid!r} are already locked and cannot be mutated")

        sys_now = self._now_utc()
        if locked_at_utc is not None:
            req_ts = (
                locked_at_utc
                if locked_at_utc.tzinfo is not None
                else locked_at_utc.replace(tzinfo=dt.timezone.utc)
            ).astimezone(dt.timezone.utc)
            if req_ts < sys_now - dt.timedelta(seconds=_MAX_LOCK_BACKDATE_SKEW_SEC):
                logger.warning(
                    "Rejected backdated locked_at_utc=%s for %s (authoritative system_utc=%s)",
                    req_ts.isoformat(),
                    rid,
                    sys_now.isoformat(),
                )
                raise ValueError(
                    f"Backdated locked_at_utc ({req_ts.isoformat()}) rejected for {rid!r}: "
                    f"earlier than authoritative system clock ({sys_now.isoformat()})"
                )
        lock_ts = sys_now
        row["paired_tasks"] = cleaned
        row["paired_tasks_locked_at"] = lock_ts.isoformat()
        row["paired_tasks_sha256"] = self._tasks_sha256(cleaned)
        self.legacy_unverified_ids.discard(rid)
        self.save()
        return cleaned

    def progress(self, rid: str, note: str, *, at: str | None = None) -> dict[str, Any]:
        row = self.get(rid)
        if row is None:
            raise KeyError(f"Experiment {rid!r} not found")
        if not note or not note.strip():
            raise ValueError("Progress note must be non-empty")
        stamp = at or dt.datetime.now(CST).isoformat(timespec="minutes")
        entry = {"at": stamp, "note": note.strip()}
        row.setdefault("progress", []).append(entry)
        self.legacy_unverified_ids.discard(rid)
        self.save()
        return entry

    def verdict(
        self,
        rid: str,
        text: str,
        selected: bool,
        *,
        at: str | None = None,
        evaluation_ts_utc: dt.datetime | None = None,
        status: str | None = None,
        gate_outcome: Any | None = None,
    ) -> dict[str, Any]:
        """
        Record final write-once immutable verdict (S3-4):
          - Refuses overwriting an already recorded verdict (reject can NEVER be flipped to selected).
          - Selecting (`selected=True`) strictly requires pre-locked non-empty `paired_tasks` with
            valid `paired_tasks_sha256` and `paired_tasks_locked_at` proof (never legacy unverified).
          - `evaluation_ts_utc` is MANDATORY (fail-closed if omitted).
          - Verifies `paired_tasks_locked_at <= evaluation_ts_utc` when `paired_tasks` are locked
            (prevents post-hoc task locking).
          - S8-2: When `gate_outcome` is supplied, validates its runtime judge seal and persists
            canonical `gate_summary` bound to the row's locked `paired_tasks_sha256`.
        """
        row = self.get(rid)
        if row is None:
            raise KeyError(f"Experiment {rid!r} not found")
        if row.get("verdict") is not None:
            raise ValueError(f"Verdict for {rid!r} is already recorded and immutable")
        if not text or not text.strip():
            raise ValueError("Verdict text must be non-empty")

        locked_tasks = row.get("paired_tasks") or []
        if selected and not locked_tasks:
            raise ValueError(
                f"Cannot record selected=True verdict for {rid!r}: paired_tasks must be locked before scoring"
            )
        if selected and rid in self.legacy_unverified_ids:
            raise ValueError(
                f"Cannot record selected=True verdict for legacy unverified experiment {rid!r}"
            )
        if evaluation_ts_utc is None:
            raise ValueError(
                f"evaluation_ts_utc is mandatory when recording verdict for {rid!r} (fail-closed)"
            )

        eval_ts = (
            evaluation_ts_utc
            if evaluation_ts_utc.tzinfo is not None
            else evaluation_ts_utc.replace(tzinfo=dt.timezone.utc)
        ).astimezone(dt.timezone.utc)

        locked_at_str = row.get("paired_tasks_locked_at")
        if locked_tasks:
            stored_hash = row.get("paired_tasks_sha256")
            if not stored_hash or str(stored_hash) != self._tasks_sha256(locked_tasks):
                raise ValueError(f"Experiment {rid!r} failed paired_tasks_sha256 verification")
            if not locked_at_str:
                raise ValueError(f"Experiment {rid!r} missing paired_tasks_locked_at proof")
            locked_dt = dt.datetime.fromisoformat(str(locked_at_str))
            if locked_dt.tzinfo is None:
                locked_dt = locked_dt.replace(tzinfo=dt.timezone.utc)
            if eval_ts < locked_dt:
                raise ValueError(
                    f"Post-hoc task lock detected for {rid!r}: evaluation_ts_utc ({eval_ts.isoformat()}) "
                    f"is earlier than paired_tasks_locked_at ({locked_dt.isoformat()})"
                )

        persisted_gate_summary: dict[str, Any] | None = None
        if gate_outcome is not None:
            from rsi_core.judge import serialize_gate_summary

            persisted_gate_summary = serialize_gate_summary(gate_outcome, hmac_key=self._hmac_key)
            if selected and persisted_gate_summary.get("selected") is not True:
                raise ValueError(
                    f"Cannot record selected=True verdict for {rid!r}: gate_outcome.selected is False"
                )
            if locked_tasks:
                expected_lock_hash = self._tasks_sha256(locked_tasks)
                if persisted_gate_summary.get("locked_bucket_ids_sha256") != expected_lock_hash:
                    raise ValueError(
                        f"Gate outcome locked_bucket_ids_sha256 mismatch for {rid!r}"
                    )

        resolved_status = (status or ("selected" if selected else "rejected")).strip()
        entry = {
            "at": _today_cst(at),
            "status": resolved_status,
            "text": text.strip(),
            "selected": bool(selected),
            "evaluation_ts_utc": eval_ts.isoformat(),
            "recorded_at_utc": self._now_utc().isoformat(),
        }
        row["verdict"] = entry
        if persisted_gate_summary is not None:
            row["gate_summary"] = persisted_gate_summary
        self.legacy_unverified_ids.discard(rid)
        self.save()
        return entry

    def overdue(self, today: str | None = None) -> list[dict[str, Any]]:
        ref = _today_cst(today)
        return [r for r in self.rows if r.get("verdict") is None and r["judge_by"] <= ref]

    def stale(self, days: int = 3, today: str | None = None) -> list[dict[str, Any]]:
        """Experiments with no verdict and no progress update in the last `days` calendar days."""
        ref_date = dt.date.fromisoformat(_today_cst(today))
        cutoff = (ref_date - dt.timedelta(days=days)).isoformat()
        result: list[dict[str, Any]] = []
        for r in self.rows:
            if r.get("verdict") is not None:
                continue
            prog = r.get("progress") or []
            if not prog:
                if r.get("added", "") < cutoff:
                    result.append(r)
            else:
                last_day = str(prog[-1].get("at", ""))[:10]
                if last_day < cutoff:
                    result.append(r)
        return result

    def record_trial(
        self,
        rid: str,
        params_summary: str,
        *,
        note: str = "",
        at: str | None = None,
    ) -> int:
        """
        Append-only multiple-testing trial counter for Bailey & López de Prado (2014) DSR accounting.
        Every explored parameter/hypothesis variant MUST be logged here before blind evaluation;
        `trials_count` is monotonic and sealed inside `row_integrity_sha256`.
        """
        row = self.get(rid)
        if row is None:
            raise KeyError(f"Experiment {rid!r} not found")
        if row.get("verdict") is not None:
            raise ValueError(f"Cannot record additional trials for {rid!r}: verdict already recorded")
        cleaned_params = str(params_summary).strip()
        if not cleaned_params:
            raise ValueError("params_summary must be non-empty when recording a trial")
        prev_count = int(row.get("trials_count") or 0)
        if prev_count < 0:
            raise ValueError(f"Corrupt negative trials_count={prev_count} for {rid!r}")
        new_count = prev_count + 1
        stamp = at or self._now_utc().isoformat()
        entry = {
            "trial_index": new_count,
            "at_utc": stamp,
            "params_summary": cleaned_params,
            "note": str(note).strip(),
        }
        row["trials_count"] = new_count
        trials_log = list(row.get("trials_log") or [])
        trials_log.append(entry)
        row["trials_log"] = trials_log
        self.legacy_unverified_ids.discard(rid)
        self.save()
        return new_count

    def total_trials(self) -> int:
        """
        Return cumulative global trial count across ALL registered experiments (including historical
        rejected baselines, each counting at least 1 trial) for Deflated Sharpe Ratio multiple-testing penalty.
        """
        total = 0
        for row in self.rows:
            raw = row.get("trials_count")
            if raw is None:
                # Historical rows created before trials_count tracking count as at least 1 trial
                total += 1
            else:
                total += max(1, int(raw))
        return total

