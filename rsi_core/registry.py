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
import json
import os
from pathlib import Path
from typing import Any, Sequence


CST = dt.timezone(dt.timedelta(hours=8))
REQUIRED_CREATE_FIELDS = ("id", "change", "method", "prediction", "gate", "worst_case", "judge_by")


def _today_cst(today: str | None = None) -> str:
    return today or dt.datetime.now(CST).date().isoformat()


class Registry:
    """Manages rsi_core/registry.json with pre-registration, paired-task locking, and failure retention."""

    def __init__(self, path: Path | str = "rsi_core/registry.json") -> None:
        self.path = Path(path)
        if self.path.exists():
            raw = self.path.read_text(encoding="utf-8").strip()
            self.rows: list[dict[str, Any]] = json.loads(raw) if raw else []
        else:
            self.rows = []

    def save(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_name(f".{self.path.name}.tmp")
        tmp.write_text(json.dumps(self.rows, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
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
        }
        self.rows.append(row)
        self.save()
        return row

    @staticmethod
    def _validate_paired_tasks(task_ids: Sequence[str]) -> list[str]:
        cleaned = [str(t).strip() for t in task_ids]
        if any(not t for t in cleaned):
            raise ValueError("paired_tasks must not contain empty task IDs")
        if len(set(cleaned)) != len(cleaned):
            raise ValueError("paired_tasks must not contain duplicate task IDs")
        return cleaned

    def lock_paired_tasks(self, rid: str, task_ids: Sequence[str]) -> list[str]:
        """Lock paired task IDs and order prior to scoring; immutable once locked or judged."""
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
        row["paired_tasks"] = cleaned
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
        self.save()
        return entry

    def verdict(
        self,
        rid: str,
        text: str,
        selected: bool,
        *,
        at: str | None = None,
    ) -> dict[str, Any]:
        """Record final verdict. Failed/rejected experiments are permanently preserved."""
        row = self.get(rid)
        if row is None:
            raise KeyError(f"Experiment {rid!r} not found")
        if not text or not text.strip():
            raise ValueError("Verdict text must be non-empty")
        entry = {
            "at": _today_cst(at),
            "text": text.strip(),
            "selected": bool(selected),
        }
        row["verdict"] = entry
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
