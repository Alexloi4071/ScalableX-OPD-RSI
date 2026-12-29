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


# #12 / #13: Only this exact committed historical rejected baseline may load without keyed row_integrity_hmac.
# Any other row (or any row carrying trials_count/trials_log or selected/gated fields) MUST carry a valid
# external-keyed row_integrity_hmac, blocking legacy-downgrade & trials-history reset attacks!
PINNED_LEGACY_GENESIS_ROWS: dict[str, str] = {
    "EXP-20261224-01": "257fa662a228514f6f098a8811d9bbfabc2166e7d47d57a937b1999015e54b46",
}


class Registry:
    """
    Manages rsi_core/registry.json with:
      - Pre-registration (7 core fields required) & permanent failure retention
      - Authoritative system-clock `paired_tasks_locked_at` (blocks backdating)
      - Automatic lock stamping when `paired_tasks` is supplied in `add()`
      - Mandatory `evaluation_ts_utc` on `verdict()`
      - On-read SHA-256 + external-keyed HMAC verification (`row_integrity_hmac`)
      - External monotonic trials-history anchor (outside workspace) blocking deletion or trials reset (#12/#13).
    """

    def __init__(
        self,
        path: Path | str | None = None,
        *,
        clock_fn: Callable[[], dt.datetime] | None = None,
        hmac_key: bytes | str | None = None,
    ) -> None:
        from rsi_core.judge import DEFAULT_REGISTRY_PATH

        self.path = Path(path) if path is not None else Path(DEFAULT_REGISTRY_PATH)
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
            # If external monotonic anchor already exists for this path, deleting registry.json is tamper!
            self._verify_against_trials_anchor([])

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
    def _exp_identity_sha256(row: Mapping[str, Any]) -> str:
        """Path-independent fingerprint over an experiment's immutable pre-registration fields (#12)."""
        ident = {
            "id": row.get("id"),
            "change": row.get("change"),
            "method": row.get("method"),
            "prediction": row.get("prediction"),
            "gate": row.get("gate"),
            "worst_case": row.get("worst_case"),
            "judge_by": row.get("judge_by"),
            "added": row.get("added"),
        }
        return hashlib.sha256(_canonical_json(ident).encode("utf-8")).hexdigest()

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

    def _trials_anchor_path(self) -> Path:
        from rsi_core.judge import default_registry_anchors_dir

        path_key = hashlib.sha256(str(self.path.resolve()).encode("utf-8")).hexdigest()[:24]
        return default_registry_anchors_dir() / f"registry_trials_{path_key}.json"

    @staticmethod
    def _lineage_anchor_path(hmac_key: bytes) -> Path:
        from rsi_core.judge import default_registry_anchors_dir

        key_fp = hashlib.sha256(b"lineage_scope|" + hmac_key).hexdigest()[:16]
        return default_registry_anchors_dir() / f"registry_trials_lineage_{key_fp}.json"

    @staticmethod
    def _compute_anchor_hmac(payload: Mapping[str, Any], *, hmac_key: bytes) -> str:
        import hmac as _hmac

        core = {k: v for k, v in payload.items() if k != "anchor_hmac"}
        return _hmac.new(hmac_key, b"registry_trials_anchor|" + _canonical_json(core).encode("utf-8"), hashlib.sha256).hexdigest()

    @staticmethod
    def _compute_lineage_anchor_hmac(payload: Mapping[str, Any], *, hmac_key: bytes) -> str:
        import hmac as _hmac

        core = {k: v for k, v in payload.items() if k != "anchor_hmac"}
        return _hmac.new(
            hmac_key,
            b"registry_trials_lineage_anchor|" + _canonical_json(core).encode("utf-8"),
            hashlib.sha256,
        ).hexdigest()

    @staticmethod
    def _row_trial_contribution(row: Mapping[str, Any]) -> int:
        raw = row.get("trials_count")
        if raw is None:
            return 1
        if isinstance(raw, bool) or not isinstance(raw, int) or raw < 0:
            raise ValueError(f"Corrupt trials_count={raw!r} for {row.get('id')!r}")
        return max(1, int(raw))

    def _read_lineage_anchor(self, auth_key: bytes | None) -> dict[str, Any] | None:
        import hmac as _hmac

        if auth_key is None:
            return None
        lp = self._lineage_anchor_path(auth_key)
        if not lp.exists():
            return None
        try:
            obj = json.loads(lp.read_text(encoding="utf-8"))
        except Exception as exc:
            raise ValueError(f"Corrupt external registry lineage anchor at {lp}: {exc}") from None
        if not isinstance(obj, dict):
            raise ValueError(f"Corrupt external registry lineage anchor at {lp}")
        stored_hmac = str(obj.get("anchor_hmac", "")).strip()
        expected_hmac = self._compute_lineage_anchor_hmac(obj, hmac_key=auth_key)
        if len(stored_hmac) != 64 or not _hmac.compare_digest(stored_hmac, expected_hmac):
            raise ValueError(f"External registry lineage anchor HMAC mismatch at {lp} (fail-closed, #12)")
        return obj

    def _check_rows_against_anchor_entry(
        self,
        rows: Sequence[Mapping[str, Any]],
        anchor_entry: Mapping[str, Any],
        *,
        context: str,
    ) -> None:
        min_rows = int(anchor_entry.get("row_count", 0))
        min_total_trials = int(anchor_entry.get("total_trials", 0))
        per_row_min = anchor_entry.get("per_row_min_trials") or {}
        if len(rows) < min_rows:
            raise ValueError(
                f"Registry tamper detected ({context}): historical experiment rows deleted "
                f"(current={len(rows)} < anchored={min_rows}, #12)"
            )
        by_id = {str(r.get("id", "")): r for r in rows}
        cur_total = sum(self._row_trial_contribution(r) for r in rows)
        if cur_total < min_total_trials:
            raise ValueError(
                f"Registry tamper detected ({context}): global trials_count rolled back "
                f"(current={cur_total} < anchored={min_total_trials}, #12)"
            )
        for rid, req_min in per_row_min.items():
            if rid not in by_id:
                raise ValueError(
                    f"Registry tamper detected ({context}): anchored experiment {rid!r} deleted from registry (#12)"
                )
            cur_contrib = self._row_trial_contribution(by_id[rid])
            if cur_contrib < int(req_min):
                raise ValueError(
                    f"Registry tamper detected ({context}): trials history reset for {rid!r} "
                    f"(current={cur_contrib} < anchored={req_min}, #12)"
                )

    def _verify_against_trials_anchor(self, rows: Sequence[Mapping[str, Any]]) -> None:
        import hmac as _hmac

        from rsi_core.judge import resolve_registry_hmac_key

        auth_key = resolve_registry_hmac_key(hmac_key=self._hmac_key, create_if_missing=False)
        anchor_path = self._trials_anchor_path()
        has_path_anchor = anchor_path.exists()
        if has_path_anchor:
            if auth_key is None:
                raise ValueError(
                    f"Registry tamper/key missing: external trials anchor exists at {anchor_path} "
                    "but external HMAC key is unavailable (fail-closed, #12/#13)"
                )
            try:
                anchor = json.loads(anchor_path.read_text(encoding="utf-8"))
            except Exception as exc:
                raise ValueError(f"Corrupt external registry trials anchor at {anchor_path}: {exc}") from None
            if not isinstance(anchor, dict):
                raise ValueError(f"Corrupt external registry trials anchor at {anchor_path}")
            stored_hmac = str(anchor.get("anchor_hmac", "")).strip()
            expected_hmac = self._compute_anchor_hmac(anchor, hmac_key=auth_key)
            if len(stored_hmac) != 64 or not _hmac.compare_digest(stored_hmac, expected_hmac):
                raise ValueError(f"External registry trials anchor HMAC mismatch at {anchor_path} (fail-closed)")
            self._check_rows_against_anchor_entry(rows, anchor, context="path_anchor")

        # #12(1): Path-independent lineage anchor check — copying trimmed valid HMAC rows to a brand-new
        # path still matches their immutable `exp_identity_sha256` -> lineage floor and FAILS CLOSED!
        # Also checks `canonical_repo_registry` even when `rows == []` (deleted/emptied canonical registry!).
        from rsi_core.judge import DEFAULT_REGISTRY_PATH

        is_default_repo_reg = self.path.resolve() == Path(DEFAULT_REGISTRY_PATH).resolve()
        matched_lineage = False
        lineage_doc = self._read_lineage_anchor(auth_key) if (rows or is_default_repo_reg) else None
        if lineage_doc is not None:
            exp_to_lineage = lineage_doc.get("exp_to_lineage") or {}
            lineages = lineage_doc.get("lineages") or {}
            checked_lids: set[str] = set()
            if is_default_repo_reg and "canonical_repo_registry" in lineages:
                checked_lids.add("canonical_repo_registry")
                matched_lineage = True
                self._check_rows_against_anchor_entry(
                    rows,
                    lineages["canonical_repo_registry"],
                    context="lineage_anchor:canonical_repo_registry",
                )
            for r in rows:
                eid = self._exp_identity_sha256(r)
                lid = exp_to_lineage.get(eid)
                if lid and lid in lineages and lid not in checked_lids:
                    checked_lids.add(lid)
                    matched_lineage = True
                    self._check_rows_against_anchor_entry(
                        rows,
                        lineages[lid],
                        context=f"lineage_anchor:{lid[:12]}",
                    )

        # #12(3): Any registry containing HMAC-signed rows (created via Registry.save()) MUST have an
        # existing external anchor — deleting the external anchor + trimming rows fails closed!
        has_hmac_rows = any(r.get("row_integrity_hmac") is not None for r in rows)
        if has_hmac_rows and not has_path_anchor and not matched_lineage:
            raise ValueError(
                f"Registry tamper detected: HMAC-signed rows at {self.path} have no external monotonic "
                "trials anchor (deleted anchor / unanchored copy blocked, fail-closed, #12)"
            )

    def _write_trials_anchor(self, rows: Sequence[Mapping[str, Any]], *, hmac_key: bytes) -> None:
        from rsi_core.judge import DEFAULT_REGISTRY_PATH, atomic_write_exclusive_file

        anchor_path = self._trials_anchor_path()
        anchor_path.parent.mkdir(parents=True, exist_ok=True)
        prev_row_count = 0
        prev_total = 0
        prev_per_row: dict[str, int] = {}
        if anchor_path.exists():
            # Verify existing anchor before updating monotonically
            self._verify_against_trials_anchor(rows)
            prev = json.loads(anchor_path.read_text(encoding="utf-8"))
            prev_row_count = int(prev.get("row_count", 0))
            prev_total = int(prev.get("total_trials", 0))
            prev_per_row = {str(k): int(v) for k, v in (prev.get("per_row_min_trials") or {}).items()}

        # #12: Read external lineage anchor BEFORE mutating any anchor so saving a trimmed copy
        # of an already-anchored experiment to a brand-new path fails closed AND NEVER remaps
        # `exp_to_lineage[eid]` to a lower-floor lineage!
        lineage_path = self._lineage_anchor_path(hmac_key)
        lineage_doc = self._read_lineage_anchor(hmac_key) or {"lineages": {}, "exp_to_lineage": {}}
        lineages: dict[str, dict[str, Any]] = {
            str(k): dict(v) for k, v in (lineage_doc.get("lineages") or {}).items()
        }
        exp_to_lineage: dict[str, str] = {
            str(k): str(v) for k, v in (lineage_doc.get("exp_to_lineage") or {}).items()
        }

        is_default_repo_reg = self.path.resolve() == Path(DEFAULT_REGISTRY_PATH).resolve()
        path_key = hashlib.sha256(str(self.path.resolve()).encode("utf-8")).hexdigest()[:24]
        lineage_id = "canonical_repo_registry" if is_default_repo_reg else path_key

        matched_existing_lids: set[str] = set()
        if is_default_repo_reg and "canonical_repo_registry" in lineages:
            self._check_rows_against_anchor_entry(
                rows,
                lineages["canonical_repo_registry"],
                context="save_lineage_check:canonical_repo_registry",
            )
            matched_existing_lids.add("canonical_repo_registry")
        for r in rows:
            rid = str(r.get("id", ""))
            if rid in PINNED_LEGACY_GENESIS_ROWS and not is_default_repo_reg:
                continue
            eid = self._exp_identity_sha256(r)
            existing_lid = exp_to_lineage.get(eid)
            if existing_lid and existing_lid in lineages and existing_lid not in matched_existing_lids:
                self._check_rows_against_anchor_entry(
                    rows,
                    lineages[existing_lid],
                    context=f"save_lineage_remap_check:{existing_lid[:12]}",
                )
                matched_existing_lids.add(existing_lid)

        cur_per_row = dict(prev_per_row)
        inherited_row_count = prev_row_count
        inherited_total = prev_total
        for lid in matched_existing_lids:
            lin_ent = lineages[lid]
            inherited_row_count = max(inherited_row_count, int(lin_ent.get("row_count", 0)))
            inherited_total = max(inherited_total, int(lin_ent.get("total_trials", 0)))
            for rid, cval in (lin_ent.get("per_row_min_trials") or {}).items():
                cur_per_row[str(rid)] = max(cur_per_row.get(str(rid), 0), int(cval))

        for r in rows:
            rid = str(r.get("id", ""))
            contrib = self._row_trial_contribution(r)
            cur_per_row[rid] = max(cur_per_row.get(rid, 0), contrib)
        cur_total = sum(self._row_trial_contribution(r) for r in rows)
        new_row_count = max(inherited_row_count, len(rows))
        new_total_trials = max(inherited_total, cur_total)

        payload: dict[str, Any] = {
            "registry_path": str(self.path.resolve()),
            "row_count": new_row_count,
            "total_trials": new_total_trials,
            "per_row_min_trials": cur_per_row,
        }
        payload["anchor_hmac"] = self._compute_anchor_hmac(payload, hmac_key=hmac_key)
        atomic_write_exclusive_file(
            anchor_path,
            (json.dumps(payload, indent=2, ensure_ascii=False, sort_keys=True) + "\n").encode("utf-8"),
            mode=0o600,
        )

        # Update own lineage AND monotonically advance every matched existing lineage (NEVER remap!)
        for target_lid in (lineage_id, *sorted(matched_existing_lids)):
            prev_lin = lineages.get(target_lid) or {"row_count": 0, "total_trials": 0, "per_row_min_trials": {}}
            merged_lin_per_row = {str(k): int(v) for k, v in (prev_lin.get("per_row_min_trials") or {}).items()}
            for rid, cval in cur_per_row.items():
                merged_lin_per_row[rid] = max(merged_lin_per_row.get(rid, 0), int(cval))
            lineages[target_lid] = {
                "row_count": max(int(prev_lin.get("row_count", 0)), new_row_count),
                "total_trials": max(int(prev_lin.get("total_trials", 0)), new_total_trials),
                "per_row_min_trials": merged_lin_per_row,
            }

        for r in rows:
            rid = str(r.get("id", ""))
            # Bind pinned legacy genesis ONLY when saving the canonical repo registry itself
            if rid in PINNED_LEGACY_GENESIS_ROWS and not is_default_repo_reg:
                continue
            eid = self._exp_identity_sha256(r)
            # #12: Immutable lineage binding — NEVER remap an existing eid to a different lineage_id!
            if eid not in exp_to_lineage:
                exp_to_lineage[eid] = lineage_id

        lin_payload: dict[str, Any] = {
            "lineages": lineages,
            "exp_to_lineage": exp_to_lineage,
        }
        lin_payload["anchor_hmac"] = self._compute_lineage_anchor_hmac(lin_payload, hmac_key=hmac_key)
        atomic_write_exclusive_file(
            lineage_path,
            (json.dumps(lin_payload, indent=2, ensure_ascii=False, sort_keys=True) + "\n").encode("utf-8"),
            mode=0o600,
        )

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
                raise ValueError(
                    f"Registry tamper detected for {rid!r}: paired_tasks missing paired_tasks_sha256"
                )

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
                raise ValueError(
                    f"Registry tamper detected for {rid!r}: missing row_integrity_sha256 "
                    "(legacy downgrade blocked, #12/#13)"
                )

            # #12 / #13: Keyed HMAC authentication required on ALL rows except the single pinned
            # immutable historical rejected genesis baseline (`EXP-20261224-01`).
            # Prevents stripping `row_integrity_hmac` on non-selected/legacy rows to reset `trials_count`!
            stored_row_hmac = row.get("row_integrity_hmac")
            is_pinned_genesis = (
                rid in PINNED_LEGACY_GENESIS_ROWS
                and str(stored_row_hash) == PINNED_LEGACY_GENESIS_ROWS[rid]
                and "trials_count" not in row
                and "trials_log" not in row
                and not is_selected_or_gated
            )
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
            elif is_pinned_genesis:
                self.legacy_unverified_ids.add(rid)
            else:
                raise ValueError(
                    f"Registry tamper detected for {rid!r}: missing keyed row_integrity_hmac "
                    "(unkeyed SHA-256 forgery / legacy trials reset blocked, #12/#13)"
                )

            # #12: Validate trials_count / trials_log semantic consistency after cryptographic checks
            if "trials_count" in row:
                tc_raw = row["trials_count"]
                if isinstance(tc_raw, bool) or not isinstance(tc_raw, int) or tc_raw < 0:
                    raise ValueError(f"Registry tamper detected for {rid!r}: invalid trials_count={tc_raw!r}")
                if "trials_log" in row:
                    tlog = row["trials_log"]
                    if not isinstance(tlog, list) or len(tlog) != tc_raw:
                        raise ValueError(
                            f"Registry tamper detected for {rid!r}: trials_count ({tc_raw}) != len(trials_log)"
                        )

        self._verify_against_trials_anchor(rows)

    def _now_utc(self) -> dt.datetime:
        ts = self._clock_fn()
        if ts.tzinfo is None:
            ts = ts.replace(tzinfo=dt.timezone.utc)
        return ts.astimezone(dt.timezone.utc)

    def save(self) -> None:
        from rsi_core.judge import atomic_write_exclusive_file, require_registry_hmac_key

        self.path.parent.mkdir(parents=True, exist_ok=True)
        key = require_registry_hmac_key(hmac_key=self._hmac_key)
        for row in self.rows:
            rid = str(row.get("id", ""))
            # Preserve pinned immutable genesis baseline untouched unless explicitly modified via Registry API
            if rid not in self.legacy_unverified_ids:
                row_hash = self._row_integrity_sha256(row)
                row["row_integrity_sha256"] = row_hash
                row["row_integrity_hmac"] = self._row_integrity_hmac(row_hash, hmac_key=key)
        # #12(4) & #13(2): Persist external monotonic anchors FIRST (O_EXCL + fsync + replace) BEFORE
        # replacing registry.json so an anchor write failure NEVER commits an unanchored registry file!
        self._write_trials_anchor(self.rows, hmac_key=key)
        raw = (json.dumps(self.rows, indent=2, ensure_ascii=False) + "\n").encode("utf-8")
        atomic_write_exclusive_file(self.path, raw)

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

