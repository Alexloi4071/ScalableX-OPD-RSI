"""
結構化診斷 Schema 驗證與跨重啟預算熔斷 (rsi_core/diagnosis.py)

借鑑 HectorHHZ/llm-honing/honing/harness/diagnosis.py 並落地 GEMINI.md §4.1 / §6.3 / §7.10-11 契約：
  1. 四類歸因：algorithm | model | harness | uncertain（棄權不自動改動系統）。
  2. 嚴格本地 JSON Schema 驗證：禁止多餘鍵、強制信心度 [0, 1] 有限數值、非空說明。
  3. 失敗帶錯因重試 1 次（max_schema_retries=1），再失敗標記 status="invalid" 且絕不改動系統。
  4. 請求送出前強制掃描 forbidden_terms（防洩漏），並記錄 prompt/schema/input SHA-256。
  5. 跨重啟每日硬預算熔斷（storage/budget_summary.json）：
     - total_usd 一律記為 "unrecorded"（中轉充費式 API 無固定計價表）。
     - 雙硬頂：max_daily_tokens=300000 與 max_daily_calls=10；失敗重試亦計入消耗。
     - 達上限立即拋出 BudgetExceededError 拒絕呼叫，跨進程重啟後依然生效。
"""

from __future__ import annotations

import datetime as dt
import hashlib
import json
import math
import os
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Literal, Mapping, Sequence, get_args

import yaml

from rsi_core.registry import CST


Cause = Literal["algorithm", "model", "harness", "uncertain"]
VALID_CAUSES: tuple[str, ...] = get_args(Cause)
INVALID_STATUS = "invalid"

_FENCE_RE = re.compile(r"\A```(?:json)?\s*\n(?P<body>.*)\n```\Z", re.DOTALL)

_SCHEMA_KEYWORDS = frozenset(
    {
        "$schema",
        "title",
        "description",
        "type",
        "enum",
        "required",
        "properties",
        "additionalProperties",
        "minimum",
        "maximum",
        "minLength",
        "maxLength",
        "items",
        "minItems",
        "maxItems",
    }
)

_TYPES: dict[str, tuple[type, ...]] = {
    "object": (dict,),
    "array": (list,),
    "string": (str,),
    "number": (int, float),
    "integer": (int,),
    "boolean": (bool,),
    "null": (type(None),),
}

_BOUNDS: dict[str, tuple[str, bool, str]] = {
    "minimum": ("number", True, "must be >= {}"),
    "maximum": ("number", False, "must be <= {}"),
    "minLength": ("string", True, "must have at least {} characters"),
    "maxLength": ("string", False, "must have at most {} characters"),
    "minItems": ("array", True, "must have at least {} items"),
    "maxItems": ("array", False, "must have at most {} items"),
}

DEFAULT_DIAGNOSIS_SCHEMA_DICT: dict[str, Any] = {
    "$schema": "https://json-schema.org/draft/2020-12/schema",
    "type": "object",
    "properties": {
        "cause": {"type": "string", "enum": ["algorithm", "model", "harness", "uncertain"]},
        "confidence": {"type": "number", "minimum": 0.0, "maximum": 1.0},
        "explanation": {"type": "string", "minLength": 1},
        "recommended_action": {"type": "string", "minLength": 1},
        "memory_rule": {
            "type": ["object", "null"],
            "properties": {
                "name": {"type": "string", "minLength": 1},
                "rule": {"type": "string", "minLength": 1},
                "why": {"type": "string", "minLength": 1},
                "how": {"type": "string", "minLength": 1},
            },
            "required": ["name", "rule", "why", "how"],
            "additionalProperties": False,
        },
    },
    "required": ["cause", "confidence", "explanation"],
    "additionalProperties": False,
}

DEFAULT_DIAGNOSIS_SCHEMA_TEXT: str = json.dumps(DEFAULT_DIAGNOSIS_SCHEMA_DICT, indent=2, ensure_ascii=False)


class DiagnosisContractError(ValueError):
    """Raised when a schema, payload, or forbidden-term check violates contract."""


class BudgetExceededError(RuntimeError):
    """Raised when daily token or call ceiling in storage/budget_summary.json is reached."""


def sha256(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def canonical(value: object) -> str:
    """Deterministic single-line JSON (insertion order preserved, UTF-8 kept, NaN forbidden)."""
    return json.dumps(value, separators=(",", ":"), ensure_ascii=False, allow_nan=False)


def _is_type(value: object, name: str) -> bool:
    if name in ("number", "integer") and (
        isinstance(value, bool) or (isinstance(value, float) and not math.isfinite(value))
    ):
        return False
    return isinstance(value, _TYPES[name])


def _check_keywords(schema: object, where: str) -> None:
    if not isinstance(schema, dict):
        raise DiagnosisContractError(f"{where} must be a JSON object")
    unknown = set(schema) - _SCHEMA_KEYWORDS
    if unknown:
        raise DiagnosisContractError(f"{where} uses unsupported schema keywords: {sorted(unknown)}")
    if isinstance(schema.get("additionalProperties"), dict):
        raise DiagnosisContractError(f"{where}: additionalProperties must be boolean")
    for name, child in schema.get("properties", {}).items():
        _check_keywords(child, f"{where}.properties.{name}")
    if "items" in schema:
        _check_keywords(schema["items"], f"{where}.items")


def validate_against_schema(value: object, schema: Mapping[str, object], where: str = "answer") -> str | None:
    """Return the first schema violation string, or None when valid."""
    kind = schema.get("type")
    kinds = [] if kind is None else [kind] if isinstance(kind, str) else list(kind)  # type: ignore[arg-type]
    if kinds and not any(_is_type(value, name) for name in kinds):
        return f"{where} must be of type {kind}"
    if "enum" in schema and value not in schema["enum"]:  # type: ignore[operator]
        return f"{where} must be one of {schema['enum']}"
    for keyword, (applies_to, lower, message) in _BOUNDS.items():
        if keyword in schema and _is_type(value, applies_to):
            size = value if applies_to == "number" else len(value)  # type: ignore[arg-type]
            limit = schema[keyword]
            if size < limit if lower else size > limit:  # type: ignore[operator]
                return f"{where} {message.format(limit)}"
    if isinstance(value, dict):
        properties: Mapping[str, object] = schema.get("properties", {})  # type: ignore[assignment]
        missing = [name for name in schema.get("required", ()) if name not in value]  # type: ignore[attr-defined]
        if missing:
            return f"{where} is missing required fields {missing}"
        extra = sorted(set(value) - set(properties))
        if schema.get("additionalProperties") is False and extra:
            return f"{where} has disallowed fields {extra}"
        for name in properties:
            if name in value:
                err = validate_against_schema(value[name], properties[name], f"{where}.{name}")  # type: ignore[arg-type]
                if err is not None:
                    return err
    elif isinstance(value, list) and isinstance(schema.get("items"), Mapping):
        for idx, item in enumerate(value):
            err = validate_against_schema(item, schema["items"], f"{where}[{idx}]")  # type: ignore[arg-type]
            if err is not None:
                return err
    return None


@dataclass(frozen=True)
class Diagnosis:
    episode_id: str
    cause: Cause
    confidence: float
    explanation: str
    recommended_action: str = ""
    memory_rule: dict[str, str] | None = None

    def __post_init__(self) -> None:
        if not self.episode_id.strip():
            raise DiagnosisContractError("Diagnosis.episode_id must be non-empty")
        if self.cause not in VALID_CAUSES:
            raise DiagnosisContractError(f"Diagnosis.cause must be one of {VALID_CAUSES}, got {self.cause!r}")
        if not (math.isfinite(self.confidence) and 0.0 <= self.confidence <= 1.0):
            raise DiagnosisContractError(f"Diagnosis.confidence must be in [0, 1], got {self.confidence}")
        if not self.explanation.strip():
            raise DiagnosisContractError("Diagnosis.explanation must be non-empty")


class AnswerSchema:
    """Strict local JSON Schema checker for structured diagnosis replies."""

    def __init__(
        self,
        text: str = DEFAULT_DIAGNOSIS_SCHEMA_TEXT,
        *,
        min_actionable_confidence: float = 0.50,
    ) -> None:
        try:
            schema = json.loads(text)
        except json.JSONDecodeError as exc:
            raise DiagnosisContractError(f"Schema is not valid JSON: {exc}") from None
        _check_keywords(schema, "answer_schema")
        if schema.get("type") != "object" or schema.get("additionalProperties") is not False:
            raise DiagnosisContractError("Schema must be an object with additionalProperties=false")
        props = schema.get("properties", {})
        if sorted(props.get("cause", {}).get("enum", ())) != sorted(VALID_CAUSES):
            raise DiagnosisContractError(f"Schema cause.enum must equal {list(VALID_CAUSES)}")
        if not {"cause", "confidence", "explanation"} <= set(schema.get("required", ())):
            raise DiagnosisContractError("Schema must require cause, confidence, and explanation")
        self.text = text
        self.schema: Mapping[str, object] = schema
        self.min_actionable_confidence = float(min_actionable_confidence)

    def parse(self, reply: str, episode_id: str) -> tuple[Diagnosis | None, str | None]:
        """Parse and validate a reply against schema + semantic contract rules."""
        cleaned = reply.strip()
        if not cleaned:
            return None, "reply is empty"
        fenced = _FENCE_RE.match(cleaned)
        body = fenced.group("body") if fenced else cleaned
        try:
            obj = json.loads(body)
        except json.JSONDecodeError as exc:
            return None, f"reply is not valid JSON ({exc.msg})"
        err = validate_against_schema(obj, self.schema, "answer")
        if err is not None:
            return None, err
        assert isinstance(obj, dict)
        explanation = str(obj["explanation"]).strip()
        if not explanation:
            return None, "answer.explanation must not be blank whitespace"
        cause = obj["cause"]
        confidence = float(obj["confidence"])
        rec_action = str(obj.get("recommended_action", "")).strip()
        mem_rule = obj.get("memory_rule")
        if mem_rule is not None:
            mem_rule = {k: str(v).strip() for k, v in mem_rule.items()}

        # R5 semantic contract enforcement:
        # 1. uncertain MUST abstain completely (never emit a memory_rule)
        if cause == "uncertain" and mem_rule is not None:
            return None, "answer.memory_rule must be null/omitted when cause is 'uncertain'"
        # 2. Actionable causes (algorithm/model/harness) require sufficient confidence; else abstain as uncertain
        if cause != "uncertain" and confidence < self.min_actionable_confidence:
            return (
                None,
                f"answer.confidence ({confidence:.2f}) below min_actionable_confidence "
                f"({self.min_actionable_confidence:.2f}) for actionable cause={cause!r}; use 'uncertain' instead",
            )

        try:
            diag = Diagnosis(
                episode_id=episode_id,
                cause=cause,
                confidence=confidence,
                explanation=explanation,
                recommended_action=rec_action,
                memory_rule=mem_rule,
            )
            return diag, None
        except DiagnosisContractError as exc:
            return None, str(exc)


_SENSITIVE_ENV_VARS = (
    "BINANCE_API_KEY",
    "BINANCE_API_SECRET",
    "DISCORD_BOT_TOKEN",
    "DISCORD_WEBHOOK_DAILY",
    "DISCORD_WEBHOOK_ALERTS",
    "DISCORD_WEBHOOK_ROLLOUTS",
    "DISCORD_WEBHOOK_INFRA",
    "OPENAI_API_KEY",
    "CODEX_API_KEY",
    "GITHUB_TOKEN",
    "GH_TOKEN",
    "AWS_SECRET_ACCESS_KEY",
)


def default_secret_forbidden_terms() -> tuple[str, ...]:
    """Return active secret values from environment (len >= 8) so they can never leak into prompts/bundles."""
    terms: list[str] = []
    for key in _SENSITIVE_ENV_VARS:
        val = os.environ.get(key, "").strip()
        if len(val) >= 8:
            terms.append(val)
    return tuple(dict.fromkeys(terms))


def check_forbidden_terms(text: str, forbidden_terms: Sequence[str]) -> list[str]:
    """Return any forbidden terms found (case-insensitive) in text."""
    lower = text.lower()
    hits: list[str] = []
    for term in forbidden_terms:
        cleaned = term.strip()
        if not cleaned:
            raise DiagnosisContractError("forbidden_terms must not contain blank entries")
        if cleaned.lower() in lower:
            hits.append(cleaned)
    return hits


@dataclass(frozen=True)
class BudgetState:
    date_cst: str
    total_calls: int = 0
    total_tokens: int = 0
    total_usd: str = "unrecorded"
    unrecorded_retries: int = 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "date_cst": self.date_cst,
            "total_calls": self.total_calls,
            "total_tokens": self.total_tokens,
            "total_usd": "unrecorded",
            "unrecorded_retries": self.unrecorded_retries,
        }


import contextlib
import threading

_BUDGET_THREAD_LOCKS: dict[str, threading.Lock] = {}
_BUDGET_LOCKS_GUARD = threading.Lock()


def _get_thread_lock(lock_key: str) -> threading.Lock:
    with _BUDGET_LOCKS_GUARD:
        lk = _BUDGET_THREAD_LOCKS.get(lock_key)
        if lk is None:
            lk = threading.Lock()
            _BUDGET_THREAD_LOCKS[lock_key] = lk
        return lk


@contextlib.contextmanager
def _exclusive_file_lock(path: Path):
    """Cross-thread and cross-process exclusive file lock for atomic budget updates."""
    path.parent.mkdir(parents=True, exist_ok=True)
    lock_path = path.with_name(f".{path.name}.lock")
    tlock = _get_thread_lock(str(lock_path.resolve()))
    with tlock:
        fh = open(lock_path, "a+b")
        try:
            try:
                import fcntl  # POSIX

                fcntl.flock(fh.fileno(), fcntl.LOCK_EX)
            except ImportError:
                import msvcrt  # Windows

                fh.seek(0)
                msvcrt.locking(fh.fileno(), msvcrt.LK_LOCK, 1)
            yield
        finally:
            try:
                try:
                    import fcntl

                    fcntl.flock(fh.fileno(), fcntl.LOCK_UN)
                except ImportError:
                    import msvcrt

                    fh.seek(0)
                    msvcrt.locking(fh.fileno(), msvcrt.LK_UNLCK, 1)
            finally:
                fh.close()


class BudgetLedger:
    """
    Cross-restart persistent daily Codex budget hard breaker backed by storage/budget_summary.json.

    R5 Unbypassable Hardening:
      - Authoritative CST date comes from system clock (`clock_fn`), NEVER spoofable by caller `date_cst`.
      - Per-date totals are retained in `days` map so alternating dates can NEVER wipe another day's usage.
      - Cross-thread + cross-process exclusive file lock + fsync eliminates concurrent lost updates.
      - Failed calls (subprocess error, timeout, malformed NDJSON, missing usage) are STILL billed via
        `record_failed_call()` so repeated failures cannot bypass `max_daily_calls` or `max_daily_tokens`.
      - Single-call token ceiling (`max_tokens_per_call`) prevents one oversized prompt from blowing cap.
      - `total_usd` is ALWAYS `"unrecorded"`.
    """

    def __init__(
        self,
        path: Path | str = "storage/budget_summary.json",
        max_daily_tokens: int = 300_000,
        max_daily_calls: int = 10,
        *,
        max_tokens_per_call: int = 60_000,
        failed_call_token_penalty: int = 2_000,
        clock_fn: Callable[[], str] | None = None,
    ) -> None:
        if max_daily_tokens <= 0 or max_daily_calls <= 0 or max_tokens_per_call <= 0:
            raise ValueError("Budget limits must be positive integers")
        self.path = Path(path)
        self.max_daily_tokens = int(max_daily_tokens)
        self.max_daily_calls = int(max_daily_calls)
        self.max_tokens_per_call = int(max_tokens_per_call)
        self.failed_call_token_penalty = max(1, int(failed_call_token_penalty))
        self._clock_fn: Callable[[], str] = clock_fn or (lambda: dt.datetime.now(CST).date().isoformat())

    @classmethod
    def from_settings(cls, settings_path: Path | str = "config/settings.yaml") -> "BudgetLedger":
        raw = yaml.safe_load(Path(settings_path).read_text(encoding="utf-8"))
        paths = raw.get("paths", {})
        cb = raw.get("codex_bridge", {})
        return cls(
            path=paths.get("budget_summary_file", "storage/budget_summary.json"),
            max_daily_tokens=int(cb.get("max_daily_tokens", 300_000)),
            max_daily_calls=int(cb.get("max_daily_calls", 10)),
            max_tokens_per_call=int(cb.get("max_tokens_per_call", 60_000)),
        )

    def _today_cst(self, _ignored_caller_date_cst: str | None = None) -> str:
        """Authoritative CST date from system clock (ignores caller override to prevent date-spoofing reset)."""
        return self._clock_fn()

    def _read_raw_unlocked(self) -> dict[str, Any]:
        if not self.path.exists():
            return {"days": {}}
        raw = self.path.read_text(encoding="utf-8").strip()
        if not raw:
            return {"days": {}}
        data = json.loads(raw)
        if not isinstance(data, dict):
            return {"days": {}}
        days = data.get("days")
        if not isinstance(days, dict):
            days = {}
            legacy_date = data.get("date_cst")
            if isinstance(legacy_date, str) and legacy_date:
                days[legacy_date] = {
                    "total_calls": int(data.get("total_calls", 0)),
                    "total_tokens": int(data.get("total_tokens", 0)),
                    "unrecorded_retries": int(data.get("unrecorded_retries", 0)),
                }
        data["days"] = days
        return data

    def _state_for_day(self, data: dict[str, Any], day: str) -> BudgetState:
        entry = data.get("days", {}).get(day)
        if not isinstance(entry, dict):
            return BudgetState(date_cst=day)
        return BudgetState(
            date_cst=day,
            total_calls=int(entry.get("total_calls", 0)),
            total_tokens=int(entry.get("total_tokens", 0)),
            total_usd="unrecorded",
            unrecorded_retries=int(entry.get("unrecorded_retries", 0)),
        )

    def _write_unlocked(self, data: dict[str, Any], active_state: BudgetState) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        days = dict(data.get("days", {}))
        days[active_state.date_cst] = {
            "total_calls": active_state.total_calls,
            "total_tokens": active_state.total_tokens,
            "unrecorded_retries": active_state.unrecorded_retries,
        }
        # Retain up to 60 most recent CST dates so file stays compact while blocking date-spoof resets
        if len(days) > 60:
            for old_key in sorted(days)[:-60]:
                days.pop(old_key, None)
        payload = {
            **active_state.to_dict(),
            "days": days,
        }
        tmp = self.path.with_name(f".{self.path.name}.{os.getpid()}.tmp")
        with open(tmp, "w", encoding="utf-8") as fh:
            fh.write(json.dumps(payload, indent=2, ensure_ascii=False) + "\n")
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, self.path)

    def load(self, date_cst: str | None = None) -> BudgetState:
        today = self._today_cst(date_cst)
        with _exclusive_file_lock(self.path):
            data = self._read_raw_unlocked()
            return self._state_for_day(data, today)

    def check_prompt_size(self, prompt_text: str) -> int:
        """Fail-closed pre-call single-prompt token ceiling check."""
        est_tokens = max(1, len(prompt_text) // 3)
        if est_tokens > self.max_tokens_per_call:
            raise BudgetExceededError(
                f"Single-call prompt estimate ({est_tokens} tokens) exceeds max_tokens_per_call ({self.max_tokens_per_call})"
            )
        return est_tokens

    def can_call(self, date_cst: str | None = None) -> tuple[bool, str, BudgetState]:
        state = self.load(date_cst=date_cst)
        if state.total_calls >= self.max_daily_calls:
            return (
                False,
                f"daily_call_cap_reached ({state.total_calls}/{self.max_daily_calls})",
                state,
            )
        if state.total_tokens >= self.max_daily_tokens:
            return (
                False,
                f"daily_token_cap_reached ({state.total_tokens}/{self.max_daily_tokens})",
                state,
            )
        return True, "ok", state

    def assert_within_budget(self, date_cst: str | None = None) -> BudgetState:
        ok, reason, state = self.can_call(date_cst=date_cst)
        if not ok:
            raise BudgetExceededError(f"Codex budget hard breaker tripped on {state.date_cst}: {reason}")
        return state

    def record_usage(
        self,
        *,
        tokens: int,
        calls: int = 1,
        is_retry: bool = False,
        date_cst: str | None = None,
    ) -> BudgetState:
        today = self._today_cst(date_cst)
        with _exclusive_file_lock(self.path):
            data = self._read_raw_unlocked()
            state = self._state_for_day(data, today)
            updated = BudgetState(
                date_cst=today,
                total_calls=state.total_calls + max(0, int(calls)),
                total_tokens=state.total_tokens + max(0, int(tokens)),
                total_usd="unrecorded",
                unrecorded_retries=state.unrecorded_retries + (1 if is_retry else 0),
            )
            self._write_unlocked(data, updated)
            return updated

    def record_failed_call(self, *, prompt_text: str = "", date_cst: str | None = None) -> BudgetState:
        """Bill failed / timed-out / malformed calls immediately so failures can NEVER bypass budget."""
        est = max(self.failed_call_token_penalty, len(prompt_text) // 3)
        return self.record_usage(tokens=est, calls=1, is_retry=True, date_cst=date_cst)


@dataclass(frozen=True)
class ModelReply:
    text: str
    input_tokens: int = 0
    output_tokens: int = 0

    @property
    def total_tokens(self) -> int:
        return max(0, int(self.input_tokens)) + max(0, int(self.output_tokens))


@dataclass(frozen=True)
class DiagnosisResult:
    episode_id: str
    status: Literal["ok", "invalid"]
    diagnosis: Diagnosis | None
    attempts: int
    input_tokens: int
    output_tokens: int
    cost_usd: str
    prompt_sha256: str
    schema_sha256: str
    input_sha256: str
    raw_reply: str | None = None
    validation_errors: tuple[str, ...] = field(default_factory=tuple)

    @property
    def cause(self) -> str:
        return self.diagnosis.cause if self.diagnosis is not None else INVALID_STATUS


def run_structured_diagnosis(
    *,
    episode_id: str,
    prompt_instruction: str,
    episode_payload: Mapping[str, Any],
    invoker: Callable[[str, str], ModelReply],
    budget: BudgetLedger,
    schema: AnswerSchema | None = None,
    forbidden_terms: Sequence[str] = (),
    max_schema_retries: int = 1,
    date_cst: str | None = None,
) -> DiagnosisResult:
    """
    Execute a single bad-rollout diagnosis with:
      - pre-call forbidden_terms (+ automatic env secret) leak detection
      - pre-call single-prompt token cap & cross-restart budget hard breaker
      - failure billing if invoker raises an exception
      - local JSON Schema + semantic contract validation
      - retry once with validation error feedback, else mark status="invalid"
      - full prompt/schema/input SHA-256 audit trail and cost_usd="unrecorded"
    """
    ans_schema = schema or AnswerSchema()
    if not prompt_instruction.strip():
        raise DiagnosisContractError("prompt_instruction must not be empty")
    payload_str = canonical(dict(episode_payload))
    full_prompt = prompt_instruction.strip() + "\n\n" + payload_str

    all_forbidden = tuple(dict.fromkeys([*default_secret_forbidden_terms(), *forbidden_terms]))
    leaked = check_forbidden_terms(full_prompt, all_forbidden)
    if leaked:
        raise DiagnosisContractError("Request contains forbidden terms or secrets (leak blocked)")

    budget.check_prompt_size(full_prompt)

    prompt_digest = sha256(prompt_instruction.strip())
    schema_digest = sha256(ans_schema.text)
    input_digest = sha256(payload_str)

    max_attempts = 1 + max(0, int(max_schema_retries))
    total_in = 0
    total_out = 0
    errors: list[str] = []
    current_prompt = full_prompt
    last_raw = ""

    for attempt in range(1, max_attempts + 1):
        # Strictly check persistent budget BEFORE every call (including retries)
        budget.assert_within_budget(date_cst=date_cst)
        try:
            reply = invoker(current_prompt, ans_schema.text)
        except Exception:
            budget.record_failed_call(prompt_text=current_prompt, date_cst=date_cst)
            raise
        total_in += max(0, int(reply.input_tokens))
        total_out += max(0, int(reply.output_tokens))
        last_raw = reply.text

        parsed, err = ans_schema.parse(reply.text, episode_id)
        is_retry_attempt = attempt > 1
        billed_tokens = reply.total_tokens if reply.total_tokens > 0 else budget.failed_call_token_penalty
        budget.record_usage(
            tokens=billed_tokens,
            calls=1,
            is_retry=is_retry_attempt or (parsed is None and attempt < max_attempts),
            date_cst=date_cst,
        )

        if parsed is not None:
            return DiagnosisResult(
                episode_id=episode_id,
                status="ok",
                diagnosis=parsed,
                attempts=attempt,
                input_tokens=total_in,
                output_tokens=total_out,
                cost_usd="unrecorded",
                prompt_sha256=prompt_digest,
                schema_sha256=schema_digest,
                input_sha256=input_digest,
                raw_reply=None,
                validation_errors=tuple(errors),
            )

        assert err is not None
        errors.append(err)
        if attempt < max_attempts:
            current_prompt = (
                f"{full_prompt}\n\n"
                f"[VALIDATION ERROR ON PREVIOUS REPLY]: {err}\n"
                f"Reply again with ONLY a single valid JSON object matching the schema."
            )

    return DiagnosisResult(
        episode_id=episode_id,
        status=INVALID_STATUS,
        diagnosis=None,
        attempts=max_attempts,
        input_tokens=total_in,
        output_tokens=total_out,
        cost_usd="unrecorded",
        prompt_sha256=prompt_digest,
        schema_sha256=schema_digest,
        input_sha256=input_digest,
        raw_reply=last_raw,
        validation_errors=tuple(errors),
    )
