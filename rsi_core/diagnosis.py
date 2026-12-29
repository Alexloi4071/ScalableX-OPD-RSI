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

import contextlib
import datetime as dt
import hashlib
import json
import logging
import math
import os
import re
import tempfile
import threading
import time
import uuid
import weakref
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Literal, Mapping, Sequence, get_args

import yaml

from rsi_core.registry import CST

logger = logging.getLogger(__name__)

Cause = Literal["algorithm", "model", "harness", "uncertain"]
VALID_CAUSES: tuple[str, ...] = get_args(Cause)
INVALID_STATUS = "invalid"
MIN_ACTIONABLE_CONFIDENCE_FLOOR: float = 0.50
REDACTED_SECRET_PLACEHOLDER = "[REDACTED_SECRET_BLOCKED]"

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


def validate_min_actionable_confidence(value: object) -> float:
    """Validate min_actionable_confidence against hard floor [MIN_ACTIONABLE_CONFIDENCE_FLOOR, 1.0]."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise DiagnosisContractError(
            f"min_actionable_confidence must be a finite float in [{MIN_ACTIONABLE_CONFIDENCE_FLOOR}, 1.0], got {value!r}"
        )
    fval = float(value)
    if not math.isfinite(fval) or fval < MIN_ACTIONABLE_CONFIDENCE_FLOOR or fval > 1.0:
        raise DiagnosisContractError(
            f"min_actionable_confidence={fval} violates hard floor "
            f"[{MIN_ACTIONABLE_CONFIDENCE_FLOOR}, 1.0]"
        )
    return fval


class AnswerSchema:
    """Strict local JSON Schema checker for structured diagnosis replies."""

    def __init__(
        self,
        text: str = DEFAULT_DIAGNOSIS_SCHEMA_TEXT,
        *,
        min_actionable_confidence: float = MIN_ACTIONABLE_CONFIDENCE_FLOOR,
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
        self.min_actionable_confidence = validate_min_actionable_confidence(min_actionable_confidence)

    def parse(self, reply: str, episode_id: str) -> tuple[Diagnosis | None, str | None]:
        """Parse and validate a reply against secret scanner + schema + semantic contract rules."""
        cleaned = reply.strip()
        if not cleaned:
            return None, "reply is empty"

        # S2-5: Default-on secret scanning on diagnosis outputs (NEVER log or echo raw secret text)
        secret_categories = detect_secret_categories(cleaned)
        if secret_categories:
            logger.warning(
                "Blocked diagnosis output for episode_id=%s due to secret categories=%s (raw content omitted)",
                episode_id,
                secret_categories,
            )
            return None, f"reply blocked: secret_leak_detected ({','.join(secret_categories)})"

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

# S2-5 + Batch 2b/2c/2d/2e (#31): Common secret format patterns (default-on, independent of os.environ).
# Returns category names ONLY — never returns or logs matched secret substrings.
_SECRET_KEY_ASSIGNMENT_RE = re.compile(
    r"""(?i)(?:^|[^A-Za-z0-9_])(?P<key>[A-Za-z0-9_-]*"""
    r"""(?:api[_-]?key|api[_-]?secret|secret[_-]?key|client[_-]?secret|hmac[_-]?secret|"""
    r"""signing[_-]?key|access[_-]?token|auth[_-]?token|refresh[_-]?token|bot[_-]?token|"""
    r"""private[_-]?key|password|passwd|passphrase|credential|secret|token)"""
    r"""[A-Za-z0-9_-]*)["']?\s*(?P<op>:=|=>|[:=])\s*"""
)
_HEX_KEY_CORE_RE = re.compile(
    r"""(?i)(?:api[_-]?key|api[_-]?secret|secret[_-]?key|client[_-]?secret|hmac[_-]?secret|"""
    r"""signing[_-]?key|access[_-]?token|auth[_-]?token|private[_-]?key|secret|token)"""
)
# #31: RHS-checked metric/category exemptions ONLY — NEVER blindly skip a key without inspecting its RHS value!
_NUMERIC_METRIC_FINAL_WORDS = frozenset(
    {
        "count",
        "counts",
        "limit",
        "limits",
        "budget",
        "penalty",
        "usage",
        "retries",
        "retry",
        "length",
        "len",
        "size",
    }
)
_NUMERIC_METRIC_EXACT_KEYS = frozenset(
    {
        "total_tokens",
        "reserved_tokens",
        "est_input_tokens",
        "actual_tokens",
        "input_tokens",
        "output_tokens",
        "max_daily_tokens",
        "max_tokens_per_call",
        "max_output_tokens_per_call",
        "max_tokens",
        "prompt_tokens",
        "completion_tokens",
    }
)
_CATEGORY_LABEL_FINAL_WORDS = frozenset({"category", "categories"})
_PURE_NUMERIC_RE = re.compile(r"^-?\d+(?:\.\d+)?$")
_KNOWN_SECRET_CATEGORY_ENUM = frozenset(
    {
        "anthropic_api_key",
        "openai_api_key",
        "github_token",
        "aws_access_key",
        "discord_webhook",
        "discord_bot_token",
        "private_key_block",
        "jwt_token",
        "bearer_token",
        "credential_assignment",
        "hex_secret_assignment",
        "binance_api_credential",
        "bare_hex_secret",
        "high_entropy_secret",
        "env_secret",
        "forbidden_term",
        "none",
    }
)
_SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("anthropic_api_key", re.compile(r"\bsk-ant-[A-Za-z0-9_-]{20,}\b")),
    ("openai_api_key", re.compile(r"\bsk-(?:proj-|live-|test-)?[A-Za-z0-9_-]{20,}\b")),
    ("github_token", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b|\bgithub_pat_[A-Za-z0-9_]{20,}\b")),
    ("aws_access_key", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("discord_webhook", re.compile(r"https://(?:ptb\.|canary\.)?discord(?:app)?\.com/api/webhooks/\d+/[A-Za-z0-9_-]{20,}")),
    ("discord_bot_token", re.compile(r"\b[MN][A-Za-z0-9_-]{23,25}\.[A-Za-z0-9_-]{6}\.[A-Za-z0-9_-]{27,}\b")),
    ("private_key_block", re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----")),
    ("jwt_token", re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b")),
    ("bearer_token", re.compile(r"(?i)\bbearer\s+[A-Za-z0-9._~+/=-]{20,}")),
)

_HIGH_ENTROPY_CANDIDATE_RE = re.compile(r"(?<![A-Za-z0-9_./:-])[A-Za-z0-9+/=_-]{36,}(?![A-Za-z0-9_./:-])")
_BINANCE_API_CREDENTIAL_RE = re.compile(r"(?<![A-Za-z0-9])[A-Za-z0-9]{64}(?![A-Za-z0-9])")
# #31: Catch bare hex secrets >= 48 chars with NO upper bound (48, 63, 64, 65, 96, 128, 129, 256+ hex;
# excludes 40-char git commit SHAs).
_BARE_HEX_SECRET_RE = re.compile(r"(?<![0-9a-fA-F])[0-9a-fA-F]{48,}(?![0-9a-fA-F])")
# #31: Strict opt-in-only allowlist of EXACT governed JSON telemetry hash fields (OFF by default on ALL
# prompt, reply, payload, bundle, and patch paths!).
_STRICT_GOVERNED_JSON_HASH_PREFIX_RE = re.compile(
    r'"(?:prompt_sha256|schema_sha256|input_sha256|payload_sha256|bundle_sha256|'
    r'uncompressed_csv_sha256|paired_tasks_sha256|row_integrity_sha256|'
    r'harness_hash|memory_hash|risk_limits_hash|decision_digest)"\s*:\s*"$'
)
_PURE_HEX_RE = re.compile(r"^[0-9a-fA-F]+$")
# Safe placeholder values that should not false-positive on generic `secret=`/`token=`
_SAFE_ASSIGNMENT_PLACEHOLDERS = frozenset(
    {
        "unrecorded",
        "redacted",
        "placeholder",
        "changeme",
        "your_secret_here",
        "your_token_here",
        "your_api_key_here",
        "example_token_placeholder",
        "[redacted_secret_blocked]",
    }
)


def _is_benign_rhs_for_metric_key(key: str, cleaned_val: str) -> bool:
    """
    RHS-aware exemption (#31): NEVER exempt a key blindly by name alone!
      - Numeric metric keys (`total_tokens`, `*_count`, `*_limit`, etc.) are ONLY exempted when the
        RHS value itself is a pure finite number (e.g. `300000`); smuggling a string secret under
        `token_count = "myrealSecretValue12345"` is CAUGHT!
      - Category label keys (`*_category`, `*_categories`) are ONLY exempted when the RHS value is
        an exact known scanner category enum token; smuggling a secret inside `secret_categories` is CAUGHT!
    """
    norm = key.strip().lower().replace("-", "_")
    parts = [p for p in norm.split("_") if p]
    if norm in _NUMERIC_METRIC_EXACT_KEYS or (len(parts) >= 2 and parts[-1] in _NUMERIC_METRIC_FINAL_WORDS):
        return bool(_PURE_NUMERIC_RE.fullmatch(cleaned_val))
    if len(parts) >= 2 and parts[-1] in _CATEGORY_LABEL_FINAL_WORDS:
        return cleaned_val.lower() in _KNOWN_SECRET_CATEGORY_ENUM
    return False


def _read_quoted_literal(text: str, pos: int) -> tuple[str | None, int]:
    """Read a single/double/triple quoted string of UNBOUNDED length starting at `pos` (#31(3))."""
    n = len(text)
    if pos >= n or text[pos] not in ("'", '"'):
        return None, pos
    q = text[pos]
    if text[pos : pos + 3] == q * 3:
        end = text.find(q * 3, pos + 3)
        if end < 0:
            return text[pos + 3 :], n
        return text[pos + 3 : end], end + 3
    i = pos + 1
    out: list[str] = []
    while i < n:
        ch = text[i]
        if ch == "\\" and i + 1 < n:
            out.append(text[i + 1])
            i += 2
            continue
        if ch == q:
            return "".join(out), i + 1
        out.append(ch)
        i += 1
    return None, pos


def _extract_rhs_candidate_values(text: str, pos: int) -> list[str]:
    """
    Linear-time RHS value extractor supporting (#31):
      - Unbounded single/double/triple quoted literals (`"..."`, `'...'`, `\"\"\"...\"\"\"`, `'''...'''`)
      - Arbitrarily nested parens/lists/dicts (`(("..."))`, `["a", "secret..."]`, `{"k": "secret..."}`)
      - Unquoted tokens including internal parens/semicolons/commas (`abc(def)ghijklm`, `foo;bar,baz`)
    """
    n = len(text)
    if pos >= n:
        return []
    ch = text[pos]
    if ch in ("'", '"'):
        val, _ = _read_quoted_literal(text, pos)
        return [val] if val is not None else []

    if ch in ("(", "[", "{"):
        close_map = {"(": ")", "[": "]", "{": "}"}
        stack: list[str] = [close_map[ch]]
        i = pos + 1
        vals: list[str] = []
        tok_buf: list[str] = []

        def _flush_tok() -> None:
            if tok_buf:
                tok = "".join(tok_buf).strip().rstrip(",;")
                if tok:
                    vals.append(tok)
                tok_buf.clear()

        while i < n and stack:
            c = text[i]
            if c in ("'", '"'):
                _flush_tok()
                lit, next_i = _read_quoted_literal(text, i)
                if lit is not None:
                    # In dict `{k: v}`, skip short dict keys followed by `:` while keeping values
                    j = next_i
                    while j < n and text[j] in " \t":
                        j += 1
                    is_dict_key = stack[-1] == "}" and j < n and text[j] == ":"
                    if not is_dict_key:
                        vals.append(lit)
                    i = next_i
                    continue
            if c in close_map:
                _flush_tok()
                stack.append(close_map[c])
                i += 1
                continue
            if c == stack[-1]:
                _flush_tok()
                stack.pop()
                i += 1
                continue
            if c in (",", ";", " ", "\t", "\r", "\n"):
                _flush_tok()
                i += 1
                continue
            if c == ":" and stack[-1] == "}":
                # Dict key separator: discard unquoted key token
                tok_buf.clear()
                i += 1
                continue
            tok_buf.append(c)
            i += 1
        _flush_tok()
        return vals

    # Unquoted RHS: read until whitespace/newline (preserving mid-value parens like `abc(def)ghijklm`!)
    end = pos
    while end < n and text[end] not in " \t\r\n":
        end += 1
    raw = text[pos:end].strip().rstrip(",;")
    if raw:
        return [raw]
    return []


def _scan_key_value_secret_assignments(text: str) -> list[str]:
    """Scan all secret/token/password key assignments across `=`, `:`, `:=`, `=>` with RHS-aware filtering (#31)."""
    hits: list[str] = []
    has_cred = False
    has_hex = False
    for m in _SECRET_KEY_ASSIGNMENT_RE.finditer(text):
        key = m.group("key")
        vals = _extract_rhs_candidate_values(text, m.end())
        if not vals:
            continue
        is_hex_key = bool(_HEX_KEY_CORE_RE.search(key))
        for raw_v in vals:
            cleaned = raw_v.strip().strip("\"'").rstrip(",;")
            if not cleaned:
                continue
            low = cleaned.lower()
            if low in _SAFE_ASSIGNMENT_PLACEHOLDERS:
                continue
            if _is_benign_rhs_for_metric_key(key, cleaned):
                continue
            if len(cleaned) >= 12:
                has_cred = True
            if is_hex_key and len(cleaned) >= 32 and _PURE_HEX_RE.match(cleaned):
                has_hex = True
        if has_cred and has_hex:
            break
    if has_cred:
        hits.append("credential_assignment")
    if has_hex:
        hits.append("hex_secret_assignment")
    return hits


def _shannon_entropy(token: str) -> float:
    if not token:
        return 0.0
    counts: dict[str, int] = {}
    for ch in token:
        counts[ch] = counts.get(ch, 0) + 1
    n = len(token)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def scan_secret_patterns(
    text: str,
    *,
    allow_governed_json_hashes: bool = False,
) -> list[str]:
    """
    Scan text for common secret formats, generic secret/token/secrets/tokens/secret2_backup assignments
    (across `=`, `:`, `:=`, `=>`, unbounded-length quoted strings, nested parens `((...))`, lists,
    dicts, mid-value parens, internal `;`/`,`, special-character & low-entropy values), bare >=48-char
    hex secrets (unbounded length), and high-entropy credentials.
    Defaults to `allow_governed_json_hashes=False` (ZERO label exemptions on prompt/reply/payload/patch
    paths; governed JSON hash exemption is strictly explicit opt-in only, #31).
    Iterates ALL matches so an earlier safe placeholder can NEVER mask a real secret later in the text.
    Returns ONLY pattern category names (NEVER returns the matched secret text).
    """
    categories: list[str] = []
    for name, pattern in _SECRET_PATTERNS:
        if pattern.search(text):
            categories.append(name)

    categories.extend(_scan_key_value_secret_assignments(text))

    for match in _BINANCE_API_CREDENTIAL_RE.finditer(text):
        tok = match.group(0)
        if _PURE_HEX_RE.match(tok):
            continue
        has_upper = any(c.isupper() for c in tok)
        has_lower = any(c.islower() for c in tok)
        has_digit = any(c.isdigit() for c in tok)
        if has_upper and has_lower and has_digit and _shannon_entropy(tok) >= 4.2:
            categories.append("binance_api_credential")
            break

    # #31: Catch bare >=48-char hex secrets (48/63/64/65/128/129/256+ hex, uppercase & low-entropy hex).
    # `allow_governed_json_hashes` defaults to False (zero label exemptions on prompt/reply/patch paths).
    for match in _BARE_HEX_SECRET_RE.finditer(text):
        tok = match.group(0)
        # Skip only degenerate single-character padding (e.g. "0"*64)
        if len(set(tok.lower())) <= 1:
            continue
        if allow_governed_json_hashes and len(tok) == 64 and tok == tok.lower():
            prefix_start = max(0, match.start() - 64)
            prefix = text[prefix_start : match.start()]
            if _STRICT_GOVERNED_JSON_HASH_PREFIX_RE.search(prefix):
                continue
        categories.append("bare_hex_secret")
        break

    for match in _HIGH_ENTROPY_CANDIDATE_RE.finditer(text):
        tok = match.group(0)
        if _PURE_HEX_RE.match(tok):
            continue
        has_upper = any(c.isupper() for c in tok)
        has_lower = any(c.islower() for c in tok)
        has_digit = any(c.isdigit() for c in tok)
        if has_upper and has_lower and has_digit and _shannon_entropy(tok) >= 3.8:
            categories.append("high_entropy_secret")
            break

    return list(dict.fromkeys(categories))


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


def detect_secret_categories(
    text: str,
    extra_forbidden: Sequence[str] = (),
    *,
    allow_governed_json_hashes: bool = False,
) -> list[str]:
    """
    Unified default-on secret detector combining active env secrets, explicit forbidden terms,
    and pattern-based secret scanning (including NUL-interleaved / UTF-16 decoded text).
    Defaults to `allow_governed_json_hashes=False` so governed JSON hash keys cannot smuggle
    64-hex secrets through outbound prompts, payloads, bundles, or inbound model replies (#31).
    Returns ONLY redacted category labels.
    """
    views = [text]
    if "\x00" in text:
        views.append(text.replace("\x00", ""))
    categories: list[str] = []
    env_terms = default_secret_forbidden_terms()
    for view in views:
        if env_terms and check_forbidden_terms(view, env_terms):
            categories.append("env_secret")
        if extra_forbidden and check_forbidden_terms(view, extra_forbidden):
            categories.append("forbidden_term")
        categories.extend(
            scan_secret_patterns(view, allow_governed_json_hashes=allow_governed_json_hashes)
        )
    return list(dict.fromkeys(categories))


def scan_secret_bytes(
    raw: bytes,
    extra_forbidden: Sequence[str] = (),
    *,
    allow_governed_json_hashes: bool = False,
) -> list[str]:
    """
    Scan raw file bytes across UTF-8, UTF-16LE, UTF-16BE, and NUL-stripped ASCII views (#31)
    so UTF-16 (with or without BOM) can NEVER bypass secret detection.
    Defaults to `allow_governed_json_hashes=False` (zero label exemptions).
    """
    if not raw:
        return []
    categories: list[str] = []
    decoded_views: list[str] = [raw.decode("utf-8", errors="ignore")]
    has_bom_le = raw.startswith(b"\xff\xfe")
    has_bom_be = raw.startswith(b"\xfe\xff")
    has_nul = b"\x00" in raw
    if has_bom_le or has_nul:
        body = raw[2:] if has_bom_le else raw
        body_even = body[: len(body) - (len(body) % 2)]
        if body_even:
            decoded_views.append(body_even.decode("utf-16-le", errors="ignore"))
    if has_bom_be or has_nul:
        body = raw[2:] if has_bom_be else raw
        body_even = body[: len(body) - (len(body) % 2)]
        if body_even:
            decoded_views.append(body_even.decode("utf-16-be", errors="ignore"))
    if has_nul:
        decoded_views.append(raw.replace(b"\x00", b"").decode("utf-8", errors="ignore"))

    for view in decoded_views:
        if view:
            categories.extend(
                detect_secret_categories(
                    view,
                    extra_forbidden=extra_forbidden,
                    allow_governed_json_hashes=allow_governed_json_hashes,
                )
            )
    return list(dict.fromkeys(categories))


def scan_file_for_secrets(
    path: Path | str,
    extra_forbidden: Sequence[str] = (),
    *,
    chunk_bytes: int = 1_048_576,
    overlap_bytes: int = 4096,
    allow_governed_json_hashes: bool = False,
) -> list[str]:
    """
    Stream-scan an ENTIRE file for secrets in overlapping chunks (#31 — NO 5 MiB truncation!).
    Handles UTF-8, UTF-16LE, and UTF-16BE across chunk boundaries by keeping even-aligned overlap.
    Defaults to `allow_governed_json_hashes=False` so code/patch files cannot wrap secrets in hash labels.
    Returns ONLY redacted category labels.
    """
    p = Path(path)
    eff_chunk = max(8192, int(chunk_bytes))
    eff_chunk -= eff_chunk % 2  # keep even alignment for UTF-16
    eff_overlap = min(max(512, int(overlap_bytes)), eff_chunk // 2)
    eff_overlap -= eff_overlap % 2

    categories: list[str] = []
    bom_prefix = b""
    tail = b""
    with open(p, "rb") as fh:
        first = True
        while True:
            chunk = fh.read(eff_chunk)
            if not chunk:
                break
            if first:
                first = False
                if chunk.startswith((b"\xff\xfe", b"\xfe\xff")):
                    bom_prefix = chunk[:2]
                    chunk = chunk[2:]
                window = bom_prefix + chunk
            else:
                window = bom_prefix + tail + chunk
            hits = scan_secret_bytes(
                window,
                extra_forbidden=extra_forbidden,
                allow_governed_json_hashes=allow_governed_json_hashes,
            )
            if hits:
                categories.extend(hits)
            # Retain an even-aligned tail for boundary-straddling secrets
            combined = tail + chunk
            if len(combined) > eff_overlap:
                tail = combined[-eff_overlap:]
            else:
                tail = combined
            if len(tail) % 2 == 1:
                tail = tail[1:]
    return list(dict.fromkeys(categories))


@dataclass(frozen=True)
class BudgetReservation:
    reservation_id: str
    date_cst: str
    reserved_calls: int
    reserved_tokens: int
    est_input_tokens: int


@dataclass(frozen=True)
class BudgetState:
    date_cst: str
    total_calls: int = 0
    total_tokens: int = 0
    total_usd: str = "unrecorded"
    unrecorded_retries: int = 0
    reserved_calls: int = 0
    reserved_tokens: int = 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "date_cst": self.date_cst,
            "total_calls": self.total_calls,
            "total_tokens": self.total_tokens,
            "total_usd": "unrecorded",
            "unrecorded_retries": self.unrecorded_retries,
            "reserved_calls": self.reserved_calls,
            "reserved_tokens": self.reserved_tokens,
        }


_BUDGET_THREAD_LOCKS: dict[str, threading.Lock] = {}
_BUDGET_LOCKS_GUARD = threading.Lock()
# #29: In-process monotonic high-water mark per resolved ledger path -> {day_cst: (min_calls, min_tokens)}
# Prevents whole-file deletion + recreation from silently resetting daily budget counters to 0.
_BUDGET_HIGH_WATER: dict[str, dict[str, tuple[int, int]]] = {}


def _get_thread_lock(lock_key: str) -> threading.Lock:
    with _BUDGET_LOCKS_GUARD:
        lk = _BUDGET_THREAD_LOCKS.get(lock_key)
        if lk is None:
            lk = threading.Lock()
            _BUDGET_THREAD_LOCKS[lock_key] = lk
        return lk


def _record_high_water(ledger_path: Path, day: str, total_calls: int, total_tokens: int) -> None:
    key = str(ledger_path.resolve())
    with _BUDGET_LOCKS_GUARD:
        by_day = _BUDGET_HIGH_WATER.setdefault(key, {})
        prev_c, prev_t = by_day.get(day, (0, 0))
        by_day[day] = (max(prev_c, int(total_calls)), max(prev_t, int(total_tokens)))


def _get_high_water(ledger_path: Path) -> dict[str, tuple[int, int]]:
    key = str(ledger_path.resolve())
    with _BUDGET_LOCKS_GUARD:
        return dict(_BUDGET_HIGH_WATER.get(key, {}))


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


# #29: Module-level hardcoded budget ceilings (immune to instance/subclass shadowing)
_HARD_MAX_DAILY_TOKENS: int = 300_000
_HARD_MAX_DAILY_CALLS: int = 10
_HARD_MAX_TOKENS_PER_CALL: int = 300_000


def _hmac_key_fingerprint(hmac_key: bytes | str | None) -> str | None:
    if hmac_key is None:
        return None
    raw = hmac_key if isinstance(hmac_key, bytes) else str(hmac_key).encode("utf-8")
    return hashlib.sha256(b"budget_hmac_fp|" + raw).hexdigest()


def _make_ledger_seal_store() -> tuple[
    Callable[[Any, dict[str, Any]], None],
    Callable[[Any], dict[str, Any] | None],
    Callable[[Any, str], None],
]:
    """
    Closure-private trust root for BudgetLedger birth state (#29):
    Lives strictly outside `BudgetLedger.__dict__` so simultaneous `object.__setattr__`
    mutation of `(caps, _init_caps)`, `(path, _init_path)`, `(_clock_fn, _init_clock_fn)`,
    or `_hmac_key` (before OR after `CodexAgentBridge` construction) is deterministically caught!
    """
    store: weakref.WeakKeyDictionary[Any, dict[str, Any]] = weakref.WeakKeyDictionary()
    guard = threading.Lock()

    def _register(inst: Any, record: dict[str, Any]) -> None:
        with guard:
            if inst in store:
                raise BudgetExceededError("BudgetLedger birth seal already registered (re-init blocked, #29)")
            store[inst] = dict(record)

    def _get(inst: Any) -> dict[str, Any] | None:
        with guard:
            rec = store.get(inst)
            return dict(rec) if rec is not None else None

    def _advance_last_date(inst: Any, day_iso: str) -> None:
        with guard:
            rec = store.get(inst)
            if rec is not None:
                prev = str(rec.get("last_seen_date", ""))
                if not prev or day_iso > prev:
                    rec["last_seen_date"] = day_iso

    return _register, _get, _advance_last_date


_REGISTER_LEDGER_SEAL, _GET_LEDGER_SEAL, _ADVANCE_LEDGER_LAST_DATE = _make_ledger_seal_store()


_MAX_CLOCK_PAST_DAYS: int = 7


def _validate_cst_date_iso(raw_date: Any, *, context: str = "clock_fn") -> str:
    if not isinstance(raw_date, str) or len(raw_date.strip()) != 10:
        raise BudgetExceededError(
            f"BudgetLedger {context} returned invalid date {raw_date!r} (expected YYYY-MM-DD; fail-closed, #29)"
        )
    s = raw_date.strip()
    try:
        parsed = dt.date.fromisoformat(s)
    except ValueError:
        raise BudgetExceededError(
            f"BudgetLedger {context} returned unparseable date {raw_date!r} (fail-closed, #29)"
        ) from None
    # Block far-future AND stale-past date spoofing (e.g. "2099-01-01" or "1999-01-01" to mint fresh daily buckets)
    real_today = dt.datetime.now(CST).date()
    if parsed > real_today + dt.timedelta(days=1):
        raise BudgetExceededError(
            f"BudgetLedger {context} date {s!r} exceeds real CST clock {real_today.isoformat()!r} + 1d "
            "(future date-bucket spoofing blocked, fail-closed, #29)"
        )
    if parsed < real_today - dt.timedelta(days=_MAX_CLOCK_PAST_DAYS):
        raise BudgetExceededError(
            f"BudgetLedger {context} date {s!r} predates real CST clock {real_today.isoformat()!r} - "
            f"{_MAX_CLOCK_PAST_DAYS}d (past date-bucket spoofing blocked, fail-closed, #29)"
        )
    return parsed.isoformat()


def _default_cst_clock() -> str:
    return dt.datetime.now(CST).date().isoformat()


def _atomic_write_json_file(target: Path, payload: Mapping[str, Any]) -> None:
    """Atomically persist JSON using O_EXCL unique temp file + fsync + os.replace."""
    target.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{target.name}.", suffix=".tmp", dir=str(target.parent))
    tmp = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(json.dumps(dict(payload), indent=2, ensure_ascii=False, sort_keys=True) + "\n")
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, target)
    except Exception:
        try:
            tmp.unlink(missing_ok=True)
        except OSError:
            pass
        raise


def _canonical_reservations_snapshot(reservations: Mapping[str, Any]) -> dict[str, dict[str, int]]:
    out: dict[str, dict[str, int]] = {}
    for res_id in sorted(reservations):
        rec = reservations[res_id]
        out[str(res_id)] = {
            "calls": int(rec["calls"]),
            "tokens": int(rec["tokens"]),
            "est_input_tokens": int(rec["est_input_tokens"]),
        }
    return out


class BudgetLedger:
    """
    Cross-restart persistent daily Codex budget hard breaker backed by storage/budget_summary.json.

    R5 + S2-4 + Batch 2b/2c/2d (#29) Unbypassable Hardening:
      - FINAL & IMMUTABLE: `__init_subclass__` forbids subclassing, and `__setattr__`/`__delattr__`
        forbid post-init mutation of caps, `path`, `_clock_fn`, `_hmac_key`, or `HARD_MAX_*` shadowing.
      - CLOSURE-SEALED BIRTH TRUST ROOT: Immutable `(init_path, init_caps, init_clock_fn, init_hmac_key_fp,
        birth_date_iso, birth_mono_sec)` is stored in a closure-private `WeakKeyDictionary` strictly
        outside `self.__dict__`. Simultaneously mutating `(caps, _init_caps)` or `(path, _init_path)`
        via `object.__setattr__` (even BEFORE constructing `CodexAgentBridge`) fails closed!
      - Anti-spoofing `clock_fn`: rejects non-ISO dates, far-future dates (`> real CST + 1d`), backwards
        date jumps, dates predating latest anchored day, and fast-forward date spinning.
      - Module-level hardcoded ceilings (`_HARD_MAX_DAILY_TOKENS=300_000`, `_HARD_MAX_DAILY_CALLS=10`,
        `_HARD_MAX_TOKENS_PER_CALL=300_000`) enforced in `__init__`, `from_settings`, AND every
        runtime entrypoint.
      - External-keyed HMAC-SHA256 monotonic anchor stored STRICTLY OUTSIDE the repository workspace
        (`default_registry_anchors_dir()`) PLUS keyed companion `.anchor` file anchoring BOTH monotonic
        `(total_calls, total_tokens)` AND exact active `reservations`.
      - `total_usd` is ALWAYS `"unrecorded"`.
    """

    HARD_MAX_DAILY_TOKENS: int = _HARD_MAX_DAILY_TOKENS
    HARD_MAX_DAILY_CALLS: int = _HARD_MAX_DAILY_CALLS
    HARD_MAX_TOKENS_PER_CALL: int = _HARD_MAX_TOKENS_PER_CALL

    def __init_subclass__(cls, **kwargs: Any) -> None:
        raise TypeError(
            f"Subclassing BudgetLedger is forbidden (immutable budget security; attempted {cls.__name__!r}, #29)"
        )

    def __init__(
        self,
        path: Path | str = "storage/budget_summary.json",
        max_daily_tokens: int = _HARD_MAX_DAILY_TOKENS,
        max_daily_calls: int = _HARD_MAX_DAILY_CALLS,
        *,
        max_tokens_per_call: int = 60_000,
        max_output_tokens_per_call: int = 8_000,
        failed_call_token_penalty: int = 2_000,
        max_settlement_multiplier: float = 2.0,
        clock_fn: Callable[[], str] | None = None,
        hmac_key: bytes | str | None = None,
    ) -> None:
        for fname, val in (
            ("max_daily_tokens", max_daily_tokens),
            ("max_daily_calls", max_daily_calls),
            ("max_tokens_per_call", max_tokens_per_call),
            ("max_output_tokens_per_call", max_output_tokens_per_call),
            ("failed_call_token_penalty", failed_call_token_penalty),
        ):
            if isinstance(val, bool) or not isinstance(val, int) or val <= 0:
                raise ValueError(f"{fname} must be a positive integer, got {val!r}")
        if max_daily_tokens > _HARD_MAX_DAILY_TOKENS:
            raise ValueError(
                f"max_daily_tokens ({max_daily_tokens}) exceeds hardcoded ceiling ({_HARD_MAX_DAILY_TOKENS})"
            )
        if max_daily_calls > _HARD_MAX_DAILY_CALLS:
            raise ValueError(
                f"max_daily_calls ({max_daily_calls}) exceeds hardcoded ceiling ({_HARD_MAX_DAILY_CALLS})"
            )
        if max_tokens_per_call > _HARD_MAX_TOKENS_PER_CALL:
            raise ValueError(
                f"max_tokens_per_call ({max_tokens_per_call}) exceeds hardcoded ceiling ({_HARD_MAX_TOKENS_PER_CALL})"
            )
        if max_output_tokens_per_call >= max_tokens_per_call:
            raise ValueError(
                f"max_output_tokens_per_call ({max_output_tokens_per_call}) must be < max_tokens_per_call ({max_tokens_per_call})"
            )
        if (
            isinstance(max_settlement_multiplier, bool)
            or not isinstance(max_settlement_multiplier, (int, float))
            or not math.isfinite(float(max_settlement_multiplier))
            or float(max_settlement_multiplier) < 1.0
        ):
            raise ValueError(f"max_settlement_multiplier must be finite and >= 1.0, got {max_settlement_multiplier!r}")
        if clock_fn is not None and not callable(clock_fn):
            raise ValueError("clock_fn must be callable when provided")
        resolved_path = Path(path)
        resolved_clock: Callable[[], str] = clock_fn if clock_fn is not None else _default_cst_clock
        birth_date_iso = _validate_cst_date_iso(resolved_clock(), context="init_clock_fn")
        init_caps = (
            int(max_daily_tokens),
            int(max_daily_calls),
            int(max_tokens_per_call),
            int(max_output_tokens_per_call),
            max(1, int(failed_call_token_penalty)),
            float(max_settlement_multiplier),
        )
        init_path = resolved_path.resolve()
        object.__setattr__(self, "path", resolved_path)
        object.__setattr__(self, "_init_path", init_path)
        object.__setattr__(self, "max_daily_tokens", int(max_daily_tokens))
        object.__setattr__(self, "max_daily_calls", int(max_daily_calls))
        object.__setattr__(self, "max_tokens_per_call", int(max_tokens_per_call))
        object.__setattr__(self, "max_output_tokens_per_call", int(max_output_tokens_per_call))
        object.__setattr__(self, "failed_call_token_penalty", max(1, int(failed_call_token_penalty)))
        object.__setattr__(self, "max_settlement_multiplier", float(max_settlement_multiplier))
        object.__setattr__(self, "_init_caps", init_caps)
        object.__setattr__(self, "_clock_fn", resolved_clock)
        object.__setattr__(self, "_init_clock_fn", resolved_clock)
        object.__setattr__(self, "_hmac_key", hmac_key)
        object.__setattr__(self, "_frozen", True)
        # Register immutable birth state in closure-sealed store OUTSIDE self.__dict__ (#29)
        _REGISTER_LEDGER_SEAL(
            self,
            {
                "init_path": init_path,
                "init_caps": init_caps,
                "init_clock_fn": resolved_clock,
                "init_hmac_key_fp": _hmac_key_fingerprint(hmac_key),
                "is_default_clock": clock_fn is None,
                "birth_date": birth_date_iso,
                "last_seen_date": birth_date_iso,
                "birth_mono_sec": time.monotonic(),
            },
        )

    def __setattr__(self, name: str, value: Any) -> None:
        raise AttributeError(f"BudgetLedger is immutable; cannot mutate attribute {name!r} (#29)")

    def __delattr__(self, name: str) -> None:
        raise AttributeError(f"BudgetLedger is immutable; cannot delete attribute {name!r} (#29)")

    @property
    def _anchor_path(self) -> Path:
        seal = _GET_LEDGER_SEAL(self)
        base_path = seal["init_path"] if seal is not None else self.path.resolve()
        return base_path.with_name(f".{base_path.name}.anchor")

    @property
    def _external_anchor_path(self) -> Path:
        from rsi_core.judge import default_registry_anchors_dir

        seal = _GET_LEDGER_SEAL(self)
        base_path = seal["init_path"] if seal is not None else self._init_path
        path_key = hashlib.sha256(str(base_path).encode("utf-8")).hexdigest()[:24]
        return default_registry_anchors_dir() / f"budget_anchor_{path_key}.json"

    def _assert_runtime_ceilings(self) -> None:
        """
        Fail-closed defense against `object.__setattr__` mutation of daily caps, per-call caps,
        HARD_MAX_* shadowing, path swap, clock swap, `_hmac_key` swap, or simultaneous `_init_*`
        co-mutation — ALWAYS verifies against closure-sealed birth trust root outside `__dict__` (#29).
        """
        seal = _GET_LEDGER_SEAL(self)
        if seal is None:
            raise BudgetExceededError(
                "BudgetLedger missing closure-sealed birth trust root (forged instance blocked, fail-closed, #29)"
            )
        sealed_caps = seal["init_caps"]
        sealed_path = seal["init_path"]
        sealed_clock = seal["init_clock_fn"]
        sealed_hmac_fp = seal["init_hmac_key_fp"]

        # Always compare against module-level constants AND closure-sealed birth state
        max_dt = object.__getattribute__(self, "max_daily_tokens")
        max_dc = object.__getattribute__(self, "max_daily_calls")
        max_tpc = object.__getattribute__(self, "max_tokens_per_call")
        max_out = object.__getattribute__(self, "max_output_tokens_per_call")
        fail_pen = object.__getattribute__(self, "failed_call_token_penalty")
        max_mult = object.__getattribute__(self, "max_settlement_multiplier")
        init_caps = object.__getattribute__(self, "_init_caps")
        cur_path = object.__getattribute__(self, "path")
        init_path = object.__getattribute__(self, "_init_path")
        cur_clock = object.__getattribute__(self, "_clock_fn")
        init_clock = object.__getattribute__(self, "_init_clock_fn")
        cur_hmac_key = object.__getattribute__(self, "_hmac_key")

        if isinstance(max_dt, bool) or not isinstance(max_dt, int) or max_dt <= 0 or max_dt > _HARD_MAX_DAILY_TOKENS:
            raise BudgetExceededError(
                f"BudgetLedger.max_daily_tokens={max_dt!r} violates hard ceiling "
                f"1..{_HARD_MAX_DAILY_TOKENS} (fail-closed)"
            )
        if isinstance(max_dc, bool) or not isinstance(max_dc, int) or max_dc <= 0 or max_dc > _HARD_MAX_DAILY_CALLS:
            raise BudgetExceededError(
                f"BudgetLedger.max_daily_calls={max_dc!r} violates hard ceiling "
                f"1..{_HARD_MAX_DAILY_CALLS} (fail-closed)"
            )
        if isinstance(max_tpc, bool) or not isinstance(max_tpc, int) or max_tpc <= 0 or max_tpc > _HARD_MAX_TOKENS_PER_CALL:
            raise BudgetExceededError(
                f"BudgetLedger.max_tokens_per_call={max_tpc!r} violates hard ceiling "
                f"1..{_HARD_MAX_TOKENS_PER_CALL} (fail-closed)"
            )
        if isinstance(max_out, bool) or not isinstance(max_out, int) or max_out <= 0 or max_out >= max_tpc:
            raise BudgetExceededError(
                f"BudgetLedger.max_output_tokens_per_call={max_out!r} violates bounds 1..{max_tpc - 1} (fail-closed)"
            )
        if isinstance(fail_pen, bool) or not isinstance(fail_pen, int) or fail_pen <= 0:
            raise BudgetExceededError(
                f"BudgetLedger.failed_call_token_penalty={fail_pen!r} must be positive int (fail-closed)"
            )
        if (
            isinstance(max_mult, bool)
            or not isinstance(max_mult, (int, float))
            or not math.isfinite(float(max_mult))
            or float(max_mult) < 1.0
        ):
            raise BudgetExceededError(
                f"BudgetLedger.max_settlement_multiplier={max_mult!r} must be finite >= 1.0 (fail-closed)"
            )
        cur_caps = (max_dt, max_dc, max_tpc, max_out, fail_pen, float(max_mult))
        if cur_caps != sealed_caps or init_caps != sealed_caps:
            raise BudgetExceededError(
                "BudgetLedger caps or _init_caps mutated post-init against sealed birth root (fail-closed, #29)"
            )
        if not isinstance(cur_path, Path) or cur_path.resolve() != sealed_path or init_path != sealed_path:
            raise BudgetExceededError(
                f"BudgetLedger.path or _init_path mutated post-init against sealed birth root "
                f"({cur_path!r} != {sealed_path!r}; fail-closed, #29)"
            )
        if cur_clock is not sealed_clock or init_clock is not sealed_clock:
            raise BudgetExceededError(
                "BudgetLedger._clock_fn or _init_clock_fn mutated post-init against sealed birth root (fail-closed, #29)"
            )
        if _hmac_key_fingerprint(cur_hmac_key) != sealed_hmac_fp:
            raise BudgetExceededError(
                "BudgetLedger._hmac_key mutated post-init against sealed birth root (fail-closed, #29)"
            )

    @classmethod
    def from_settings(cls, settings_path: Path | str = "config/settings.yaml") -> "BudgetLedger":
        raw = yaml.safe_load(Path(settings_path).read_text(encoding="utf-8"))
        paths = raw.get("paths", {})
        cb = raw.get("codex_bridge", {})
        raw_tokens = cb.get("max_daily_tokens", _HARD_MAX_DAILY_TOKENS)
        raw_calls = cb.get("max_daily_calls", _HARD_MAX_DAILY_CALLS)
        if isinstance(raw_tokens, bool) or not isinstance(raw_tokens, int) or raw_tokens > _HARD_MAX_DAILY_TOKENS:
            raise ValueError(
                f"codex_bridge.max_daily_tokens ({raw_tokens}) exceeds hardcoded ceiling ({_HARD_MAX_DAILY_TOKENS})"
            )
        if isinstance(raw_calls, bool) or not isinstance(raw_calls, int) or raw_calls > _HARD_MAX_DAILY_CALLS:
            raise ValueError(
                f"codex_bridge.max_daily_calls ({raw_calls}) exceeds hardcoded ceiling ({_HARD_MAX_DAILY_CALLS})"
            )
        return cls(
            path=paths.get("budget_summary_file", "storage/budget_summary.json"),
            max_daily_tokens=int(raw_tokens),
            max_daily_calls=int(raw_calls),
            max_tokens_per_call=int(cb.get("max_tokens_per_call", 60_000)),
            max_output_tokens_per_call=int(cb.get("max_output_tokens_per_call", 8_000)),
            max_settlement_multiplier=float(cb.get("max_settlement_multiplier", 2.0)),
        )

    def _today_cst(self, _ignored_caller_date_cst: str | None = None) -> str:
        """
        Authoritative CST date from sealed `clock_fn` (ignores caller override to prevent date-spoofing reset).
        Validates ISO date, blocks far-future dates (`> real CST + 1d`), blocks backwards clock jumps,
        and blocks fast-forwarding multiple days faster than real wall-clock time (#29).
        """
        self._assert_runtime_ceilings()
        seal = _GET_LEDGER_SEAL(self)
        assert seal is not None
        day_iso = _validate_cst_date_iso(self._clock_fn(), context="clock_fn")
        cur_date = dt.date.fromisoformat(day_iso)
        birth_date = dt.date.fromisoformat(str(seal["birth_date"]))
        last_seen = dt.date.fromisoformat(str(seal["last_seen_date"]))
        if cur_date < last_seen:
            raise BudgetExceededError(
                f"BudgetLedger clock moved backwards ({day_iso!r} < {last_seen.isoformat()!r}; fail-closed, #29)"
            )
        elapsed_sec = max(0.0, time.monotonic() - float(seal["birth_mono_sec"]))
        max_allowed_advance_days = int(elapsed_sec // 86400.0) + 1
        if (cur_date - birth_date).days > max_allowed_advance_days:
            raise BudgetExceededError(
                f"BudgetLedger clock fast-forwarded ({day_iso!r} vs birth {birth_date.isoformat()!r} "
                f"in {elapsed_sec:.1f}s; date-bucket spinning blocked, fail-closed, #29)"
            )
        _ADVANCE_LEDGER_LAST_DATE(self, day_iso)
        return day_iso

    @staticmethod
    def _compute_anchor_hmac(
        days_anchored: Mapping[str, Mapping[str, Any]],
        *,
        ledger_resolved_path: str,
        hmac_key: bytes,
    ) -> str:
        import hmac as _hmac

        body = json.dumps(
            {"ledger_path": ledger_resolved_path, "days": dict(days_anchored)},
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
            allow_nan=False,
        ).encode("utf-8")
        return _hmac.new(hmac_key, b"budget_anchor|" + body, hashlib.sha256).hexdigest()

    def _read_single_anchor_unlocked(self, anchor_path: Path, *, label: str) -> dict[str, dict[str, Any]] | None:
        import hmac as _hmac
        from rsi_core.judge import resolve_registry_hmac_key

        if not anchor_path.exists():
            return None
        try:
            auth_key = resolve_registry_hmac_key(hmac_key=self._hmac_key, create_if_missing=False)
        except ValueError as exc:
            raise BudgetExceededError(
                f"Invalid external HMAC key verifying {label} at {anchor_path}: {exc} (fail-closed)"
            ) from None
        if auth_key is None:
            raise BudgetExceededError(
                f"External HMAC key missing while verifying {label} at {anchor_path} (fail-closed, #29)"
            )
        try:
            raw = anchor_path.read_text(encoding="utf-8").strip()
            obj = json.loads(raw)
        except Exception as exc:
            raise BudgetExceededError(
                f"Corrupt {label} at {anchor_path}: {exc} (fail-closed)"
            ) from None
        if not isinstance(obj, dict) or not isinstance(obj.get("days"), dict):
            raise BudgetExceededError(
                f"Corrupt {label} at {anchor_path}: missing 'days' (fail-closed)"
            )
        stored_hmac = obj.get("anchor_hmac")
        if not isinstance(stored_hmac, str) or len(stored_hmac.strip()) != 64:
            raise BudgetExceededError(
                f"Corrupt {label} at {anchor_path}: missing or malformed anchor_hmac (fail-closed, #29)"
            )
        days_hw = obj["days"]
        parsed: dict[str, dict[str, Any]] = {}
        for day_key, rec in days_hw.items():
            if not isinstance(day_key, str) or not isinstance(rec, dict):
                raise BudgetExceededError(f"Corrupt {label} entry {day_key!r} (fail-closed)")
            raw_res = rec.get("reservations")
            if not isinstance(raw_res, dict):
                raise BudgetExceededError(f"Corrupt {label}[{day_key}]: missing 'reservations' map (fail-closed)")
            parsed_res: dict[str, dict[str, int]] = {}
            for rid, rrec in raw_res.items():
                if not isinstance(rid, str) or not isinstance(rrec, dict):
                    raise BudgetExceededError(f"Corrupt {label}[{day_key}].reservations[{rid!r}] (fail-closed)")
                c_val = self._require_present_non_neg_int(rrec, "calls", f"{label}[{day_key}].reservations[{rid}]")
                t_val = self._require_present_non_neg_int(rrec, "tokens", f"{label}[{day_key}].reservations[{rid}]")
                e_val = self._require_present_non_neg_int(
                    rrec, "est_input_tokens", f"{label}[{day_key}].reservations[{rid}]"
                )
                if c_val < 1 or t_val < 1 or e_val < 1:
                    raise BudgetExceededError(
                        f"Corrupt {label}[{day_key}].reservations[{rid!r}]: fields must be >= 1 (fail-closed)"
                    )
                parsed_res[rid] = {"calls": c_val, "tokens": t_val, "est_input_tokens": e_val}
            parsed[day_key] = {
                "total_calls": self._require_present_non_neg_int(rec, "total_calls", f"{label}[{day_key}]"),
                "total_tokens": self._require_present_non_neg_int(rec, "total_tokens", f"{label}[{day_key}]"),
                "reservations": parsed_res,
            }
        expected_hmac = self._compute_anchor_hmac(
            parsed,
            ledger_resolved_path=str(self._init_path),
            hmac_key=auth_key,
        )
        if not _hmac.compare_digest(stored_hmac.strip(), expected_hmac):
            raise BudgetExceededError(
                f"Corrupt {label} at {anchor_path}: anchor_hmac mismatch (forged anchor blocked, fail-closed, #29)"
            )
        return parsed

    def _read_anchors_unlocked(self) -> tuple[dict[str, dict[str, Any]] | None, dict[str, dict[str, Any]] | None]:
        comp = self._read_single_anchor_unlocked(self._anchor_path, label="companion budget anchor")
        ext = self._read_single_anchor_unlocked(self._external_anchor_path, label="external budget anchor")
        return comp, ext

    def _write_anchor_unlocked(self, days_map: Mapping[str, Mapping[str, Any]]) -> None:
        from rsi_core.judge import require_registry_hmac_key

        try:
            auth_key = require_registry_hmac_key(hmac_key=self._hmac_key)
        except ValueError as exc:
            raise BudgetExceededError(f"Cannot persist keyed budget anchor without external HMAC key: {exc}") from None

        comp_prev, ext_prev = self._read_anchors_unlocked()
        if comp_prev is None and ext_prev is not None:
            raise BudgetExceededError(
                f"Companion budget anchor {self._anchor_path} deleted while external HMAC anchor exists (fail-closed, #29)"
            )
        if comp_prev is not None and ext_prev is not None and comp_prev != ext_prev:
            raise BudgetExceededError(
                f"Budget anchor divergence between companion {self._anchor_path} and external anchor "
                f"{self._external_anchor_path} (fail-closed, #29)"
            )
        base_prev = ext_prev if ext_prev is not None else (comp_prev or {})

        merged: dict[str, dict[str, Any]] = {
            k: {
                "total_calls": int(v["total_calls"]),
                "total_tokens": int(v["total_tokens"]),
                "reservations": dict(v.get("reservations", {})),
            }
            for k, v in base_prev.items()
        }
        for day_key, entry in days_map.items():
            tc = int(entry["total_calls"])
            tt = int(entry["total_tokens"])
            prev = merged.get(day_key, {"total_calls": 0, "total_tokens": 0, "reservations": {}})
            new_c = max(int(prev["total_calls"]), tc)
            new_t = max(int(prev["total_tokens"]), tt)
            canon_res = _canonical_reservations_snapshot(entry.get("reservations", {}))
            merged[day_key] = {
                "total_calls": new_c,
                "total_tokens": new_t,
                "reservations": canon_res,
            }
            _record_high_water(self.path, day_key, new_c, new_t)
        if len(merged) > 60:
            for old_key in sorted(merged)[:-60]:
                merged.pop(old_key, None)
        anchor_hmac = self._compute_anchor_hmac(
            merged,
            ledger_resolved_path=str(self._init_path),
            hmac_key=auth_key,
        )
        payload = {
            "ledger_path": str(self._init_path),
            "days": merged,
            "anchor_hmac": anchor_hmac,
        }
        # Persist external HMAC anchor FIRST (outside workspace), then companion anchor
        _atomic_write_json_file(self._external_anchor_path, payload)
        _atomic_write_json_file(self._anchor_path, payload)

    def _verify_against_monotonic_anchors_unlocked(self, days: Mapping[str, Any]) -> None:
        comp_anchor, ext_anchor = self._read_anchors_unlocked()
        if comp_anchor is None and ext_anchor is not None:
            raise BudgetExceededError(
                f"Companion budget anchor {self._anchor_path} was deleted while external HMAC anchor exists "
                "(tamper/reset blocked; fail-closed, #29)"
            )
        if comp_anchor is not None and ext_anchor is not None and comp_anchor != ext_anchor:
            raise BudgetExceededError(
                f"Budget anchor divergence between companion {self._anchor_path} and external anchor "
                f"{self._external_anchor_path} (fail-closed, #29)"
            )
        auth_anchor = ext_anchor if ext_anchor is not None else (comp_anchor or {})
        mem_hw = _get_high_water(self.path)
        all_anchored_days = set(auth_anchor) | set(mem_hw)
        if all_anchored_days:
            cur_today = self._today_cst()
            latest_anchored = max(all_anchored_days)
            if cur_today < latest_anchored:
                raise BudgetExceededError(
                    f"Budget clock date {cur_today!r} predates latest anchored day {latest_anchored!r} "
                    "(backdated clock_fn bucket spoofing blocked, fail-closed, #29)"
                )
        for day_key in all_anchored_days:
            a_c, a_t = 0, 0
            a_res: dict[str, dict[str, int]] | None = None
            if day_key in auth_anchor:
                a_c = max(a_c, int(auth_anchor[day_key]["total_calls"]))
                a_t = max(a_t, int(auth_anchor[day_key]["total_tokens"]))
                a_res = auth_anchor[day_key]["reservations"]
            if day_key in mem_hw:
                a_c = max(a_c, mem_hw[day_key][0])
                a_t = max(a_t, mem_hw[day_key][1])
            if a_c == 0 and a_t == 0 and not a_res:
                continue
            if day_key not in days or not isinstance(days[day_key], dict):
                raise BudgetExceededError(
                    f"Budget ledger tamper/reset detected at {self.path}: anchored day {day_key!r} "
                    f"was deleted (expected calls>={a_c}, tokens>={a_t}; fail-closed)"
                )
            cur_entry = days[day_key]
            cur_c = self._require_present_non_neg_int(cur_entry, "total_calls", f"days[{day_key}]")
            cur_t = self._require_present_non_neg_int(cur_entry, "total_tokens", f"days[{day_key}]")
            if cur_c < a_c or cur_t < a_t:
                raise BudgetExceededError(
                    f"Budget ledger rollback/reset detected at {self.path} for {day_key!r}: "
                    f"persisted=({cur_c},{cur_t}) < anchored=({a_c},{a_t}) (fail-closed)"
                )
            # #29(2): Verify active reservations map matches the HMAC-signed anchor 1-for-1!
            if a_res is not None:
                cur_res_canon = _canonical_reservations_snapshot(cur_entry.get("reservations", {}))
                if cur_res_canon != a_res:
                    raise BudgetExceededError(
                        f"Budget ledger reservation tamper detected at {self.path} for {day_key!r}: "
                        "persisted reservations do not match HMAC-signed anchor (fail-closed, #29)"
                    )

    def _read_raw_unlocked(self) -> dict[str, Any]:
        self._assert_runtime_ceilings()
        if not self.path.exists():
            # #29(1): Block whole-file deletion reset across restarts via external HMAC anchor,
            # companion anchor, OR in-process high-water mark!
            comp_anchor, ext_anchor = self._read_anchors_unlocked()
            mem_hw = _get_high_water(self.path)
            if comp_anchor is not None or ext_anchor is not None or bool(mem_hw):
                raise BudgetExceededError(
                    f"Budget ledger at {self.path} was deleted while monotonic usage anchor exists "
                    "(tamper/reset blocked; fail-closed)"
                )
            return {"days": {}}
        raw = self.path.read_text(encoding="utf-8").strip()
        if not raw:
            raise BudgetExceededError(
                f"Corrupt empty budget ledger at {self.path} (fail-closed; manual recovery required)"
            )
        try:
            data = json.loads(raw)
        except json.JSONDecodeError as exc:
            raise BudgetExceededError(
                f"Corrupt JSON budget ledger at {self.path}: {exc.msg} (fail-closed)"
            ) from None
        if not isinstance(data, dict):
            raise BudgetExceededError(
                f"Corrupt non-object budget ledger at {self.path} (got {type(data).__name__}; fail-closed)"
            )
        if "days" not in data or not isinstance(data["days"], dict):
            raise BudgetExceededError(
                f"Corrupt budget ledger at {self.path}: missing or invalid 'days' map "
                "(legacy missing-field fallback disabled; fail-closed)"
            )

        days = data["days"]
        # Validate EVERY day entry inside 'days' FIRST (catches negative/non-int/missing counters)
        for day_key in list(days.keys()):
            if not isinstance(day_key, str) or not day_key.strip():
                raise BudgetExceededError(
                    f"Corrupt budget ledger at {self.path}: invalid day key {day_key!r} (fail-closed)"
                )
            self._day_entry_unlocked(data, day_key)

        # #29: ALL top-level summary fields are MANDATORY when the ledger file exists
        # (prevents deleting top-level counters or `date_cst` to hide tampering!)
        top_date = data.get("date_cst")
        if not isinstance(top_date, str) or not top_date.strip():
            raise BudgetExceededError(
                f"Corrupt budget ledger at {self.path}: missing or invalid top-level 'date_cst' (fail-closed)"
            )
        top_key = top_date.strip()
        if top_key not in days or not isinstance(days[top_key], dict):
            raise BudgetExceededError(
                f"Corrupt budget ledger at {self.path}: top-level date_cst={top_key!r} "
                "missing from 'days' map (tamper/reset blocked, fail-closed)"
            )
        if data.get("total_usd") != "unrecorded":
            raise BudgetExceededError(
                f"Corrupt budget ledger at {self.path}: top-level 'total_usd' must be 'unrecorded' (fail-closed)"
            )
        top_entry = self._day_entry_unlocked(data, top_key)
        for counter_key in ("total_calls", "total_tokens", "unrecorded_retries"):
            top_val = self._require_present_non_neg_int(data, counter_key, "top-level")
            day_val = int(top_entry[counter_key])
            if top_val != day_val:
                raise BudgetExceededError(
                    f"Corrupt budget ledger at {self.path}: top-level {counter_key}={top_val} "
                    f"!= days[{top_key}].{counter_key}={day_val} (fail-closed)"
                )
        expected_res_calls = sum(int(v["calls"]) for v in top_entry["reservations"].values())
        expected_res_tokens = sum(int(v["tokens"]) for v in top_entry["reservations"].values())
        top_res_calls = self._require_present_non_neg_int(data, "reserved_calls", "top-level")
        top_res_tokens = self._require_present_non_neg_int(data, "reserved_tokens", "top-level")
        if top_res_calls != expected_res_calls or top_res_tokens != expected_res_tokens:
            raise BudgetExceededError(
                f"Corrupt budget ledger at {self.path}: top-level reserved=({top_res_calls},{top_res_tokens}) "
                f"!= days[{top_key}] reservations=({expected_res_calls},{expected_res_tokens}) (fail-closed)"
            )

        # Cross-check against external HMAC anchor, companion anchor & in-process high-water mark
        self._verify_against_monotonic_anchors_unlocked(days)
        for day_key, entry_val in days.items():
            _record_high_water(self.path, day_key, int(entry_val["total_calls"]), int(entry_val["total_tokens"]))
        return data

    @staticmethod
    def _require_non_neg_int_field(field_name: str, val: Any) -> int:
        if isinstance(val, bool) or not isinstance(val, int) or val < 0:
            raise BudgetExceededError(
                f"Corrupt budget ledger counter {field_name!r}={val!r} (must be non-negative int; fail-closed)"
            )
        return val

    @classmethod
    def _require_present_non_neg_int(cls, mapping: Mapping[str, Any], field_name: str, context: str) -> int:
        if field_name not in mapping:
            raise BudgetExceededError(
                f"Corrupt budget ledger {context}: missing required field {field_name!r} (fail-closed)"
            )
        return cls._require_non_neg_int_field(f"{context}.{field_name}", mapping[field_name])

    def _day_entry_unlocked(self, data: dict[str, Any], day: str) -> dict[str, Any]:
        days_map = data.get("days")
        if not isinstance(days_map, dict):
            raise BudgetExceededError("Corrupt budget ledger: 'days' must be a JSON object (fail-closed)")
        if day not in days_map:
            return {
                "total_calls": 0,
                "total_tokens": 0,
                "unrecorded_retries": 0,
                "reservations": {},
            }
        entry = days_map[day]
        if not isinstance(entry, dict):
            raise BudgetExceededError(f"Corrupt budget ledger day entry for {day!r} (fail-closed)")
        if "reservations" not in entry or not isinstance(entry["reservations"], dict):
            raise BudgetExceededError(
                f"Corrupt budget ledger day {day!r}: missing or invalid 'reservations' map (fail-closed)"
            )
        res_map = entry["reservations"]
        for res_id, rec in res_map.items():
            if not isinstance(rec, dict):
                raise BudgetExceededError(f"Corrupt reservation {res_id!r} in budget ledger (fail-closed)")
            r_calls = self._require_present_non_neg_int(rec, "calls", f"reservations[{res_id}]")
            r_tokens = self._require_present_non_neg_int(rec, "tokens", f"reservations[{res_id}]")
            r_est_in = self._require_present_non_neg_int(rec, "est_input_tokens", f"reservations[{res_id}]")
            if r_calls < 1 or r_tokens < 1 or r_est_in < 1:
                raise BudgetExceededError(
                    f"Corrupt reservation {res_id!r}: calls/tokens/est_input_tokens must be >= 1 (fail-closed)"
                )
        return {
            "total_calls": self._require_present_non_neg_int(entry, "total_calls", f"days[{day}]"),
            "total_tokens": self._require_present_non_neg_int(entry, "total_tokens", f"days[{day}]"),
            "unrecorded_retries": self._require_present_non_neg_int(entry, "unrecorded_retries", f"days[{day}]"),
            "reservations": dict(res_map),
        }

    def _authenticate_reservation_unlocked(
        self,
        reservations: dict[str, Any],
        reservation: BudgetReservation,
    ) -> tuple[int, int, int]:
        """
        Authenticate a caller-supplied BudgetReservation against the authoritative persisted disk entry.
        Fails closed on unknown ID or ANY mismatch in calls, tokens, or est_input_tokens (#29).
        """
        if not isinstance(reservation, BudgetReservation):
            raise BudgetExceededError(f"Invalid BudgetReservation type {type(reservation).__name__!r}")
        if reservation.reservation_id not in reservations:
            raise BudgetExceededError(
                f"Unknown or already-settled budget reservation {reservation.reservation_id!r} (fail-closed)"
            )
        persisted = reservations[reservation.reservation_id]
        if not isinstance(persisted, dict):
            raise BudgetExceededError(f"Corrupt persisted reservation {reservation.reservation_id!r} (fail-closed)")
        auth_calls = self._require_present_non_neg_int(persisted, "calls", f"reservation[{reservation.reservation_id}]")
        auth_tokens = self._require_present_non_neg_int(persisted, "tokens", f"reservation[{reservation.reservation_id}]")
        auth_est_input = self._require_present_non_neg_int(
            persisted, "est_input_tokens", f"reservation[{reservation.reservation_id}]"
        )
        if (
            reservation.reserved_calls != auth_calls
            or reservation.reserved_tokens != auth_tokens
            or reservation.est_input_tokens != auth_est_input
        ):
            raise BudgetExceededError(
                f"Forged BudgetReservation mismatch for {reservation.reservation_id!r}: "
                f"caller=({reservation.reserved_calls},{reservation.reserved_tokens},{reservation.est_input_tokens}) "
                f"!= persisted=({auth_calls},{auth_tokens},{auth_est_input})"
            )
        return auth_calls, auth_tokens, auth_est_input

    def _state_for_day(self, data: dict[str, Any], day: str) -> BudgetState:
        entry = self._day_entry_unlocked(data, day)
        res_map: dict[str, Any] = entry["reservations"]
        res_calls = sum(int(v["calls"]) for v in res_map.values())
        res_tokens = sum(int(v["tokens"]) for v in res_map.values())
        return BudgetState(
            date_cst=day,
            total_calls=entry["total_calls"],
            total_tokens=entry["total_tokens"],
            total_usd="unrecorded",
            unrecorded_retries=entry["unrecorded_retries"],
            reserved_calls=res_calls,
            reserved_tokens=res_tokens,
        )

    def _write_unlocked(
        self,
        data: dict[str, Any],
        active_state: BudgetState,
        reservations: Mapping[str, Any] | None = None,
    ) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        days = dict(data.get("days", {}))
        existing_res = self._day_entry_unlocked(data, active_state.date_cst)["reservations"]
        final_res = dict(existing_res if reservations is None else reservations)
        days[active_state.date_cst] = {
            "total_calls": active_state.total_calls,
            "total_tokens": active_state.total_tokens,
            "unrecorded_retries": active_state.unrecorded_retries,
            "reservations": final_res,
        }
        # Retain up to 60 most recent CST dates so file stays compact while blocking date-spoof resets
        if len(days) > 60:
            for old_key in sorted(days)[:-60]:
                days.pop(old_key, None)
        payload = {
            **active_state.to_dict(),
            "days": days,
        }
        # Write keyed anchors FIRST (so failure to sign external anchor never commits an unanchored ledger write!)
        self._write_anchor_unlocked(days)
        _atomic_write_json_file(self.path, payload)

    def load(self, date_cst: str | None = None) -> BudgetState:
        self._assert_runtime_ceilings()
        today = self._today_cst(date_cst)
        with _exclusive_file_lock(self.path):
            data = self._read_raw_unlocked()
            return self._state_for_day(data, today)

    def estimate_call_tokens(
        self,
        prompt_text: str,
        *,
        max_output_tokens: int | None = None,
    ) -> tuple[int, int, int]:
        """
        Estimate conservative single-call token footprint = prompt input estimate + output token cap.
        Enforces runtime ceilings & raises BudgetExceededError if the combined estimate exceeds `max_tokens_per_call`.
        """
        self._assert_runtime_ceilings()
        est_input = max(1, (len(prompt_text) + 2) // 3)
        if max_output_tokens is not None:
            if isinstance(max_output_tokens, bool) or not isinstance(max_output_tokens, int) or max_output_tokens <= 0:
                raise ValueError("max_output_tokens must be a positive integer")
            est_output = int(max_output_tokens)
        else:
            est_output = self.max_output_tokens_per_call
        if est_output >= self.max_tokens_per_call:
            raise BudgetExceededError(
                f"max_output_tokens ({est_output}) must be < max_tokens_per_call ({self.max_tokens_per_call})"
            )
        est_total = est_input + est_output
        eff_per_call_cap = min(self.max_tokens_per_call, _HARD_MAX_TOKENS_PER_CALL)
        if est_total > eff_per_call_cap:
            raise BudgetExceededError(
                f"Single-call estimate ({est_input} input + {est_output} output cap = {est_total} tokens) "
                f"exceeds max_tokens_per_call ({eff_per_call_cap})"
            )
        return est_input, est_output, est_total

    def check_prompt_size(self, prompt_text: str, *, max_output_tokens: int | None = None) -> int:
        """Fail-closed pre-call single-call token ceiling check (input + output cap)."""
        _, _, est_total = self.estimate_call_tokens(prompt_text, max_output_tokens=max_output_tokens)
        return est_total

    def can_call(self, date_cst: str | None = None) -> tuple[bool, str, BudgetState]:
        self._assert_runtime_ceilings()
        state = self.load(date_cst=date_cst)
        effective_calls = state.total_calls + state.reserved_calls
        effective_tokens = state.total_tokens + state.reserved_tokens
        if effective_calls >= self.max_daily_calls:
            return (
                False,
                f"daily_call_cap_reached ({effective_calls}/{self.max_daily_calls})",
                state,
            )
        if effective_tokens >= self.max_daily_tokens:
            return (
                False,
                f"daily_token_cap_reached ({effective_tokens}/{self.max_daily_tokens})",
                state,
            )
        return True, "ok", state

    def assert_within_budget(self, date_cst: str | None = None) -> BudgetState:
        ok, reason, state = self.can_call(date_cst=date_cst)
        if not ok:
            raise BudgetExceededError(f"Codex budget hard breaker tripped on {state.date_cst}: {reason}")
        return state

    def reserve_call(
        self,
        *,
        prompt_text: str,
        max_output_tokens: int | None = None,
        date_cst: str | None = None,
    ) -> BudgetReservation:
        """
        Atomically check AND reserve budget (1 call + estimated input+output tokens) under the
        exclusive file lock BEFORE invoking Codex. Closes the check-then-act concurrency race (S2-4).
        """
        self._assert_runtime_ceilings()
        est_input, _, est_total = self.estimate_call_tokens(prompt_text, max_output_tokens=max_output_tokens)
        today = self._today_cst(date_cst)
        with _exclusive_file_lock(self.path):
            data = self._read_raw_unlocked()
            entry = self._day_entry_unlocked(data, today)
            state = self._state_for_day(data, today)

            effective_calls = state.total_calls + state.reserved_calls
            effective_tokens = state.total_tokens + state.reserved_tokens
            if effective_calls + 1 > self.max_daily_calls:
                raise BudgetExceededError(
                    f"Codex budget hard breaker tripped on {today}: "
                    f"daily_call_cap_reached ({effective_calls}/{self.max_daily_calls})"
                )
            if effective_tokens + est_total > self.max_daily_tokens:
                raise BudgetExceededError(
                    f"Codex budget hard breaker tripped on {today}: "
                    f"daily_token_cap_reached (used+reserved={effective_tokens}, need={est_total}, "
                    f"cap={self.max_daily_tokens})"
                )

            res_id = uuid.uuid4().hex
            reservations = dict(entry["reservations"])
            reservations[res_id] = {
                "calls": 1,
                "tokens": est_total,
                "est_input_tokens": est_input,
                "created_at_epoch": time.time(),
            }
            new_state = BudgetState(
                date_cst=today,
                total_calls=state.total_calls,
                total_tokens=state.total_tokens,
                total_usd="unrecorded",
                unrecorded_retries=state.unrecorded_retries,
                reserved_calls=state.reserved_calls + 1,
                reserved_tokens=state.reserved_tokens + est_total,
            )
            self._write_unlocked(data, new_state, reservations=reservations)
            return BudgetReservation(
                reservation_id=res_id,
                date_cst=today,
                reserved_calls=1,
                reserved_tokens=est_total,
                est_input_tokens=est_input,
            )

    def settle_reservation(
        self,
        reservation: BudgetReservation,
        *,
        actual_tokens: int,
        is_retry: bool = False,
    ) -> BudgetState:
        """
        Atomically settle an active reservation using the AUTHORITATIVE persisted reservation record
        from disk (never trusting caller-supplied `reservation.reserved_tokens`/`reserved_calls`).
        If `actual_tokens` exceeds the reserved ceiling, the billed overage is STILL persisted to
        lock out further spend before raising `BudgetExceededError`.
        """
        self._assert_runtime_ceilings()
        if isinstance(actual_tokens, bool) or not isinstance(actual_tokens, int) or actual_tokens < 0:
            raise ValueError(f"actual_tokens must be a non-negative integer, got {actual_tokens!r}")
        day = reservation.date_cst
        actual_int = int(actual_tokens)
        with _exclusive_file_lock(self.path):
            data = self._read_raw_unlocked()
            entry = self._day_entry_unlocked(data, day)
            reservations = dict(entry["reservations"])
            auth_calls, auth_tokens, _ = self._authenticate_reservation_unlocked(reservations, reservation)
            reservations.pop(reservation.reservation_id)

            settlement_ceiling = min(
                max(
                    int(math.ceil(auth_tokens * self.max_settlement_multiplier)),
                    self.failed_call_token_penalty,
                ),
                self.max_tokens_per_call * 2,
            )

            res_calls = sum(int(v["calls"]) for v in reservations.values())
            res_tokens = sum(int(v["tokens"]) for v in reservations.values())
            updated = BudgetState(
                date_cst=day,
                total_calls=entry["total_calls"] + auth_calls,
                total_tokens=entry["total_tokens"] + actual_int,
                total_usd="unrecorded",
                unrecorded_retries=entry["unrecorded_retries"] + (1 if is_retry else 0),
                reserved_calls=res_calls,
                reserved_tokens=res_tokens,
            )
            self._write_unlocked(data, updated, reservations=reservations)
            if actual_int > settlement_ceiling:
                raise BudgetExceededError(
                    f"settlement_exceeded_reservation_ceiling: actual_tokens={actual_int} "
                    f"> ceiling={settlement_ceiling} (reserved={auth_tokens}; "
                    f"overage persisted to lock out further spend)"
                )
            return updated

    def settle_failed_reservation(self, reservation: BudgetReservation) -> BudgetState:
        """
        Atomically settle a failed/timed-out/malformed reserved call ONCE using the authoritative
        persisted `est_input_tokens` and failure penalty (never trusting forged `reservation.est_input_tokens`).
        """
        self._assert_runtime_ceilings()
        day = reservation.date_cst
        with _exclusive_file_lock(self.path):
            data = self._read_raw_unlocked()
            entry = self._day_entry_unlocked(data, day)
            reservations = dict(entry["reservations"])
            auth_calls, _, auth_est_input = self._authenticate_reservation_unlocked(reservations, reservation)
            reservations.pop(reservation.reservation_id)
            penalty_tokens = max(self.failed_call_token_penalty, auth_est_input)
            res_calls = sum(int(v["calls"]) for v in reservations.values())
            res_tokens = sum(int(v["tokens"]) for v in reservations.values())
            updated = BudgetState(
                date_cst=day,
                total_calls=entry["total_calls"] + auth_calls,
                total_tokens=entry["total_tokens"] + penalty_tokens,
                total_usd="unrecorded",
                unrecorded_retries=entry["unrecorded_retries"] + 1,
                reserved_calls=res_calls,
                reserved_tokens=res_tokens,
            )
            self._write_unlocked(data, updated, reservations=reservations)
            return updated

    def release_reservation(self, reservation: BudgetReservation) -> BudgetState:
        """
        Release an unused reservation without billing (only when aborted before model invocation).
        Authenticates `reservation` against the authoritative persisted disk entry (#29); rejects
        unknown IDs or forged calls/tokens/est_input_tokens fail-closed.
        """
        self._assert_runtime_ceilings()
        day = reservation.date_cst
        with _exclusive_file_lock(self.path):
            data = self._read_raw_unlocked()
            entry = self._day_entry_unlocked(data, day)
            reservations = dict(entry["reservations"])
            self._authenticate_reservation_unlocked(reservations, reservation)
            reservations.pop(reservation.reservation_id)
            res_calls = sum(int(v["calls"]) for v in reservations.values())
            res_tokens = sum(int(v["tokens"]) for v in reservations.values())
            updated = BudgetState(
                date_cst=day,
                total_calls=entry["total_calls"],
                total_tokens=entry["total_tokens"],
                total_usd="unrecorded",
                unrecorded_retries=entry["unrecorded_retries"],
                reserved_calls=res_calls,
                reserved_tokens=res_tokens,
            )
            self._write_unlocked(data, updated, reservations=reservations)
            return updated

    def record_usage(
        self,
        *,
        tokens: int,
        calls: int = 1,
        is_retry: bool = False,
        date_cst: str | None = None,
    ) -> BudgetState:
        """Direct billing helper (used by legacy/admin callers; all model calls use reserve_call/settle_reservation)."""
        self._assert_runtime_ceilings()
        if isinstance(tokens, bool) or not isinstance(tokens, int) or tokens < 0:
            raise ValueError(f"tokens must be a non-negative integer, got {tokens!r}")
        if isinstance(calls, bool) or not isinstance(calls, int) or calls < 0:
            raise ValueError(f"calls must be a non-negative integer, got {calls!r}")
        today = self._today_cst(date_cst)
        with _exclusive_file_lock(self.path):
            data = self._read_raw_unlocked()
            state = self._state_for_day(data, today)
            updated = BudgetState(
                date_cst=today,
                total_calls=state.total_calls + calls,
                total_tokens=state.total_tokens + tokens,
                total_usd="unrecorded",
                unrecorded_retries=state.unrecorded_retries + (1 if is_retry else 0),
                reserved_calls=state.reserved_calls,
                reserved_tokens=state.reserved_tokens,
            )
            self._write_unlocked(data, updated)
            return updated

    def record_failed_call(self, *, prompt_text: str = "", date_cst: str | None = None) -> BudgetState:
        """Bill failed / timed-out / malformed calls immediately so failures can NEVER bypass budget."""
        self._assert_runtime_ceilings()
        est = max(self.failed_call_token_penalty, (len(prompt_text) + 2) // 3)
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
      - pre-call forbidden_terms + env secret + pattern secret leak detection (never logs raw secrets)
      - atomic pre-call check+reserve under file lock (with output token cap included)
      - clean settlement on success or failure (no double-billing, no check-then-act race)
      - local JSON Schema + inbound secret scanner + semantic contract validation
      - retry once with validation error feedback, else mark status="invalid"
      - full prompt/schema/input SHA-256 audit trail and cost_usd="unrecorded"
    """
    ans_schema = schema or AnswerSchema()
    if not prompt_instruction.strip():
        raise DiagnosisContractError("prompt_instruction must not be empty")
    payload_str = canonical(dict(episode_payload))
    full_prompt = prompt_instruction.strip() + "\n\n" + payload_str

    secret_categories = detect_secret_categories(full_prompt, extra_forbidden=forbidden_terms)
    if secret_categories:
        logger.warning(
            "Blocked outbound diagnosis request for episode_id=%s due to secret/forbidden categories=%s (raw content omitted)",
            episode_id,
            secret_categories,
        )
        raise DiagnosisContractError(
            f"Request contains forbidden terms or secrets (leak blocked: {','.join(secret_categories)})"
        )

    budget.check_prompt_size(full_prompt)

    prompt_digest = sha256(prompt_instruction.strip())
    schema_digest = sha256(ans_schema.text)
    input_digest = sha256(payload_str)

    max_attempts = 1 + max(0, int(max_schema_retries))
    total_in = 0
    total_out = 0
    errors: list[str] = []
    current_prompt = full_prompt
    last_raw: str | None = ""

    for attempt in range(1, max_attempts + 1):
        # Atomically check + reserve budget under exclusive file lock BEFORE invoking model
        reservation = budget.reserve_call(prompt_text=current_prompt, date_cst=date_cst)
        try:
            reply = invoker(current_prompt, ans_schema.text)
        except Exception:
            budget.settle_failed_reservation(reservation)
            raise

        total_in += max(0, int(reply.input_tokens))
        total_out += max(0, int(reply.output_tokens))

        parsed, err = ans_schema.parse(reply.text, episode_id)
        is_retry_attempt = attempt > 1
        billed_tokens = reply.total_tokens if reply.total_tokens > 0 else budget.failed_call_token_penalty
        budget.settle_reservation(
            reservation,
            actual_tokens=billed_tokens,
            is_retry=is_retry_attempt or (parsed is None and attempt < max_attempts),
        )

        # Redact raw_reply whenever secret scan blocked the output so raw secrets never persist
        if err is not None and "secret_leak_detected" in err:
            last_raw = REDACTED_SECRET_PLACEHOLDER
        else:
            last_raw = reply.text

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
