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
import threading
import time
import uuid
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

# S2-5 + Batch 2b (#31): Common secret format patterns (default-on, independent of os.environ).
# Returns category names ONLY — never returns or logs matched secret substrings.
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
    (
        "credential_assignment",
        re.compile(
            r"""(?i)(?:^|[^A-Za-z0-9_])[A-Za-z0-9_]*(?:api[_-]?key|api[_-]?secret|secret[_-]?key|client[_-]?secret|hmac[_-]?secret|signing[_-]?key|access[_-]?token|auth[_-]?token|refresh[_-]?token|bot[_-]?token|private[_-]?key|password|passwd|passphrase|credential|secret|token)(?![A-Za-z0-9_])["']?\s*[:=]\s*(?:["'](?P<qval>[^"'\r\n]{12,})["']|(?P<uval>[^\s"'`,;{}()\[\]]{12,}))"""
        ),
    ),
    (
        "hex_secret_assignment",
        re.compile(
            r"""(?i)(?:^|[^A-Za-z0-9_])[A-Za-z0-9_]*(?:api[_-]?key|api[_-]?secret|secret[_-]?key|client[_-]?secret|hmac[_-]?secret|signing[_-]?key|access[_-]?token|auth[_-]?token|private[_-]?key|secret|token)(?![A-Za-z0-9_])["']?\s*[:=]\s*["']?(?P<hval>[0-9a-fA-F]{32,128})["']?"""
        ),
    ),
)

_HIGH_ENTROPY_CANDIDATE_RE = re.compile(r"(?<![A-Za-z0-9_./:-])[A-Za-z0-9+/=_-]{36,}(?![A-Za-z0-9_./:-])")
_BINANCE_API_CREDENTIAL_RE = re.compile(r"(?<![A-Za-z0-9])[A-Za-z0-9]{64}(?![A-Za-z0-9])")
# #31: Catch bare hex secrets across 48..128 hex chars (covers 63, 64, 65, 96, 128-hex; excludes 40-char git SHAs)
_BARE_HEX_SECRET_RE = re.compile(r"(?<![0-9a-fA-F])[0-9a-fA-F]{48,128}(?![0-9a-fA-F])")
# #31: Strict allowlist of EXACT governed JSON telemetry hash fields ONLY (NEVER bare sha256= / hash= / digest=!)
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
    allow_governed_json_hashes: bool = True,
) -> list[str]:
    """
    Scan text for common secret formats, generic secret=/token=/mysecret= assignments (including
    special-character & low-entropy values), bare 48-128 hex secrets, and high-entropy credentials.
    Iterates ALL matches via `finditer()` so an earlier safe placeholder can NEVER mask a real
    secret later in the same text (#31).
    Returns ONLY pattern category names (NEVER returns the matched secret text).
    """
    categories: list[str] = []
    for name, pattern in _SECRET_PATTERNS:
        for m in pattern.finditer(text):
            if name == "credential_assignment":
                raw_val = m.group("qval") if m.group("qval") is not None else (m.group("uval") or "")
                cleaned_val = raw_val.strip().strip("\"'").lower()
                if cleaned_val in _SAFE_ASSIGNMENT_PLACEHOLDERS:
                    continue
            elif name == "hex_secret_assignment":
                cleaned_val = (m.group("hval") or "").strip().lower()
                if cleaned_val in _SAFE_ASSIGNMENT_PLACEHOLDERS:
                    continue
            categories.append(name)
            break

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

    # #31: Catch bare 48..128-char hex secrets (including 63/64/65/128-hex and low-entropy hex).
    # Bare `sha256=` / `hash=` / `digest=` labels are NO LONGER exempted (blocks label-wrapping bypass).
    # Only exact 64-char lowercase hex on strict governed JSON telemetry keys is exempted when allowed.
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
    allow_governed_json_hashes: bool = True,
) -> list[str]:
    """
    Unified default-on secret detector combining active env secrets, explicit forbidden terms,
    and pattern-based secret scanning (including NUL-interleaved / UTF-16 decoded text).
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
    Defaults to `allow_governed_json_hashes=False` for raw file/patch scans (zero label exemptions).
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


class BudgetLedger:
    """
    Cross-restart persistent daily Codex budget hard breaker backed by storage/budget_summary.json.

    R5 + S2-4 + Batch 2b (#29) Unbypassable Hardening:
      - Hardcoded ceilings (`HARD_MAX_DAILY_TOKENS=300_000`, `HARD_MAX_DAILY_CALLS=10`) enforced
        directly in `__init__`, `from_settings`, AND every runtime check (blocks direct constructor
        `max_daily_tokens=1e9` or post-init attribute mutation).
      - Authoritative CST date comes from system clock (`clock_fn`), NEVER spoofable by caller `date_cst`.
      - Per-date totals AND active in-flight reservations are persisted in `days` map under an exclusive
        cross-thread + cross-process file lock + fsync.
      - Strict canonical schema verification: ALL top-level counters (`date_cst`, `total_calls`,
        `total_tokens`, `total_usd`, `unrecorded_retries`, `reserved_calls`, `reserved_tokens`) must be
        present and match `days[date_cst]`; NO legacy missing-field default-to-allow fallback.
      - Companion monotonic anchor (`.<name>.anchor` + SHA-256) AND in-process monotonic high-water
        tracker block whole-file deletion or counter rollback resets fail-closed.
      - `total_usd` is ALWAYS `"unrecorded"`.
    """

    HARD_MAX_DAILY_TOKENS: int = 300_000
    HARD_MAX_DAILY_CALLS: int = 10
    HARD_MAX_TOKENS_PER_CALL: int = 300_000

    def __init__(
        self,
        path: Path | str = "storage/budget_summary.json",
        max_daily_tokens: int = 300_000,
        max_daily_calls: int = 10,
        *,
        max_tokens_per_call: int = 60_000,
        max_output_tokens_per_call: int = 8_000,
        failed_call_token_penalty: int = 2_000,
        max_settlement_multiplier: float = 2.0,
        clock_fn: Callable[[], str] | None = None,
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
        if max_daily_tokens > self.HARD_MAX_DAILY_TOKENS:
            raise ValueError(
                f"max_daily_tokens ({max_daily_tokens}) exceeds hardcoded ceiling ({self.HARD_MAX_DAILY_TOKENS})"
            )
        if max_daily_calls > self.HARD_MAX_DAILY_CALLS:
            raise ValueError(
                f"max_daily_calls ({max_daily_calls}) exceeds hardcoded ceiling ({self.HARD_MAX_DAILY_CALLS})"
            )
        if max_tokens_per_call > self.HARD_MAX_TOKENS_PER_CALL:
            raise ValueError(
                f"max_tokens_per_call ({max_tokens_per_call}) exceeds hardcoded ceiling ({self.HARD_MAX_TOKENS_PER_CALL})"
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
        self.path = Path(path)
        self.max_daily_tokens = int(max_daily_tokens)
        self.max_daily_calls = int(max_daily_calls)
        self.max_tokens_per_call = int(max_tokens_per_call)
        self.max_output_tokens_per_call = int(max_output_tokens_per_call)
        self.failed_call_token_penalty = max(1, int(failed_call_token_penalty))
        self.max_settlement_multiplier = float(max_settlement_multiplier)
        self._clock_fn: Callable[[], str] = clock_fn or (lambda: dt.datetime.now(CST).date().isoformat())

    @property
    def _anchor_path(self) -> Path:
        return self.path.with_name(f".{self.path.name}.anchor")

    def _assert_runtime_ceilings(self) -> None:
        """Fail-closed defense against post-init attribute mutation of budget caps (#29)."""
        if (
            isinstance(self.max_daily_tokens, bool)
            or not isinstance(self.max_daily_tokens, int)
            or self.max_daily_tokens <= 0
            or self.max_daily_tokens > self.HARD_MAX_DAILY_TOKENS
        ):
            raise BudgetExceededError(
                f"BudgetLedger.max_daily_tokens={self.max_daily_tokens!r} violates hard ceiling "
                f"1..{self.HARD_MAX_DAILY_TOKENS} (fail-closed)"
            )
        if (
            isinstance(self.max_daily_calls, bool)
            or not isinstance(self.max_daily_calls, int)
            or self.max_daily_calls <= 0
            or self.max_daily_calls > self.HARD_MAX_DAILY_CALLS
        ):
            raise BudgetExceededError(
                f"BudgetLedger.max_daily_calls={self.max_daily_calls!r} violates hard ceiling "
                f"1..{self.HARD_MAX_DAILY_CALLS} (fail-closed)"
            )

    @classmethod
    def from_settings(cls, settings_path: Path | str = "config/settings.yaml") -> "BudgetLedger":
        raw = yaml.safe_load(Path(settings_path).read_text(encoding="utf-8"))
        paths = raw.get("paths", {})
        cb = raw.get("codex_bridge", {})
        raw_tokens = cb.get("max_daily_tokens", cls.HARD_MAX_DAILY_TOKENS)
        raw_calls = cb.get("max_daily_calls", cls.HARD_MAX_DAILY_CALLS)
        if isinstance(raw_tokens, bool) or not isinstance(raw_tokens, int) or raw_tokens > cls.HARD_MAX_DAILY_TOKENS:
            raise ValueError(
                f"codex_bridge.max_daily_tokens ({raw_tokens}) exceeds hardcoded ceiling ({cls.HARD_MAX_DAILY_TOKENS})"
            )
        if isinstance(raw_calls, bool) or not isinstance(raw_calls, int) or raw_calls > cls.HARD_MAX_DAILY_CALLS:
            raise ValueError(
                f"codex_bridge.max_daily_calls ({raw_calls}) exceeds hardcoded ceiling ({cls.HARD_MAX_DAILY_CALLS})"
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
        """Authoritative CST date from system clock (ignores caller override to prevent date-spoofing reset)."""
        return self._clock_fn()

    @staticmethod
    def _compute_anchor_sha256(days_high_water: Mapping[str, Mapping[str, int]]) -> str:
        body = json.dumps(dict(days_high_water), sort_keys=True, separators=(",", ":"), ensure_ascii=False)
        return hashlib.sha256(body.encode("utf-8")).hexdigest()

    def _read_anchor_unlocked(self) -> dict[str, dict[str, int]] | None:
        if not self._anchor_path.exists():
            return None
        try:
            raw = self._anchor_path.read_text(encoding="utf-8").strip()
            obj = json.loads(raw)
        except Exception as exc:
            raise BudgetExceededError(
                f"Corrupt budget monotonic anchor at {self._anchor_path}: {exc} (fail-closed)"
            ) from None
        if not isinstance(obj, dict) or not isinstance(obj.get("days"), dict):
            raise BudgetExceededError(
                f"Corrupt budget monotonic anchor at {self._anchor_path}: missing 'days' (fail-closed)"
            )
        stored_sha = obj.get("sha256")
        days_hw = obj["days"]
        parsed: dict[str, dict[str, int]] = {}
        for day_key, rec in days_hw.items():
            if not isinstance(day_key, str) or not isinstance(rec, dict):
                raise BudgetExceededError(f"Corrupt budget anchor entry {day_key!r} (fail-closed)")
            parsed[day_key] = {
                "total_calls": self._require_present_non_neg_int(rec, "total_calls", f"anchor[{day_key}]"),
                "total_tokens": self._require_present_non_neg_int(rec, "total_tokens", f"anchor[{day_key}]"),
            }
        expected_sha = self._compute_anchor_sha256(parsed)
        if not isinstance(stored_sha, str) or stored_sha != expected_sha:
            raise BudgetExceededError(
                f"Corrupt budget monotonic anchor at {self._anchor_path}: sha256 mismatch (fail-closed)"
            )
        return parsed

    def _write_anchor_unlocked(self, days_map: Mapping[str, Mapping[str, Any]]) -> None:
        prev_anchor = self._read_anchor_unlocked() or {}
        merged: dict[str, dict[str, int]] = {
            k: {"total_calls": v["total_calls"], "total_tokens": v["total_tokens"]}
            for k, v in prev_anchor.items()
        }
        for day_key, entry in days_map.items():
            tc = int(entry["total_calls"])
            tt = int(entry["total_tokens"])
            prev = merged.get(day_key, {"total_calls": 0, "total_tokens": 0})
            new_c = max(prev["total_calls"], tc)
            new_t = max(prev["total_tokens"], tt)
            merged[day_key] = {"total_calls": new_c, "total_tokens": new_t}
            _record_high_water(self.path, day_key, new_c, new_t)
        if len(merged) > 60:
            for old_key in sorted(merged)[:-60]:
                merged.pop(old_key, None)
        payload = {
            "days": merged,
            "sha256": self._compute_anchor_sha256(merged),
        }
        tmp = self._anchor_path.with_name(f".{self._anchor_path.name}.{os.getpid()}.{threading.get_ident()}.tmp")
        with open(tmp, "w", encoding="utf-8") as fh:
            fh.write(json.dumps(payload, indent=2, ensure_ascii=False) + "\n")
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, self._anchor_path)

    def _verify_against_monotonic_anchors_unlocked(self, days: Mapping[str, Any]) -> None:
        anchor_days = self._read_anchor_unlocked() or {}
        mem_hw = _get_high_water(self.path)
        all_anchored_days = set(anchor_days) | set(mem_hw)
        for day_key in all_anchored_days:
            a_c, a_t = 0, 0
            if day_key in anchor_days:
                a_c = max(a_c, anchor_days[day_key]["total_calls"])
                a_t = max(a_t, anchor_days[day_key]["total_tokens"])
            if day_key in mem_hw:
                a_c = max(a_c, mem_hw[day_key][0])
                a_t = max(a_t, mem_hw[day_key][1])
            if a_c == 0 and a_t == 0:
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

    def _read_raw_unlocked(self) -> dict[str, Any]:
        self._assert_runtime_ceilings()
        if not self.path.exists():
            # #29: Block whole-file deletion reset when monotonic anchor or in-process watermark exists!
            anchor_days = self._read_anchor_unlocked()
            mem_hw = _get_high_water(self.path)
            if anchor_days is not None or bool(mem_hw):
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

        # Cross-check against monotonic anchor & in-process high-water mark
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
        tmp = self.path.with_name(f".{self.path.name}.{os.getpid()}.{threading.get_ident()}.tmp")
        with open(tmp, "w", encoding="utf-8") as fh:
            fh.write(json.dumps(payload, indent=2, ensure_ascii=False) + "\n")
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, self.path)
        self._write_anchor_unlocked(days)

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
        Raises BudgetExceededError if the combined estimate exceeds `max_tokens_per_call`.
        """
        est_input = max(1, (len(prompt_text) + 2) // 3)
        est_output = self.max_output_tokens_per_call if max_output_tokens is None else int(max_output_tokens)
        if est_output <= 0:
            raise ValueError("max_output_tokens must be a positive integer")
        est_total = est_input + est_output
        if est_total > self.max_tokens_per_call:
            raise BudgetExceededError(
                f"Single-call estimate ({est_input} input + {est_output} output cap = {est_total} tokens) "
                f"exceeds max_tokens_per_call ({self.max_tokens_per_call})"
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
