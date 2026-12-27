"""
Codex CLI 無頭呼叫橋接層 (rsi_core/agent_bridge.py)

參考 llm-honing/integrations/_shared/exp0/diagnose.py 與 GEMINI.md §1.5 / §4.1 / §7.10-11 設計：
  1. 同一抽象層支援雙部署模式：
     - 方案 A（雙機分離：雲端匯出診斷包 → 本地 Windows 跑 Codex CLI 寫回）；
     - 方案 B（全雲端無頭 `codex exec --json --output-schema` ＋跨重啟硬預算熔斷）。
  2. 嚴禁無條件硬寫 `--ignore-user-config` / `--ignore-rules`（避免抹除本地 ~/.codex/config.toml
     中轉充費式 API 設定）；隔離模式與 MCP 停用旗標全由 config/settings.yaml `codex_bridge` 驅動，
     並於本地 Windows 實測 `codex exec --help` 後填入確切參數。
  3. 嚴禁於 `codex exec` 掛載任何 MCP Server（主動攔截含 MCP 掛載之旗標，避開 openai/codex#15451）。
  4. 只讀診斷 / 日報固定 `--sandbox read-only`；寫補丁分支才允許 `--sandbox workspace-write`
     且拒絕直接在 main / master 分支修改。
  5. 從 NDJSON 的 `item.completed` (`agent_message`) 與 `turn.completed` (`usage`) 解析結果與 token 用量，
     美元成本一律記為 `"unrecorded"`。
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
import re
import shutil
import subprocess
import tempfile
import tomllib
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Mapping, Sequence

import yaml

from rsi_core.diagnosis import (
    MIN_ACTIONABLE_CONFIDENCE_FLOOR,
    REDACTED_SECRET_PLACEHOLDER,
    AnswerSchema,
    BudgetLedger,
    DiagnosisContractError,
    DiagnosisResult,
    ModelReply,
    canonical,
    detect_secret_categories,
    run_structured_diagnosis,
    scan_file_for_secrets,
    sha256,
    validate_against_schema,
    validate_min_actionable_confidence,
)

logger = logging.getLogger(__name__)


PROTECTED_BRANCHES = frozenset({"main", "master"})
READ_ONLY_ALLOWED_ITEM_TYPES = frozenset({"agent_message", "reasoning"})
ALLOWED_EXECUTABLES = frozenset({"codex", "codex.exe", "codex.cmd"})
ALLOWED_READ_SANDBOXES = frozenset({"read-only"})
ALLOWED_WRITE_SANDBOXES = frozenset({"workspace-write"})
PATCH_BRANCH_RE = re.compile(r"^(fix|feat|patch|harness|rsi)/[a-zA-Z0-9._/-]+$")

# Subprocess environment allowlist: strictly OS runtime + Codex relay API keys ONLY.
# NEVER inherits BINANCE_*, DISCORD_*, GITHUB_*, GH_*, AWS_*, REEF_*, etc.
SUBPROCESS_ENV_ALLOWLIST = frozenset(
    {
        "PATH",
        "HOME",
        "USER",
        "LOGNAME",
        "SHELL",
        "LANG",
        "LC_ALL",
        "LC_CTYPE",
        "TERM",
        "TMPDIR",
        "TEMP",
        "TMP",
        "TZ",
        "SYSTEMROOT",
        "COMSPEC",
        "USERPROFILE",
        "APPDATA",
        "LOCALAPPDATA",
        "HOMEDRIVE",
        "HOMEPATH",
        "PATHEXT",
        "WINDIR",
        "PROGRAMFILES",
        "PROGRAMDATA",
        "SSL_CERT_FILE",
        "SSL_CERT_DIR",
        "REQUESTS_CA_BUNDLE",
        "NODE_EXTRA_CA_CERTS",
        "HTTP_PROXY",
        "HTTPS_PROXY",
        "NO_PROXY",
        "http_proxy",
        "https_proxy",
        "no_proxy",
        # Codex / relay API settings only
        "OPENAI_API_KEY",
        "OPENAI_BASE_URL",
        "CODEX_MODEL",
        "CODEX_HOME",
        "CODEX_API_KEY",
    }
)

FORBIDDEN_ENV_PREFIXES = ("BINANCE_", "DISCORD_", "GITHUB_", "GH_", "AWS_", "REEF_")

# S2-3: Positive default allowlist for workspace-write patches.
# By default Codex may ONLY write strategy / memory / postmortem / memo files.
DEFAULT_ALLOWED_PATCH_PREFIXES: tuple[str, ...] = (
    "trading/strategies/",
    "rsi_core/memory/",
    "rsi_core/postmortems/",
    "rsi_core/memos/",
)

# Paths Codex may NEVER modify under any circumstances (even with allow_harness_patch=True)
ALWAYS_FORBIDDEN_PATH_PREFIXES: tuple[str, ...] = (
    ".env",
    ".git/",
    "ops/supervisor.py",
    "ops/emergency.py",
    "ops/watchdog.py",
    "ops/notifier_discord.py",
    "rsi_core/agent_bridge.py",
    "rsi_core/diagnosis.py",
    "rsi_core/chain.py",
    "rsi_core/registry.py",
    "rsi_core/rules.py",
    "config/settings.yaml",
)

# Immutable harness, risk limits, statistics & tests (AGENTS.md §2):
# Forbidden by default; requires explicit allow_harness_patch=True AND explicit allowed_path_prefixes.
IMMUTABLE_HARNESS_PATH_PREFIXES: tuple[str, ...] = (
    "config/risk_limits.yaml",
    "trading/harness/",
    "rsi_core/statistics.py",
    "rsi_core/selectors.py",
    "rsi_core/judge.py",
    "tests/",
)

# S2-2: Positive allowlists for extra_exec_args (flag-by-flag, value-domain-by-value-domain)
ALLOWED_EXTRA_BOOL_FLAGS: frozenset[str] = frozenset(
    {
        "--ephemeral",
        "--skip-git-repo-check",
    }
)

ALLOWED_EXTRA_KV_FLAGS: dict[str, frozenset[str]] = {
    "--color": frozenset({"always", "never", "auto"}),
    "--reasoning-effort": frozenset({"low", "medium", "high"}),
}

ALLOWED_EXTRA_CONFIG_KV: dict[str, frozenset[str]] = {
    "model_reasoning_effort": frozenset({"low", "medium", "high"}),
    "hide_agent_reasoning": frozenset({"true", "false"}),
}

ALLOWED_MCP_DISABLE_BOOL_FLAGS: frozenset[str] = frozenset({"--no-mcp", "--disable-mcp"})
ALLOWED_MCP_DISABLE_CONFIG_KV: frozenset[str] = frozenset({"mcp_servers={}"})

DAILY_REPORT_SCHEMA_DICT: dict[str, Any] = {
    "$schema": "https://json-schema.org/draft/2020-12/schema",
    "type": "object",
    "properties": {
        "headline": {"type": "string", "minLength": 1},
        "key_findings": {"type": "array", "items": {"type": "string", "minLength": 1}, "minItems": 1},
        "human_decisions_needed": {"type": "array", "items": {"type": "string", "minLength": 1}},
        "risk_status": {"type": "string", "enum": ["normal", "watch", "alert"]},
    },
    "required": ["headline", "key_findings", "human_decisions_needed", "risk_status"],
    "additionalProperties": False,
}

DAILY_REPORT_SCHEMA_TEXT = json.dumps(DAILY_REPORT_SCHEMA_DICT, indent=2, ensure_ascii=False)

DEFAULT_BAD_ROLLOUT_PROMPT = (
    "You are an objective quantitative trading postmortem diagnoser for nautilus-binance-rsi.\n"
    "Analyze the bad rollout facts below and choose exactly ONE cause:\n"
    "- algorithm: strategy parameters, universe selection, entry/exit threshold, or sizing logic\n"
    "- model: qualitative judgment or operational habit error (provide memory_rule)\n"
    "- harness: missing deterministic risk guard, reconciliation check, or execution invariant\n"
    "- uncertain: insufficient evidence; abstain so a human reviews it in the 07:53 daily report\n"
    "Do NOT recalculate PnL or fees; trust the deterministic numbers provided.\n"
    "Respond ONLY with a single JSON object matching the output schema."
)


class CodexBridgeError(RuntimeError):
    """Raised on Codex subprocess execution, permission/MCP policy violation, or NDJSON decode failure."""


def _validate_extra_config_kv(kv: str) -> None:
    cleaned = kv.strip()
    lower = cleaned.lower()
    if "mcp" in lower:
        logger.warning("Rejected MCP config override in extra_exec_args: %r", cleaned)
        raise CodexBridgeError(f"MCP attachment is forbidden in headless codex exec: {kv!r}")
    if "=" not in cleaned:
        logger.warning("Rejected malformed -c/--config entry in extra_exec_args: %r", cleaned)
        raise CodexBridgeError(f"Non-allowlisted config override in extra_exec_args: {kv!r}")
    key, val = cleaned.split("=", 1)
    key_norm = key.strip()
    val_norm = val.strip()
    allowed_vals = ALLOWED_EXTRA_CONFIG_KV.get(key_norm)
    if allowed_vals is None or val_norm not in allowed_vals:
        logger.warning("Rejected non-allowlisted config override in extra_exec_args: key=%r", key_norm)
        raise CodexBridgeError(
            f"Non-allowlisted config override in extra_exec_args: {kv!r} "
            f"(allowed keys: {sorted(ALLOWED_EXTRA_CONFIG_KV)})"
        )


def _validate_extra_exec_args(args: Sequence[str]) -> None:
    """
    S2-2: Strict POSITIVE ALLOWLIST for `extra_exec_args`.
    Blocks `-sdanger-full-access`, `--add-dir`, `-c writable_roots=...`, `--profile`,
    any MCP argument, and every unknown flag/value pair.
    """
    tokens = [str(a).strip() for a in args]
    i = 0
    while i < len(tokens):
        tok = tokens[i]
        lower = tok.lower()
        if "mcp" in lower:
            logger.warning("Rejected MCP argument in extra_exec_args: %r", tok)
            raise CodexBridgeError(f"MCP attachment is forbidden in headless codex exec: {tok!r}")

        if tok in ALLOWED_EXTRA_BOOL_FLAGS:
            i += 1
            continue

        if tok in ALLOWED_EXTRA_KV_FLAGS:
            if i + 1 >= len(tokens):
                logger.warning("Rejected extra_exec_arg missing value for flag=%r", tok)
                raise CodexBridgeError(f"Allowlisted flag {tok!r} requires a value")
            val = tokens[i + 1]
            if val not in ALLOWED_EXTRA_KV_FLAGS[tok]:
                logger.warning("Rejected disallowed value %r for extra_exec_arg flag=%r", val, tok)
                raise CodexBridgeError(
                    f"Disallowed value {val!r} for flag {tok!r} (allowed: {sorted(ALLOWED_EXTRA_KV_FLAGS[tok])})"
                )
            i += 2
            continue

        if tok.startswith("--") and "=" in tok:
            flag, val = tok.split("=", 1)
            if flag == "--config":
                _validate_extra_config_kv(val)
                i += 1
                continue
            allowed_vals = ALLOWED_EXTRA_KV_FLAGS.get(flag)
            if allowed_vals is not None and val in allowed_vals:
                i += 1
                continue
            logger.warning("Rejected non-allowlisted extra_exec_arg=%r", tok)
            raise CodexBridgeError(f"Non-allowlisted flag in extra_exec_args: {tok!r}")

        if tok in ("-c", "--config"):
            if i + 1 >= len(tokens):
                logger.warning("Rejected %r missing key=value in extra_exec_args", tok)
                raise CodexBridgeError(f"Flag {tok!r} requires an allowlisted key=value")
            _validate_extra_config_kv(tokens[i + 1])
            i += 2
            continue

        if tok.startswith("-c="):
            _validate_extra_config_kv(tok[3:])
            i += 1
            continue

        logger.warning("Rejected non-allowlisted extra_exec_arg=%r", tok)
        raise CodexBridgeError(f"Non-allowlisted argument in extra_exec_args: {tok!r}")


def _validate_mcp_disable_args(args: Sequence[str]) -> None:
    """
    S2-2: Strict POSITIVE ALLOWLIST for `mcp_disable_args`.
    Only permits explicit MCP disabling flags (`--no-mcp`, `--disable-mcp`, `-c mcp_servers={}`).
    """
    tokens = [str(a).strip() for a in args]
    i = 0
    while i < len(tokens):
        tok = tokens[i]
        lower = tok.lower()
        if lower in ALLOWED_MCP_DISABLE_BOOL_FLAGS:
            i += 1
            continue
        if tok in ("-c", "--config"):
            if i + 1 >= len(tokens) or tokens[i + 1].lower() not in ALLOWED_MCP_DISABLE_CONFIG_KV:
                bad_val = tokens[i + 1] if i + 1 < len(tokens) else "<missing>"
                logger.warning("Rejected non-allowlisted mcp_disable_arg config=%r", bad_val)
                raise CodexBridgeError(
                    f"MCP attachment is forbidden; invalid mcp_disable_args config override: {bad_val!r}"
                )
            i += 2
            continue
        if lower.startswith("-c=") and lower[3:] in ALLOWED_MCP_DISABLE_CONFIG_KV:
            i += 1
            continue
        if lower.startswith("--config=") and lower[9:] in ALLOWED_MCP_DISABLE_CONFIG_KV:
            i += 1
            continue
        logger.warning("Rejected non-allowlisted mcp_disable_arg=%r", tok)
        raise CodexBridgeError(f"MCP attachment is forbidden; disallowed mcp_disable_args token: {tok!r}")


def _has_explicit_cli_mcp_disable(args: Sequence[str]) -> bool:
    tokens = [str(a).strip().lower() for a in args]
    for idx, tok in enumerate(tokens):
        if tok in ALLOWED_MCP_DISABLE_BOOL_FLAGS:
            return True
        if tok in ("-c", "--config") and idx + 1 < len(tokens) and tokens[idx + 1] in ALLOWED_MCP_DISABLE_CONFIG_KV:
            return True
        if tok.startswith("-c=") and tok[3:] in ALLOWED_MCP_DISABLE_CONFIG_KV:
            return True
        if tok.startswith("--config=") and tok[9:] in ALLOWED_MCP_DISABLE_CONFIG_KV:
            return True
    return False


def _config_toml_has_mcp(data: Any) -> bool:
    """Recursively scan parsed TOML structures for any non-empty MCP configuration."""
    if isinstance(data, Mapping):
        for key, val in data.items():
            if "mcp" in str(key).lower():
                if isinstance(val, Mapping) and len(val) > 0:
                    return True
                if isinstance(val, list) and len(val) > 0:
                    return True
                if isinstance(val, str) and val.strip():
                    return True
                if isinstance(val, bool) and val is True:
                    return True
            if _config_toml_has_mcp(val):
                return True
        return False
    if isinstance(data, list):
        return any(_config_toml_has_mcp(item) for item in data)
    return False


def _verify_single_codex_config(
    config_path: Path,
    *,
    strict_mode: bool,
    config: "CodexBridgeConfig",
) -> None:
    try:
        parsed = tomllib.loads(config_path.read_text(encoding="utf-8"))
    except Exception as exc:
        logger.warning("Failed to parse Codex config.toml at %s: %s", config_path, exc)
        raise CodexBridgeError(f"Malformed Codex config.toml at {config_path}: fail-closed") from None

    if not isinstance(parsed, Mapping):
        raise CodexBridgeError(f"Invalid Codex config.toml structure at {config_path}")

    has_mcp = _config_toml_has_mcp(parsed)
    if strict_mode:
        if has_mcp:
            logger.warning("Blocked MCP server config in strict Codex config.toml (%s)", config_path)
            raise CodexBridgeError(
                f"MCP servers configured in Codex config.toml ({config_path}) are forbidden"
            )
        sandbox_cfg = str(parsed.get("sandbox_mode", "")).strip().lower()
        if sandbox_cfg and sandbox_cfg not in (ALLOWED_READ_SANDBOXES | ALLOWED_WRITE_SANDBOXES):
            raise CodexBridgeError(
                f"Disallowed sandbox_mode={sandbox_cfg!r} in Codex config.toml ({config_path})"
            )
        approval_cfg = str(parsed.get("approval_policy", "")).strip().lower()
        if approval_cfg == "never":
            raise CodexBridgeError(f"approval_policy='never' in Codex config.toml ({config_path}) is forbidden")
    else:
        if has_mcp and not _has_explicit_cli_mcp_disable(config.mcp_disable_args):
            logger.warning(
                "Blocked Codex config.toml (%s) containing MCP servers without explicit mcp_disable_args override",
                config_path,
            )
            raise CodexBridgeError(
                f"MCP servers detected in Codex config.toml ({config_path}) without explicit CLI disable override "
                "(set codex_bridge.mcp_disable_args or use clean project_codex_home)"
            )


def _verify_codex_config_no_mcp(
    env: Mapping[str, str],
    config: "CodexBridgeConfig",
    *,
    workdir: Path | None = None,
) -> None:
    """
    S2-2 + Post-S8 hardening: Config-level MCP ban verification.
    Inspects BOTH the effective user/CODEX_HOME `config.toml` AND any project-local `<workdir>/.codex/config.toml`.
      - If neither `CODEX_HOME` nor `HOME`/`USERPROFILE` is set and no explicit CLI MCP disable override
        is present, fails closed (`CodexBridgeError`) rather than silently skipping verification.
      - Recursive TOML scanning catches nested `[profiles.<name>.mcp_servers]` tables.
      - Project-local `<workdir>/.codex/config.toml` is ALWAYS verified in strict mode (zero MCP allowed).
      - Malformed TOML fails closed.
    """
    primary_path: Path | None = None
    codex_home_val = env.get("CODEX_HOME")
    if codex_home_val:
        primary_path = Path(codex_home_val) / "config.toml"
    else:
        home_val = env.get("HOME") or env.get("USERPROFILE")
        if not home_val:
            if not _has_explicit_cli_mcp_disable(config.mcp_disable_args):
                raise CodexBridgeError(
                    "Cannot verify Codex config.toml MCP ban: neither CODEX_HOME nor HOME/USERPROFILE is set "
                    "(fail-closed; set CODEX_HOME/HOME or configure explicit mcp_disable_args)"
                )
        else:
            primary_path = Path(home_val) / ".codex" / "config.toml"

    paths_map: dict[Path, tuple[Path, bool]] = {}
    if primary_path is not None and primary_path.exists():
        resolved_primary = primary_path.resolve()
        paths_map[resolved_primary] = (primary_path, config.isolation_mode == "project_codex_home")

    if workdir is not None:
        proj_cfg = Path(workdir).resolve() / ".codex" / "config.toml"
        if proj_cfg.exists():
            resolved_proj = proj_cfg.resolve()
            prev = paths_map.get(resolved_proj)
            # Strictness OR-merge: project-local .codex/config.toml MUST ALWAYS be strict (True wins!)
            paths_map[resolved_proj] = (proj_cfg, True if prev is None else (prev[1] or True))

    for cfg_path, strict_mode in paths_map.values():
        _verify_single_codex_config(cfg_path, strict_mode=strict_mode, config=config)


def _validate_patch_branch_name(branch_name: str) -> str:
    clean = branch_name.strip()
    if (
        not clean
        or clean in PROTECTED_BRANCHES
        or ".." in clean
        or clean.startswith("-")
        or clean.endswith("/")
        or not PATCH_BRANCH_RE.match(clean)
    ):
        raise CodexBridgeError(
            f"Refusing workspace-write on protected or invalid branch name: {branch_name!r} "
            "(must match fix|feat|patch|harness|rsi/<name>)"
        )
    return clean


def _normalize_rel_path(p: str) -> str:
    norm = p.replace("\\", "/")
    while norm.startswith("./"):
        norm = norm[2:]
    return norm.lstrip("/")


def _matches_prefix(rel_path: str, prefix: str) -> bool:
    norm_p = _normalize_rel_path(rel_path)
    norm_pref = _normalize_rel_path(prefix)
    if norm_pref.endswith("/"):
        return norm_p.startswith(norm_pref)
    return norm_p == norm_pref or norm_p.startswith(norm_pref + "/")


DEFAULT_MAX_IGNORED_BACKUP_BYTES = 16 * 1024 * 1024  # 16 MiB streaming backup cap


def _hash_file_streaming(path: Path, chunk_size: int = 65536) -> tuple[int, str]:
    h = hashlib.sha256()
    total = 0
    with path.open("rb") as fh:
        while True:
            chunk = fh.read(chunk_size)
            if not chunk:
                break
            total += len(chunk)
            h.update(chunk)
    return total, h.hexdigest()


def _has_symlink_component(repo: Path, rel: str) -> tuple[bool, str | None]:
    """
    Check whether `repo / rel` or any intermediate directory component beneath `repo` is a symlink.
    Evaluated BEFORE `.resolve()` so symlinks pointing inside or outside the repo can never bypass checks.
    """
    parts = Path(_normalize_rel_path(rel)).parts
    if not parts:
        return False, None
    cur = repo
    for idx, part in enumerate(parts):
        cur = cur / part
        if cur.is_symlink():
            if idx < len(parts) - 1:
                return True, f"symlink_parent_not_allowed:{rel}"
            return True, f"symlink_not_allowed:{rel}"
    return False, None


def _snapshot_ignored_files(repo: Path) -> dict[str, tuple[int, str]]:
    """
    Snapshot all git-ignored files in `repo` (excluding `.git/`) as `{rel_path: (size, sha256)}`.
    Enables S2-3 / #28 ignored-file change detection without ever deleting pre-existing ignored files.
    """
    res = subprocess.run(
        ["git", "ls-files", "--others", "--ignored", "--exclude-standard", "-z"],
        cwd=str(repo),
        capture_output=True,
        check=False,
        timeout=30,
    )
    if res.returncode != 0:
        raise CodexBridgeError("Failed to snapshot git-ignored files (fail-closed)")
    snap: dict[str, tuple[int, str]] = {}
    for raw_entry in res.stdout.split(b"\x00"):
        if not raw_entry:
            continue
        rel = _normalize_rel_path(raw_entry.decode("utf-8", errors="surrogateescape"))
        if rel.startswith(".git/"):
            continue
        full = repo / rel
        if full.is_symlink():
            target = os.readlink(full)
            snap[rel] = (-1, hashlib.sha256(target.encode("utf-8", errors="replace")).hexdigest())
        elif full.is_file():
            try:
                snap[rel] = _hash_file_streaming(full)
            except OSError:
                snap[rel] = (-2, "unreadable")
    return snap


def _capture_ignored_file_backups(
    repo: Path,
    pre_ignored: Mapping[str, tuple[int, str]],
    *,
    max_file_bytes: int = DEFAULT_MAX_IGNORED_BACKUP_BYTES,
    backup_dir: Path | None = None,
) -> dict[str, tuple[str, bytes | str]]:
    """
    Capture pre-existing ignored files (<= `max_file_bytes`) and symlink targets so tampered entries
    can be restored. When `backup_dir` is provided, streams bytes to an external temporary file to
    avoid holding large files in RAM.
    Returns `{rel_path: ("file", raw_bytes) | ("file_path", str(path)) | ("symlink", link_target)}`.
    """
    backups: dict[str, tuple[str, bytes | str]] = {}
    for idx, (rel, (size, _)) in enumerate(pre_ignored.items()):
        full = repo / rel
        if size == -1 and full.is_symlink():
            try:
                backups[rel] = ("symlink", os.readlink(full))
            except OSError:
                pass
        elif 0 <= size <= max_file_bytes and full.is_file() and not full.is_symlink():
            try:
                if backup_dir is not None:
                    bak_path = backup_dir / f"ignored_{idx}_{hashlib.sha256(rel.encode('utf-8', errors='replace')).hexdigest()[:16]}.bak"
                    shutil.copyfile(full, bak_path)
                    backups[rel] = ("file_path", str(bak_path))
                else:
                    backups[rel] = ("file", full.read_bytes())
            except OSError:
                pass
    return backups


def _restore_tampered_ignored_files(
    repo: Path,
    pre_ignored: Mapping[str, tuple[int, str]],
    post_ignored: Mapping[str, tuple[int, str]],
    backups: Mapping[str, tuple[str, bytes | str]],
) -> list[str]:
    """
    Restore exact pre-run bytes/symlink targets for tampered pre-existing ignored files AND unlink
    newly created ignored files/symlinks created during the Codex run (`set(post) - set(pre)`).
    NEVER deletes any pre-existing ignored/untracked file.
    Returns list of ignored files that could not be automatically restored or cleaned up and
    require manual recovery.
    """
    unrestored: list[str] = []

    # 1. Remove newly created ignored files/symlinks created during the Codex run (e.g. agent-written .env)
    for rel in sorted(set(post_ignored) - set(pre_ignored), reverse=True):
        if ".." in Path(rel).parts:
            unrestored.append(rel)
            continue
        raw_path = repo / rel
        # Guard against symlinked parent directories escaping repo
        parent_parts = Path(rel).parts[:-1]
        cur = repo
        parent_escaped = False
        for part in parent_parts:
            cur = cur / part
            if cur.is_symlink():
                parent_escaped = True
                break
        if parent_escaped:
            unrestored.append(rel)
            continue
        try:
            raw_path.parent.resolve().relative_to(repo)
        except ValueError:
            unrestored.append(rel)
            continue
        if raw_path.is_symlink() or raw_path.is_file():
            try:
                raw_path.unlink()
            except OSError:
                unrestored.append(rel)

    # 2. Restore modified or deleted pre-existing ignored files from backups
    for rel, pre_meta in pre_ignored.items():
        if post_ignored.get(rel) == pre_meta:
            continue
        if rel not in backups:
            logger.critical(
                "Tampered ignored file %s exceeded auto-restore ceiling; manual restore required",
                rel,
            )
            unrestored.append(rel)
            continue
        raw_path = repo / rel
        try:
            raw_path.parent.resolve().relative_to(repo)
        except ValueError:
            unrestored.append(rel)
            continue
        kind, payload = backups[rel]
        try:
            raw_path.parent.mkdir(parents=True, exist_ok=True)
            if kind == "symlink" and isinstance(payload, str):
                if raw_path.exists() or raw_path.is_symlink():
                    raw_path.unlink()
                os.symlink(payload, raw_path)
            elif kind == "file_path" and isinstance(payload, str):
                if raw_path.is_symlink():
                    raw_path.unlink()
                shutil.copyfile(Path(payload), raw_path)
            elif kind == "file" and isinstance(payload, bytes):
                if raw_path.is_symlink():
                    raw_path.unlink()
                raw_path.write_bytes(payload)
            else:
                unrestored.append(rel)
        except OSError:
            unrestored.append(rel)
    return unrestored


def _locate_git_dir(repo: Path) -> Path:
    res = subprocess.run(
        ["git", "rev-parse", "--git-dir"],
        cwd=str(repo),
        capture_output=True,
        encoding="utf-8",
        errors="replace",
        check=False,
        timeout=15,
    )
    if res.returncode != 0 or not res.stdout.strip():
        raise CodexBridgeError("Failed to locate .git directory for security snapshot (fail-closed)")
    git_dir = Path(res.stdout.strip())
    if not git_dir.is_absolute():
        git_dir = (repo / git_dir).resolve()
    return git_dir


def _snapshot_git_internals(repo: Path) -> dict[str, tuple[int, str]]:
    """
    Snapshot security-critical Git metadata (`.git/config`, `.git/info/exclude`,
    `.git/info/attributes`, and `.git/hooks/*`) to detect sandboxed hook/config tampering
    that `git status` and `git ls-files --ignored` ignore.
    """
    git_dir = _locate_git_dir(repo)
    snap: dict[str, tuple[int, str]] = {}
    targets: list[Path] = [
        git_dir / "config",
        git_dir / "info" / "exclude",
        git_dir / "info" / "attributes",
    ]
    hooks_dir = git_dir / "hooks"
    if hooks_dir.is_dir():
        targets.extend(sorted(p for p in hooks_dir.rglob("*") if p.is_file() or p.is_symlink()))
    for path in targets:
        if not path.exists() and not path.is_symlink():
            continue
        rel = _normalize_rel_path(str(path.relative_to(git_dir)))
        if path.is_symlink():
            target = os.readlink(path)
            snap[rel] = (-1, hashlib.sha256(target.encode("utf-8", errors="replace")).hexdigest())
        elif path.is_file():
            try:
                snap[rel] = _hash_file_streaming(path)
            except OSError:
                snap[rel] = (-2, "unreadable")
    return snap


def _capture_git_internals_backups(
    repo: Path,
    pre_git_internals: Mapping[str, tuple[int, str]],
) -> dict[str, tuple[str, bytes | str, int]]:
    """Capture pre-run bytes/symlink targets & file mode of `.git/config`, `.git/info/*`, and `.git/hooks/*`."""
    git_dir = _locate_git_dir(repo)
    backups: dict[str, tuple[str, bytes | str, int]] = {}
    for rel, (size, _) in pre_git_internals.items():
        full = git_dir / rel
        if size == -1 and full.is_symlink():
            try:
                backups[rel] = ("symlink", os.readlink(full), 0)
            except OSError:
                pass
        elif size >= 0 and full.is_file() and not full.is_symlink():
            try:
                mode = full.stat().st_mode & 0o777
                backups[rel] = ("file", full.read_bytes(), mode)
            except OSError:
                pass
    return backups


def _restore_git_internals(
    repo: Path,
    pre_git_internals: Mapping[str, tuple[int, str]],
    post_git_internals: Mapping[str, tuple[int, str]],
    backups: Mapping[str, tuple[str, bytes | str, int]],
) -> list[str]:
    """
    Restore modified/deleted `.git/config`, `.git/info/*`, and `.git/hooks/*` entries AND remove
    ANY newly created monitored Git internal file (including newly created `config`, `info/exclude`,
    `info/attributes`, or `hooks/*`). Returns list of entries that failed automatic recovery.
    """
    git_dir = _locate_git_dir(repo)
    unrestored: list[str] = []
    # 1. Remove ANY newly created monitored Git internal file/symlink not present pre-run
    for rel in sorted(set(post_git_internals) - set(pre_git_internals), reverse=True):
        if ".." in Path(rel).parts:
            unrestored.append(f".git/{rel}")
            continue
        target = git_dir / rel
        try:
            target.parent.resolve().relative_to(git_dir)
        except ValueError:
            unrestored.append(f".git/{rel}")
            continue
        if target.is_file() or target.is_symlink():
            try:
                target.unlink()
            except OSError:
                unrestored.append(f".git/{rel}")
    # 2. Restore modified or deleted pre-existing monitored Git internal entries
    for rel, pre_meta in pre_git_internals.items():
        if post_git_internals.get(rel) == pre_meta:
            continue
        if rel not in backups:
            unrestored.append(f".git/{rel}")
            continue
        target = git_dir / rel
        kind, payload, mode = backups[rel]
        try:
            target.parent.mkdir(parents=True, exist_ok=True)
            if kind == "symlink" and isinstance(payload, str):
                if target.exists() or target.is_symlink():
                    target.unlink()
                os.symlink(payload, target)
            elif kind == "file" and isinstance(payload, bytes):
                if target.is_symlink():
                    target.unlink()
                target.write_bytes(payload)
                if mode:
                    os.chmod(target, mode)
            else:
                unrestored.append(f".git/{rel}")
        except OSError:
            unrestored.append(f".git/{rel}")
    return unrestored


@dataclass(frozen=True)
class CodexBridgeConfig:
    executable: str = "codex"
    default_read_sandbox: str = "read-only"
    default_write_sandbox: str = "workspace-write"
    isolation_mode: str = "preserve_user_config"  # preserve_user_config | project_codex_home | custom_flags
    project_codex_home: str | None = None
    disable_mcp: bool = True
    mcp_disable_args: tuple[str, ...] = ()
    extra_exec_args: tuple[str, ...] = ()
    usd_cost_mode: str = "unrecorded"
    max_daily_tokens: int = BudgetLedger.HARD_MAX_DAILY_TOKENS
    max_daily_calls: int = BudgetLedger.HARD_MAX_DAILY_CALLS
    max_schema_retries: int = 1
    min_actionable_confidence: float = MIN_ACTIONABLE_CONFIDENCE_FLOOR
    model: str | None = None
    timeout_sec: int = 180

    def __post_init__(self) -> None:
        exe_name = Path(self.executable).name.lower()
        if exe_name not in ALLOWED_EXECUTABLES:
            raise CodexBridgeError(
                f"Disallowed Codex executable {self.executable!r} (allowed: {sorted(ALLOWED_EXECUTABLES)})"
            )
        if self.default_read_sandbox not in ALLOWED_READ_SANDBOXES:
            raise CodexBridgeError(
                f"Read-only sandbox must be in {sorted(ALLOWED_READ_SANDBOXES)}, got {self.default_read_sandbox!r}"
            )
        if self.default_write_sandbox not in ALLOWED_WRITE_SANDBOXES:
            raise CodexBridgeError(
                f"Write sandbox must be in {sorted(ALLOWED_WRITE_SANDBOXES)}, got {self.default_write_sandbox!r}"
            )
        if not self.disable_mcp:
            raise CodexBridgeError("disable_mcp=False is unconditionally forbidden (AGENTS.md §5 MCP ban)")
        if (
            isinstance(self.max_daily_tokens, bool)
            or not isinstance(self.max_daily_tokens, int)
            or self.max_daily_tokens <= 0
            or self.max_daily_tokens > BudgetLedger.HARD_MAX_DAILY_TOKENS
        ):
            raise CodexBridgeError(
                f"max_daily_tokens={self.max_daily_tokens!r} must be in 1..{BudgetLedger.HARD_MAX_DAILY_TOKENS} "
                "(AGENTS.md §5 hard ceiling)"
            )
        if (
            isinstance(self.max_daily_calls, bool)
            or not isinstance(self.max_daily_calls, int)
            or self.max_daily_calls <= 0
            or self.max_daily_calls > BudgetLedger.HARD_MAX_DAILY_CALLS
        ):
            raise CodexBridgeError(
                f"max_daily_calls={self.max_daily_calls!r} must be in 1..{BudgetLedger.HARD_MAX_DAILY_CALLS} "
                "(AGENTS.md §5 hard ceiling)"
            )
        try:
            validate_min_actionable_confidence(self.min_actionable_confidence)
        except DiagnosisContractError as exc:
            raise CodexBridgeError(str(exc)) from None
        _validate_mcp_disable_args(self.mcp_disable_args)
        _validate_extra_exec_args(self.extra_exec_args)

    @classmethod
    def from_settings(cls, settings_path: Path | str = "config/settings.yaml") -> "CodexBridgeConfig":
        raw = yaml.safe_load(Path(settings_path).read_text(encoding="utf-8"))
        cb = raw.get("codex_bridge", {})
        model_env = os.environ.get("CODEX_MODEL", "").strip() or None
        return cls(
            executable=str(cb.get("executable", "codex")),
            default_read_sandbox=str(cb.get("default_read_sandbox", "read-only")),
            default_write_sandbox=str(cb.get("default_write_sandbox", "workspace-write")),
            isolation_mode=str(cb.get("isolation_mode", "preserve_user_config")),
            project_codex_home=cb.get("project_codex_home"),
            disable_mcp=bool(cb.get("disable_mcp", True)),
            mcp_disable_args=tuple(str(x) for x in (cb.get("mcp_disable_args") or [])),
            extra_exec_args=tuple(str(x) for x in (cb.get("extra_exec_args") or [])),
            usd_cost_mode=str(cb.get("usd_cost_mode", "unrecorded")),
            max_daily_tokens=int(cb.get("max_daily_tokens", BudgetLedger.HARD_MAX_DAILY_TOKENS)),
            max_daily_calls=int(cb.get("max_daily_calls", BudgetLedger.HARD_MAX_DAILY_CALLS)),
            max_schema_retries=int(cb.get("max_schema_retries", 1)),
            min_actionable_confidence=cb.get("min_actionable_confidence", MIN_ACTIONABLE_CONFIDENCE_FLOOR),
            model=model_env,
            timeout_sec=int(cb.get("timeout_sec", 180)),
        )


@dataclass(frozen=True)
class SubprocessOutcome:
    returncode: int
    stdout: str
    stderr: str


def decode_codex_ndjson(stdout: str, *, strict_diagnostic: bool = True) -> ModelReply:
    """
    Parse NDJSON emitted by `codex exec --json --output-schema ...`.
    Reads final `agent_message` text and `turn.completed` token usage.
    Fail-closed if `turn.completed` usage is missing or zero tokens.
    """
    events: list[dict[str, Any]] = []
    for line in stdout.splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        try:
            evt = json.loads(stripped)
        except json.JSONDecodeError as exc:
            raise CodexBridgeError(f"Malformed NDJSON line from codex exec: {exc.msg}") from None
        if isinstance(evt, dict):
            events.append(evt)

    if strict_diagnostic:
        for evt in events:
            if str(evt.get("type", "")).startswith("item."):
                item = evt.get("item") or {}
                item_type = str(item.get("type", ""))
                if item_type and item_type not in READ_ONLY_ALLOWED_ITEM_TYPES:
                    raise CodexBridgeError(
                        f"Codex emitted non-diagnostic item {item_type!r} in read-only isolated run"
                    )

    messages = [
        str(evt["item"]["text"])
        for evt in events
        if evt.get("type") == "item.completed"
        and isinstance(evt.get("item"), dict)
        and evt["item"].get("type") == "agent_message"
        and "text" in evt["item"]
    ]
    turns = [evt for evt in events if evt.get("type") == "turn.completed"]

    if len(turns) != 1 or not messages:
        raise CodexBridgeError(
            f"Expected 1 turn.completed and >=1 agent_message, got turns={len(turns)}, messages={len(messages)}"
        )

    usage = turns[0].get("usage")
    if not isinstance(usage, dict):
        raise CodexBridgeError("Missing token usage object in turn.completed (fail-closed)")
    in_tok = int(usage.get("input_tokens", 0) or 0)
    out_tok = int(usage.get("output_tokens", 0) or 0)
    if in_tok < 0 or out_tok < 0 or (in_tok + out_tok) <= 0:
        raise CodexBridgeError(
            f"Missing or non-positive token usage in turn.completed (in={in_tok}, out={out_tok}); fail-closed"
        )
    return ModelReply(text=messages[-1], input_tokens=in_tok, output_tokens=out_tok)


def _default_subprocess_runner(
    cmd: Sequence[str],
    prompt_stdin: str,
    cwd: Path,
    env: Mapping[str, str],
    timeout_sec: int,
) -> SubprocessOutcome:
    proc = subprocess.run(
        list(cmd),
        cwd=str(cwd),
        env=dict(env),
        input=prompt_stdin,
        capture_output=True,
        encoding="utf-8",
        errors="replace",
        check=False,
        timeout=timeout_sec,
    )
    return SubprocessOutcome(returncode=proc.returncode, stdout=proc.stdout, stderr=proc.stderr)


def _run_git(repo: Path, *args: str, check: bool = True) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["git", *args],
        cwd=str(repo),
        capture_output=True,
        encoding="utf-8",
        errors="replace",
        check=check,
        timeout=30,
    )


class CodexAgentBridge:
    """
    Unified Codex CLI bridge supporting:
      - Mode A (split): export secret-checked request bundle / ingest schema-verified reply
      - Mode B (headless): `codex exec --json --output-schema` with atomic reservation BudgetLedger,
        strict env allowlist, positive CLI & config.toml MCP/sandbox allowlists, and real Git branch/path
        positive allowlist + ignored-file detection.

    S2-1: Raw subprocess execution (`_invoke_exec`) is strictly private; all external callers MUST go
    through the gated wrappers (`diagnose_bad_rollout`, `generate_daily_report_summary`,
    `propose_patch_on_branch`).
    """

    def __init__(
        self,
        config: CodexBridgeConfig,
        budget: BudgetLedger,
        *,
        subprocess_runner: Callable[
            [Sequence[str], str, Path, Mapping[str, str], int], SubprocessOutcome
        ] = _default_subprocess_runner,
    ) -> None:
        self.config = config
        self.budget = budget
        self._runner = subprocess_runner

    @classmethod
    def from_settings(
        cls,
        settings_path: Path | str = "config/settings.yaml",
        *,
        budget_path: Path | str | None = None,
        subprocess_runner: Callable[
            [Sequence[str], str, Path, Mapping[str, str], int], SubprocessOutcome
        ] = _default_subprocess_runner,
    ) -> "CodexAgentBridge":
        cfg = CodexBridgeConfig.from_settings(settings_path)
        ledger = (
            BudgetLedger(
                path=budget_path,
                max_daily_tokens=cfg.max_daily_tokens,
                max_daily_calls=cfg.max_daily_calls,
            )
            if budget_path is not None
            else BudgetLedger.from_settings(settings_path)
        )
        return cls(config=cfg, budget=ledger, subprocess_runner=subprocess_runner)

    def build_exec_command(
        self,
        *,
        schema_path: Path,
        workdir: Path,
        sandbox: str | None = None,
    ) -> list[str]:
        """
        Build the headless `codex exec` argv strictly from allowlisted config values.
        Never unconditionally appends --ignore-user-config or --ignore-rules so user relay config
        (~/.codex/config.toml) remains intact unless explicitly configured.
        """
        effective_sandbox = sandbox or self.config.default_read_sandbox
        if effective_sandbox not in (ALLOWED_READ_SANDBOXES | ALLOWED_WRITE_SANDBOXES):
            raise CodexBridgeError(f"Disallowed sandbox mode: {effective_sandbox!r}")
        _validate_mcp_disable_args(self.config.mcp_disable_args)
        _validate_extra_exec_args(self.config.extra_exec_args)

        cmd: list[str] = [self.config.executable, "exec"]
        if self.config.model:
            cmd.extend(["--model", self.config.model])
        cmd.extend(
            [
                "--cd",
                str(workdir),
                "--skip-git-repo-check",
                "--sandbox",
                effective_sandbox,
                "--json",
                "--output-schema",
                str(schema_path),
            ]
        )
        if self.config.mcp_disable_args:
            cmd.extend(self.config.mcp_disable_args)
        if self.config.extra_exec_args:
            cmd.extend(self.config.extra_exec_args)
        cmd.append("-")
        return cmd

    def build_subprocess_env(
        self,
        base_env: Mapping[str, str] | None = None,
        *,
        workdir: Path | None = None,
    ) -> dict[str, str]:
        """
        Build child env strictly via allowlist (P0 #21) AND verify config.toml MCP ban (S2-2):
        only OS runtime + Codex relay API keys are forwarded; Binance/Discord/GitHub/AWS secrets
        are NEVER inherited by the Codex subprocess.
        """
        source = os.environ if base_env is None else base_env
        env: dict[str, str] = {}
        for k, v in source.items():
            upper = k.upper()
            if any(upper.startswith(pref) for pref in FORBIDDEN_ENV_PREFIXES):
                continue
            if k in SUBPROCESS_ENV_ALLOWLIST or upper in SUBPROCESS_ENV_ALLOWLIST:
                env[k] = v

        if self.config.isolation_mode == "project_codex_home":
            if not self.config.project_codex_home:
                raise CodexBridgeError(
                    "isolation_mode='project_codex_home' requires codex_bridge.project_codex_home to be set"
                )
            home_dir = Path(self.config.project_codex_home).resolve()
            home_dir.mkdir(parents=True, exist_ok=True)
            env["CODEX_HOME"] = str(home_dir)
        elif self.config.isolation_mode not in ("preserve_user_config", "custom_flags"):
            raise CodexBridgeError(f"Unknown codex_bridge.isolation_mode: {self.config.isolation_mode!r}")

        _verify_codex_config_no_mcp(env, self.config, workdir=workdir)
        return env

    def _invoke_exec(
        self,
        *,
        prompt_text: str,
        schema_json_text: str,
        sandbox: str | None = None,
        workdir: Path | None = None,
        strict_diagnostic: bool = True,
    ) -> ModelReply:
        """Private headless `codex exec` runner — only callable via gated public wrappers (S2-1)."""
        with tempfile.TemporaryDirectory(prefix="codex-bridge-") as tmp_str:
            tmp_dir = Path(tmp_str)
            schema_file = tmp_dir / "output_schema.json"
            schema_file.write_text(schema_json_text, encoding="utf-8")
            run_dir = workdir if workdir is not None else tmp_dir

            cmd = self.build_exec_command(
                schema_path=schema_file,
                workdir=run_dir,
                sandbox=sandbox,
            )
            env = self.build_subprocess_env(workdir=run_dir)
            outcome = self._runner(cmd, prompt_text, run_dir, env, self.config.timeout_sec)
            if outcome.returncode != 0:
                raise CodexBridgeError(
                    f"codex exec failed (rc={outcome.returncode}): {outcome.stderr.strip() or outcome.stdout.strip()}"
                )
            return decode_codex_ndjson(outcome.stdout, strict_diagnostic=strict_diagnostic)

    def diagnose_bad_rollout(
        self,
        *,
        episode_id: str,
        rollout_facts: Mapping[str, Any],
        prompt_instruction: str = DEFAULT_BAD_ROLLOUT_PROMPT,
        schema: AnswerSchema | None = None,
        forbidden_terms: Sequence[str] = (),
        date_cst: str | None = None,
    ) -> DiagnosisResult:
        """Run read-only structured bad-rollout diagnosis with atomic budget reservation and 1-retry schema gate."""
        effective_schema = schema or AnswerSchema(min_actionable_confidence=self.config.min_actionable_confidence)

        def _invoker(prompt: str, schema_text: str) -> ModelReply:
            return self._invoke_exec(
                prompt_text=prompt,
                schema_json_text=schema_text,
                sandbox="read-only",
                strict_diagnostic=True,
            )

        return run_structured_diagnosis(
            episode_id=episode_id,
            prompt_instruction=prompt_instruction,
            episode_payload=rollout_facts,
            invoker=_invoker,
            budget=self.budget,
            schema=effective_schema,
            forbidden_terms=forbidden_terms,
            max_schema_retries=self.config.max_schema_retries,
            date_cst=date_cst,
        )

    def generate_daily_report_summary(
        self,
        *,
        daily_metrics_payload: Mapping[str, Any],
        date_cst: str | None = None,
    ) -> dict[str, Any]:
        """
        Invoke read-only Codex exec to summarize pre-computed daily metrics into a structured
        1-page Discord decision summary (Soft Read, Hard Compute).
        Uses atomic budget reservation (S2-4) and default-on outbound/inbound secret scanning (S2-5).
        """
        prompt = (
            "Summarize the pre-computed daily trading metrics below into a concise Traditional Chinese "
            "1-page decision digest. Do NOT invent or recalculate any numbers. "
            "Highlight any `[x] uncertain` postmortems or whip alerts for human review.\n\n"
            + canonical(dict(daily_metrics_payload))
        )
        secret_cats = detect_secret_categories(prompt)
        if secret_cats:
            logger.warning(
                "Blocked daily report payload due to secret categories=%s (raw content omitted)",
                secret_cats,
            )
            raise DiagnosisContractError(
                f"Daily report payload contains secrets (leak blocked: {','.join(secret_cats)})"
            )
        self.budget.check_prompt_size(prompt)

        max_attempts = 1 + max(0, self.config.max_schema_retries)
        current_prompt = prompt
        last_err = ""
        for attempt in range(1, max_attempts + 1):
            reservation = self.budget.reserve_call(prompt_text=current_prompt, date_cst=date_cst)
            try:
                reply = self._invoke_exec(
                    prompt_text=current_prompt,
                    schema_json_text=DAILY_REPORT_SCHEMA_TEXT,
                    sandbox="read-only",
                    strict_diagnostic=True,
                )
            except Exception:
                self.budget.settle_failed_reservation(reservation)
                raise

            reply_secret_cats = detect_secret_categories(reply.text)
            if reply_secret_cats:
                logger.warning(
                    "Blocked daily report model output due to secret categories=%s (raw content omitted)",
                    reply_secret_cats,
                )
                parsed, err = None, f"reply blocked: secret_leak_detected ({','.join(reply_secret_cats)})"
            else:
                try:
                    parsed = json.loads(reply.text.strip())
                    err = validate_against_schema(parsed, DAILY_REPORT_SCHEMA_DICT, "daily_report")
                except json.JSONDecodeError as exc:
                    parsed, err = None, f"invalid JSON ({exc.msg})"

            self.budget.settle_reservation(
                reservation,
                actual_tokens=reply.total_tokens if reply.total_tokens > 0 else self.budget.failed_call_token_penalty,
                is_retry=(attempt > 1) or (err is not None and attempt < max_attempts),
            )
            if err is None and isinstance(parsed, dict):
                return parsed
            last_err = str(err)
            current_prompt = (
                f"{prompt}\n\n[VALIDATION ERROR]: {last_err}\n"
                "Return ONLY one valid JSON object matching the schema."
            )
        raise CodexBridgeError(f"Daily report summary failed schema validation after retries: {last_err}")

    def _revert_patch_worktree(
        self,
        *,
        repo: Path,
        pre_head: str,
        orig_branch: str,
        pre_untracked: set[str],
    ) -> list[str]:
        """
        Revert tracked files to `pre_head` and remove ONLY newly created non-ignored untracked files
        and symlinks created by Codex. Inspects raw paths BEFORE `.resolve()` so external symlinks
        are unlinked cleanly and internal symlinks never unlink their targets.
        NEVER touches pre-existing ignored/untracked files or `storage/` (Global Rule 1).
        Returns list of entries that could not be cleaned up.
        """
        unrestored: list[str] = []
        _run_git(repo, "reset", "--hard", pre_head, check=False)
        post_untracked = {
            _normalize_rel_path(p)
            for p in _run_git(repo, "ls-files", "--others", "--exclude-standard", check=False).stdout.splitlines()
            if p.strip()
        }
        for rel in sorted(post_untracked - pre_untracked, reverse=True):
            if ".." in Path(rel).parts:
                unrestored.append(rel)
                continue
            raw_target = repo / rel
            # Guard against symlinked parent directories escaping repo
            parent_escaped = False
            cur = repo
            for part in Path(rel).parts[:-1]:
                cur = cur / part
                if cur.is_symlink():
                    parent_escaped = True
                    break
            if parent_escaped:
                unrestored.append(rel)
                continue
            try:
                raw_target.parent.resolve().relative_to(repo)
            except ValueError:
                unrestored.append(rel)
                continue
            if raw_target.is_symlink() or raw_target.is_file():
                try:
                    raw_target.unlink()
                except OSError:
                    unrestored.append(rel)
        if orig_branch:
            cur = _run_git(repo, "rev-parse", "--abbrev-ref", "HEAD", check=False).stdout.strip()
            if cur != orig_branch:
                _run_git(repo, "checkout", orig_branch, check=False)
        return unrestored

    def propose_patch_on_branch(
        self,
        *,
        branch_name: str,
        repo_dir: Path | str,
        task_prompt: str,
        schema_json_text: str,
        date_cst: str | None = None,
        allow_harness_patch: bool = False,
        allowed_path_prefixes: Sequence[str] | None = None,
        max_ignored_backup_bytes: int = DEFAULT_MAX_IGNORED_BACKUP_BYTES,
    ) -> ModelReply:
        """
        Write-mode Codex exec strictly enforced on a real isolated Git patch branch:
          1. Validates branch name (never main/master), scans prompt for secrets, verifies real Git repo
             with clean working tree, and snapshots git-ignored files + Git internals before running.
          2. Creates/switches to target branch BEFORE running Codex (verifies HEAD != main/master).
          3. Atomically reserves budget (S2-4), runs `_invoke_exec` with `--sandbox workspace-write`,
             and settles actual usage or failure penalty cleanly.
          4. Post-run audit verifies branch isolation, detects ANY git-ignored file or Git internal
             modifications/creations, rejects symlinks BEFORE `.resolve()`, checks every touched file
             against POSITIVE path allowlist (`DEFAULT_ALLOWED_PATCH_PREFIXES` by default) +
             `ALWAYS_FORBIDDEN_PATH_PREFIXES` + `IMMUTABLE_HARNESS_PATH_PREFIXES`, and runs full-file
             multi-encoding secret scanning (`scan_file_for_secrets`).
             Reverts cleanly on any violation and propagates any unrestored files in the exception.
        """
        clean_branch = _validate_patch_branch_name(branch_name)
        repo = Path(repo_dir).resolve()

        secret_cats = detect_secret_categories(task_prompt)
        if secret_cats:
            logger.warning(
                "Blocked patch prompt due to secret categories=%s (raw content omitted)",
                secret_cats,
            )
            raise DiagnosisContractError(
                f"Patch prompt contains secrets (leak blocked: {','.join(secret_cats)})"
            )

        # 1. Verify real Git repo & clean working tree before touching anything
        inside = _run_git(repo, "rev-parse", "--is-inside-work-tree", check=False)
        if inside.returncode != 0 or inside.stdout.strip().lower() != "true":
            raise CodexBridgeError(f"repo_dir is not a valid Git repository: {repo}")

        dirty = _run_git(repo, "status", "--porcelain", check=False)
        if dirty.returncode != 0 or dirty.stdout.strip() != "":
            raise CodexBridgeError(
                f"Refusing workspace-write on dirty Git working tree (uncommitted changes present): "
                f"{dirty.stdout.strip()[:200]}"
            )

        self.budget.check_prompt_size(task_prompt)

        effective_allowed: tuple[str, ...] = (
            tuple(allowed_path_prefixes) if allowed_path_prefixes is not None else DEFAULT_ALLOWED_PATCH_PREFIXES
        )
        if not effective_allowed:
            raise CodexBridgeError("allowed_path_prefixes must not be empty")

        orig_branch = _run_git(repo, "rev-parse", "--abbrev-ref", "HEAD").stdout.strip()
        pre_head = _run_git(repo, "rev-parse", "HEAD").stdout.strip()
        pre_untracked = {
            _normalize_rel_path(p)
            for p in _run_git(repo, "ls-files", "--others", "--exclude-standard", check=False).stdout.splitlines()
            if p.strip()
        }

        def _unrestored_suffix(unrestored: list[str]) -> str:
            if not unrestored:
                return ""
            return f" | UNRESTORED_FILES_REQUIRE_MANUAL_RECOVERY={unrestored}"

        with tempfile.TemporaryDirectory(prefix="codex_ignored_bak_") as _bak_dir_str:
            pre_ignored = _snapshot_ignored_files(repo)
            pre_ignored_backups = _capture_ignored_file_backups(
                repo,
                pre_ignored,
                max_file_bytes=max_ignored_backup_bytes,
                backup_dir=Path(_bak_dir_str),
            )
            pre_git_internals = _snapshot_git_internals(repo)
            pre_git_backups = _capture_git_internals_backups(repo, pre_git_internals)

            def _rollback_all() -> list[str]:
                unrestored: list[str] = []
                post_ign = _snapshot_ignored_files(repo)
                unrestored.extend(
                    _restore_tampered_ignored_files(repo, pre_ignored, post_ign, pre_ignored_backups)
                )
                post_git = _snapshot_git_internals(repo)
                unrestored.extend(
                    _restore_git_internals(repo, pre_git_internals, post_git, pre_git_backups)
                )
                unrestored.extend(
                    self._revert_patch_worktree(
                        repo=repo,
                        pre_head=pre_head,
                        orig_branch=orig_branch,
                        pre_untracked=pre_untracked,
                    )
                )
                return sorted(set(unrestored))

            # 2. Switch/create isolated patch branch BEFORE launching Codex
            if orig_branch != clean_branch:
                sw = _run_git(repo, "checkout", "-B", clean_branch, check=False)
                if sw.returncode != 0:
                    raise CodexBridgeError(f"Failed to switch to patch branch {clean_branch!r}: {sw.stderr.strip()}")

            actual_branch = _run_git(repo, "rev-parse", "--abbrev-ref", "HEAD").stdout.strip()
            if actual_branch in PROTECTED_BRANCHES or actual_branch != clean_branch:
                raise CodexBridgeError(f"Branch isolation check failed: HEAD is on {actual_branch!r}")

            # 3. Atomically reserve budget and invoke Codex (settle failure & full rollback if exec crashes)
            reservation = self.budget.reserve_call(prompt_text=task_prompt, date_cst=date_cst)
            try:
                reply = self._invoke_exec(
                    prompt_text=task_prompt,
                    schema_json_text=schema_json_text,
                    sandbox="workspace-write",
                    workdir=repo,
                    strict_diagnostic=False,
                )
            except Exception as exec_exc:
                unrestored_on_crash: list[str] = []
                try:
                    self.budget.settle_failed_reservation(reservation)
                finally:
                    unrestored_on_crash = _rollback_all()
                if unrestored_on_crash:
                    raise CodexBridgeError(
                        f"{exec_exc}{_unrestored_suffix(unrestored_on_crash)}"
                    ) from exec_exc
                raise

            # Bill settlement FIRST while capturing any BudgetExceededError so Step 4 audit & rollback ALWAYS run!
            settlement_exc: Exception | None = None
            try:
                self.budget.settle_reservation(
                    reservation,
                    actual_tokens=reply.total_tokens if reply.total_tokens > 0 else self.budget.failed_call_token_penalty,
                )
            except Exception as exc:
                settlement_exc = exc

            # 4. Post-run branch + positive path allowlist (--no-renames) + ignored-file + .git internals + symlink + secret audit
            post_branch = _run_git(repo, "rev-parse", "--abbrev-ref", "HEAD").stdout.strip()
            diff_tracked = _run_git(repo, "diff", "--no-renames", "--name-only", pre_head, check=False).stdout.splitlines()
            diff_cached = _run_git(repo, "diff", "--cached", "--no-renames", "--name-only", check=False).stdout.splitlines()
            untracked = _run_git(repo, "ls-files", "--others", "--exclude-standard", check=False).stdout.splitlines()
            touched = sorted({_normalize_rel_path(p) for p in (*diff_tracked, *diff_cached, *untracked) if p.strip()})

            post_ignored = _snapshot_ignored_files(repo)
            ignored_changed = sorted(
                {
                    rel
                    for rel in (set(pre_ignored) | set(post_ignored))
                    if pre_ignored.get(rel) != post_ignored.get(rel)
                }
            )

            post_git_internals = _snapshot_git_internals(repo)
            git_internals_changed = sorted(
                {
                    rel
                    for rel in (set(pre_git_internals) | set(post_git_internals))
                    if pre_git_internals.get(rel) != post_git_internals.get(rel)
                }
            )

            violations: list[str] = []
            if post_branch in PROTECTED_BRANCHES or post_branch != clean_branch:
                violations.append(f"branch_escaped_to_{post_branch}")

            for rel in ignored_changed:
                violations.append(f"ignored_file_modified:{rel}")

            for rel in git_internals_changed:
                violations.append(f"git_internals_modified:{rel}")

            for rel in touched:
                if ".." in Path(rel).parts:
                    violations.append(f"path_traversal:{rel}")
                    continue
                is_sym, sym_reason = _has_symlink_component(repo, rel)
                if is_sym and sym_reason is not None:
                    violations.append(sym_reason)
                    continue
                if any(_matches_prefix(rel, pref) for pref in ALWAYS_FORBIDDEN_PATH_PREFIXES):
                    violations.append(f"forbidden_immutable_path:{rel}")
                    continue
                if not allow_harness_patch and any(_matches_prefix(rel, pref) for pref in IMMUTABLE_HARNESS_PATH_PREFIXES):
                    violations.append(f"forbidden_harness_path:{rel}")
                    continue
                if not any(_matches_prefix(rel, pref) for pref in effective_allowed):
                    violations.append(f"path_not_allowed:{rel}")

            if violations:
                unrestored = _rollback_all()
                raise CodexBridgeError(
                    f"Patch policy violation detected & reverted on branch {clean_branch!r}: "
                    f"{violations}{_unrestored_suffix(unrestored)}"
                )

            # Scan BOTH model reply text AND every touched/added file content on disk for leaked secrets
            reply_secret_cats = detect_secret_categories(reply.text)
            if reply_secret_cats:
                logger.warning(
                    "Blocked patch model output on branch %s due to secret categories=%s (raw content omitted)",
                    clean_branch,
                    reply_secret_cats,
                )
                unrestored = _rollback_all()
                raise DiagnosisContractError(
                    f"Patch model output contains secrets (leak blocked: {','.join(reply_secret_cats)})"
                    f"{_unrestored_suffix(unrestored)}"
                )

            for rel in touched:
                is_sym, sym_reason = _has_symlink_component(repo, rel)
                if is_sym:
                    unrestored = _rollback_all()
                    raise CodexBridgeError(
                        f"Patch symlink violation detected & reverted on branch {clean_branch!r}: "
                        f"{sym_reason}{_unrestored_suffix(unrestored)}"
                    )
                raw_path = repo / rel
                if not raw_path.exists():
                    continue
                full = raw_path.resolve()
                try:
                    full.relative_to(repo)
                except ValueError:
                    unrestored = _rollback_all()
                    raise CodexBridgeError(
                        f"Patch file escaped repo boundary & reverted on branch {clean_branch!r}: "
                        f"{rel!r}{_unrestored_suffix(unrestored)}"
                    ) from None
                if not full.is_file():
                    continue
                try:
                    file_secret_cats = scan_file_for_secrets(full)
                except OSError as exc:
                    unrestored = _rollback_all()
                    raise CodexBridgeError(
                        f"Failed to scan patch file {rel!r} for secrets (fail-closed): "
                        f"{exc}{_unrestored_suffix(unrestored)}"
                    ) from None
                if file_secret_cats:
                    logger.warning(
                        "Blocked patch file %s on branch %s due to secret categories=%s (raw content omitted)",
                        rel,
                        clean_branch,
                        file_secret_cats,
                    )
                    unrestored = _rollback_all()
                    raise DiagnosisContractError(
                        f"Patch file {rel!r} contains secrets (leak blocked: {','.join(file_secret_cats)})"
                        f"{_unrestored_suffix(unrestored)}"
                    )

            if settlement_exc is not None:
                unrestored = _rollback_all()
                if unrestored:
                    raise CodexBridgeError(
                        f"{settlement_exc}{_unrestored_suffix(unrestored)}"
                    ) from settlement_exc
                raise settlement_exc

            return reply

    @staticmethod
    def export_split_request_bundle(
        *,
        episode_id: str,
        rollout_facts: Mapping[str, Any],
        out_path: Path | str,
        prompt_instruction: str = DEFAULT_BAD_ROLLOUT_PROMPT,
    ) -> Path:
        """
        Mode A (split local Codex + cloud trading): export a secret-checked portable JSON request
        bundle for execution on the user's local Windows machine.
        """
        payload_text = canonical(dict(rollout_facts))
        secret_cats = detect_secret_categories(payload_text)
        if secret_cats:
            logger.warning(
                "Blocked split bundle export for episode_id=%s due to secret categories=%s (raw content omitted)",
                episode_id,
                secret_cats,
            )
            raise DiagnosisContractError(
                f"Split bundle payload contains secrets (export blocked: {','.join(secret_cats)})"
            )
        target = Path(out_path)
        target.parent.mkdir(parents=True, exist_ok=True)
        schema_obj = json.loads(AnswerSchema().text)
        bundle = {
            "mode": "split_mode_a",
            "episode_id": episode_id,
            "prompt": prompt_instruction,
            "schema": schema_obj,
            "payload": dict(rollout_facts),
            "payload_sha256": sha256(payload_text),
        }
        tmp = target.with_name(f".{target.name}.tmp")
        tmp.write_text(json.dumps(bundle, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        os.replace(tmp, target)
        return target

    @staticmethod
    def ingest_split_reply(
        *,
        bundle_path: Path | str,
        reply_text: str,
        schema: AnswerSchema | None = None,
    ) -> DiagnosisResult:
        """
        Mode A ingest gate: validate an externally executed Codex reply against the bundle's
        episode_id and strict AnswerSchema + secret scanner + semantic contract before any downstream use.
        """
        bundle = json.loads(Path(bundle_path).read_text(encoding="utf-8"))
        if bundle.get("mode") != "split_mode_a" or not bundle.get("episode_id"):
            raise CodexBridgeError("Invalid Mode A split bundle metadata")
        episode_id = str(bundle["episode_id"])
        ans_schema = schema or AnswerSchema()
        prompt_text = str(bundle.get("prompt", ""))
        payload_text = canonical(dict(bundle.get("payload", {})))
        expected_hash = bundle.get("payload_sha256")
        actual_hash = sha256(payload_text)
        if expected_hash and expected_hash != actual_hash:
            raise CodexBridgeError("Split bundle payload_sha256 tamper detected")

        parsed, err = ans_schema.parse(reply_text, episode_id)
        if parsed is not None:
            return DiagnosisResult(
                episode_id=episode_id,
                status="ok",
                diagnosis=parsed,
                attempts=1,
                input_tokens=0,
                output_tokens=0,
                cost_usd="unrecorded",
                prompt_sha256=sha256(prompt_text),
                schema_sha256=sha256(ans_schema.text),
                input_sha256=actual_hash,
                raw_reply=None,
                validation_errors=(),
            )
        safe_raw = REDACTED_SECRET_PLACEHOLDER if (err and "secret_leak_detected" in err) else reply_text
        return DiagnosisResult(
            episode_id=episode_id,
            status="invalid",
            diagnosis=None,
            attempts=1,
            input_tokens=0,
            output_tokens=0,
            cost_usd="unrecorded",
            prompt_sha256=sha256(prompt_text),
            schema_sha256=sha256(ans_schema.text),
            input_sha256=actual_hash,
            raw_reply=safe_raw,
            validation_errors=(str(err),),
        )
