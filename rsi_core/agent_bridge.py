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

import json
import os
import subprocess
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Mapping, Sequence

import yaml

import re
from rsi_core.diagnosis import (
    AnswerSchema,
    BudgetLedger,
    DiagnosisContractError,
    DiagnosisResult,
    ModelReply,
    canonical,
    check_forbidden_terms,
    default_secret_forbidden_terms,
    run_structured_diagnosis,
    sha256,
    validate_against_schema,
)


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

# Paths Codex may NEVER modify under any circumstances
ALWAYS_FORBIDDEN_PATH_PREFIXES = (
    ".env",
    ".git/",
    "ops/supervisor.py",
    "ops/emergency.py",
    "rsi_core/agent_bridge.py",
    "rsi_core/diagnosis.py",
)

# Immutable harness & statistics paths (AGENTS.md §2): forbidden unless allow_harness_patch=True
IMMUTABLE_HARNESS_PATH_PREFIXES = (
    "config/risk_limits.yaml",
    "trading/harness/",
    "rsi_core/statistics.py",
    "rsi_core/selectors.py",
    "rsi_core/judge.py",
)

FORBIDDEN_EXTRA_LONG_FLAGS = (
    "--sandbox",
    "--dangerously-bypass-approvals-and-sandbox",
    "--full-auto",
    "--ask-for-approval",
    "--approval-policy",
    "--cd",
    "--output-schema",
)

FORBIDDEN_EXTRA_SHORT_FLAGS = (
    "-s",
    "-C",
)

FORBIDDEN_CONFIG_KEY_PREFIXES = (
    "sandbox_mode=",
    "approval_policy=",
    "sandbox=",
)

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


def _assert_safe_exec_args(args: Sequence[str], *, allow_mcp_disable_kv: bool = False) -> None:
    """
    Strictly validate extra CLI arguments so settings.yaml can NEVER override sandbox,
    bypass approvals, change working dir, or attach MCP servers (openai/codex#15451).
    """
    for arg in args:
        s = str(arg).strip()
        lower = s.lower()
        # 1. Block any MCP attachment or server config (allow only explicit mcp_servers={} or --no-mcp)
        if "mcp" in lower:
            is_safe_disable = allow_mcp_disable_kv and (
                lower in ("mcp_servers={}", "--no-mcp", "--disable-mcp")
            )
            if not is_safe_disable:
                raise CodexBridgeError(f"MCP attachment is forbidden in headless codex exec: {arg!r}")
        # 2. Block long sandbox/approval/workdir override flags (case-insensitive)
        for bad in FORBIDDEN_EXTRA_LONG_FLAGS:
            if lower == bad or lower.startswith(f"{bad}="):
                raise CodexBridgeError(f"Forbidden override flag in codex exec args: {arg!r}")
        # 3. Block short override flags case-sensitively (-s sandbox, -C workdir; allows -c config for mcp_servers={})
        for short_bad in FORBIDDEN_EXTRA_SHORT_FLAGS:
            if s == short_bad or s.startswith(f"{short_bad}="):
                raise CodexBridgeError(f"Forbidden short override flag in codex exec args: {arg!r}")
        # 4. Block -c config key overrides that weaken sandbox or approval policy
        for bad_kv in FORBIDDEN_CONFIG_KEY_PREFIXES:
            if lower.startswith(bad_kv):
                raise CodexBridgeError(f"Forbidden config override in codex exec args: {arg!r}")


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
    return p.replace("\\", "/").lstrip("./")


def _matches_prefix(rel_path: str, prefix: str) -> bool:
    norm_p = _normalize_rel_path(rel_path)
    norm_pref = _normalize_rel_path(prefix)
    if norm_pref.endswith("/"):
        return norm_p.startswith(norm_pref)
    return norm_p == norm_pref or norm_p.startswith(norm_pref + "/")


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
    max_daily_tokens: int = 300_000
    max_daily_calls: int = 10
    max_schema_retries: int = 1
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
        _assert_safe_exec_args(self.mcp_disable_args, allow_mcp_disable_kv=True)
        _assert_safe_exec_args(self.extra_exec_args, allow_mcp_disable_kv=False)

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
            max_daily_tokens=int(cb.get("max_daily_tokens", 300_000)),
            max_daily_calls=int(cb.get("max_daily_calls", 10)),
            max_schema_retries=int(cb.get("max_schema_retries", 1)),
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
      - Mode B (headless): `codex exec --json --output-schema` with cross-restart BudgetLedger,
        strict env allowlist, sandbox/MCP allowlists, and real Git branch/diff isolation.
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
        _assert_safe_exec_args(self.config.mcp_disable_args, allow_mcp_disable_kv=True)
        _assert_safe_exec_args(self.config.extra_exec_args, allow_mcp_disable_kv=False)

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

    def build_subprocess_env(self, base_env: Mapping[str, str] | None = None) -> dict[str, str]:
        """
        Build child env strictly via allowlist (P0 #21):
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
        return env

    def invoke_exec(
        self,
        *,
        prompt_text: str,
        schema_json_text: str,
        sandbox: str | None = None,
        workdir: Path | None = None,
        strict_diagnostic: bool = True,
    ) -> ModelReply:
        """Run one headless `codex exec` invocation in a clean temp schema context."""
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
            env = self.build_subprocess_env()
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
        """Run read-only structured bad-rollout diagnosis with budget cap and 1-retry schema gate."""
        def _invoker(prompt: str, schema_text: str) -> ModelReply:
            return self.invoke_exec(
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
            schema=schema,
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
        """
        prompt = (
            "Summarize the pre-computed daily trading metrics below into a concise Traditional Chinese "
            "1-page decision digest. Do NOT invent or recalculate any numbers. "
            "Highlight any `[x] uncertain` postmortems or whip alerts for human review.\n\n"
            + canonical(dict(daily_metrics_payload))
        )
        if check_forbidden_terms(prompt, default_secret_forbidden_terms()):
            raise DiagnosisContractError("Daily report payload contains secrets (leak blocked)")
        self.budget.check_prompt_size(prompt)
        self.budget.assert_within_budget(date_cst=date_cst)

        max_attempts = 1 + max(0, self.config.max_schema_retries)
        current_prompt = prompt
        last_err = ""
        for attempt in range(1, max_attempts + 1):
            self.budget.assert_within_budget(date_cst=date_cst)
            try:
                reply = self.invoke_exec(
                    prompt_text=current_prompt,
                    schema_json_text=DAILY_REPORT_SCHEMA_TEXT,
                    sandbox="read-only",
                    strict_diagnostic=True,
                )
            except Exception:
                self.budget.record_failed_call(prompt_text=current_prompt, date_cst=date_cst)
                raise

            try:
                parsed = json.loads(reply.text.strip())
                err = validate_against_schema(parsed, DAILY_REPORT_SCHEMA_DICT, "daily_report")
            except json.JSONDecodeError as exc:
                parsed, err = None, f"invalid JSON ({exc.msg})"

            self.budget.record_usage(
                tokens=reply.total_tokens,
                calls=1,
                is_retry=(attempt > 1) or (err is not None and attempt < max_attempts),
                date_cst=date_cst,
            )
            if err is None and isinstance(parsed, dict):
                return parsed
            last_err = str(err)
            current_prompt = (
                f"{prompt}\n\n[VALIDATION ERROR]: {last_err}\n"
                "Return ONLY one valid JSON object matching the schema."
            )
        raise CodexBridgeError(f"Daily report summary failed schema validation after retries: {last_err}")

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
    ) -> ModelReply:
        """
        Write-mode Codex exec strictly enforced on a real isolated Git patch branch:
          1. Validates branch name (never main/master) and verifies repo is a real Git repo with clean working tree.
          2. Creates/switches to target branch BEFORE running Codex (verifies HEAD != main/master).
          3. Runs Codex with `--sandbox workspace-write` and bills failures immediately to BudgetLedger.
          4. Post-run audit verifies branch was not switched back to main AND inspects all modified/untracked
             files against forbidden immutable paths + optional allowed_path_prefixes; reverts & raises on violation.
        """
        clean_branch = _validate_patch_branch_name(branch_name)
        repo = Path(repo_dir).resolve()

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
        self.budget.assert_within_budget(date_cst=date_cst)

        orig_branch = _run_git(repo, "rev-parse", "--abbrev-ref", "HEAD").stdout.strip()
        pre_head = _run_git(repo, "rev-parse", "HEAD").stdout.strip()

        # 2. Switch/create isolated patch branch BEFORE launching Codex
        if orig_branch != clean_branch:
            sw = _run_git(repo, "checkout", "-B", clean_branch, check=False)
            if sw.returncode != 0:
                raise CodexBridgeError(f"Failed to switch to patch branch {clean_branch!r}: {sw.stderr.strip()}")

        actual_branch = _run_git(repo, "rev-parse", "--abbrev-ref", "HEAD").stdout.strip()
        if actual_branch in PROTECTED_BRANCHES or actual_branch != clean_branch:
            raise CodexBridgeError(f"Branch isolation check failed: HEAD is on {actual_branch!r}")

        # 3. Invoke Codex (bill failures immediately)
        try:
            reply = self.invoke_exec(
                prompt_text=task_prompt,
                schema_json_text=schema_json_text,
                sandbox="workspace-write",
                workdir=repo,
                strict_diagnostic=False,
            )
        except Exception:
            self.budget.record_failed_call(prompt_text=task_prompt, date_cst=date_cst)
            raise
        self.budget.record_usage(tokens=reply.total_tokens, calls=1, date_cst=date_cst)

        # 4. Post-run branch + diff verification (revert immediately on any policy violation!)
        post_branch = _run_git(repo, "rev-parse", "--abbrev-ref", "HEAD").stdout.strip()
        diff_tracked = _run_git(repo, "diff", "--name-only", pre_head, check=False).stdout.splitlines()
        diff_cached = _run_git(repo, "diff", "--cached", "--name-only", check=False).stdout.splitlines()
        untracked = _run_git(repo, "ls-files", "--others", "--exclude-standard", check=False).stdout.splitlines()
        touched = sorted({_normalize_rel_path(p) for p in (*diff_tracked, *diff_cached, *untracked) if p.strip()})

        violations: list[str] = []
        if post_branch in PROTECTED_BRANCHES or post_branch != clean_branch:
            violations.append(f"branch_escaped_to_{post_branch}")

        for rel in touched:
            if any(_matches_prefix(rel, pref) for pref in ALWAYS_FORBIDDEN_PATH_PREFIXES):
                violations.append(f"forbidden_immutable_path:{rel}")
                continue
            if not allow_harness_patch and any(_matches_prefix(rel, pref) for pref in IMMUTABLE_HARNESS_PATH_PREFIXES):
                violations.append(f"forbidden_harness_path:{rel}")
                continue
            if allowed_path_prefixes is not None and not any(
                _matches_prefix(rel, pref) for pref in allowed_path_prefixes
            ):
                violations.append(f"path_not_allowed:{rel}")

        if violations:
            # Fail-closed cleanup: revert working tree & index to pre_head
            _run_git(repo, "reset", "--hard", pre_head, check=False)
            _run_git(repo, "clean", "-fd", check=False)
            if orig_branch and orig_branch != post_branch:
                _run_git(repo, "checkout", orig_branch, check=False)
            raise CodexBridgeError(
                f"Patch policy violation detected & reverted on branch {clean_branch!r}: {violations}"
            )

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
        if check_forbidden_terms(payload_text, default_secret_forbidden_terms()):
            raise DiagnosisContractError("Split bundle payload contains secrets (export blocked)")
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
        episode_id and strict AnswerSchema + semantic contract before any downstream use.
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
            raw_reply=reply_text,
            validation_errors=(str(err),),
        )
