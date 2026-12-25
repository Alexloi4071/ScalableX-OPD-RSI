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

from rsi_core.diagnosis import (
    AnswerSchema,
    BudgetLedger,
    DiagnosisResult,
    ModelReply,
    canonical,
    run_structured_diagnosis,
    validate_against_schema,
)


PROTECTED_BRANCHES = frozenset({"main", "master"})
READ_ONLY_ALLOWED_ITEM_TYPES = frozenset({"agent_message", "reasoning"})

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
    """Raised on Codex subprocess execution, MCP policy violation, or NDJSON decode failure."""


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


def _assert_no_mcp_enable_flags(args: Sequence[str]) -> None:
    """Block any attempt to attach MCP servers in headless codex exec (openai/codex#15451)."""
    for arg in args:
        lower = arg.lower()
        if "--mcp-config" in lower or "--enable-mcp" in lower or "mcp_servers." in lower:
            raise CodexBridgeError(f"MCP attachment is forbidden in headless codex exec: {arg!r}")


def decode_codex_ndjson(stdout: str, *, strict_diagnostic: bool = True) -> ModelReply:
    """
    Parse NDJSON emitted by `codex exec --json --output-schema ...`.
    Reads final `agent_message` text and `turn.completed` token usage.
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

    usage = turns[0].get("usage") or {}
    in_tok = int(usage.get("input_tokens", 0) or 0)
    out_tok = int(usage.get("output_tokens", 0) or 0)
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


class CodexAgentBridge:
    """
    Unified Codex CLI bridge supporting:
      - Mode A (split): export request bundle / ingest verified reply
      - Mode B (headless): `codex exec --json --output-schema` with cross-restart BudgetLedger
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
        Build the headless `codex exec` argv strictly from settings.yaml.
        Never unconditionally appends --ignore-user-config or --ignore-rules so user relay config
        (~/.codex/config.toml) remains intact unless explicitly configured.
        """
        effective_sandbox = sandbox or self.config.default_read_sandbox
        if self.config.disable_mcp:
            _assert_no_mcp_enable_flags(self.config.extra_exec_args)
            _assert_no_mcp_enable_flags(self.config.mcp_disable_args)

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
        if self.config.disable_mcp and self.config.mcp_disable_args:
            cmd.extend(self.config.mcp_disable_args)
        if self.config.extra_exec_args:
            cmd.extend(self.config.extra_exec_args)
        cmd.append("-")
        return cmd

    def build_subprocess_env(self, base_env: Mapping[str, str] | None = None) -> dict[str, str]:
        """Build child env honoring isolation_mode without breaking user's relay settings."""
        env = dict(os.environ if base_env is None else base_env)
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
                sandbox=self.config.default_read_sandbox,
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
        self.budget.assert_within_budget(date_cst=date_cst)
        prompt = (
            "Summarize the pre-computed daily trading metrics below into a concise Traditional Chinese "
            "1-page decision digest. Do NOT invent or recalculate any numbers. "
            "Highlight any `[x] uncertain` postmortems or whip alerts for human review.\n\n"
            + canonical(dict(daily_metrics_payload))
        )
        max_attempts = 1 + max(0, self.config.max_schema_retries)
        current_prompt = prompt
        last_err = ""
        for attempt in range(1, max_attempts + 1):
            self.budget.assert_within_budget(date_cst=date_cst)
            reply = self.invoke_exec(
                prompt_text=current_prompt,
                schema_json_text=DAILY_REPORT_SCHEMA_TEXT,
                sandbox=self.config.default_read_sandbox,
                strict_diagnostic=True,
            )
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
    ) -> ModelReply:
        """
        Write-mode Codex exec strictly restricted to a non-main branch (`--sandbox workspace-write`).
        """
        clean_branch = branch_name.strip()
        if not clean_branch or clean_branch in PROTECTED_BRANCHES:
            raise CodexBridgeError(f"Refusing workspace-write on protected branch: {branch_name!r}")
        self.budget.assert_within_budget(date_cst=date_cst)
        reply = self.invoke_exec(
            prompt_text=task_prompt,
            schema_json_text=schema_json_text,
            sandbox=self.config.default_write_sandbox,
            workdir=Path(repo_dir),
            strict_diagnostic=False,
        )
        self.budget.record_usage(tokens=reply.total_tokens, calls=1, date_cst=date_cst)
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
        Mode A (split local Codex + cloud trading): export a portable JSON request bundle
        for execution on the user's local Windows machine.
        """
        target = Path(out_path)
        target.parent.mkdir(parents=True, exist_ok=True)
        bundle = {
            "mode": "split_mode_a",
            "episode_id": episode_id,
            "prompt": prompt_instruction,
            "schema": json.loads(AnswerSchema().text),
            "payload": dict(rollout_facts),
        }
        tmp = target.with_name(f".{target.name}.tmp")
        tmp.write_text(json.dumps(bundle, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        os.replace(tmp, target)
        return target
