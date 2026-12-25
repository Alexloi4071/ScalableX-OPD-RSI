"""
Phase 4 單元測試：Codex CLI 無頭橋接層 Mock 驗證 (tests/test_agent_bridge_mock.py)

驗證：
  1. 預設 preserve_user_config 絕不硬塞 --ignore-user-config / --ignore-rules（保留 ~/.codex/config.toml 中轉設定）。
  2. project_codex_home 隔離模式正確注入 CODEX_HOME。
  3. 嚴禁掛載 MCP Server（主動攔截含 MCP 掛載之旗標）。
  4. NDJSON 精準解析 agent_message 與 turn.completed usage，並拒絕唯讀診斷中出現非診斷工具事件。
  5. propose_patch_on_branch 禁止直接寫入 main/master。
  6. Mode A 雙機分離請求包匯出正常。
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Mapping, Sequence

import pytest

from rsi_core.agent_bridge import (
    CodexAgentBridge,
    CodexBridgeConfig,
    CodexBridgeError,
    SubprocessOutcome,
    decode_codex_ndjson,
)
from rsi_core.diagnosis import BudgetLedger


def _make_ndjson(answer_obj: dict, in_tok: int = 1200, out_tok: int = 250) -> str:
    events = [
        {"type": "thread.started", "thread_id": "t-1"},
        {
            "type": "item.completed",
            "item": {"id": "i-1", "type": "agent_message", "text": json.dumps(answer_obj, ensure_ascii=False)},
        },
        {"type": "turn.completed", "usage": {"input_tokens": in_tok, "output_tokens": out_tok}},
    ]
    return "\n".join(json.dumps(e, ensure_ascii=False) for e in events) + "\n"


def test_preserve_user_config_never_hardcodes_ignore_flags(tmp_path: Path):
    cfg = CodexBridgeConfig.from_settings("config/settings.yaml")
    ledger = BudgetLedger(path=tmp_path / "budget.json")
    bridge = CodexAgentBridge(config=cfg, budget=ledger)

    cmd = bridge.build_exec_command(
        schema_path=tmp_path / "schema.json",
        workdir=tmp_path,
    )
    assert "--ignore-user-config" not in cmd
    assert "--ignore-rules" not in cmd
    assert "--sandbox" in cmd and "read-only" in cmd
    assert "--json" in cmd
    assert "--output-schema" in cmd


def test_project_codex_home_isolation_and_mcp_ban(tmp_path: Path):
    codex_home = tmp_path / "clean_codex_home"
    cfg = CodexBridgeConfig(
        isolation_mode="project_codex_home",
        project_codex_home=str(codex_home),
        disable_mcp=True,
        mcp_disable_args=("-c", "mcp_servers={}"),
    )
    bridge = CodexAgentBridge(config=cfg, budget=BudgetLedger(path=tmp_path / "budget.json"))
    env = bridge.build_subprocess_env(base_env={"PATH": "/usr/bin"})
    assert env["CODEX_HOME"] == str(codex_home.resolve())
    assert codex_home.exists()

    cmd = bridge.build_exec_command(schema_path=tmp_path / "s.json", workdir=tmp_path)
    assert "-c" in cmd and "mcp_servers={}" in cmd

    # Actively rejects any flag trying to attach an MCP server (at config construction time)
    with pytest.raises(CodexBridgeError, match="MCP attachment is forbidden"):
        CodexBridgeConfig(disable_mcp=True, extra_exec_args=("--mcp-config", "evil.json"))


def test_mock_headless_codex_exec_parses_ndjson_and_bills_budget(tmp_path: Path):
    recorded_cmds: list[list[str]] = []

    def mock_runner(
        cmd: Sequence[str],
        prompt_stdin: str,
        cwd: Path,
        env: Mapping[str, str],
        timeout_sec: int,
    ) -> SubprocessOutcome:
        recorded_cmds.append(list(cmd))
        ndjson = _make_ndjson(
            {
                "cause": "model",
                "confidence": 0.85,
                "explanation": "Entered during funding settlement spike without checking spread.",
                "recommended_action": "Add memory rule to verify spread before impulse bid.",
                "memory_rule": {
                    "name": "avoid_wide_spread_funding_window",
                    "rule": "Skip deep bid entries when spread > 0.35% within 2m of funding timestamp.",
                    "why": "Thin books around funding ticks cause instant adverse selection.",
                    "how": "Check top-of-book spread before placing post-only bid.",
                },
            },
            in_tok=2400,
            out_tok=310,
        )
        return SubprocessOutcome(returncode=0, stdout=ndjson, stderr="")

    budget_file = tmp_path / "budget_summary.json"
    bridge = CodexAgentBridge.from_settings(
        "config/settings.yaml",
        budget_path=budget_file,
        subprocess_runner=mock_runner,
    )
    res = bridge.diagnose_bad_rollout(
        episode_id="R-MOCK-1",
        rollout_facts={"rollout_id": "R-MOCK-1", "symbol": "WIFUSDT", "net_pnl_usdt": -0.71},
    )

    assert res.status == "ok"
    assert res.cause == "model"
    assert res.input_tokens == 2400
    assert res.output_tokens == 310
    assert res.cost_usd == "unrecorded"
    assert len(recorded_cmds) == 1
    assert "--ignore-user-config" not in recorded_cmds[0]

    state = bridge.budget.load()
    assert state.total_calls == 1
    assert state.total_tokens == 2710
    assert state.total_usd == "unrecorded"


def test_ndjson_rejects_tool_calls_in_read_only_mode():
    evil_ndjson = "\n".join(
        [
            json.dumps({"type": "item.completed", "item": {"type": "command_execution", "command": "rm -rf /"}}),
            json.dumps({"type": "item.completed", "item": {"type": "agent_message", "text": "{}"}}),
            json.dumps({"type": "turn.completed", "usage": {"input_tokens": 10, "output_tokens": 10}}),
        ]
    )
    with pytest.raises(CodexBridgeError, match="non-diagnostic item"):
        decode_codex_ndjson(evil_ndjson, strict_diagnostic=True)


def test_propose_patch_blocks_main_and_mode_a_exports_bundle(tmp_path: Path):
    import subprocess

    repo = tmp_path / "repo"
    repo.mkdir()
    subprocess.run(["git", "init", "-b", "main"], cwd=str(repo), check=True, capture_output=True)
    subprocess.run(["git", "config", "user.email", "t@example.com"], cwd=str(repo), check=True, capture_output=True)
    subprocess.run(["git", "config", "user.name", "Test"], cwd=str(repo), check=True, capture_output=True)
    (repo / "README.md").write_text("init\n", encoding="utf-8")
    subprocess.run(["git", "add", "."], cwd=str(repo), check=True, capture_output=True)
    subprocess.run(["git", "commit", "-m", "init"], cwd=str(repo), check=True, capture_output=True)

    called_sandbox: list[str] = []

    def mock_runner(cmd, prompt, cwd, env, timeout):
        idx = cmd.index("--sandbox")
        called_sandbox.append(cmd[idx + 1])
        return SubprocessOutcome(
            returncode=0,
            stdout=_make_ndjson({"patched": True}, in_tok=100, out_tok=50),
            stderr="",
        )

    bridge = CodexAgentBridge(
        config=CodexBridgeConfig(),
        budget=BudgetLedger(path=tmp_path / "b.json"),
        subprocess_runner=mock_runner,
    )
    with pytest.raises(CodexBridgeError, match="protected"):
        bridge.propose_patch_on_branch(
            branch_name="main",
            repo_dir=repo,
            task_prompt="fix guard",
            schema_json_text="{}",
        )

    reply = bridge.propose_patch_on_branch(
        branch_name="fix/harness-spread-guard",
        repo_dir=repo,
        task_prompt="fix guard",
        schema_json_text="{}",
    )
    assert reply.total_tokens == 150
    assert called_sandbox == ["workspace-write"]

    bundle_path = CodexAgentBridge.export_split_request_bundle(
        episode_id="R-SPLIT-1",
        rollout_facts={"symbol": "DOGEUSDT", "net_pnl_usdt": -0.65},
        out_path=tmp_path / "split_req.json",
    )
    bundle = json.loads(bundle_path.read_text(encoding="utf-8"))
    assert bundle["mode"] == "split_mode_a"
    assert bundle["episode_id"] == "R-SPLIT-1"
