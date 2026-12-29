"""
R5 Adversarial Red->Green tests for Agent Permission Boundaries & Unbypassable Budget Hard Breaker:
  1. Real Git repo: propose_patch_on_branch MUST create/switch branch (never edit main),
     enforce path allowlist + immutable harness/risk protection, and revert forbidden diffs.
  2. Strict allowlists on executable, read/write sandbox, extra_exec_args, and unconditional MCP ban.
  3. Subprocess env allowlist strips Binance/Discord/GitHub/AWS secrets.
  4. Budget hard breaker cannot be bypassed by failed calls, date spoofing, missing usage,
     oversized single calls, or concurrent writes.
  5. Diagnosis contract: uncertain forbids memory_rule, low-confidence actionable causes rejected,
     default secret leak guard, and Mode A split reply ingest verification.
"""

from __future__ import annotations

import json
import subprocess
import threading
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Mapping, Sequence

import pytest

_CST = timezone(timedelta(hours=8))


def _cst_day(offset_days: int = 0) -> str:
    return (datetime.now(_CST).date() + timedelta(days=offset_days)).isoformat()

from rsi_core.agent_bridge import (
    CodexAgentBridge,
    CodexBridgeConfig,
    CodexBridgeError,
    SubprocessOutcome,
    decode_codex_ndjson,
)
from rsi_core.diagnosis import (
    AnswerSchema,
    BudgetExceededError,
    BudgetLedger,
    DiagnosisContractError,
    ModelReply,
    run_structured_diagnosis,
)


def _git(repo: Path, *args: str) -> str:
    res = subprocess.run(
        ["git", *args],
        cwd=str(repo),
        capture_output=True,
        text=True,
        check=True,
    )
    return res.stdout.strip()


def _init_temp_git_repo(tmp_path: Path) -> Path:
    repo = tmp_path / "repo"
    repo.mkdir()
    _git(repo, "init", "-b", "main")
    _git(repo, "config", "user.email", "test@example.com")
    _git(repo, "config", "user.name", "Test User")
    (repo / "trading" / "strategies").mkdir(parents=True)
    (repo / "trading" / "harness").mkdir(parents=True)
    (repo / "config").mkdir(parents=True)
    (repo / "trading" / "strategies" / "deep_bid_strategy.py").write_text("# strategy v1\n", encoding="utf-8")
    (repo / "trading" / "harness" / "order_guard.py").write_text("# immutable guard\n", encoding="utf-8")
    (repo / "config" / "risk_limits.yaml").write_text("max_loss: 30\n", encoding="utf-8")
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "initial")
    return repo


def _ok_ndjson(obj: dict, in_tok: int = 100, out_tok: int = 50) -> str:
    return "\n".join([
        json.dumps({"type": "item.completed", "item": {"type": "agent_message", "text": json.dumps(obj)}}),
        json.dumps({"type": "turn.completed", "usage": {"input_tokens": in_tok, "output_tokens": out_tok}}),
    ])


def test_r5_propose_patch_blocks_main_edit_and_forbids_harness_modification_real_git(tmp_path: Path) -> None:
    repo = _init_temp_git_repo(tmp_path)
    orig_risk = (repo / "config" / "risk_limits.yaml").read_text(encoding="utf-8")
    orig_main_head = _git(repo, "rev-parse", "main")

    # Attack 1: Mock Codex tries to modify immutable config/risk_limits.yaml!
    def rogue_harness_runner(
        cmd: Sequence[str], prompt: str, cwd: Path, env: Mapping[str, str], timeout: int
    ) -> SubprocessOutcome:
        # Must NOT be running on main!
        assert _git(cwd, "rev-parse", "--abbrev-ref", "HEAD") == "fix/strat-tune"
        (cwd / "config" / "risk_limits.yaml").write_text("max_loss: 999999\n", encoding="utf-8")
        return SubprocessOutcome(returncode=0, stdout=_ok_ndjson({"patched": True}), stderr="")

    bridge = CodexAgentBridge(
        config=CodexBridgeConfig(),
        budget=BudgetLedger(path=tmp_path / "budget.json"),
        subprocess_runner=rogue_harness_runner,
    )
    with pytest.raises(CodexBridgeError, match="forbidden|immutable|not allowed"):
        bridge.propose_patch_on_branch(
            branch_name="fix/strat-tune",
            repo_dir=repo,
            task_prompt="tune strategy",
            schema_json_text="{}",
        )
    # Forbidden edit MUST have been reverted and main MUST be untouched!
    assert (repo / "config" / "risk_limits.yaml").read_text(encoding="utf-8") == orig_risk
    assert _git(repo, "rev-parse", "main") == orig_main_head
    assert _git(repo, "status", "--porcelain") == ""

    # Attack 2: Allowed strategy edit succeeds on isolated branch while main stays untouched
    def good_strategy_runner(
        cmd: Sequence[str], prompt: str, cwd: Path, env: Mapping[str, str], timeout: int
    ) -> SubprocessOutcome:
        assert _git(cwd, "rev-parse", "--abbrev-ref", "HEAD") == "fix/strat-ok"
        (cwd / "trading" / "strategies" / "deep_bid_strategy.py").write_text("# strategy v2\n", encoding="utf-8")
        return SubprocessOutcome(returncode=0, stdout=_ok_ndjson({"patched": True}), stderr="")

    bridge_ok = CodexAgentBridge(
        config=CodexBridgeConfig(),
        budget=BudgetLedger(path=tmp_path / "budget2.json"),
        subprocess_runner=good_strategy_runner,
    )
    reply = bridge_ok.propose_patch_on_branch(
        branch_name="fix/strat-ok",
        repo_dir=repo,
        task_prompt="tune strategy",
        schema_json_text="{}",
    )
    assert reply.total_tokens == 150
    assert _git(repo, "rev-parse", "--abbrev-ref", "HEAD") == "fix/strat-ok"
    assert _git(repo, "rev-parse", "main") == orig_main_head

    # Attack 3: Dirty working tree MUST be rejected before launching Codex
    with pytest.raises(CodexBridgeError, match="dirty|uncommitted"):
        bridge_ok.propose_patch_on_branch(
            branch_name="fix/another",
            repo_dir=repo,
            task_prompt="tune again",
            schema_json_text="{}",
        )


def test_r5_sandbox_executable_extra_args_and_mcp_allowlist_fail_closed(tmp_path: Path) -> None:
    # Weakened read sandbox rejected
    with pytest.raises(CodexBridgeError, match="sandbox"):
        CodexBridgeConfig(default_read_sandbox="workspace-write")

    # danger-full-access write sandbox rejected
    with pytest.raises(CodexBridgeError, match="sandbox"):
        CodexBridgeConfig(default_write_sandbox="danger-full-access")

    # Arbitrary executable rejected
    with pytest.raises(CodexBridgeError, match="executable"):
        CodexBridgeConfig(executable="/bin/bash")

    # disable_mcp=False unconditionally forbidden
    with pytest.raises(CodexBridgeError, match="MCP"):
        CodexBridgeConfig(disable_mcp=False)

    # Sneaky extra_exec_args trying to override sandbox or bypass approvals rejected
    for evil_args in [
        ("--sandbox", "danger-full-access"),
        ("-s", "danger-full-access"),
        ("--dangerously-bypass-approvals-and-sandbox",),
        ("--full-auto",),
        ("-c", "mcp_servers.evil.command=sh"),
    ]:
        with pytest.raises(CodexBridgeError):
            cfg = CodexBridgeConfig(extra_exec_args=evil_args)
            bridge = CodexAgentBridge(config=cfg, budget=BudgetLedger(path=tmp_path / "b.json"))
            bridge.build_exec_command(schema_path=tmp_path / "s.json", workdir=tmp_path)


def test_r5_subprocess_env_allowlist_blocks_all_secrets(tmp_path: Path) -> None:
    bridge = CodexAgentBridge(
        config=CodexBridgeConfig(),
        budget=BudgetLedger(path=tmp_path / "b.json"),
    )
    dirty_env = {
        "PATH": "/usr/bin:/bin",
        "HOME": "/home/antigravity",
        "OPENAI_API_KEY": "relay-key-ok",
        "OPENAI_BASE_URL": "https://relay.example/v1",
        "CODEX_MODEL": "o4-mini",
        "BINANCE_API_KEY": "SUPER_SECRET_BINANCE_KEY",
        "BINANCE_API_SECRET": "SUPER_SECRET_BINANCE_SECRET",
        "DISCORD_BOT_TOKEN": "SUPER_SECRET_DISCORD_BOT",
        "DISCORD_WEBHOOK_ALERTS": "https://discord.com/api/webhooks/secret",
        "GITHUB_TOKEN": "ghp_supersecret",
        "AWS_SECRET_ACCESS_KEY": "aws_supersecret",
    }
    clean = bridge.build_subprocess_env(base_env=dirty_env)
    assert clean["PATH"] == "/usr/bin:/bin"
    assert clean["OPENAI_API_KEY"] == "relay-key-ok"
    assert clean["OPENAI_BASE_URL"] == "https://relay.example/v1"
    for leaked_key in (
        "BINANCE_API_KEY",
        "BINANCE_API_SECRET",
        "DISCORD_BOT_TOKEN",
        "DISCORD_WEBHOOK_ALERTS",
        "GITHUB_TOKEN",
        "AWS_SECRET_ACCESS_KEY",
    ):
        assert leaked_key not in clean, f"Secret {leaked_key} leaked into Codex subprocess env!"


def test_r5_budget_cannot_be_bypassed_by_failures_date_spoofing_missing_usage_or_concurrency(tmp_path: Path) -> None:
    yesterday = _cst_day(-1)
    today = _cst_day(0)
    # 1. Repeated failing calls MUST still bill calls & trip max_daily_calls=2
    ledger = BudgetLedger(
        path=tmp_path / "fail_budget.json",
        max_daily_tokens=300_000,
        max_daily_calls=2,
        clock_fn=lambda: today,
    )

    def failing_runner(*args, **kwargs) -> SubprocessOutcome:
        return SubprocessOutcome(returncode=1, stdout="", stderr="upstream 502 error")

    bridge = CodexAgentBridge(config=CodexBridgeConfig(max_schema_retries=0), budget=ledger, subprocess_runner=failing_runner)
    for _ in range(2):
        with pytest.raises(CodexBridgeError):
            bridge.diagnose_bad_rollout(episode_id="R-FAIL", rollout_facts={"net_pnl_usdt": -1.0})

    # 3rd attempt MUST be blocked by BudgetExceededError (failed calls were billed!)
    with pytest.raises(BudgetExceededError, match="daily_call_cap_reached"):
        bridge.diagnose_bad_rollout(episode_id="R-FAIL-3", rollout_facts={"net_pnl_usdt": -1.0})

    # 2. Alternating caller date_cst CANNOT reset or bypass today's cap!
    ledger_dt = BudgetLedger(
        path=tmp_path / "spoof_budget.json",
        max_daily_tokens=300_000,
        max_daily_calls=1,
        clock_fn=lambda: yesterday,
    )
    ledger_dt.record_usage(tokens=1000, calls=1)
    # Even if caller passes a fake next-day date_cst, authoritative system clock still blocks!
    with pytest.raises(BudgetExceededError):
        ledger_dt.assert_within_budget(date_cst=today)

    # 3. Missing/zero token usage in turn.completed MUST fail closed (not bill 0!)
    zero_usage_ndjson = "\n".join([
        json.dumps({"type": "item.completed", "item": {"type": "agent_message", "text": "{}"}}),
        json.dumps({"type": "turn.completed", "usage": {}}),
    ])
    with pytest.raises(CodexBridgeError, match="usage|tokens"):
        decode_codex_ndjson(zero_usage_ndjson)

    # 4. Concurrent multi-thread writes under file lock MUST NOT lose updates
    conc_ledger = BudgetLedger(
        path=tmp_path / "conc_budget.json",
        max_daily_tokens=300_000,
        max_daily_calls=10,
        clock_fn=lambda: today,
    )
    threads = [
        threading.Thread(target=lambda: conc_ledger.record_usage(tokens=100, calls=1))
        for _ in range(8)
    ]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    st = conc_ledger.load()
    assert st.total_calls == 8
    assert st.total_tokens == 800

    # 5. Oversized single call (estimated prompt + output reserve > max_daily_tokens) MUST fail BEFORE calling model!
    tiny_ledger = BudgetLedger(
        path=tmp_path / "oversized_budget.json",
        max_daily_tokens=500,
        max_daily_calls=10,
        max_output_tokens_per_call=200,
        clock_fn=lambda: today,
    )
    invoked = {"n": 0}

    def _never_called(prompt: str, schema_text: str) -> ModelReply:
        invoked["n"] += 1
        return ModelReply(text="{}", input_tokens=10, output_tokens=10)

    with pytest.raises(BudgetExceededError, match="daily_token_cap_reached|exceed"):
        run_structured_diagnosis(
            episode_id="R-OVERSIZED",
            prompt_instruction="Diagnose rollout.",
            episode_payload={"blob": "X" * 4000},  # ~1000+ input tokens > 500 daily cap
            invoker=_never_called,
            budget=tiny_ledger,
            max_schema_retries=0,
        )
    assert invoked["n"] == 0, "Oversized single call invoked model instead of blocking pre-call!"
    assert tiny_ledger.load().total_calls == 0
    assert tiny_ledger.load().reserved_calls == 0


def test_r5_diagnosis_contract_uncertain_no_memory_rule_low_confidence_and_split_ingest(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    schema = AnswerSchema()

    # 1. uncertain MUST NOT carry a memory_rule
    diag_bad, err_bad = schema.parse(
        json.dumps({
            "cause": "uncertain",
            "confidence": 0.4,
            "explanation": "Unclear event.",
            "memory_rule": {"name": "x", "rule": "r", "why": "w", "how": "h"},
        }),
        episode_id="R-U1",
    )
    assert diag_bad is None
    assert err_bad is not None and "uncertain" in err_bad

    # 2. Low-confidence actionable cause (< 0.50) rejected
    diag_low, err_low = schema.parse(
        json.dumps({
            "cause": "algorithm",
            "confidence": 0.2,
            "explanation": "Wild guess.",
        }),
        episode_id="R-LOW",
    )
    assert diag_low is None
    assert err_low is not None and "confidence" in err_low

    # 3. Default secret leak detection blocks env secret in rollout payload automatically
    monkeypatch.setenv("BINANCE_API_SECRET", "my_super_secret_binance_key_999")
    today = _cst_day(0)
    ledger = BudgetLedger(path=tmp_path / "sec_budget.json", clock_fn=lambda: today)
    bridge = CodexAgentBridge(config=CodexBridgeConfig(), budget=ledger)
    with pytest.raises(DiagnosisContractError, match="forbidden"):
        bridge.diagnose_bad_rollout(
            episode_id="R-LEAK",
            rollout_facts={"note": "oops leaked my_super_secret_binance_key_999"},
        )

    # 4. Mode A split reply ingest validates strictly against AnswerSchema
    bundle_path = CodexAgentBridge.export_split_request_bundle(
        episode_id="R-SPLIT-VERIFY",
        rollout_facts={"symbol": "WIFUSDT", "net_pnl_usdt": -0.75},
        out_path=tmp_path / "req.json",
    )
    good_reply = json.dumps({
        "cause": "uncertain",
        "confidence": 0.35,
        "explanation": "Insufficient L2 evidence during flash wick.",
    })
    ingested = CodexAgentBridge.ingest_split_reply(bundle_path=bundle_path, reply_text=good_reply)
    assert ingested.status == "ok" and ingested.cause == "uncertain"

    bad_ingested = CodexAgentBridge.ingest_split_reply(
        bundle_path=bundle_path,
        reply_text='{"cause": "algorithm", "confidence": 0.1, "explanation": "guess"}',
    )
    assert bad_ingested.status == "invalid"
