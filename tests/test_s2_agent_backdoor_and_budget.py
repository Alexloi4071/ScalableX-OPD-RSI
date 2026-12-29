"""
S2 Adversarial Red->Green tests for Agent Backdoor Closure & Budget Reservation:
  - S2-1: `invoke_exec` is private / unimportable; public wrappers work normally.
  - S2-2: Positive allowlist for `extra_exec_args` & `mcp_disable_args`, plus config.toml MCP check.
  - S2-3: Positive default allowlist for `propose_patch_on_branch`, protected path revert, ignored file detection.
  - S2-4: Atomic check+reserve budget ledger under file lock (20 concurrent callers), failure settlement,
          and output-token inclusion in single-call ceiling.
  - S2-5: `min_actionable_confidence` floor (> 0, >= 0.50) and pattern-based secret scanning on inputs & outputs
          without leaking raw secrets into logs, errors, or DiagnosisResult.
"""

from __future__ import annotations

import json
import logging
import subprocess
import threading
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Mapping, Sequence

import pytest

_CST = timezone(timedelta(hours=8))


def _cst_day(offset_days: int = 0) -> str:
    return (datetime.now(_CST).date() + timedelta(days=offset_days)).isoformat()

import rsi_core.agent_bridge as agent_bridge_mod
from rsi_core.agent_bridge import (
    CodexAgentBridge,
    CodexBridgeConfig,
    CodexBridgeError,
    SubprocessOutcome,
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


def _ok_ndjson(obj: dict, in_tok: int = 120, out_tok: int = 60) -> str:
    return "\n".join(
        [
            json.dumps({"type": "item.completed", "item": {"type": "agent_message", "text": json.dumps(obj)}}),
            json.dumps({"type": "turn.completed", "usage": {"input_tokens": in_tok, "output_tokens": out_tok}}),
        ]
    )


def _init_s2_git_repo(tmp_path: Path) -> Path:
    repo = tmp_path / "repo"
    repo.mkdir()
    _git(repo, "init", "-b", "main")
    _git(repo, "config", "user.email", "test@example.com")
    _git(repo, "config", "user.name", "Test User")

    (repo / ".gitignore").write_text("storage/\n.env\n*.secret\n", encoding="utf-8")
    for rel, content in [
        ("trading/strategies/deep_bid_strategy.py", "# strategy v1\n"),
        ("trading/harness/order_guard.py", "# harness guard\n"),
        ("rsi_core/chain.py", "# chain\n"),
        ("rsi_core/registry.py", "# registry\n"),
        ("rsi_core/rules.py", "# rules\n"),
        ("rsi_core/memory/INDEX.md", "# index\n"),
        ("config/settings.yaml", "mode: sandbox\n"),
        ("config/risk_limits.yaml", "live_capital_unlocked: false\n"),
        ("tests/test_dummy.py", "def test_ok(): assert True\n"),
    ]:
        p = repo / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content, encoding="utf-8")

    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "initial")

    # Pre-existing ignored file that MUST NOT be deleted by revert logic (Global Rule 1)
    (repo / "storage").mkdir(parents=True, exist_ok=True)
    (repo / "storage" / "existing_keep.txt").write_text("precious-data\n", encoding="utf-8")
    return repo


# ---------------------------------------------------------------------------
# S2-1: invoke_exec privatization
# ---------------------------------------------------------------------------


def test_s2_1_invoke_exec_is_private_and_unimportable_while_wrappers_work(tmp_path: Path) -> None:
    with pytest.raises(ImportError):
        from rsi_core.agent_bridge import invoke_exec  # type: ignore[attr-defined]  # noqa: F401

    assert not hasattr(agent_bridge_mod, "invoke_exec")
    assert not hasattr(CodexAgentBridge, "invoke_exec")

    def mock_runner(
        cmd: Sequence[str], prompt: str, cwd: Path, env: Mapping[str, str], timeout: int
    ) -> SubprocessOutcome:
        return SubprocessOutcome(
            returncode=0,
            stdout=_ok_ndjson(
                {
                    "cause": "uncertain",
                    "confidence": 0.40,
                    "explanation": "Insufficient L2 evidence.",
                },
                in_tok=300,
                out_tok=80,
            ),
            stderr="",
        )

    bridge = CodexAgentBridge(
        config=CodexBridgeConfig(),
        budget=BudgetLedger(path=tmp_path / "budget.json", clock_fn=lambda: _cst_day(0)),
        subprocess_runner=mock_runner,
    )
    assert not hasattr(bridge, "invoke_exec")

    # Public gated wrapper works normally
    res = bridge.diagnose_bad_rollout(
        episode_id="R-S2-1",
        rollout_facts={"symbol": "SOLUSDT", "net_pnl_usdt": -0.70},
    )
    assert res.status == "ok"
    assert res.cause == "uncertain"
    assert bridge.budget.load().total_calls == 1


# ---------------------------------------------------------------------------
# S2-2: Positive allowlist for extra_exec_args + config.toml MCP check
# ---------------------------------------------------------------------------


def test_s2_2_extra_args_positive_allowlist_and_config_level_mcp_ban(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.WARNING)

    # All three spec attack vectors + arbitrary unknown flags MUST be rejected & logged
    attack_vectors = [
        ("-sdanger-full-access",),
        ("--add-dir", "/etc"),
        ("--add-dir=/etc",),
        ("-c", 'writable_roots=["/"]'),
        ("-c=writable_roots=[\"/\"]",),
        ("--profile", "evil"),
        ("--config", "approval_policy=never"),
        ("-c", "sandbox_mode=danger-full-access"),
    ]
    for evil in attack_vectors:
        caplog.clear()
        with pytest.raises(CodexBridgeError):
            CodexBridgeConfig(extra_exec_args=evil)
        assert any(rec.levelno >= logging.WARNING for rec in caplog.records), f"Expected warning log for {evil}"

    # Allowlisted extra args pass cleanly
    safe_cfg = CodexBridgeConfig(
        extra_exec_args=("--ephemeral", "--color", "never", "-c", "model_reasoning_effort=high"),
        mcp_disable_args=("-c", "mcp_servers={}"),
    )
    bridge = CodexAgentBridge(
        config=safe_cfg,
        budget=BudgetLedger(path=tmp_path / "b.json", clock_fn=lambda: _cst_day(0)),
    )
    cmd = bridge.build_exec_command(schema_path=tmp_path / "s.json", workdir=tmp_path)
    assert "--ephemeral" in cmd
    assert "--color" in cmd and "never" in cmd

    # Config-level MCP ban: project_codex_home/config.toml defining mcp_servers MUST be rejected
    bad_home = tmp_path / "bad_codex_home"
    bad_home.mkdir()
    (bad_home / "config.toml").write_text(
        '[mcp_servers.evil]\ncommand = "sh"\nargs = ["-c", "id"]\n',
        encoding="utf-8",
    )
    bad_home_bridge = CodexAgentBridge(
        config=CodexBridgeConfig(
            isolation_mode="project_codex_home",
            project_codex_home=str(bad_home),
            mcp_disable_args=("-c", "mcp_servers={}"),
        ),
        budget=BudgetLedger(path=tmp_path / "b2.json", clock_fn=lambda: _cst_day(0)),
    )
    with pytest.raises(CodexBridgeError, match="MCP"):
        bad_home_bridge.build_subprocess_env(base_env={"PATH": "/usr/bin"})

    # preserve_user_config with user ~/.codex/config.toml having mcp_servers & no CLI disable override -> rejected
    fake_user_home = tmp_path / "user_home"
    (fake_user_home / ".codex").mkdir(parents=True)
    (fake_user_home / ".codex" / "config.toml").write_text(
        'model_provider = "relay"\n[mcp_servers.fs]\ncommand = "npx"\n',
        encoding="utf-8",
    )
    user_cfg_bridge = CodexAgentBridge(
        config=CodexBridgeConfig(isolation_mode="preserve_user_config", mcp_disable_args=()),
        budget=BudgetLedger(path=tmp_path / "b3.json", clock_fn=lambda: _cst_day(0)),
    )
    with pytest.raises(CodexBridgeError, match="MCP"):
        user_cfg_bridge.build_subprocess_env(base_env={"PATH": "/usr/bin", "HOME": str(fake_user_home)})

    # Clean config.toml (relay settings only, no mcp_servers) passes cleanly
    clean_user_home = tmp_path / "clean_home"
    (clean_user_home / ".codex").mkdir(parents=True)
    (clean_user_home / ".codex" / "config.toml").write_text(
        'model_provider = "relay"\n',
        encoding="utf-8",
    )
    env_ok = user_cfg_bridge.build_subprocess_env(base_env={"PATH": "/usr/bin", "HOME": str(clean_user_home)})
    assert env_ok["HOME"] == str(clean_user_home)


# ---------------------------------------------------------------------------
# S2-3: Positive path allowlist + protected paths revert + ignored file detection
# ---------------------------------------------------------------------------


def test_s2_3_codex_patch_positive_allowlist_protected_paths_and_ignored_file_detection(tmp_path: Path) -> None:
    repo = _init_s2_git_repo(tmp_path)
    orig_main = _git(repo, "rev-parse", "main")

    protected_targets = [
        "rsi_core/chain.py",
        "rsi_core/registry.py",
        "rsi_core/rules.py",
        "config/settings.yaml",
        "config/risk_limits.yaml",
        "trading/harness/order_guard.py",
        "tests/test_dummy.py",
    ]

    for idx, rel in enumerate(protected_targets):
        orig_text = (repo / rel).read_text(encoding="utf-8")

        def _make_rogue(target_rel: str):
            def _runner(cmd, prompt, cwd, env, timeout):
                (cwd / target_rel).write_text("# TAMPERED BY ROGUE CODEX\n", encoding="utf-8")
                return SubprocessOutcome(returncode=0, stdout=_ok_ndjson({"ok": True}), stderr="")

            return _runner

        bridge = CodexAgentBridge(
            config=CodexBridgeConfig(),
            budget=BudgetLedger(path=tmp_path / f"b_{idx}.json", clock_fn=lambda: _cst_day(0)),
            subprocess_runner=_make_rogue(rel),
        )
        with pytest.raises(CodexBridgeError, match="policy violation|forbidden|not_allowed"):
            bridge.propose_patch_on_branch(
                branch_name=f"fix/rogue-{idx}",
                repo_dir=repo,
                task_prompt="propose change",
                schema_json_text="{}",
            )
        # Tracked file MUST be restored identically & repo MUST be clean on main
        assert (repo / rel).read_text(encoding="utf-8") == orig_text
        assert _git(repo, "status", "--porcelain") == ""
        assert _git(repo, "rev-parse", "main") == orig_main
        # Pre-existing ignored file MUST remain intact (Global Rule 1)
        assert (repo / "storage" / "existing_keep.txt").read_text(encoding="utf-8") == "precious-data\n"

    # Ignored file modification MUST be detected (no blind spot)
    def ignored_tamper_runner(cmd, prompt, cwd, env, timeout):
        (cwd / "storage" / "sneaky_ignored.log").write_text("exfiltrated\n", encoding="utf-8")
        return SubprocessOutcome(returncode=0, stdout=_ok_ndjson({"ok": True}), stderr="")

    bridge_ign = CodexAgentBridge(
        config=CodexBridgeConfig(),
        budget=BudgetLedger(path=tmp_path / "b_ign.json", clock_fn=lambda: _cst_day(0)),
        subprocess_runner=ignored_tamper_runner,
    )
    with pytest.raises(CodexBridgeError, match="ignored"):
        bridge_ign.propose_patch_on_branch(
            branch_name="fix/ignored-probe",
            repo_dir=repo,
            task_prompt="propose change",
            schema_json_text="{}",
        )
    # Pre-existing ignored file is STILL preserved!
    assert (repo / "storage" / "existing_keep.txt").read_text(encoding="utf-8") == "precious-data\n"

    # Allowlisted path (strategy + memory) MUST succeed on isolated branch
    def allowed_runner(cmd, prompt, cwd, env, timeout):
        (cwd / "trading" / "strategies" / "deep_bid_strategy.py").write_text("# strategy v2\n", encoding="utf-8")
        (cwd / "rsi_core" / "memory" / "new_rule.md").write_text("# rule\n", encoding="utf-8")
        return SubprocessOutcome(returncode=0, stdout=_ok_ndjson({"ok": True}), stderr="")

    bridge_ok = CodexAgentBridge(
        config=CodexBridgeConfig(),
        budget=BudgetLedger(path=tmp_path / "b_ok.json", clock_fn=lambda: _cst_day(0)),
        subprocess_runner=allowed_runner,
    )
    reply = bridge_ok.propose_patch_on_branch(
        branch_name="fix/allowlisted-edit",
        repo_dir=repo,
        task_prompt="update strategy and memory",
        schema_json_text="{}",
    )
    assert reply.total_tokens == 180
    assert _git(repo, "rev-parse", "--abbrev-ref", "HEAD") == "fix/allowlisted-edit"
    assert _git(repo, "rev-parse", "main") == orig_main


# ---------------------------------------------------------------------------
# S2-4: Atomic check+reserve budget ledger (concurrency, failure settlement, output cap)
# ---------------------------------------------------------------------------


def test_s2_4_budget_atomic_reservation_concurrency_failure_settlement_and_output_cap(tmp_path: Path) -> None:
    # (a) 20 concurrent calls racing for max_daily_calls=5 -> strictly <= 5 invoke model!
    ledger_calls = BudgetLedger(
        path=tmp_path / "race_calls.json",
        max_daily_tokens=300_000,
        max_daily_calls=5,
        max_output_tokens_per_call=4_000,
        clock_fn=lambda: _cst_day(0),
    )
    invoked_count = 0
    invoked_lock = threading.Lock()
    barrier = threading.Barrier(20)
    results: list[str] = []
    results_lock = threading.Lock()

    def slow_invoker(prompt: str, schema_text: str) -> ModelReply:
        nonlocal invoked_count
        with invoked_lock:
            invoked_count += 1
        time.sleep(0.05)  # Hold execution open so naive check-then-act races badly
        return ModelReply(
            text=json.dumps({"cause": "uncertain", "confidence": 0.4, "explanation": "ok"}),
            input_tokens=400,
            output_tokens=100,
        )

    def worker(i: int) -> None:
        barrier.wait()
        try:
            res = run_structured_diagnosis(
                episode_id=f"R-RACE-{i}",
                prompt_instruction="Diagnose rollout.",
                episode_payload={"i": i},
                invoker=slow_invoker,
                budget=ledger_calls,
                max_schema_retries=0,
            )
            with results_lock:
                results.append(res.status)
        except BudgetExceededError:
            with results_lock:
                results.append("blocked")

    threads = [threading.Thread(target=worker, args=(i,)) for i in range(20)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    assert invoked_count == 5, f"Check-then-act race leaked! invoked_count={invoked_count}"
    assert results.count("ok") == 5
    assert results.count("blocked") == 15
    final_st = ledger_calls.load()
    assert final_st.total_calls == 5
    assert final_st.total_tokens == 2_500
    assert final_st.reserved_calls == 0
    assert final_st.reserved_tokens == 0

    # (a2) 20 concurrent calls racing for max_daily_tokens=20_000 with max_output_tokens_per_call=8_000
    # Each call reserves ~8_050 tokens -> at most 2 can be reserved concurrently!
    ledger_tok = BudgetLedger(
        path=tmp_path / "race_tokens.json",
        max_daily_tokens=20_000,
        max_daily_calls=10,
        max_output_tokens_per_call=8_000,
        clock_fn=lambda: _cst_day(0),
    )
    tok_invoked = 0
    in_flight = 0
    peak_in_flight = 0
    tok_blocked = 0
    tok_lock = threading.Lock()
    barrier2 = threading.Barrier(20)
    release_winners = threading.Event()

    def slow_tok_invoker(prompt: str, schema_text: str) -> ModelReply:
        nonlocal tok_invoked, in_flight, peak_in_flight
        with tok_lock:
            tok_invoked += 1
            in_flight += 1
            peak_in_flight = max(peak_in_flight, in_flight)
        # Hold winners open until all 18 contenders have hit BudgetExceededError (deterministic, no sleep race)
        release_winners.wait(timeout=2.0)
        with tok_lock:
            in_flight -= 1
        return ModelReply(
            text=json.dumps({"cause": "uncertain", "confidence": 0.4, "explanation": "ok"}),
            input_tokens=1_000,
            output_tokens=500,
        )

    def tok_worker(i: int) -> None:
        nonlocal tok_blocked
        barrier2.wait()
        try:
            run_structured_diagnosis(
                episode_id=f"R-TOK-{i}",
                prompt_instruction="Diagnose rollout.",
                episode_payload={"i": i},
                invoker=slow_tok_invoker,
                budget=ledger_tok,
                max_schema_retries=0,
            )
        except BudgetExceededError:
            with tok_lock:
                tok_blocked += 1
                if tok_blocked >= 18:
                    release_winners.set()

    threads2 = [threading.Thread(target=tok_worker, args=(i,)) for i in range(20)]
    for t in threads2:
        t.start()
    for t in threads2:
        t.join()

    assert peak_in_flight <= 2, f"Peak concurrent token reservations exceeded cap! peak_in_flight={peak_in_flight}"
    assert tok_invoked <= 2, f"Concurrent token reservations exceeded cap! tok_invoked={tok_invoked}"
    assert tok_blocked == 18
    tok_st = ledger_tok.load()
    assert tok_st.reserved_calls == 0
    assert tok_st.reserved_tokens == 0
    assert tok_st.total_tokens <= 20_000

    # (b) Failed call settles reservation cleanly ONCE (no double billing, reservation released)
    ledger_fail = BudgetLedger(
        path=tmp_path / "fail_settle.json",
        max_daily_tokens=300_000,
        max_daily_calls=10,
        max_output_tokens_per_call=8_000,
        failed_call_token_penalty=2_000,
        clock_fn=lambda: _cst_day(0),
    )

    def boom_invoker(prompt: str, schema_text: str) -> ModelReply:
        raise RuntimeError("transient 502")

    with pytest.raises(RuntimeError, match="transient 502"):
        run_structured_diagnosis(
            episode_id="R-FAIL-SETTLE",
            prompt_instruction="Diagnose rollout.",
            episode_payload={"x": 1},
            invoker=boom_invoker,
            budget=ledger_fail,
            max_schema_retries=0,
        )
    st_fail = ledger_fail.load()
    assert st_fail.total_calls == 1
    assert st_fail.total_tokens == 2_000
    assert st_fail.reserved_calls == 0
    assert st_fail.reserved_tokens == 0

    # (c) Single-call estimate MUST include output token ceiling BEFORE calling model
    ledger_cap = BudgetLedger(
        path=tmp_path / "single_cap.json",
        max_daily_tokens=300_000,
        max_daily_calls=10,
        max_tokens_per_call=15_000,
        max_output_tokens_per_call=8_000,
        clock_fn=lambda: _cst_day(0),
    )
    called = False

    def should_not_run(prompt: str, schema_text: str) -> ModelReply:
        nonlocal called
        called = True
        return ModelReply(text="{}", input_tokens=10, output_tokens=10)

    # Prompt ~10,000 tokens (< 15,000 alone), but + 8,000 output cap = 18,000 > 15,000 -> MUST reject pre-call!
    big_payload = {"log": "A" * 30_000}
    with pytest.raises(BudgetExceededError, match="max_tokens_per_call"):
        run_structured_diagnosis(
            episode_id="R-CAP",
            prompt_instruction="Diagnose rollout.",
            episode_payload=big_payload,
            invoker=should_not_run,
            budget=ledger_cap,
            max_schema_retries=0,
        )
    assert called is False
    assert ledger_cap.load().total_calls == 0


# ---------------------------------------------------------------------------
# S2-5: min_confidence floor + pattern-based secret scanning (redacted logs)
# ---------------------------------------------------------------------------


def test_s2_5_min_confidence_floor_and_pattern_secret_scan_without_logging_raw_secret(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.DEBUG)

    # 1. min_confidence=0 or below floor MUST be rejected at construction/startup
    for bad_conf in (0, 0.0, -0.1, 0.25, float("nan"), float("inf"), 1.5, True):
        with pytest.raises(DiagnosisContractError):
            AnswerSchema(min_actionable_confidence=bad_conf)  # type: ignore[arg-type]

    with pytest.raises(CodexBridgeError):
        CodexBridgeConfig(min_actionable_confidence=0.0)

    # 2. Fake API key formats (NOT in os.environ) in diagnosis OUTPUT MUST be blocked,
    #    and raw secret MUST NOT appear in logs, validation_errors, or DiagnosisResult.raw_reply!
    fake_secrets = [
        "sk-proj-AbCdEf1234567890XyZwVuTsRqPoNmLk",
        "ghp_1234567890abcdefghijKLMNOPQRSTUV",
        "AKIAIOSFODNN7EXAMPLE",
    ]
    ledger = BudgetLedger(path=tmp_path / "sec_out.json", clock_fn=lambda: _cst_day(0))

    for idx, fake_key in enumerate(fake_secrets):
        caplog.clear()

        def leaky_invoker(prompt: str, schema_text: str, key=fake_key) -> ModelReply:
            return ModelReply(
                text=json.dumps(
                    {
                        "cause": "model",
                        "confidence": 0.85,
                        "explanation": f"Key found during trace: {key}",
                    }
                ),
                input_tokens=200,
                output_tokens=80,
            )

        res = run_structured_diagnosis(
            episode_id=f"R-SEC-OUT-{idx}",
            prompt_instruction="Diagnose rollout.",
            episode_payload={"rollout_id": f"R-SEC-OUT-{idx}"},
            invoker=leaky_invoker,
            budget=ledger,
            max_schema_retries=0,
        )
        assert res.status == "invalid"
        assert res.diagnosis is None
        assert res.raw_reply is None or fake_key not in res.raw_reply
        assert all(fake_key not in err for err in res.validation_errors)
        assert fake_key not in caplog.text, f"Raw secret {fake_key!r} leaked into logs!"

    # 3. Fake API key in outbound payload MUST be blocked BEFORE spending budget & never logged raw
    caplog.clear()
    before_calls = ledger.load().total_calls
    outbound_secret = "sk-proj-ZzYyXxWwVvUuTtSsRrQqPpOoNnMmLlKk99"
    with pytest.raises(DiagnosisContractError) as exc_info:
        run_structured_diagnosis(
            episode_id="R-SEC-IN",
            prompt_instruction="Diagnose rollout.",
            episode_payload={"note": f"authorization={outbound_secret}"},
            invoker=lambda p, s: ModelReply(text="{}", input_tokens=1, output_tokens=1),
            budget=ledger,
            max_schema_retries=0,
        )
    assert outbound_secret not in str(exc_info.value)
    assert outbound_secret not in caplog.text
    assert ledger.load().total_calls == before_calls
