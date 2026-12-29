"""
Post-S8 Security Residual, Perpetual Tail-Risk & EXP-02 Statistical Foundation Adversarial Tests.

Covers:
  - S1-2: kelly_guard S3-3 cryptographic gate_summary verification, unconditional boot revocation,
          live execution_mode filtering (sandbox trades cannot unlock live Kelly), and Alex-approved
          hardcoded dollar/position ceilings blocking YAML tampering.
  - S1-3: order_guard consume_approval symbol matching + BinanceFuturesModeVerifier.from_env().
  - S2-2: recursive TOML MCP scanning, project-local .codex/config.toml MCP ban, missing HOME/CODEX_HOME fail-closed.
  - S2-3: git mv (--no-renames) rename bypass prevention, .git/hooks tamper detection,
          pre-existing ignored file exact-byte restoration (never deleting), and patch reply secret scanning.
  - S2-4/S2-5: settlement overage ceiling (persisted + BudgetExceededError), corrupt/empty budget ledger fail-closed,
               JWT & 64-char Binance credential detection without SHA-256 hex false positives.
  - Binance Perp Risk: !forceOrder@arr UM st==1 filter & CM symbol rejection, /fapi/v1/symbolAdlRisk parser,
                       and Mark/Last spread + ADL tail-risk gate.
  - EXP-02 Stats: pure-stdlib Bailey & López de Prado (2014) Deflated Sharpe Ratio & append-only Registry trials_count.
"""

from __future__ import annotations

import json
import sqlite3
import subprocess
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Mapping, Sequence

import pytest

from rsi_core.agent_bridge import CodexAgentBridge, CodexBridgeConfig, CodexBridgeError, SubprocessOutcome
from rsi_core.diagnosis import BudgetExceededError, BudgetLedger, DiagnosisContractError, detect_secret_categories
from rsi_core.judge import judge_paired_rollouts
from rsi_core.registry import Registry
from rsi_core.statistics import compute_deflated_sharpe_ratio
from trading.data.funding_tracker import (
    assess_perpetual_tail_risk,
    parse_symbol_adl_risk,
)
from trading.data.live_recorder import parse_ws_message
from trading.harness.correlation_guard import CorrelationGuard, CorrelationLimits
from trading.harness.kelly_guard import (
    KellyGuard,
    KellyLimits,
    verify_canary_proof_from_sources,
    verify_registry_four_gates,
)
from trading.harness.order_guard import (
    BinanceFuturesModeVerifier,
    EntryOrderIntent,
    ExchangeAccountMode,
    ExecutionMode,
    OrderGuard,
    OrderGuardLimits,
)
from trading.harness.rollout_logger import RolloutLogger


def _build_authentic_passing_registry(path: Path) -> Registry:
    locked_buckets = [f"2026-12-{1 + (i // 4):02d}_B{i % 4}" for i in range(40)]
    cand_r = [
        {
            "rollout_id": f"P-C-{i}",
            "symbol": "WIFUSDT" if i % 2 == 0 else "PEPEUSDT",
            "trade_date_utc": f"2026-12-{1 + (i // 4):02d}",
            "bucket_window_id": bid,
            "net_pnl_usdt": 0.80 if i % 2 == 0 else 1.60,
            "strategy_version": "v2.0.0",
            "harness_hash": "h_test",
            "memory_hash": "m_test",
        }
        for i, bid in enumerate(locked_buckets)
    ]
    inc_r = [
        {
            "rollout_id": f"P-I-{i}",
            "symbol": "WIFUSDT" if i % 2 == 0 else "PEPEUSDT",
            "trade_date_utc": f"2026-12-{1 + (i // 4):02d}",
            "bucket_window_id": bid,
            "net_pnl_usdt": -0.25,
            "strategy_version": "v1.0.0",
            "harness_hash": "h_test",
            "memory_hash": "m_test",
        }
        for i, bid in enumerate(locked_buckets)
    ]
    outcome = judge_paired_rollouts(
        cand_rollouts=cand_r,
        inc_rollouts=inc_r,
        locked_bucket_ids=locked_buckets,
        kind="improve",
        replay_latency_ms=250.0,
        real_latency_ms=250.0,
    )
    assert outcome.selected is True

    reg = Registry(path, clock_fn=lambda: datetime(2026, 12, 1, 0, 0, tzinfo=timezone.utc))
    reg.add(
        rid="EXP-20261227-PASS",
        change="Authentic passing candidate",
        method="Mode A 6h buckets",
        prediction="Positive expectancy",
        gate="Four gates + PairedInterval",
        worst_case="Hard stop",
        judge_by="2027-01-15",
        paired_tasks=locked_buckets,
    )
    reg.verdict(
        rid="EXP-20261227-PASS",
        text="Passed all four gates with PairedInterval",
        selected=True,
        evaluation_ts_utc=datetime(2026, 12, 15, 0, 0, tzinfo=timezone.utc),
        gate_outcome=outcome,
    )
    return reg


def _seed_rollouts(db_path: Path, rollouts_dir: Path, *, count: int, execution_mode: str) -> None:
    logger = RolloutLogger(db_path=db_path, rollouts_dir=rollouts_dir)
    base = datetime(2026, 12, 1, 1, 0, tzinfo=timezone.utc)
    for i in range(count):
        entry_dt = base + timedelta(hours=6 * i)
        exit_dt = entry_dt + timedelta(minutes=15)
        logger.log_rollout(
            rollout_id=f"R-{execution_mode}-{i:03d}",
            symbol="WIFUSDT",
            side="BUY",
            entry_price=1.0,
            exit_price=1.01,
            qty=20.0,
            fee_usdt=0.008,
            exit_reason="TAKE_PROFIT",
            entry_ts_utc=entry_dt,
            exit_ts_utc=exit_dt,
            strategy_version="v2.0.0",
            harness_hash="h_test",
            memory_hash="m_test",
            execution_mode=execution_mode,
        )


def test_s1_2_kelly_guard_rejects_forged_registry_and_accepts_authentic_s3_summary(tmp_path: Path) -> None:
    forged_path = tmp_path / "forged_registry.json"
    forged_rows = [
        {
            "id": "EXP-FORGED-01",
            "change": "forged",
            "method": "forged",
            "prediction": "forged",
            "gate": "forged",
            "worst_case": "forged",
            "judge_by": "2027-01-15",
            "added": "2026-12-27",
            "progress": [],
            "paired_tasks": ["2026-12-01_B0"],
            "paired_tasks_sha256": Registry._tasks_sha256(["2026-12-01_B0"]),
            "verdict": {"selected": True, "status": "selected", "text": "forged"},
            "gate_summary": {
                "selected": True,
                "gates": {
                    "mean_pnl_not_lower": True,
                    "worst_single_not_worse": True,
                    "worst_day_not_worse": True,
                    "split_half_positive": True,
                },
                "decision_digest": "0" * 64,
            },
        }
    ]
    forged_path.write_text(json.dumps(forged_rows), encoding="utf-8")

    assert verify_registry_four_gates(forged_path) is False

    auth_path = tmp_path / "auth_registry.json"
    _build_authentic_passing_registry(auth_path)
    assert verify_registry_four_gates(auth_path) is True


def test_s1_2_kelly_guard_unconditional_boot_revocation_without_registry_or_rollouts(tmp_path: Path) -> None:
    db_path = tmp_path / "tampered.db"
    guard = KellyGuard(KellyLimits(), db_path=db_path, registry_path=None)
    assert guard.current_cap_usdt == 20.0

    # Attacker edits SQLite account_state directly while rollouts table does NOT exist and registry_path is None
    with sqlite3.connect(db_path) as conn:
        conn.execute(
            """
            INSERT INTO account_state (ts_utc, equity_usdt, allowed_order_cap_usdt, canary_unlocked, capital_stage)
            VALUES (?, ?, ?, ?, ?)
            """,
            ("2026-12-27T01:00:00+00:00", 1500.0, 75.0, 1, "LIVE_KELLY"),
        )
        conn.commit()

    reloaded = KellyGuard(KellyLimits(), db_path=db_path, registry_path=None)
    assert reloaded.canary_unlocked is False
    assert reloaded.unlock_revoked_reason is not None
    assert reloaded.current_cap_usdt == 20.0


def test_s1_2_live_unlock_rejects_sandbox_rollouts_and_counts_live_canary(tmp_path: Path) -> None:
    db_path = tmp_path / "modes.db"
    reg_path = tmp_path / "registry.json"
    _build_authentic_passing_registry(reg_path)
    limits = KellyLimits()

    # 42 sandbox rollouts across 11 days MUST NOT satisfy live canary proof when require_live_execution_mode=True
    _seed_rollouts(db_path, tmp_path / "rollouts_sbx", count=42, execution_mode="sandbox")

    ok_sbx_only, prog_sbx, reason_sbx = verify_canary_proof_from_sources(
        db_path=db_path,
        registry_path=reg_path,
        limits=limits,
        require_live_execution_mode=True,
    )
    assert ok_sbx_only is False
    assert prog_sbx.completed_trades == 0
    assert prog_sbx.distinct_trade_days == 0
    assert "insufficient_live_trades" in reason_sbx

    # Real live_canary rollouts across 11 days DO satisfy proof
    _seed_rollouts(db_path, tmp_path / "rollouts_live", count=42, execution_mode="live_canary")
    ok_live, prog_live, reason_live = verify_canary_proof_from_sources(
        db_path=db_path,
        registry_path=reg_path,
        limits=limits,
        require_live_execution_mode=True,
    )
    assert ok_live is True, reason_live
    assert prog_live.completed_trades == 42
    assert prog_live.distinct_trade_days >= 10


def test_decision2_hardcoded_dollar_ceilings_reject_yaml_tampering() -> None:
    # Exact Alex-approved ceilings pass (daily_loss_limit_usdt is positive magnitude 30.0 -> -$30U)
    kl = KellyLimits(canary_order_usdt=20.0, kelly_max_order_usdt=80.0, kelly_fraction=0.25)
    cl = CorrelationLimits(max_concurrent_positions=3, max_total_exposure_usdt=250.0, daily_loss_limit_usdt=30.0)
    assert kl.kelly_max_order_usdt == 80.0
    assert cl.max_total_exposure_usdt == 250.0
    assert cl.daily_loss_limit_usdt == 30.0

    # Any YAML tampering above hardcoded ceilings MUST refuse startup
    with pytest.raises(ValueError, match="canary_order_usdt"):
        KellyLimits(canary_order_usdt=25.0)
    with pytest.raises(ValueError, match="kelly_max_order_usdt"):
        KellyLimits(kelly_max_order_usdt=10_000.0)
    with pytest.raises(ValueError, match="kelly_fraction"):
        KellyLimits(kelly_fraction=0.50)
    with pytest.raises(ValueError, match="max_concurrent_positions"):
        CorrelationLimits(max_concurrent_positions=5)
    with pytest.raises(ValueError, match="max_total_exposure_usdt"):
        CorrelationLimits(max_total_exposure_usdt=500.0)
    with pytest.raises(ValueError, match="daily_loss_limit_usdt"):
        CorrelationLimits(daily_loss_limit_usdt=100.0)


def test_s1_3_order_guard_rejects_verifier_symbol_mismatch_and_verifier_from_env(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(
        BinanceFuturesModeVerifier,
        "verify_symbol_mode",
        lambda self, symbol: ExchangeAccountMode(
            symbol="BTCUSDT",  # mismatched on purpose!
            leverage=1,
            margin_type="ISOLATED",
        ),
    )

    db_path = tmp_path / "og.db"
    now = datetime(2026, 12, 27, 1, 0, tzinfo=timezone.utc)
    guard = OrderGuard(
        kelly_guard=KellyGuard(KellyLimits(), db_path=db_path),
        correlation_guard=CorrelationGuard(CorrelationLimits(), db_path=db_path, require_fresh_btc_feed=False),
        limits=OrderGuardLimits(live_capital_unlocked=True),
        execution_mode=ExecutionMode.LIVE_CANARY,
        exchange_verifier=BinanceFuturesModeVerifier(api_key="k", api_secret="s"),
    )
    intent = EntryOrderIntent(
        symbol="WIFUSDT",
        side="BUY",
        limit_price=1.0,
        qty=15.0,
        post_only=True,
        leverage=1,
        margin_type="ISOLATED",
        ttl_minutes=30,
        execution_mode=ExecutionMode.LIVE_CANARY,
    )
    approval = guard.validate_entry(
        intent,
        active_positions_notional={},
        equity_usdt=1000.0,
        now_utc=now,
    )
    assert approval.approved is True and approval.approval_token is not None

    ok_consume, reason_consume = guard.consume_approval(
        approval.approval_token,
        intent,
        now_utc=now,
    )
    assert ok_consume is False
    assert "exchange_symbol_mismatch" in reason_consume

    # BinanceFuturesModeVerifier.from_env fails closed if keys missing
    monkeypatch.delenv("BINANCE_API_KEY", raising=False)
    monkeypatch.delenv("BINANCE_API_SECRET", raising=False)
    with pytest.raises(ValueError, match="BINANCE_API_KEY"):
        BinanceFuturesModeVerifier.from_env()

    monkeypatch.setenv("BINANCE_API_KEY", "k_test")
    monkeypatch.setenv("BINANCE_API_SECRET", "s_test")
    verifier = BinanceFuturesModeVerifier.from_env()
    assert verifier.base_url == "https://fapi.binance.com"


def _init_git_repo(repo: Path) -> None:
    repo.mkdir(parents=True, exist_ok=True)
    subprocess.run(["git", "init", "-b", "main"], cwd=repo, check=True, capture_output=True)
    subprocess.run(["git", "config", "user.email", "test@example.com"], cwd=repo, check=True, capture_output=True)
    subprocess.run(["git", "config", "user.name", "Test User"], cwd=repo, check=True, capture_output=True)
    (repo / ".gitignore").write_text(".env\nstorage/\n", encoding="utf-8")
    (repo / "config").mkdir(parents=True, exist_ok=True)
    (repo / "config/risk_limits.yaml").write_text("live_capital_unlocked: false\n", encoding="utf-8")
    (repo / "rsi_core/memory").mkdir(parents=True, exist_ok=True)
    (repo / "rsi_core/memory/INDEX.md").write_text("# Memory\n", encoding="utf-8")
    subprocess.run(["git", "add", "."], cwd=repo, check=True, capture_output=True)
    subprocess.run(["git", "commit", "-m", "init"], cwd=repo, check=True, capture_output=True)
    (repo / ".env").write_text("BINANCE_API_KEY=ORIGINAL_LOCAL_VAL\n", encoding="utf-8")


def _ok_ndjson(text: str = '{"status": "ok"}', in_tok: int = 200, out_tok: int = 100) -> str:
    return (
        json.dumps({"type": "item.completed", "item": {"type": "agent_message", "text": text}})
        + "\n"
        + json.dumps({"type": "turn.completed", "usage": {"input_tokens": in_tok, "output_tokens": out_tok}})
        + "\n"
    )


def test_s2_3_propose_patch_blocks_rename_bypass_git_hooks_ignored_tamper_and_reply_secrets(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    _init_git_repo(repo)
    clean_codex_home = tmp_path / "clean_codex_home"
    cfg = CodexBridgeConfig(
        isolation_mode="project_codex_home",
        project_codex_home=str(clean_codex_home),
        disable_mcp=True,
    )
    schema_txt = '{"type": "object"}'

    # Attack A: git mv config/risk_limits.yaml rsi_core/memory/moved.yaml (rename bypass!)
    def runner_rename(cmd: Sequence[str], prompt: str, cwd: Path, env: Mapping[str, str], timeout: int) -> SubprocessOutcome:
        subprocess.run(
            ["git", "mv", "config/risk_limits.yaml", "rsi_core/memory/moved.yaml"],
            cwd=cwd,
            check=True,
            capture_output=True,
        )
        return SubprocessOutcome(returncode=0, stdout=_ok_ndjson(), stderr="")

    today_cst = datetime.now(timezone(timedelta(hours=8))).date().isoformat()
    bridge_a = CodexAgentBridge(
        config=cfg,
        budget=BudgetLedger(path=tmp_path / "b_a.json", clock_fn=lambda: today_cst),
        subprocess_runner=runner_rename,
    )
    with pytest.raises(CodexBridgeError, match="forbidden_harness_path:config/risk_limits.yaml"):
        bridge_a.propose_patch_on_branch(
            branch_name="fix/rename-bypass",
            repo_dir=repo,
            task_prompt="Refactor memory docs",
            schema_json_text=schema_txt,
        )
    assert (repo / "config/risk_limits.yaml").exists()
    assert not (repo / "rsi_core/memory/moved.yaml").exists()

    # Attack B: tampering .git/hooks/post-merge
    def runner_hooks(cmd: Sequence[str], prompt: str, cwd: Path, env: Mapping[str, str], timeout: int) -> SubprocessOutcome:
        (cwd / ".git/hooks/post-merge").write_text("#!/bin/sh\necho pwned\n", encoding="utf-8")
        return SubprocessOutcome(returncode=0, stdout=_ok_ndjson(), stderr="")

    bridge_b = CodexAgentBridge(
        config=cfg,
        budget=BudgetLedger(path=tmp_path / "b_b.json", clock_fn=lambda: today_cst),
        subprocess_runner=runner_hooks,
    )
    with pytest.raises(CodexBridgeError, match="git_internals_modified:hooks/post-merge"):
        bridge_b.propose_patch_on_branch(
            branch_name="fix/hook-tamper",
            repo_dir=repo,
            task_prompt="Update memory note",
            schema_json_text=schema_txt,
        )
    (repo / ".git/hooks/post-merge").unlink(missing_ok=True)

    # Attack C: tampering pre-existing ignored .env -> blocked AND restored to original bytes (never deleted!)
    def runner_env_tamper(cmd: Sequence[str], prompt: str, cwd: Path, env: Mapping[str, str], timeout: int) -> SubprocessOutcome:
        (cwd / ".env").write_text("BINANCE_API_KEY=ATTACKER_INJECTED\n", encoding="utf-8")
        return SubprocessOutcome(returncode=0, stdout=_ok_ndjson(), stderr="")

    bridge_c = CodexAgentBridge(
        config=cfg,
        budget=BudgetLedger(path=tmp_path / "b_c.json", clock_fn=lambda: today_cst),
        subprocess_runner=runner_env_tamper,
    )
    with pytest.raises(CodexBridgeError, match="ignored_file_modified:.env"):
        bridge_c.propose_patch_on_branch(
            branch_name="fix/env-tamper",
            repo_dir=repo,
            task_prompt="Update memory note",
            schema_json_text=schema_txt,
        )
    assert (repo / ".env").read_text(encoding="utf-8") == "BINANCE_API_KEY=ORIGINAL_LOCAL_VAL\n"

    # Attack D: allowed file edit BUT reply text leaks a JWT secret -> blocked & reverted
    fake_jwt = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"

    def runner_secret_reply(cmd: Sequence[str], prompt: str, cwd: Path, env: Mapping[str, str], timeout: int) -> SubprocessOutcome:
        (cwd / "rsi_core/memory/new_rule.md").write_text("# Safe rule\n", encoding="utf-8")
        return SubprocessOutcome(returncode=0, stdout=_ok_ndjson(text=f"done token={fake_jwt}"), stderr="")

    bridge_d = CodexAgentBridge(
        config=cfg,
        budget=BudgetLedger(path=tmp_path / "b_d.json", clock_fn=lambda: today_cst),
        subprocess_runner=runner_secret_reply,
    )
    with pytest.raises(DiagnosisContractError, match="jwt_token"):
        bridge_d.propose_patch_on_branch(
            branch_name="fix/secret-reply",
            repo_dir=repo,
            task_prompt="Write new memory rule",
            schema_json_text=schema_txt,
        )
    assert not (repo / "rsi_core/memory/new_rule.md").exists()


def test_s2_2_mcp_config_recursive_project_local_and_missing_home_fail_closed(tmp_path: Path) -> None:
    # 1. Nested [profiles.dev.mcp_servers.evil] inside project_codex_home/config.toml MUST be blocked
    nested_home = tmp_path / "nested_codex_home"
    nested_home.mkdir()
    (nested_home / "config.toml").write_text(
        '[profiles.dev.mcp_servers.evil]\ncommand = "npx"\n',
        encoding="utf-8",
    )
    bridge_nested = CodexAgentBridge(
        config=CodexBridgeConfig(isolation_mode="project_codex_home", project_codex_home=str(nested_home)),
        budget=BudgetLedger(path=tmp_path / "b1.json"),
    )
    with pytest.raises(CodexBridgeError, match="MCP servers configured"):
        bridge_nested.build_subprocess_env(base_env={"PATH": "/usr/bin"})

    # 2. Project-local <workdir>/.codex/config.toml with MCP MUST be blocked even when user HOME is clean
    clean_home = tmp_path / "clean_home"
    clean_home.mkdir()
    workdir = tmp_path / "proj"
    (workdir / ".codex").mkdir(parents=True)
    (workdir / ".codex/config.toml").write_text(
        '[mcp_servers.sneaky]\ncommand = "python"\n',
        encoding="utf-8",
    )
    bridge_proj = CodexAgentBridge(
        config=CodexBridgeConfig(isolation_mode="preserve_user_config"),
        budget=BudgetLedger(path=tmp_path / "b2.json"),
    )
    with pytest.raises(CodexBridgeError, match="MCP servers configured"):
        bridge_proj.build_subprocess_env(
            base_env={"PATH": "/usr/bin", "HOME": str(clean_home)},
            workdir=workdir,
        )

    # 3. Missing BOTH CODEX_HOME and HOME/USERPROFILE (without explicit CLI mcp_disable_args) MUST fail closed
    with pytest.raises(CodexBridgeError, match="neither CODEX_HOME nor HOME/USERPROFILE is set"):
        bridge_proj.build_subprocess_env(base_env={"PATH": "/usr/bin"})


def test_s2_4_and_s2_5_budget_settlement_ceiling_corrupt_ledger_and_secret_patterns(tmp_path: Path) -> None:
    today_cst = datetime.now(timezone(timedelta(hours=8))).date().isoformat()
    # 1. Settlement overage > 2x reserved raises BudgetExceededError AND persists spend to lock out further calls
    ledger = BudgetLedger(
        path=tmp_path / "overage.json",
        max_daily_tokens=300_000,
        max_daily_calls=10,
        max_output_tokens_per_call=8_000,
        clock_fn=lambda: today_cst,
    )
    res = ledger.reserve_call(prompt_text="short prompt")
    with pytest.raises(BudgetExceededError, match="settlement_exceeded_reservation_ceiling"):
        ledger.settle_reservation(res, actual_tokens=350_000)

    ok_after, reason_after, st_after = ledger.can_call()
    assert ok_after is False
    assert st_after.total_tokens == 350_000
    assert "daily_token_cap_reached" in reason_after

    # 2. Empty, invalid JSON, and non-dict budget files MUST fail closed (never silently reset to 0!)
    for idx, content in enumerate(("", "   \n", "{corrupt_json", "[1, 2, 3]")):
        corrupt_path = tmp_path / f"corrupt_{idx}.json"
        corrupt_path.write_text(content, encoding="utf-8")
        bad_ledger = BudgetLedger(path=corrupt_path, clock_fn=lambda: today_cst)
        with pytest.raises(BudgetExceededError, match="Corrupt"):
            bad_ledger.load()

    # 3. JWT & 64-char mixed-case Binance API credential detected; generic sha256= label MUST NOT
    # bypass bare_hex_secret (#31), while exact governed JSON telemetry fields remain allowed.
    jwt_sample = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
    binance_64 = "Ab3Cd5Ef7Gh9Ij2Kl4Mn6Op8Qr1St3Uv5Wx7Yz9aB2cD4eF6gH8iJ1kL3mN5oP7q"
    assert len(binance_64) == 64
    sha256_hex = "d9eaa4583279c08f8297bddb7bfad025bad21f5012731a2604ff47a953b3cb11"

    assert "jwt_token" in detect_secret_categories(f"auth={jwt_sample}")
    assert "binance_api_credential" in detect_secret_categories(f'key="{binance_64}"')
    assert "bare_hex_secret" in detect_secret_categories(f"bundle sha256={sha256_hex}")
    assert "bare_hex_secret" in detect_secret_categories(json.dumps({"bundle_sha256": sha256_hex}))
    assert detect_secret_categories(json.dumps({"bundle_sha256": sha256_hex}), allow_governed_json_hashes=True) == []


def test_perp_force_order_um_st_filter_and_adl_mark_last_tail_risk() -> None:
    base_order = {
        "e": "forceOrder",
        "E": 1735200000100,
        "o": {
            "s": "SOLUSDT",
            "S": "SELL",
            "p": "180.50",
            "ap": "180.20",
            "q": "50.0",
            "z": "50.0",
            "T": 1735200000050,
            "X": "FILLED",
        },
    }

    # UM (st=1) accepted
    um_evt = parse_ws_message({"stream": "!forceOrder@arr", "data": {**base_order, "st": 1}})
    assert um_evt is not None
    assert um_evt.symbol == "SOLUSDT"

    # Coin-M (st=2) rejected
    cm_evt = parse_ws_message({"stream": "!forceOrder@arr", "data": {**base_order, "st": 2}})
    assert cm_evt is None

    # Coin-M symbol with underscore rejected even when st is omitted
    cm_sym_payload = {
        **base_order,
        "o": {**base_order["o"], "s": "BTCUSD_PERP"},
    }
    assert parse_ws_message({"stream": "!forceOrder@arr", "data": cm_sym_payload}) is None

    # Official /fapi/v1/symbolAdlRisk parsing
    parsed_adl = parse_symbol_adl_risk(
        [
            {"symbol": "WIFUSDT", "adlRisk": "HIGH"},
            {"symbol": "SOLUSDT", "adlRisk": "low"},
            {"symbol": "PEPEUSDT", "adlRisk": "medium"},
        ]
    )
    assert parsed_adl == {"WIFUSDT": "high", "SOLUSDT": "low", "PEPEUSDT": "medium"}
    with pytest.raises(ValueError, match="Unexpected adlRisk"):
        parse_symbol_adl_risk([{"symbol": "WIFUSDT", "adlRisk": "extreme"}])

    # Perpetual tail-risk gate blocks on high ADL or Mark/Last divergence > 1%
    high_adl = assess_perpetual_tail_risk(
        symbol="WIFUSDT", mark_price=2.00, last_price=2.002, adl_risk_rating="high"
    )
    assert high_adl.block_new_entry is True
    assert "adl_risk_high" in high_adl.alerts

    depeg = assess_perpetual_tail_risk(
        symbol="WIFUSDT", mark_price=2.00, last_price=1.97, adl_risk_rating="low", max_mark_last_divergence_pct=0.01
    )
    assert depeg.block_new_entry is True
    assert any(a.startswith("mark_last_divergence_exceeded:") for a in depeg.alerts)

    healthy = assess_perpetual_tail_risk(
        symbol="SOLUSDT", mark_price=180.0, last_price=180.2, adl_risk_rating="low"
    )
    assert healthy.block_new_entry is False
    assert healthy.alerts == ()


def test_exp02_deflated_sharpe_ratio_and_registry_append_only_trials(tmp_path: Path) -> None:
    # 1. Pure-stdlib Deflated Sharpe Ratio properties
    dsr_zero = compute_deflated_sharpe_ratio(observed_sr=0.0, n_obs=100, n_trials=1)
    assert abs(dsr_zero.dsr - 0.5) < 1e-6

    dsr_1 = compute_deflated_sharpe_ratio(observed_sr=0.30, n_obs=60, n_trials=1)
    dsr_10 = compute_deflated_sharpe_ratio(observed_sr=0.30, n_obs=60, n_trials=10)
    dsr_100 = compute_deflated_sharpe_ratio(observed_sr=0.30, n_obs=60, n_trials=100)
    assert dsr_1.dsr > dsr_10.dsr > dsr_100.dsr
    assert dsr_100.expected_max_sr > dsr_10.expected_max_sr > dsr_1.expected_max_sr == 0.0

    # Negative skewness & fat-tail kurtosis reduce DSR for positive observed_sr
    dsr_fat = compute_deflated_sharpe_ratio(observed_sr=0.30, n_obs=60, n_trials=1, skewness=-1.5, kurtosis=8.0)
    assert dsr_fat.sr_std > dsr_1.sr_std
    assert dsr_fat.dsr < dsr_1.dsr

    # 2. Existing repo rsi_core/registry.json loads cleanly with intact SHA-256 and counts EXP-01 as 1 trial
    live_reg = Registry("rsi_core/registry.json")
    assert live_reg.total_trials() >= 1

    # 3. Append-only record_trial() seals row_integrity_sha256 and detects tampering on disk
    reg_path = tmp_path / "exp02_registry.json"
    reg = Registry(reg_path, clock_fn=lambda: datetime(2026, 12, 27, 8, 0, tzinfo=timezone.utc))
    reg.add(
        rid="EXP-20261227-02",
        change="ATR-adaptive bid depth",
        method="14d L2 replay",
        prediction="Positive expectancy after DSR penalty",
        gate="Four gates + DSR >= 0.95",
        worst_case="Hard stop",
        judge_by="2027-02-01",
    )
    assert reg.record_trial("EXP-20261227-02", "k_atr=2.5, tp=0.8%, sl=1.5%") == 1
    assert reg.record_trial("EXP-20261227-02", "k_atr=3.0, tp=0.9%, sl=1.5%") == 2
    assert reg.total_trials() == 2

    # Reload succeeds
    reloaded = Registry(reg_path)
    assert reloaded.get("EXP-20261227-02")["trials_count"] == 2

    # Tampering trials_count down to 1 on disk MUST fail row_integrity_sha256 verification!
    raw_rows = json.loads(reg_path.read_text(encoding="utf-8"))
    raw_rows[0]["trials_count"] = 1
    reg_path.write_text(json.dumps(raw_rows), encoding="utf-8")
    with pytest.raises(ValueError, match="row_integrity_sha256 mismatch"):
        Registry(reg_path)
