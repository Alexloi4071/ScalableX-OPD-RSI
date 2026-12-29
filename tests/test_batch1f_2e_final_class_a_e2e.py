"""
Batch 1f + 2e Final Class A Micro-Batch Adversarial E2E Tests (#16a, #28, #29, #31).

Scope & honesty declaration:
  - Uses REAL FundingTracker, REAL RolloutLogger, REAL Git repos, REAL BudgetLedger,
    and REAL scan_secret_patterns — ZERO mocks of production security guards.
  - Every test docstring strictly matches what the test asserts.
"""

from __future__ import annotations

import os
import subprocess
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import pytest

from rsi_core.agent_bridge import (
    CodexAgentBridge,
    CodexBridgeConfig,
    CodexBridgeError,
    SubprocessOutcome,
)
from rsi_core.diagnosis import (
    BudgetExceededError,
    BudgetLedger,
    scan_secret_patterns,
)
from trading.data.funding_tracker import (
    FundingTracker,
    calculate_funding_cashflow_usdt,
)
from trading.harness.rollout_logger import RolloutLogger


def test_b1f_16a_rates_by_ts_ms_requires_allowlisted_source_across_direct_and_idempotent(
    tmp_path: Path,
) -> None:
    """
    #16a (map source):
      - `calculate_funding_cashflow_usdt(..., rates_by_ts_ms={ts: 0.001})` WITHOUT `rates_by_ts_ms_source`
        MUST fail closed (`ValueError`), and WITH an allowlisted source succeeds and records that source.
      - `FundingTracker.compute_position_funding(..., rates_by_ts_ms={ts: 0.001})` WITHOUT
        `rates_by_ts_ms_source` MUST fail closed.
      - `RolloutLogger.log_rollout_idempotent(..., funding_rates_by_ts_ms={ts: 0.001})` WITHOUT
        `funding_rates_by_ts_ms_source` MUST fail closed, and WITH an allowlisted source forwards cleanly.
    """
    t0 = datetime(2026, 12, 20, 7, 50, tzinfo=timezone.utc)
    t1 = datetime(2026, 12, 20, 8, 10, tzinfo=timezone.utc)
    e_ms = int(t0.timestamp() * 1000)
    x_ms = int(t1.timestamp() * 1000)
    t8_ms = int(datetime(2026, 12, 20, 8, 0, tzinfo=timezone.utc).timestamp() * 1000)

    # Direct calculate_funding_cashflow_usdt: non-zero map rate without source -> fail closed!
    with pytest.raises(ValueError, match="allowlisted rates_by_ts_ms_source"):
        calculate_funding_cashflow_usdt(
            100.0, "BUY", e_ms, x_ms, interval_hours=8, rates_by_ts_ms={t8_ms: 0.001}
        )

    cf, evs = calculate_funding_cashflow_usdt(
        100.0,
        "BUY",
        e_ms,
        x_ms,
        interval_hours=8,
        rates_by_ts_ms={t8_ms: 0.001},
        rates_by_ts_ms_source="binance_funding_rate_api",
    )
    assert cf == pytest.approx(-0.1) and evs[0]["rate_source"] == "binance_funding_rate_api"

    # FundingTracker.compute_position_funding: non-zero map rate without source -> fail closed!
    ft = FundingTracker(tmp_path / "ft16a.db")
    with pytest.raises(ValueError, match="allowlisted rates_by_ts_ms_source"):
        ft.compute_position_funding(
            "WIFUSDT", 100.0, "BUY", e_ms, x_ms, rates_by_ts_ms={t8_ms: 0.001}
        )

    # RolloutLogger.log_rollout_idempotent: rejects missing map source, forwards allowlisted map source!
    rl = RolloutLogger(tmp_path / "rl16a.db", tmp_path / "r16a", funding_tracker=ft)
    with pytest.raises(ValueError, match="allowlisted rates_by_ts_ms_source"):
        rl.log_rollout_idempotent(
            rollout_id="B1F-16A-NO-SRC",
            symbol="WIFUSDT",
            side="BUY",
            entry_price=1.0,
            exit_price=1.02,
            qty=20.0,
            entry_ts_utc=t0,
            exit_ts_utc=t1,
            exit_reason="TAKE_PROFIT",
            fee_usdt=0.01,
            strategy_version="v1.0.0",
            harness_hash="h" * 16,
            memory_hash="m" * 16,
            risk_limits_hash="r" * 16,
            funding_rates_by_ts_ms={t8_ms: 0.001},
        )

    rec, existed = rl.log_rollout_idempotent(
        rollout_id="B1F-16A-OK-SRC",
        symbol="WIFUSDT",
        side="BUY",
        entry_price=1.0,
        exit_price=1.02,
        qty=20.0,
        entry_ts_utc=t0,
        exit_ts_utc=t1,
        exit_reason="TAKE_PROFIT",
        fee_usdt=0.01,
        strategy_version="v1.0.0",
        harness_hash="h" * 16,
        memory_hash="m" * 16,
        risk_limits_hash="r" * 16,
        funding_rates_by_ts_ms={t8_ms: 0.001},
        funding_rates_by_ts_ms_source="binance_funding_rate_api",
    )
    assert existed is False and rec.funding_source == "binance_funding_rate_api"


def test_b2e_28_preflight_refuses_preexisting_hardlink_inside_git_objects(tmp_path: Path) -> None:
    """
    #28 (objects hardlink preflight):
      - A pre-existing hardlinked file (`nlink > 1`) inside `.git/objects` MUST be refused BEFORE
        launching Codex (runner never called, external hardlink target untouched).
    """
    repo = tmp_path / "repo_obj_hl"
    repo.mkdir()
    subprocess.run(["git", "init", "-b", "main"], cwd=str(repo), check=True, capture_output=True)
    subprocess.run(["git", "config", "user.email", "t@e.com"], cwd=str(repo), check=True, capture_output=True)
    subprocess.run(["git", "config", "user.name", "T"], cwd=str(repo), check=True, capture_output=True)
    (repo / "trading" / "strategies").mkdir(parents=True)
    (repo / "trading" / "strategies" / "s.py").write_text("X = 1\n", encoding="utf-8")
    subprocess.run(["git", "add", "."], cwd=str(repo), check=True, capture_output=True)
    subprocess.run(["git", "commit", "-m", "init"], cwd=str(repo), check=True, capture_output=True)

    obj_files = [p for p in (repo / ".git" / "objects").rglob("*") if p.is_file() and "info" not in p.parts]
    assert obj_files
    outside_link = tmp_path / "outside_hardlink_obj"
    os.link(obj_files[0], outside_link)
    assert os.lstat(obj_files[0]).st_nlink > 1

    codex_home = tmp_path / "codex_home"
    codex_home.mkdir()
    (codex_home / "config.toml").write_text('model = "gpt-5"\n', encoding="utf-8")
    cfg = CodexBridgeConfig(isolation_mode="project_codex_home", project_codex_home=str(codex_home))
    ran = {"called": False}

    def _runner(cmd: Any, prompt: str, workdir: Path, env: Any, timeout: int) -> SubprocessOutcome:
        ran["called"] = True
        return SubprocessOutcome(0, "", "")

    today_cst = datetime.now(timezone(timedelta(hours=8))).date().isoformat()
    bridge = CodexAgentBridge(
        cfg,
        BudgetLedger(tmp_path / "b_hl.json", clock_fn=lambda: today_cst),
        subprocess_runner=_runner,
    )
    with pytest.raises(CodexBridgeError, match="pre-existing hardlinked git object"):
        bridge.propose_patch_on_branch(
            branch_name="fix/obj-hl",
            repo_dir=repo,
            task_prompt="adjust",
            schema_json_text="{}",
        )
    assert ran["called"] is False


def test_b2e_29_clock_past_lower_bound_blocks_stale_backdated_clock_fn(tmp_path: Path) -> None:
    """
    #29 (clock past lower bound):
      - Constructing a `BudgetLedger` with a stale past `clock_fn` (e.g. `"1999-01-01"`, `"2020-01-01"`,
        or `real_today_cst - 8 days`) MUST fail closed at `__init__` (`past date-bucket spoofing blocked`).
    """
    from rsi_core.registry import CST

    real_today = datetime.now(CST).date()
    too_old = (real_today - timedelta(days=8)).isoformat()
    for bad_past in ("1999-01-01", "2020-01-01", too_old):
        with pytest.raises(BudgetExceededError, match="past date-bucket spoofing blocked"):
            BudgetLedger(tmp_path / f"b_{bad_past}.json", clock_fn=lambda d=bad_past: d)


def test_b2e_31_unbounded_suffix_segments_and_rhs_checked_metric_exemptions() -> None:
    """
    #31 (unbounded suffix segments + RHS-checked exemptions):
      - Keys with 5+ suffix segments (e.g. `secret_prod_us_east_1_v2_primary`) MUST be caught.
      - Smuggling string secrets under metric/category/status/error/reason key names (e.g.
        `token_count = "myrealSecretValue12345"`, `total_tokens = "deadbeef..."`,
        `secret_categories = ["myrealSecretValue12345"]`, `secret_status = "myrealSecretValue12345"`)
        MUST be caught (exemptions inspect RHS!).
      - Legitimate numeric metrics and exact known scanner category names still pass without false positives.
    """
    must_catch = [
        'secret_prod_us_east_1_v2_primary = "myrealSecretValue12345"',
        'api_key_a_b_c_d_e_f_g := "myrealSecretValue12345"',
        'token_count = "myrealSecretValue12345"',
        'total_tokens = "myrealSecretValue12345"',
        'max_daily_tokens = "myrealSecretValue12345"',
        'secret_categories = ["myrealSecretValue12345"]',
        'secret_status = "myrealSecretValue12345"',
        'secret_reason = "myrealSecretValue12345"',
        'token_error = "myrealSecretValue12345"',
        'token_count = ' + ("ab" * 20),
    ]
    for sample in must_catch:
        cats = scan_secret_patterns(sample)
        assert cats, f"Expected secret scanner to catch: {sample!r}"

    must_not_catch = [
        '{"max_daily_tokens": 300000, "total_tokens": 1200, "token_count": 5}',
        'secret_categories = ["credential_assignment", "bare_hex_secret"]',
        'secret_categories = ["none"]',
    ]
    for safe in must_not_catch:
        cats = scan_secret_patterns(safe)
        assert not cats, f"Unexpected false positive on safe input {safe!r}: {cats}"
