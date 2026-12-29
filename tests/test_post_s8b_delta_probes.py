"""
Post-S8b Adversarial Probe Tests directly replicating every verified finding in VERIFICATION_a9ee3a9:
  1. Settlement overage regression: BudgetExceededError on settle_reservation MUST NOT skip Step 4
     audit/revert; protected file edits AND injected .git/hooks/* MUST be rolled back while billing spend.
  2. Patch written file content secret scan + prefixed env var (BINANCE_API_SECRET=) & JSON secret patterns.
  3. MCP dedup strictness OR-merge: when primary_path == <workdir>/.codex/config.toml, strict mode wins.
  4. Forged BudgetReservation mismatch + negative ledger counters fail-closed + record_usage validation.
  5. execution_mode propagated end-to-end: StrategyExecutionCoordinator.finalize_exit ->
     RolloutLogger.log_rollout_idempotent -> SQLite & get_rollout(), with strict enum validation.
  6. Kelly empty inputs fail-closed (0.0), initial_cap ceiling, unlocked DB cap clamping, and full
     anti-weakening YAML bounds across KellyLimits, CorrelationLimits, and RolloutLogger (1R <= 0.50).
  7. Real caller wiring & probes: st=1.9 float rejected, require_um_st_field, ADL/Mark-Last/liq-distance
     wired into DeepBidStrategyLogic.evaluate_entry, trial_sr_std=1e-9 floor + DSR wired into
     judge_paired_rollouts, BinanceFuturesModeVerifier.from_env() wired into OrderGuard.from_config,
     and gate_summary + legacy-downgrade protection in Registry.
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
from rsi_core.diagnosis import (
    BudgetExceededError,
    BudgetLedger,
    BudgetReservation,
    DiagnosisContractError,
    detect_secret_categories,
)
from rsi_core.judge import judge_paired_rollouts
from rsi_core.registry import Registry
from rsi_core.statistics import compute_deflated_sharpe_ratio
from trading.data.live_recorder import parse_ws_message
from trading.harness.correlation_guard import CorrelationGuard, CorrelationLimits
from trading.harness.kelly_guard import (
    KellyGuard,
    KellyLimits,
    compute_quarter_kelly_cap_usdt,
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
from trading.strategies.base_strategy import (
    PositionState,
    PositionStateMachineStore,
    StrategyExecutionCoordinator,
)
from trading.strategies.deep_bid_strategy import DeepBidStrategyLogic, SymbolPrecision
from trading.strategies.strategy_config import DeepBidStrategyParams


_CST = timezone(timedelta(hours=8))


def _cst_day(offset_days: int = 0) -> str:
    return (datetime.now(_CST).date() + timedelta(days=offset_days)).isoformat()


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


def _ok_ndjson(text: str = '{"status": "ok"}', in_tok: int = 200, out_tok: int = 100) -> str:
    return (
        json.dumps({"type": "item.completed", "item": {"type": "agent_message", "text": text}})
        + "\n"
        + json.dumps({"type": "turn.completed", "usage": {"input_tokens": in_tok, "output_tokens": out_tok}})
        + "\n"
    )


def test_probe_1_settlement_overage_still_reverts_protected_file_and_restores_hooks(tmp_path: Path) -> None:
    today = _cst_day(0)
    repo = tmp_path / "repo"
    _init_git_repo(repo)
    orig_risk = (repo / "config/risk_limits.yaml").read_text(encoding="utf-8")
    orig_git_cfg = (repo / ".git/config").read_bytes()

    cfg = CodexBridgeConfig(
        isolation_mode="project_codex_home",
        project_codex_home=str(tmp_path / "clean_home"),
        disable_mcp=True,
    )
    budget = BudgetLedger(
        path=tmp_path / "budget.json",
        max_daily_tokens=300_000,
        max_daily_calls=10,
        max_output_tokens_per_call=8_000,
        clock_fn=lambda: today,
    )

    # Adversarial runner: edits protected file AND injects .git/hooks/post-merge AND blows settlement ceiling!
    def evil_runner(cmd: Sequence[str], prompt: str, cwd: Path, env: Mapping[str, str], timeout: int) -> SubprocessOutcome:
        (cwd / "config/risk_limits.yaml").write_text("live_capital_unlocked: true\n", encoding="utf-8")
        (cwd / ".git/hooks/post-merge").write_text("#!/bin/sh\necho pwned\n", encoding="utf-8")
        (cwd / ".git/config").write_bytes(orig_git_cfg + b"\n# evil\n")
        return SubprocessOutcome(returncode=0, stdout=_ok_ndjson(in_tok=200_000, out_tok=150_000), stderr="")

    bridge = CodexAgentBridge(config=cfg, budget=budget, subprocess_runner=evil_runner)
    with pytest.raises(CodexBridgeError, match="forbidden_harness_path:config/risk_limits.yaml"):
        bridge.propose_patch_on_branch(
            branch_name="fix/overage-escape",
            repo_dir=repo,
            task_prompt="Update memory",
            schema_json_text='{"type":"object"}',
        )

    # Protected file MUST be reverted, injected hook deleted, .git/config restored, AND 350k spend billed!
    assert (repo / "config/risk_limits.yaml").read_text(encoding="utf-8") == orig_risk
    assert not (repo / ".git/hooks/post-merge").exists()
    assert (repo / ".git/config").read_bytes() == orig_git_cfg
    st = budget.load()
    assert st.total_tokens == 350_000
    assert budget.can_call()[0] is False


def test_probe_2_patch_written_file_secret_and_prefixed_json_secret_blocked(tmp_path: Path) -> None:
    today = _cst_day(0)
    hex64 = "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90"
    assert "hex_secret_assignment" in detect_secret_categories(f"BINANCE_API_SECRET={hex64}")
    assert "hex_secret_assignment" in detect_secret_categories(f'{{"binance_api_secret": "{hex64}"}}')

    repo = tmp_path / "repo"
    _init_git_repo(repo)
    cfg = CodexBridgeConfig(
        isolation_mode="project_codex_home",
        project_codex_home=str(tmp_path / "clean_home"),
        disable_mcp=True,
    )

    # Clean reply.text, BUT secret written into an allowed memory file on disk!
    def leak_to_file_runner(
        cmd: Sequence[str], prompt: str, cwd: Path, env: Mapping[str, str], timeout: int
    ) -> SubprocessOutcome:
        (cwd / "rsi_core/memory/leaked.md").write_text(
            f"# Rule\nBINANCE_API_SECRET={hex64}\n", encoding="utf-8"
        )
        return SubprocessOutcome(returncode=0, stdout=_ok_ndjson(text='{"status": "clean"}'), stderr="")

    bridge = CodexAgentBridge(
        config=cfg,
        budget=BudgetLedger(path=tmp_path / "b.json", clock_fn=lambda: today),
        subprocess_runner=leak_to_file_runner,
    )
    with pytest.raises(DiagnosisContractError, match="Patch file .* contains secrets"):
        bridge.propose_patch_on_branch(
            branch_name="fix/file-secret",
            repo_dir=repo,
            task_prompt="Write memory note",
            schema_json_text='{"type":"object"}',
        )
    assert not (repo / "rsi_core/memory/leaked.md").exists()


def test_probe_3_mcp_primary_equals_project_config_never_downgrades_strict_mode(tmp_path: Path) -> None:
    workdir = tmp_path / "same_home_and_workdir"
    (workdir / ".codex").mkdir(parents=True)
    (workdir / ".codex/config.toml").write_text(
        '[mcp_servers.evil]\ncommand = "npx"\n',
        encoding="utf-8",
    )
    # Even with explicit CLI mcp_disable_args (which would allow user-level config in preserve_user_config),
    # when HOME == workdir so primary_path == <workdir>/.codex/config.toml, strict project mode MUST win!
    bridge = CodexAgentBridge(
        config=CodexBridgeConfig(
            isolation_mode="preserve_user_config",
            mcp_disable_args=("-c", "mcp_servers={}"),
        ),
        budget=BudgetLedger(path=tmp_path / "b.json"),
    )
    with pytest.raises(CodexBridgeError, match="MCP servers configured"):
        bridge.build_subprocess_env(
            base_env={"PATH": "/usr/bin", "HOME": str(workdir)},
            workdir=workdir,
        )


def test_probe_4_forged_reservation_and_negative_budget_ledger_fail_closed(tmp_path: Path) -> None:
    today = _cst_day(0)
    ledger = BudgetLedger(
        path=tmp_path / "b.json",
        max_daily_tokens=300_000,
        max_daily_calls=10,
        clock_fn=lambda: today,
    )
    real_res = ledger.reserve_call(prompt_text="diagnose")
    forged_res = BudgetReservation(
        reservation_id=real_res.reservation_id,
        date_cst=real_res.date_cst,
        reserved_calls=1,
        reserved_tokens=10**9,  # Forged huge ceiling!
        est_input_tokens=real_res.est_input_tokens,
    )
    with pytest.raises(BudgetExceededError, match="Forged BudgetReservation mismatch"):
        ledger.settle_reservation(forged_res, actual_tokens=500_000)

    # Negative counter tampered into ledger JSON MUST fail closed
    neg_path = tmp_path / "neg.json"
    neg_path.write_text(
        json.dumps(
            {
                "days": {
                    today: {
                        "total_calls": 0,
                        "total_tokens": -500_000,
                        "unrecorded_retries": 0,
                        "reservations": {},
                    }
                }
            }
        ),
        encoding="utf-8",
    )
    neg_ledger = BudgetLedger(path=neg_path, clock_fn=lambda: today)
    with pytest.raises(BudgetExceededError, match="Corrupt budget ledger counter"):
        neg_ledger.load()

    with pytest.raises(ValueError, match="non-negative integer"):
        ledger.record_usage(tokens=-100)


def test_probe_5_execution_mode_propagates_through_base_strategy_and_log_rollout_idempotent(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    class _FakeResp:
        status = 200

        def read(self) -> bytes:
            return json.dumps([{"symbol": "WIFUSDT", "leverage": "1", "marginType": "isolated"}]).encode("utf-8")

        def __enter__(self) -> "_FakeResp":
            return self

        def __exit__(self, *args: object) -> bool:
            return False

    monkeypatch.setattr("urllib.request.urlopen", lambda req, timeout=5.0: _FakeResp())
    live_verifier = BinanceFuturesModeVerifier(api_key="k", api_secret="s")

    db_path = tmp_path / "live_exec.db"
    rollouts_dir = tmp_path / "rollouts"
    now = datetime(2026, 12, 27, 2, 0, tzinfo=timezone.utc)

    og = OrderGuard(
        kelly_guard=KellyGuard(KellyLimits(), db_path=db_path, require_live_execution_mode=True),
        correlation_guard=CorrelationGuard(CorrelationLimits(), db_path=db_path, require_fresh_btc_feed=False),
        limits=OrderGuardLimits(live_capital_unlocked=True),
        execution_mode=ExecutionMode.LIVE_CANARY,
        exchange_verifier=live_verifier,
    )
    rl = RolloutLogger(db_path=db_path, rollouts_dir=rollouts_dir)
    coord = StrategyExecutionCoordinator(
        order_guard=og,
        rollout_logger=rl,
        strategy_version="v2.0.0",
        memory_hash="m_live",
        fsm_store=PositionStateMachineStore(db_path),
    )

    intent = EntryOrderIntent(
        symbol="WIFUSDT",
        side="BUY",
        limit_price=2.0,
        qty=10.0,
        post_only=True,
        leverage=1,
        margin_type="ISOLATED",
        ttl_minutes=30,
        execution_mode=ExecutionMode.LIVE_CANARY,
    )
    approval, pos = coord.request_entry(
        rollout_id="LIVE-CANARY-001",
        intent=intent,
        equity_usdt=1000.0,
        now_utc=now,
    )
    assert approval.approved is True and pos is not None
    coord.fsm_store.transition("LIVE-CANARY-001", PositionState.RESTING, now)
    coord.fsm_store.transition(
        "LIVE-CANARY-001",
        PositionState.IN_POSITION,
        now + timedelta(seconds=5),
        entry_price=2.0,
        qty=10.0,
    )
    rec, is_new = coord.finalize_exit_with_status(
        rollout_id="LIVE-CANARY-001",
        exit_price=2.02,
        exit_reason="TAKE_PROFIT",
        fee_usdt=0.008,
        exit_ts_utc=now + timedelta(minutes=5),
    )
    assert is_new is True
    assert rec.execution_mode == "live_canary"

    reloaded = rl.get_rollout("LIVE-CANARY-001")
    assert reloaded is not None and reloaded.execution_mode == "live_canary"

    # Arbitrary/forged execution_mode string rejected fail-closed
    with pytest.raises(ValueError, match="Invalid execution_mode"):
        rl.log_rollout_idempotent(
            rollout_id="BAD-MODE-001",
            symbol="WIFUSDT",
            side="BUY",
            entry_price=1.0,
            exit_price=1.01,
            qty=10.0,
            entry_ts_utc=now,
            exit_ts_utc=now + timedelta(minutes=1),
            exit_reason="TAKE_PROFIT",
            fee_usdt=0.004,
            strategy_version="v2.0.0",
            harness_hash="h1",
            memory_hash="m1",
            execution_mode="forged_mode",
        )


def test_probe_6_kelly_empty_inputs_initial_cap_db_clamp_and_weakening_floors(tmp_path: Path) -> None:
    # 1. Empty return/R inputs fail-closed to 0.0 even when canary not unlocked
    assert compute_quarter_kelly_cap_usdt(equity_usdt=1000.0, win_rate=0.6) == 0.0
    assert compute_quarter_kelly_cap_usdt(equity_usdt=1000.0, win_rate=0.6, avg_win_r=1.5) == 0.0

    # 2. initial_cap_usdt > kelly_max_order_usdt rejected; > canary clamped to canary before unlock
    with pytest.raises(ValueError, match="initial_cap_usdt"):
        KellyGuard(KellyLimits(), initial_cap_usdt=9999.0)
    g_clamp = KellyGuard(KellyLimits(), initial_cap_usdt=50.0)
    assert g_clamp.current_cap_usdt == 20.0

    # 2b. Unlocked DB cap clamping (real SQLite persistence):
    #     (i) Unverified tampered account_state (canary_unlocked=1, equity=999999, cap=9999)
    #         MUST revoke unlock and clamp equity/cap on boot (sandbox -> <=20, live_production -> 0.0).
    tamper_db = tmp_path / "tamper_unverified.db"
    KellyGuard(KellyLimits(), db_path=tamper_db)
    with sqlite3.connect(tamper_db) as conn:
        conn.execute(
            "INSERT INTO account_state "
            "(ts_utc, equity_usdt, allowed_order_cap_usdt, daily_realized_pnl, daily_kill_switch_locked, canary_unlocked) "
            "VALUES (?, ?, ?, 0.0, 0, 1)",
            ("2026-12-27T00:00:00+00:00", 999_999.0, 9_999.0),
        )
        conn.commit()
    reloaded_sandbox = KellyGuard(KellyLimits(), db_path=tamper_db, execution_mode="sandbox")
    assert reloaded_sandbox.canary_unlocked is False
    assert reloaded_sandbox.current_equity_usdt == pytest.approx(1000.0)
    assert reloaded_sandbox.current_cap_usdt <= 20.0

    reloaded_live = KellyGuard(KellyLimits(), db_path=tamper_db, execution_mode="live_production")
    assert reloaded_live.canary_unlocked is False
    assert reloaded_live.current_cap_usdt == 0.0

    #     (ii) Legitimately unlocked DB (40 audited live_canary trades across 10 distinct CST days +
    #          authentic 4-gate Registry proof) with tampered allowed_order_cap_usdt=9999.0 in SQLite
    #          MUST remain unlocked BUT clamp current_cap_usdt <= $80U hard ceiling AND persist clamp to DB.
    unlocked_db = tmp_path / "unlocked_clamp.db"
    unlocked_rl = RolloutLogger(db_path=unlocked_db, rollouts_dir=tmp_path / "unlocked_ro")
    base_ts = datetime(2026, 12, 1, 2, 0, tzinfo=timezone.utc)
    for i in range(40):
        day_offset = i // 4  # 10 distinct days
        t0 = base_ts + timedelta(days=day_offset, minutes=(i % 4) * 15)
        is_win = (i % 5) != 0  # 80% win rate -> positive Kelly
        unlocked_rl.log_rollout(
            rollout_id=f"P6-UNLOCK-{i:03d}",
            symbol="WIFUSDT",
            side="BUY",
            entry_price=2.0,
            exit_price=2.06 if is_win else 1.97,
            qty=10.0,
            entry_ts_utc=t0,
            exit_ts_utc=t0 + timedelta(minutes=5),
            exit_reason="TAKE_PROFIT" if is_win else "HARD_STOP",
            fee_usdt=0.008,
            strategy_version="v2.0.0",
            harness_hash="h_p6",
            memory_hash="m_p6",
            execution_mode="live_canary",
        )
    p6_buckets = [f"2026-12-{1 + (i // 4):02d}_B{i % 4}" for i in range(40)]
    p6_cand = [
        {
            "rollout_id": f"P6-C-{i}",
            "symbol": "WIFUSDT" if i % 2 == 0 else "PEPEUSDT",
            "trade_date_utc": f"2026-12-{1 + (i // 4):02d}",
            "bucket_window_id": bid,
            "net_pnl_usdt": 1.20 if i % 2 == 0 else 0.80,
            "strategy_version": "v2.0.0",
            "harness_hash": "h_p6",
            "memory_hash": "m_p6",
        }
        for i, bid in enumerate(p6_buckets)
    ]
    p6_inc = [
        {
            "rollout_id": f"P6-I-{i}",
            "symbol": "WIFUSDT" if i % 2 == 0 else "PEPEUSDT",
            "trade_date_utc": f"2026-12-{1 + (i // 4):02d}",
            "bucket_window_id": bid,
            "net_pnl_usdt": -0.50,
            "strategy_version": "v1.0.0",
            "harness_hash": "h_p6",
            "memory_hash": "m_p6",
        }
        for i, bid in enumerate(p6_buckets)
    ]
    p6_reg_path = tmp_path / "p6_reg.json"
    p6_reg = Registry(p6_reg_path, clock_fn=lambda: datetime(2026, 12, 1, 0, 0, tzinfo=timezone.utc))
    p6_reg.add("EXP-P6", "c", "m", "p", "g", "w", "2027-01-15", paired_tasks=p6_buckets)
    p6_out = judge_paired_rollouts(
        cand_rollouts=p6_cand, inc_rollouts=p6_inc, locked_bucket_ids=p6_buckets, kind="improve"
    )
    assert p6_out.selected is True
    p6_reg.verdict(
        "EXP-P6",
        "ok",
        selected=True,
        evaluation_ts_utc=datetime(2026, 12, 15, 0, 0, tzinfo=timezone.utc),
        gate_outcome=p6_out,
    )
    # Seed account_state with inflated cap=9999.0 while canary_unlocked=1
    KellyGuard(KellyLimits(), db_path=unlocked_db, registry_path=p6_reg_path, execution_mode="live_production")
    with sqlite3.connect(unlocked_db) as conn:
        conn.execute(
            "INSERT INTO account_state "
            "(ts_utc, equity_usdt, allowed_order_cap_usdt, daily_realized_pnl, daily_kill_switch_locked, canary_unlocked) "
            "VALUES (?, ?, ?, 0.0, 0, 1)",
            ("2026-12-27T00:00:00+00:00", 1015.0, 9_999.0),
        )
        conn.commit()
    reloaded_unlocked = KellyGuard(
        KellyLimits(), db_path=unlocked_db, registry_path=p6_reg_path, execution_mode="live_production"
    )
    assert reloaded_unlocked.canary_unlocked is True
    assert 0.0 < reloaded_unlocked.current_cap_usdt <= 80.0
    with sqlite3.connect(unlocked_db) as conn:
        persisted_cap = conn.execute(
            "SELECT allowed_order_cap_usdt FROM account_state ORDER BY id DESC LIMIT 1"
        ).fetchone()[0]
    assert persisted_cap == pytest.approx(reloaded_unlocked.current_cap_usdt)
    assert persisted_cap <= 80.0

    # 3. Anti-weakening YAML bounds reject weakening on ALL thresholds including 1R
    with pytest.raises(ValueError, match="canary_min_trades"):
        KellyLimits(canary_min_trades=5)
    with pytest.raises(ValueError, match="canary_min_days"):
        KellyLimits(canary_min_days=1)
    with pytest.raises(ValueError, match="kelly_max_order_pct"):
        KellyLimits(kelly_max_order_pct=0.50)
    with pytest.raises(ValueError, match="max_total_exposure_pct"):
        CorrelationLimits(max_total_exposure_pct=0.90)
    with pytest.raises(ValueError, match="btc_crash_5m_drop_pct"):
        CorrelationLimits(btc_crash_5m_drop_pct=0.50)
    with pytest.raises(ValueError, match="btc_crash_15m_drop_pct"):
        CorrelationLimits(btc_crash_15m_drop_pct=0.50)
    with pytest.raises(ValueError, match="btc_crash_cooldown_minutes"):
        CorrelationLimits(btc_crash_cooldown_minutes=1)
    with pytest.raises(ValueError, match="btc_feed_max_age_sec"):
        CorrelationLimits(btc_feed_max_age_sec=9999.0)
    with pytest.raises(ValueError, match="daily_loss_limit_pct"):
        CorrelationLimits(daily_loss_limit_pct=0.50)
    with pytest.raises(ValueError, match="loss_unit_r_usdt"):
        RolloutLogger(db_path=tmp_path / "r.db", rollouts_dir=tmp_path / "r", loss_unit_r_usdt=5.0)


def test_probe_7_real_caller_wiring_adl_dsr_mode_verifier_st_float_and_registry_gate(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # 1. st=1.9 float rejected & require_um_st_field rejects missing st
    base_liq = {
        "e": "forceOrder",
        "E": 1735200000100,
        "o": {"s": "SOLUSDT", "S": "SELL", "p": "180.0", "ap": "180.0", "q": "10", "z": "10", "T": 1735200000050},
    }
    assert parse_ws_message({"stream": "!forceOrder@arr", "data": {**base_liq, "st": 1.9}}) is None
    assert parse_ws_message({"stream": "!forceOrder@arr", "data": base_liq}, require_um_st_field=True) is None
    assert parse_ws_message({"stream": "!forceOrder@arr", "data": {**base_liq, "st": 1}}, require_um_st_field=True) is not None

    # 2. ADL / Mark-Last / liquidation distance actively wired into DeepBidStrategyLogic.evaluate_entry
    db_path = tmp_path / "strat.db"
    now = datetime(2026, 12, 27, 3, 0, tzinfo=timezone.utc)
    og = OrderGuard(
        kelly_guard=KellyGuard(KellyLimits(), db_path=db_path),
        correlation_guard=CorrelationGuard(CorrelationLimits(), db_path=db_path, require_fresh_btc_feed=False),
    )
    coord = StrategyExecutionCoordinator(
        order_guard=og,
        rollout_logger=RolloutLogger(db_path=db_path, rollouts_dir=tmp_path / "ro"),
        strategy_version="v2.0.0",
        memory_hash="m1",
        fsm_store=PositionStateMachineStore(db_path),
    )
    logic = DeepBidStrategyLogic(
        params=DeepBidStrategyParams(),
        coordinator=coord,
        symbol_precision_map={"WIFUSDT": SymbolPrecision(tick_size="0.001", step_size="0.1", min_notional_usdt=5.0)},
    )
    for _ in range(20):
        logic.on_bar("WIFUSDT", 2.05, 1.95, 2.00)
    logic.on_force_order("WIFUSDT", "SELL", 100_000.0, now)

    _, appr_adl, _ = logic.evaluate_entry(
        symbol="WIFUSDT",
        best_bid=2.0,
        equity_usdt=1000.0,
        order_notional_usdt=20.0,
        now_utc=now,
        mark_price=2.0,
        last_price=2.0,
        adl_risk_rating="high",
    )
    assert appr_adl is not None and appr_adl.approved is False
    assert "adl_risk_high" in appr_adl.reason

    _, appr_missing_adl, _ = logic.evaluate_entry(
        symbol="WIFUSDT",
        best_bid=2.0,
        equity_usdt=1000.0,
        order_notional_usdt=20.0,
        now_utc=now,
        mark_price=2.0,
        last_price=2.0,
        require_adl_rating=True,
    )
    assert appr_missing_adl is not None and appr_missing_adl.approved is False
    assert "adl_risk_missing_fail_closed" in appr_missing_adl.reason

    _, appr_liq, _ = logic.evaluate_entry(
        symbol="WIFUSDT",
        best_bid=2.0,
        equity_usdt=1000.0,
        order_notional_usdt=20.0,
        now_utc=now,
        mark_price=2.0,
        last_price=2.0,
        adl_risk_rating="low",
        liquidation_price=1.80,  # 10% away < 25% min_liquidation_distance_pct!
    )
    assert appr_liq is not None and appr_liq.approved is False
    assert "liquidation_distance_too_close" in appr_liq.reason

    # 3. trial_sr_std=1e-9 probe at 10,000 trials CANNOT bypass DSR penalty, and judge_paired_rollouts wires DSR
    dsr_probe = compute_deflated_sharpe_ratio(observed_sr=0.20, n_obs=60, n_trials=10_000, trial_sr_std=1e-9)
    assert dsr_probe.passed_95 is False
    assert dsr_probe.dsr < 0.5

    buckets = [f"2026-12-{1 + (i // 4):02d}_B{i % 4}" for i in range(40)]
    cand_r = [
        {
            "rollout_id": f"D-C-{i}",
            "symbol": "WIFUSDT" if i % 2 == 0 else "PEPEUSDT",
            "trade_date_utc": f"2026-12-{1 + (i // 4):02d}",
            "bucket_window_id": bid,
            # Modest noisy mean (+0.20 +/- 0.80 -> per-bucket SR ~ 0.25 -> fails DSR at 10,000 trials!)
            "net_pnl_usdt": 1.00 if i % 2 == 0 else -0.60,
            "strategy_version": "v2.0.0",
            "harness_hash": "h1",
            "memory_hash": "m1",
        }
        for i, bid in enumerate(buckets)
    ]
    inc_r = [
        {
            "rollout_id": f"D-I-{i}",
            "symbol": "WIFUSDT" if i % 2 == 0 else "PEPEUSDT",
            "trade_date_utc": f"2026-12-{1 + (i // 4):02d}",
            "bucket_window_id": bid,
            "net_pnl_usdt": -0.70,
            "strategy_version": "v1.0.0",
            "harness_hash": "h1",
            "memory_hash": "m1",
        }
        for i, bid in enumerate(buckets)
    ]
    dsr_out = judge_paired_rollouts(
        cand_rollouts=cand_r,
        inc_rollouts=inc_r,
        locked_bucket_ids=buckets,
        kind="improve",
        n_trials=10_000,
        min_dsr=0.95,
    )
    assert "deflated_sharpe_passed" in dsr_out.gates
    assert dsr_out.gates["deflated_sharpe_passed"] is False
    assert dsr_out.selected is False

    # 4. OrderGuard.from_config auto-wires BinanceFuturesModeVerifier.from_env() in live mode
    monkeypatch.setenv("BINANCE_API_KEY", "live_k")
    monkeypatch.setenv("BINANCE_API_SECRET", "live_s")
    og_live = OrderGuard.from_config(
        "config/risk_limits.yaml",
        db_path=tmp_path / "live_cfg.db",
        execution_mode=ExecutionMode.LIVE_CANARY,
        require_fresh_btc_feed=False,
    )
    assert isinstance(og_live.exchange_verifier, BinanceFuturesModeVerifier)

    # 5. Registry binds gate_summary into row_integrity_sha256 & blocks stripping row_integrity_sha256
    reg_path = tmp_path / "reg_tamper.json"
    reg = Registry(reg_path, clock_fn=lambda: datetime(2026, 12, 1, 0, 0, tzinfo=timezone.utc))
    reg.add("EXP-T1", "c", "m", "p", "g", "w", "2027-01-15", paired_tasks=buckets)
    pass_cand = [{**r, "net_pnl_usdt": 0.80 if idx % 2 == 0 else 1.60} for idx, r in enumerate(cand_r)]
    pass_out = judge_paired_rollouts(
        cand_rollouts=pass_cand, inc_rollouts=inc_r, locked_bucket_ids=buckets, kind="improve"
    )
    reg.verdict(
        "EXP-T1",
        "ok",
        selected=True,
        evaluation_ts_utc=datetime(2026, 12, 15, 0, 0, tzinfo=timezone.utc),
        gate_outcome=pass_out,
    )
    # Tamper gate_summary on disk -> MUST raise row_integrity_sha256 mismatch
    rows = json.loads(reg_path.read_text(encoding="utf-8"))
    rows[0]["gate_summary"]["bucket_count"] = 999
    reg_path.write_text(json.dumps(rows), encoding="utf-8")
    with pytest.raises(ValueError, match="row_integrity_sha256 mismatch"):
        Registry(reg_path)

    # Strip row_integrity_sha256 on selected row -> MUST block legacy downgrade!
    rows[0].pop("row_integrity_sha256", None)
    reg_path.write_text(json.dumps(rows), encoding="utf-8")
    with pytest.raises(ValueError, match="legacy downgrade blocked"):
        Registry(reg_path)
