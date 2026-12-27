"""
Phase 4 單元測試：Registry / Whip 5 項硬檢查 / Bad Rollout 雙迴圈閉環（含 uncertain 保護與 07:53 雙版日報）/
Infra Watch / Reef 23 行空轉 / PurePythonScheduler (tests/test_whip_and_rsi_loop.py)
"""

from __future__ import annotations

import json
import sqlite3
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from jobs import job_0310_recalc_size, job_0740_nudge, job_0753_daily_report, job_bad_rollout_review, job_infra_watch
from ops.scheduler import CST, PurePythonScheduler, SchedulerConfig
from rsi_core import memory, reef_client
from rsi_core.agent_bridge import CodexAgentBridge, CodexBridgeConfig, SubprocessOutcome
from rsi_core.diagnosis import BudgetLedger
from rsi_core.registry import Registry
from rsi_core.whip import ReplayDiffCheck, write_memo
from trading.harness.rollout_logger import RolloutLogger


def _ndjson_reply(payload: dict, in_tok: int = 800, out_tok: int = 120) -> str:
    return "\n".join(
        [
            json.dumps(
                {"type": "item.completed", "item": {"type": "agent_message", "text": json.dumps(payload, ensure_ascii=False)}}
            ),
            json.dumps({"type": "turn.completed", "usage": {"input_tokens": in_tok, "output_tokens": out_tok}}),
        ]
    )


def test_registry_contract_lock_and_permanent_failure_retention(tmp_path: Path):
    reg_path = tmp_path / "registry.json"
    reg = Registry(reg_path)

    with pytest.raises(ValueError, match="required"):
        reg.add("EXP-1", "", "m", "p", "g", "w", "2026-12-30")

    reg.add(
        "EXP-20261225-01",
        "Adjust bid depth to 3.2x ATR",
        "Paired 6h bucket replay",
        "+0.12 USDT/bucket",
        "4 gates + split-half",
        "Missed fills",
        "2026-12-25",
        added="2026-12-20",
    )
    reg.lock_paired_tasks("EXP-20261225-01", ["2026-12-24_B0", "2026-12-24_B1"])

    # Immutability of locked paired_tasks
    with pytest.raises(ValueError, match="already locked"):
        reg.lock_paired_tasks("EXP-20261225-01", ["2026-12-24_B0", "2026-12-24_B2"])

    assert len(reg.overdue("2026-12-25")) == 1
    assert len(reg.stale(days=3, today="2026-12-25")) == 1

    # Failed verdict stays permanently in registry.json
    reg.verdict(
        "EXP-20261225-01",
        "Rejected: H2 negative",
        selected=False,
        at="2026-12-25",
        evaluation_ts_utc=datetime.now(timezone.utc) + timedelta(minutes=1),
    )
    reloaded = Registry(reg_path)
    row = reloaded.get("EXP-20261225-01")
    assert row is not None
    assert row["verdict"]["selected"] is False
    assert reloaded.overdue("2026-12-25") == []


def test_whip_detects_all_five_anomalies(tmp_path: Path):
    reg = Registry(tmp_path / "registry.json")
    reg.add("EXP-OD", "Overdue change", "m", "p", "g", "w", "2026-12-24", added="2026-12-18")

    rollouts = [
        {"rollout_id": "R-GOOD", "symbol": "WIFUSDT", "net_pnl_usdt": 0.40, "bucket": "good", "reviewed": 1},
        {"rollout_id": "R-BAD-1", "symbol": "DOGEUSDT", "net_pnl_usdt": -0.65, "bucket": "bad", "reviewed": 0},
    ]
    # Expected equity = 1000.0 + (0.40 - 0.65) = 999.75; recorded = 999.50 -> drift = -0.25 (> $0.05)
    replay_check = ReplayDiffCheck(
        experiment_id="EXP-ZERO",
        incumbent_version="v1.0.0",
        candidate_version="v1.0.1",
        params_changed=True,
        incumbent_pnls=(0.12, -0.05, 0.30),
        candidate_pnls=(0.12, -0.05, 0.30),
    )

    report = write_memo(
        registry=reg,
        rollouts=rollouts,
        loss_unit=0.50,
        out_dir=tmp_path / "memos",
        today="2026-12-25",
        initial_equity_usdt=1000.0,
        recorded_equity_usdt=999.50,
        replay_checks=[replay_check],
    )
    assert report.has_alerts is True
    assert len(report.overdue) == 1
    assert len(report.stale) == 1
    assert len(report.unreviewed_bad) == 1
    assert report.equity_drift_alert is True
    assert abs(report.equity_drift_usdt - (-0.25)) < 1e-6
    assert len(report.zero_diff_anomalies) == 1
    memo_text = report.memo_path.read_text(encoding="utf-8")
    assert "帳本漂移超標" in memo_text
    assert "零差異異常" in memo_text


def test_bad_rollout_closed_loop_model_and_uncertain_into_0753_dual_report(tmp_path: Path):
    db_path = tmp_path / "state.db"
    rollouts_dir = tmp_path / "rollouts"
    pm_dir = tmp_path / "postmortems"
    mem_dir = tmp_path / "memory"
    memos_dir = tmp_path / "memos"
    distill_file = tmp_path / "distill.jsonl"
    reg_path = tmp_path / "registry.json"
    Registry(reg_path).save()

    logger = RolloutLogger(db_path=db_path, rollouts_dir=rollouts_dir, loss_unit_r_usdt=0.50)
    t0 = datetime(2026, 12, 24, 10, 0, tzinfo=timezone.utc)
    # 1. Bad rollout #1 -> model cause
    logger.log_rollout(
        rollout_id="R-BAD-MODEL",
        symbol="WIFUSDT",
        side="BUY",
        entry_price=2.0,
        exit_price=1.93,
        qty=10.0,
        entry_ts_utc=t0,
        exit_ts_utc=t0 + timedelta(minutes=15),
        exit_reason="HARD_STOP",
        fee_usdt=0.02,
        strategy_version="v1.0.0",
        harness_hash="h_abc",
        memory_hash="m_000",
        override_funding_usdt=0.0,
        override_funding_source="test_fixture",
        metadata={"liquidation_ts_utc": t0.isoformat(), "bid_depth_atr": 3.0, "slippage_pct": 0.0007},
    )
    # 2. Bad rollout #2 -> uncertain cause (must NOT mutate memory/distill, MUST show in 07:53 report)
    logger.log_rollout(
        rollout_id="R-BAD-UNCERTAIN",
        symbol="SUIUSDT",
        side="BUY",
        entry_price=4.0,
        exit_price=3.85,
        qty=5.0,
        entry_ts_utc=t0 + timedelta(hours=1),
        exit_ts_utc=t0 + timedelta(hours=1, minutes=20),
        exit_reason="HARD_STOP",
        fee_usdt=0.02,
        strategy_version="v1.0.0",
        harness_hash="h_abc",
        memory_hash="m_000",
        override_funding_usdt=-0.01,
        override_funding_source="test_fixture",
    )

    mock_responses = iter(
        [
            _ndjson_reply(
                {
                    "cause": "model",
                    "confidence": 0.88,
                    "explanation": "Ignored pre-announcement illiquidity.",
                    "recommended_action": "Record feedback rule to skip event windows.",
                    "memory_rule": {
                        "name": "skip_macro_event_window",
                        "rule": "Avoid posting deep bids 10m before CPI/FOMC releases.",
                        "why": "Orderbook liquidity vanishes across all alts simultaneously.",
                        "how": "Check scheduled macro calendar before activating impulse bids.",
                    },
                }
            ),
            _ndjson_reply(
                {
                    "cause": "uncertain",
                    "confidence": 0.35,
                    "explanation": "Insufficient L2 depth trace to distinguish algorithm vs harness.",
                    "recommended_action": "Manual inspection required.",
                }
            ),
            # 3rd call: 07:53 Codex daily summary
            _ndjson_reply(
                {
                    "headline": "昨日錄得 2 筆 Bad Rollout，其中 1 筆為 uncertain 待人工檢視。",
                    "key_findings": ["WIFUSDT 已寫入 skip_macro_event_window 記憶規則", "SUIUSDT 標記 uncertain 未自動改動系統"],
                    "human_decisions_needed": ["人工檢視 R-BAD-UNCERTAIN 復盤並拍板歸因"],
                    "risk_status": "watch",
                }
            ),
        ]
    )

    bridge = CodexAgentBridge(
        config=CodexBridgeConfig(),
        budget=BudgetLedger(path=tmp_path / "budget.json"),
        subprocess_runner=lambda cmd, prompt, cwd, env, timeout: SubprocessOutcome(0, next(mock_responses), ""),
    )

    outcomes = job_bad_rollout_review.run_job(
        bridge=bridge,
        db_path=db_path,
        rollouts_dir=rollouts_dir,
        postmortems_dir=pm_dir,
        memory_dir=mem_dir,
        distill_out=distill_file,
        date_cst="2026-12-24",
    )
    assert len(outcomes) == 2
    assert outcomes[0].cause == "model" and outcomes[0].memory_updated is True
    assert outcomes[1].cause == "uncertain" and outcomes[1].memory_updated is False

    # Verify memory rule + INDEX.md created ONLY for model, NOT for uncertain
    assert (mem_dir / "skip_macro_event_window.md").exists()
    assert "skip_macro_event_window" in (mem_dir / "INDEX.md").read_text(encoding="utf-8")
    assert len(memory.compute_memory_hash(mem_dir)) == 64

    # Verify distill.jsonl contains model rule + model postmortem, and EXCLUDES uncertain postmortem
    distill_lines = [json.loads(l) for l in distill_file.read_text(encoding="utf-8").splitlines() if l.strip()]
    assert len(distill_lines) == 2
    assert all("R-BAD-UNCERTAIN" not in json.dumps(row, ensure_ascii=False) for row in distill_lines)

    # Verify 07:40 whip runs cleanly with 0 unreviewed bad rollouts now
    whip_res = job_0740_nudge.run_job(
        registry_path=reg_path,
        db_path=db_path,
        memos_dir=memos_dir,
        today="2026-12-25",
    )
    assert whip_res.unreviewed_bad == []

    # Verify 07:53 dual-version report highlights the [x] uncertain postmortem
    daily = job_0753_daily_report.run_job(
        db_path=db_path,
        rollouts_dir=rollouts_dir,
        registry_path=reg_path,
        postmortems_dir=pm_dir,
        memos_dir=memos_dir,
        today_cst="2026-12-25",
        target_trade_date_cst="2026-12-24",
        bridge=bridge,
    )
    assert daily.used_codex_summary is True
    assert len(daily.uncertain_items) == 1
    assert "R-BAD-UNCERTAIN" in daily.uncertain_items[0]["file"]
    audit_text = daily.audit_report_path.read_text(encoding="utf-8")
    assert "R-BAD-MODEL" in audit_text
    assert "R-BAD-UNCERTAIN" in audit_text
    assert "uncertain" in audit_text


def test_infra_watch_diff_and_reef_noop_and_0310_recalc(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    # 1. Infra watch baseline -> diff
    pages = iter(
        [
            "<html><body><h1>Changelog</h1><p>2026-12-01 Initial entry</p></body></html>",
            "<html><body><h1>Changelog</h1><p>2026-12-25 New 1h funding tier</p><p>2026-12-01 Initial entry</p></body></html>",
        ]
    )
    res1 = job_infra_watch.run_job(snap_dir=tmp_path / "infra", today="2026-12-24", fetcher=lambda url: next(pages))
    assert res1[0].is_baseline is True
    res2 = job_infra_watch.run_job(snap_dir=tmp_path / "infra", today="2026-12-25", fetcher=lambda url: next(pages))
    assert res2[0].is_baseline is False
    assert "2026-12-25 New 1h funding tier" in res2[0].added_lines
    assert res2[0].diff_path is not None and res2[0].diff_path.exists()

    # 2. Reef client is faithful 23-line no-op without REEF_URL
    monkeypatch.delenv("REEF_URL", raising=False)
    assert reef_client.record("EXP-1", "prompt", "pred") is None
    assert reef_client.report("EXP-1", 1.0, "ok") is None
    reef_lines = Path("rsi_core/reef_client.py").read_text(encoding="utf-8").splitlines()
    assert len(reef_lines) == 23

    # 3. 03:10 CST Kelly recalculation job persists state
    db_path = tmp_path / "recalc.db"
    summary = job_0310_recalc_size.run_job(
        db_path=db_path,
        now_utc=datetime(2026, 12, 24, 19, 10, tzinfo=timezone.utc),  # 03:10 CST
    )
    assert summary.decision.effective_cap_usdt == 20.0
    with sqlite3.connect(db_path) as conn:
        cnt = conn.execute("SELECT COUNT(*) FROM account_state").fetchone()[0]
    assert cnt == 1


@pytest.mark.asyncio
async def test_pure_python_scheduler_utc_and_cst_slots_with_dedup():
    fired: list[str] = []
    cfg = SchedulerConfig.from_settings("config/settings.yaml")
    sched = PurePythonScheduler.from_config(
        cfg,
        handlers={
            "universe_refresh": lambda: fired.append("universe_refresh"),
            "kelly_recalc": lambda: fired.append("kelly_recalc"),
            "whip_nudge": lambda: fired.append("whip_nudge"),
            "daily_report": lambda: fired.append("daily_report"),
            "infra_watch": lambda: fired.append("infra_watch"),
            "bad_rollout_review": lambda: fired.append("bad_rollout_review"),
        },
    )

    # 00:05 UTC == 08:05 CST -> universe_refresh + infra_watch + first bad_rollout_review
    t_uni = datetime(2026, 12, 25, 0, 5, tzinfo=timezone.utc)
    assert await sched.tick(t_uni) == ["universe_refresh", "infra_watch", "bad_rollout_review"]
    # Calling again 10s later in same minute must NOT double-fire daily or 5m interval
    assert await sched.tick(t_uni + timedelta(seconds=10)) == []

    # 03:10 CST (= 19:10 UTC previous day), 07:40 CST, 07:53 CST, and next-day 08:05 CST
    t_0310 = datetime(2026, 12, 25, 3, 10, tzinfo=CST).astimezone(timezone.utc)
    t_0740 = datetime(2026, 12, 25, 7, 40, tzinfo=CST).astimezone(timezone.utc)
    t_0753 = datetime(2026, 12, 25, 7, 53, tzinfo=CST).astimezone(timezone.utc)
    t_0805_next = datetime(2026, 12, 26, 8, 5, tzinfo=CST).astimezone(timezone.utc)

    assert "kelly_recalc" in await sched.tick(t_0310)
    assert "whip_nudge" in await sched.tick(t_0740)
    assert "daily_report" in await sched.tick(t_0753)
    assert "infra_watch" in await sched.tick(t_0805_next)


@pytest.mark.asyncio
async def test_send_sync_inside_running_event_loop_and_default_scheduler():
    from ops.notifier_discord import DiscordWebhookNotifier
    from ops.scheduler import build_default_scheduler

    # Must NOT raise RuntimeError: asyncio.run() cannot be called from a running event loop
    notifier = DiscordWebhookNotifier(webhooks={})
    res = notifier.send_sync("alerts", title="Loop safety check", description="ok")
    assert res.skipped is True

    sched = build_default_scheduler()
    names = {s.name for s in sched.daily_slots} | {s.name for s in sched.interval_slots}
    assert names == {
        "universe_refresh",
        "kelly_recalc",
        "whip_nudge",
        "daily_report",
        "infra_watch",
        "bad_rollout_review",
    }

