"""
03:10 CST 定時任務：結算昨日權益並更新當日 1/4 凱利單筆倉位上限 (jobs/job_0310_recalc_size.py)

唯一允許向上調高單筆倉位上限的窗口（UTC+8 03:00–03:59）。
所有統計與凱利計算 100% 由確定性 Python 完成（Soft Read, Hard Compute）。
"""

from __future__ import annotations

import asyncio
import sqlite3
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import yaml

from ops.notifier_discord import DiscordWebhookNotifier
from trading.harness.kelly_guard import (
    CST,
    CanaryProgress,
    KellyGuard,
    KellyLimits,
    KellyUpdateDecision,
)
from trading.harness.rollout_logger import init_state_db


@dataclass(frozen=True)
class RecalcJobSummary:
    date_cst: str
    equity_usdt: float
    completed_trades: int
    distinct_trade_days: int
    win_rate: float
    avg_win_usdt: float
    avg_loss_usdt: float
    decision: KellyUpdateDecision


def _load_rollout_stats(db_path: Path, initial_equity_usdt: float) -> dict[str, Any]:
    with sqlite3.connect(db_path) as conn:
        rows = conn.execute(
            "SELECT trade_date_cst, net_pnl_usdt FROM rollouts ORDER BY exit_ts_utc ASC"
        ).fetchall()

    pnls = [float(r[1]) for r in rows]
    distinct_days = len({str(r[0]) for r in rows})
    total_pnl = sum(pnls)
    equity = round(initial_equity_usdt + total_pnl, 6)

    wins = [p for p in pnls if p > 0.0]
    losses = [abs(p) for p in pnls if p < 0.0]
    win_rate = (len(wins) / len(pnls)) if pnls else 0.0
    avg_win = (sum(wins) / len(wins)) if wins else 0.0
    avg_loss = (sum(losses) / len(losses)) if losses else 0.0

    return {
        "completed_trades": len(pnls),
        "distinct_trade_days": distinct_days,
        "equity_usdt": equity,
        "win_rate": win_rate,
        "avg_win_usdt": avg_win,
        "avg_loss_usdt": avg_loss,
    }


def run_job(
    *,
    settings_path: Path | str = "config/settings.yaml",
    risk_limits_path: Path | str = "config/risk_limits.yaml",
    db_path: Path | str | None = None,
    four_gates_passed: bool = False,
    now_utc: datetime | None = None,
    notifier: DiscordWebhookNotifier | None = None,
) -> RecalcJobSummary:
    settings = yaml.safe_load(Path(settings_path).read_text(encoding="utf-8"))
    resolved_db = init_state_db(db_path or settings["paths"]["state_db"])
    limits = KellyLimits.from_yaml(risk_limits_path)

    ts_utc = now_utc or datetime.now(timezone.utc)
    if ts_utc.tzinfo is None:
        ts_utc = ts_utc.replace(tzinfo=timezone.utc)

    stats = _load_rollout_stats(resolved_db, limits.initial_equity_usdt)
    canary = CanaryProgress(
        completed_trades=stats["completed_trades"],
        distinct_trade_days=stats["distinct_trade_days"],
        four_gates_passed=four_gates_passed,
    )

    guard = KellyGuard(limits=limits, db_path=resolved_db)
    decision = guard.recalculate_from_stats(
        equity_usdt=stats["equity_usdt"],
        win_rate=stats["win_rate"],
        avg_win_usdt=stats["avg_win_usdt"],
        avg_loss_usdt=stats["avg_loss_usdt"],
        canary=canary,
        now_utc=ts_utc,
    )

    summary = RecalcJobSummary(
        date_cst=ts_utc.astimezone(CST).date().isoformat(),
        equity_usdt=stats["equity_usdt"],
        completed_trades=stats["completed_trades"],
        distinct_trade_days=stats["distinct_trade_days"],
        win_rate=stats["win_rate"],
        avg_win_usdt=stats["avg_win_usdt"],
        avg_loss_usdt=stats["avg_loss_usdt"],
        decision=decision,
    )

    if notifier is not None and not decision.allowed:
        notifier.send_sync(
            "alerts",
            title="03:10 凱利倉位升倉被棘輪攔截",
            description=f"原因：`{decision.reason}`",
            severity="warning",
            fields=[
                {"name": "當前權益", "value": f"${summary.equity_usdt:.2f} USDT", "inline": True},
                {"name": "有效上限", "value": f"${decision.effective_cap_usdt:.2f} USDT", "inline": True},
            ],
        )
    return summary


if __name__ == "__main__":
    from dotenv import load_dotenv

    load_dotenv()
    res = run_job(notifier=DiscordWebhookNotifier.from_env())
    print(res)
