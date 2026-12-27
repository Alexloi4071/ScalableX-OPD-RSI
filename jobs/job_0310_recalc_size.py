"""
03:10 CST 定時任務：結算昨日權益並更新當日 1/4 凱利單筆倉位上限 (jobs/job_0310_recalc_size.py)

唯一允許向上調高單筆倉位上限的窗口（UTC+8 03:00–03:59）。
所有統計與凱利計算 100% 由確定性 Python 完成（Soft Read, Hard Compute）。
"""

from __future__ import annotations

import asyncio
import json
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
    avg_win_return_pct: float
    avg_loss_return_pct: float
    avg_win_r: float
    avg_loss_r: float
    four_gates_passed: bool
    decision: KellyUpdateDecision


def _resolve_four_gates_passed(registry_path: Path | str | None) -> bool:
    """
    S8-2 / S3-3 Fail-closed resolver checking whether any selected experiment in
    `rsi_core/registry.json` has a cryptographically verified `gate_summary` produced by
    `rsi_core.judge.judge_paired_rollouts()` (decision_digest + all REQUIRED_GATE_NAMES +
    positive trades/coverage + row_integrity_sha256 + paired_tasks_sha256 binding).
    Hand-forged shape-only dicts (e.g. {"approved": True, ...}) are strictly REJECTED.
    """
    from rsi_core.judge import verify_persisted_gate_summary
    from rsi_core.registry import Registry

    if registry_path is None:
        return False
    p = Path(registry_path)
    if not p.exists():
        return False
    try:
        items = json.loads(p.read_text(encoding="utf-8"))
    except Exception:
        return False
    if not isinstance(items, list):
        return False

    for entry in reversed(items):
        if not isinstance(entry, dict):
            continue
        verdict = entry.get("verdict")
        if isinstance(verdict, dict):
            is_selected = (
                verdict.get("selected") is True
                and str(verdict.get("status", "")).lower().strip() == "selected"
            )
        else:
            is_selected = str(verdict or "").lower().strip() == "selected"
        if not is_selected:
            continue

        # Verify row_integrity_sha256 if present (reject tampered registry rows)
        stored_row_hash = entry.get("row_integrity_sha256")
        if stored_row_hash is not None:
            if str(stored_row_hash) != Registry._row_integrity_sha256(entry):
                continue

        gs = entry.get("gate_summary")
        if not verify_persisted_gate_summary(gs):
            continue

        # Bind locked paired_tasks hash when present on the registry entry
        locked_tasks = entry.get("paired_tasks")
        if isinstance(locked_tasks, list) and locked_tasks:
            expected_tasks_hash = Registry._tasks_sha256([str(x) for x in locked_tasks])
            if str(entry.get("paired_tasks_sha256", "")) != expected_tasks_hash:
                continue
            if str(gs.get("locked_bucket_ids_sha256", "")) != expected_tasks_hash:
                continue

        return True
    return False


def _load_rollout_stats(
    db_path: Path,
    initial_equity_usdt: float,
    *,
    fallback_notional_usdt: float = 20.0,
    risk_pct_per_r: float = 0.025,
) -> dict[str, Any]:
    with sqlite3.connect(db_path) as conn:
        cols = {row[1] for row in conn.execute("PRAGMA table_info(rollouts)").fetchall()}
        has_notional = "notional_usdt" in cols and "return_pct" in cols
        if has_notional:
            rows = conn.execute(
                "SELECT trade_date_cst, net_pnl_usdt, notional_usdt, return_pct "
                "FROM rollouts ORDER BY exit_ts_utc ASC"
            ).fetchall()
        else:
            rows = [
                (r[0], r[1], None, None)
                for r in conn.execute(
                    "SELECT trade_date_cst, net_pnl_usdt FROM rollouts ORDER BY exit_ts_utc ASC"
                ).fetchall()
            ]

    pnls: list[float] = []
    win_returns: list[float] = []
    loss_returns: list[float] = []
    distinct_days_set: set[str] = set()

    for trade_date_cst, raw_pnl, raw_notional, raw_ret in rows:
        distinct_days_set.add(str(trade_date_cst))
        pnl = float(raw_pnl)
        pnls.append(pnl)

        if raw_ret is not None:
            ret = float(raw_ret)
        else:
            notional = float(raw_notional) if (raw_notional is not None and float(raw_notional) > 0.0) else fallback_notional_usdt
            ret = pnl / notional if notional > 0.0 else 0.0

        if ret > 0.0:
            win_returns.append(ret)
        elif ret < 0.0:
            loss_returns.append(abs(ret))

    total_pnl = sum(pnls)
    equity = round(initial_equity_usdt + total_pnl, 6)
    win_rate = (len(win_returns) / len(pnls)) if pnls else 0.0
    avg_win_return_pct = (sum(win_returns) / len(win_returns)) if win_returns else 0.0
    avg_loss_return_pct = (sum(loss_returns) / len(loss_returns)) if loss_returns else 0.0
    r_denom = risk_pct_per_r if risk_pct_per_r > 0.0 else 0.025
    avg_win_r = avg_win_return_pct / r_denom
    avg_loss_r = avg_loss_return_pct / r_denom

    return {
        "completed_trades": len(pnls),
        "distinct_trade_days": len(distinct_days_set),
        "equity_usdt": equity,
        "win_rate": win_rate,
        "avg_win_return_pct": avg_win_return_pct,
        "avg_loss_return_pct": avg_loss_return_pct,
        "avg_win_r": avg_win_r,
        "avg_loss_r": avg_loss_r,
    }


def run_job(
    *,
    settings_path: Path | str = "config/settings.yaml",
    risk_limits_path: Path | str = "config/risk_limits.yaml",
    db_path: Path | str | None = None,
    registry_path: Path | str | None = None,
    four_gates_passed: bool | None = None,
    now_utc: datetime | None = None,
    notifier: DiscordWebhookNotifier | None = None,
) -> RecalcJobSummary:
    settings = yaml.safe_load(Path(settings_path).read_text(encoding="utf-8"))
    resolved_db = init_state_db(db_path or settings["paths"]["state_db"])
    resolved_registry = registry_path or settings["paths"].get("registry_file", "rsi_core/registry.json")
    limits = KellyLimits.from_yaml(risk_limits_path)

    ts_utc = now_utc or datetime.now(timezone.utc)
    if ts_utc.tzinfo is None:
        ts_utc = ts_utc.replace(tzinfo=timezone.utc)

    resolved_gates = (
        bool(four_gates_passed)
        if four_gates_passed is not None
        else _resolve_four_gates_passed(resolved_registry)
    )

    stats = _load_rollout_stats(
        resolved_db,
        limits.initial_equity_usdt,
        fallback_notional_usdt=limits.canary_order_usdt,
        risk_pct_per_r=limits.default_hard_stop_pct,
    )
    canary = CanaryProgress(
        completed_trades=stats["completed_trades"],
        distinct_trade_days=stats["distinct_trade_days"],
        four_gates_passed=resolved_gates,
    )

    guard = KellyGuard(limits=limits, db_path=resolved_db, registry_path=resolved_registry)
    decision = guard.recalculate_from_stats(
        equity_usdt=stats["equity_usdt"],
        win_rate=stats["win_rate"],
        avg_win_return_pct=stats["avg_win_return_pct"],
        avg_loss_return_pct=stats["avg_loss_return_pct"],
        canary=canary,
        now_utc=ts_utc,
    )

    summary = RecalcJobSummary(
        date_cst=ts_utc.astimezone(CST).date().isoformat(),
        equity_usdt=stats["equity_usdt"],
        completed_trades=stats["completed_trades"],
        distinct_trade_days=stats["distinct_trade_days"],
        win_rate=stats["win_rate"],
        avg_win_return_pct=stats["avg_win_return_pct"],
        avg_loss_return_pct=stats["avg_loss_return_pct"],
        avg_win_r=stats["avg_win_r"],
        avg_loss_r=stats["avg_loss_r"],
        four_gates_passed=resolved_gates,
        decision=decision,
    )

    if notifier is not None:
        if not decision.allowed:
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
        elif (
            stats["completed_trades"] >= limits.canary_min_trades
            and stats["distinct_trade_days"] >= limits.canary_min_days
            and not resolved_gates
        ):
            notifier.send_sync(
                "alerts",
                title="03:10 金絲雀已達標但四道門檻未通過",
                description=(
                    f"已完成 {stats['completed_trades']} 筆 / {stats['distinct_trade_days']} 日，"
                    "但 `rsi_core/registry.json` 尚無通過四道加量門檻之 `selected` 版本，倉位續鎖 $20U。"
                ),
                severity="warning",
            )
    return summary


if __name__ == "__main__":
    from dotenv import load_dotenv

    load_dotenv()
    res = run_job(notifier=DiscordWebhookNotifier.from_env())
    print(res)
