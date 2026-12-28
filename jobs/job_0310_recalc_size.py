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
    LIVE_EXECUTION_MODES,
    _normalize_kelly_execution_mode,
    verify_registry_four_gates,
)
from trading.harness.rollout_logger import init_state_db


def _resolve_job_execution_mode(explicit_mode: Any, settings: dict[str, Any]) -> str:
    if explicit_mode is not None:
        return _normalize_kelly_execution_mode(explicit_mode)
    raw = str((settings.get("project") or {}).get("mode", "sandbox")).strip().lower()
    mapping = {
        "sandbox": "sandbox",
        "backtest": "sandbox",
        "shadow": "sandbox",
        "testnet": "testnet",
        "testnet_check": "testnet",
        "live_canary": "live_canary",
        "live_production": "live_production",
    }
    if raw not in mapping:
        raise ValueError(f"Unsupported project.mode={raw!r} for job_0310_recalc_size")
    return mapping[raw]


@dataclass(frozen=True)
class RecalcJobSummary:
    date_cst: str
    equity_usdt: float
    completed_trades: int
    distinct_trade_days: int
    win_rate: float
    avg_win_return_pct: float | None
    avg_loss_return_pct: float | None
    avg_win_r: float | None
    avg_loss_r: float | None
    four_gates_passed: bool
    decision: KellyUpdateDecision
    execution_mode: str = "sandbox"


def _resolve_four_gates_passed(registry_path: Path | str | None) -> bool:
    """
    Single source of truth delegating to `trading.harness.kelly_guard.verify_registry_four_gates`
    (mandatory non-empty row_integrity_sha256 + decision_digest + all required gates).
    """
    return verify_registry_four_gates(registry_path)


def _load_rollout_stats(
    db_path: Path,
    initial_equity_usdt: float,
    *,
    fallback_notional_usdt: float = 20.0,
    risk_pct_per_r: float = 0.025,
    require_live_execution_mode: bool = False,
) -> dict[str, Any]:
    from trading.harness.kelly_guard import audit_rollouts_from_db

    audit_ok, audit_reason, _recomp_eq, _w_rets, _l_rets, _n_rows = audit_rollouts_from_db(
        db_path,
        limits=KellyLimits(initial_equity_usdt=initial_equity_usdt, canary_order_usdt=fallback_notional_usdt),
        require_live_execution_mode=require_live_execution_mode,
    )
    if not audit_ok:
        raise ValueError(f"Rollout DB tamper audit failed in job_0310_recalc_size ({audit_reason}; fail-closed)")

    with sqlite3.connect(db_path) as conn:
        cols = {row[1] for row in conn.execute("PRAGMA table_info(rollouts)").fetchall()}
        has_notional = "notional_usdt" in cols and "return_pct" in cols
        if require_live_execution_mode and "execution_mode" not in cols:
            rows: list[tuple[Any, ...]] = []
        else:
            where = (
                " WHERE LOWER(TRIM(execution_mode)) IN ('live_canary', 'live_production')"
                if (require_live_execution_mode and "execution_mode" in cols)
                else ""
            )
            if has_notional:
                rows = conn.execute(
                    f"SELECT trade_date_cst, net_pnl_usdt, notional_usdt, return_pct "
                    f"FROM rollouts{where} ORDER BY exit_ts_utc ASC"
                ).fetchall()
            else:
                rows = [
                    (r[0], r[1], None, None)
                    for r in conn.execute(
                        f"SELECT trade_date_cst, net_pnl_usdt FROM rollouts{where} ORDER BY exit_ts_utc ASC"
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

        notional = (
            float(raw_notional)
            if (raw_notional is not None and float(raw_notional) > 0.0)
            else fallback_notional_usdt
        )
        auth_ret = (pnl / notional) if notional > 0.0 else 0.0
        if raw_ret is not None and abs(float(raw_ret) - auth_ret) > 1e-4:
            raise ValueError(
                f"Tampered rollout return_pct detected ({raw_ret!r} != recomputed {auth_ret:.6f}; fail-closed)"
            )
        ret = auth_ret

        if ret > 0.0:
            win_returns.append(ret)
        elif ret < 0.0:
            loss_returns.append(abs(ret))

    total_pnl = sum(pnls)
    equity = round(initial_equity_usdt + total_pnl, 6)
    win_rate = (len(win_returns) / len(pnls)) if pnls else 0.0
    # Never fabricate 0.0 when win/loss return samples are absent (#14)
    avg_win_return_pct: float | None = (sum(win_returns) / len(win_returns)) if win_returns else None
    avg_loss_return_pct: float | None = (sum(loss_returns) / len(loss_returns)) if loss_returns else None
    r_denom = risk_pct_per_r if risk_pct_per_r > 0.0 else 0.025
    avg_win_r: float | None = (avg_win_return_pct / r_denom) if avg_win_return_pct is not None else None
    avg_loss_r: float | None = (avg_loss_return_pct / r_denom) if avg_loss_return_pct is not None else None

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
    execution_mode: Any = None,
) -> RecalcJobSummary:
    settings = yaml.safe_load(Path(settings_path).read_text(encoding="utf-8"))
    resolved_db = init_state_db(db_path or settings["paths"]["state_db"])
    resolved_registry = registry_path or settings["paths"].get("registry_file", "rsi_core/registry.json")
    limits = KellyLimits.from_yaml(risk_limits_path)
    resolved_mode = _resolve_job_execution_mode(execution_mode, settings)
    require_live = resolved_mode in LIVE_EXECUTION_MODES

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
        require_live_execution_mode=require_live,
    )
    canary = CanaryProgress(
        completed_trades=stats["completed_trades"],
        distinct_trade_days=stats["distinct_trade_days"],
        four_gates_passed=resolved_gates,
    )

    guard = KellyGuard(
        limits=limits,
        db_path=resolved_db,
        registry_path=resolved_registry,
        require_live_execution_mode=require_live,
        execution_mode=resolved_mode,
    )
    decision = guard.recalculate_from_stats(
        equity_usdt=stats["equity_usdt"],
        win_rate=stats["win_rate"],
        avg_win_return_pct=stats["avg_win_return_pct"],
        avg_loss_return_pct=stats["avg_loss_return_pct"],
        canary=canary,
        now_utc=ts_utc,
        execution_mode=resolved_mode,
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
        execution_mode=resolved_mode,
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
