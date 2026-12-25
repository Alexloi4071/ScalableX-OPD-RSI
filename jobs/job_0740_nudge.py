"""
07:40 CST 定時任務：純規則自查鞭策、帳本反算與零差異異常偵測 (jobs/job_0740_nudge.py)

執行 rsi_core/whip.py 全部 5 項硬檢查，寫入 rsi_core/memos/YYYY-MM-DD.md；
若存在任何異常則透過 Discord 無狀態 Webhook 推播至 #警報與熔斷-alerts。
"""

from __future__ import annotations

import asyncio
import sqlite3
from pathlib import Path
from typing import Any, Sequence

import yaml

from ops.notifier_discord import DiscordWebhookNotifier
from rsi_core.registry import Registry
from rsi_core.whip import ReplayDiffCheck, WhipReport, write_memo
from trading.harness.rollout_logger import init_state_db


def _fetch_rollouts_and_equity(db_path: Path) -> tuple[list[dict[str, Any]], float | None]:
    with sqlite3.connect(db_path) as conn:
        conn.row_factory = sqlite3.Row
        rollouts = [
            dict(r)
            for r in conn.execute("SELECT * FROM rollouts ORDER BY exit_ts_utc ASC").fetchall()
        ]
        acct = conn.execute(
            "SELECT equity_usdt FROM account_state ORDER BY id DESC LIMIT 1"
        ).fetchone()
    recorded_equity = float(acct["equity_usdt"]) if acct is not None else None
    return rollouts, recorded_equity


def run_job(
    *,
    settings_path: Path | str = "config/settings.yaml",
    risk_limits_path: Path | str = "config/risk_limits.yaml",
    registry_path: Path | str | None = None,
    db_path: Path | str | None = None,
    memos_dir: Path | str | None = None,
    today: str | None = None,
    replay_checks: Sequence[ReplayDiffCheck] = (),
    notifier: DiscordWebhookNotifier | None = None,
) -> WhipReport:
    settings = yaml.safe_load(Path(settings_path).read_text(encoding="utf-8"))
    risk = yaml.safe_load(Path(risk_limits_path).read_text(encoding="utf-8"))
    paths = settings["paths"]

    resolved_db = init_state_db(db_path or paths["state_db"])
    reg = Registry(registry_path or paths["registry_file"])
    rollouts, recorded_equity = _fetch_rollouts_and_equity(resolved_db)

    loss_unit = float(risk["rollout_and_loss_budget"]["loss_unit_r_usdt"])
    initial_equity = float(risk["account"]["initial_equity_usdt"])

    report = write_memo(
        registry=reg,
        rollouts=rollouts,
        loss_unit=loss_unit,
        out_dir=memos_dir or paths["memos_dir"],
        today=today,
        initial_equity_usdt=initial_equity,
        recorded_equity_usdt=recorded_equity,
        replay_checks=replay_checks,
    )

    if notifier is not None and report.has_alerts:
        fields: list[dict[str, Any]] = [
            {"name": "到期沒判", "value": str(len(report.overdue)), "inline": True},
            {"name": "3日無進展", "value": str(len(report.stale)), "inline": True},
            {"name": "未復盤 Bad 單", "value": str(len(report.unreviewed_bad)), "inline": True},
            {
                "name": "帳本反算漂移",
                "value": f"{report.equity_drift_usdt:+.4f} USDT" if report.equity_drift_usdt is not None else "N/A",
                "inline": True,
            },
            {"name": "零差異異常", "value": str(len(report.zero_diff_anomalies)), "inline": True},
        ]
        notifier.send_sync(
            "alerts",
            title=f"07:40 Whip 自查發現異常（{report.date_cst}）",
            description=f"已寫入備忘錄 `{report.memo_path}`，請於今日處理。",
            severity="warning",
            fields=fields,
        )
    return report


if __name__ == "__main__":
    from dotenv import load_dotenv

    load_dotenv()
    res = run_job(notifier=DiscordWebhookNotifier.from_env())
    print(f"Whip memo written to {res.memo_path} (alerts={res.has_alerts})")
