"""
07:53 CST 雙版日報任務 (jobs/job_0753_daily_report.py)

嚴格執行「軟讀硬算（Soft Read, Hard Compute）」並產出雙版日報（GEMINI.md §6.2 & PROGRESS.md §2.3）：
  1. 本地／Git 逐行溯源審計版（rsi_core/memos/YYYY-MM-DD_audit.md）：
     含每筆 Rollout 的訂單 ID、強平時間戳、掛單深度、滑價、動態 Funding 週期與公式拆解。
  2. Discord 一頁決策版（推播至 #日報-daily-report）：
     昨日盈虧、當前權益、Good/Bad 桶數、金絲雀進度（如 18/40 筆，第 6/10 天）、
     `[x] uncertain` 待人工檢視清單、07:40 Whip 異常與 1–2 項需人工拍板事項。
     可選喚醒唯讀 Codex CLI 潤飾摘要（受 BudgetLedger 熔斷保護，超限或離線時優雅退回純確定性版）。
"""

from __future__ import annotations

import asyncio
import datetime as dt
import json
import os
import sqlite3
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

from ops.notifier_discord import DiscordWebhookNotifier
from rsi_core.agent_bridge import CodexAgentBridge, CodexBridgeError
from rsi_core.diagnosis import BudgetExceededError
from rsi_core.postmortem import list_uncertain_postmortems
from rsi_core.registry import CST, Registry
from trading.harness.rollout_logger import init_state_db


@dataclass(frozen=True)
class DailyReportOutput:
    date_cst: str
    target_trade_date_cst: str
    audit_report_path: Path
    discord_title: str
    discord_description: str
    discord_fields: list[dict[str, Any]]
    uncertain_items: list[dict[str, str]]
    used_codex_summary: bool
    metrics: dict[str, Any]


def _load_db_metrics(
    db_path: Path,
    rollouts_dir: Path,
    target_trade_date_cst: str,
    initial_equity_usdt: float,
    canary_min_trades: int,
    canary_min_days: int,
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    with sqlite3.connect(db_path) as conn:
        conn.row_factory = sqlite3.Row
        all_rows = [
            dict(r) for r in conn.execute("SELECT * FROM rollouts ORDER BY exit_ts_utc ASC").fetchall()
        ]
        acct_row = conn.execute(
            "SELECT equity_usdt, allowed_order_cap_usdt, daily_kill_switch_locked "
            "FROM account_state ORDER BY id DESC LIMIT 1"
        ).fetchone()

    day_rows = [r for r in all_rows if r["trade_date_cst"] == target_trade_date_cst]
    # Enrich each rollout with full JSON metadata (entry/exit price, liquidation ts, bid depth, slippage)
    enriched_day_rows: list[dict[str, Any]] = []
    for r in day_rows:
        item = dict(r)
        json_path = rollouts_dir / str(r["trade_date_cst"]) / f"{r['rollout_id']}.json"
        if json_path.exists():
            raw_json = json.loads(json_path.read_text(encoding="utf-8"))
            item.update(raw_json)
        enriched_day_rows.append(item)

    cum_pnl = round(sum(float(r["net_pnl_usdt"]) for r in all_rows), 6)
    day_pnl = round(sum(float(r["net_pnl_usdt"]) for r in day_rows), 6)
    good_count = sum(1 for r in day_rows if str(r["bucket"]).lower() == "good")
    bad_count = sum(1 for r in day_rows if str(r["bucket"]).lower() == "bad")
    distinct_days = len({str(r["trade_date_cst"]) for r in all_rows})

    equity = float(acct_row["equity_usdt"]) if acct_row is not None else round(initial_equity_usdt + cum_pnl, 6)
    cap_usdt = float(acct_row["allowed_order_cap_usdt"]) if acct_row is not None else 20.0
    kill_locked = bool(acct_row["daily_kill_switch_locked"]) if acct_row is not None else False

    metrics: dict[str, Any] = {
        "target_trade_date_cst": target_trade_date_cst,
        "day_net_pnl_usdt": day_pnl,
        "cumulative_net_pnl_usdt": cum_pnl,
        "equity_usdt": equity,
        "allowed_order_cap_usdt": cap_usdt,
        "kill_switch_locked": kill_locked,
        "day_trade_count": len(day_rows),
        "day_good_count": good_count,
        "day_bad_count": bad_count,
        "canary_completed_trades": len(all_rows),
        "canary_min_trades": canary_min_trades,
        "canary_distinct_days": distinct_days,
        "canary_min_days": canary_min_days,
    }
    return metrics, enriched_day_rows


def _write_audit_markdown(
    *,
    out_dir: Path,
    date_cst: str,
    metrics: dict[str, Any],
    day_rows: list[dict[str, Any]],
    uncertain_items: list[dict[str, str]],
    overdue_experiments: list[dict[str, Any]],
) -> Path:
    out_dir.mkdir(parents=True, exist_ok=True)
    lines: list[str] = [
        f"# 07:53 逐行溯源審計日報（{date_cst} CST；覆蓋交易日 {metrics['target_trade_date_cst']}）",
        "",
        "## 1. 確定性帳本摘要（Soft Read, Hard Compute）",
        f"- 昨日淨盈虧：`{metrics['day_net_pnl_usdt']:+.4f} USDT`（Good `{metrics['day_good_count']}` 筆 / Bad `{metrics['day_bad_count']}` 筆）",
        f"- 當前帳戶權益：`${metrics['equity_usdt']:.4f} USDT`（累計淨盈虧 `{metrics['cumulative_net_pnl_usdt']:+.4f} USDT`）",
        f"- 當日單筆倉位上限：`${metrics['allowed_order_cap_usdt']:.2f} USDT`（日虧熔斷鎖定：`{metrics['kill_switch_locked']}`）",
        f"- 金絲雀進度：`{metrics['canary_completed_trades']}/{metrics['canary_min_trades']}` 筆，第 `{metrics['canary_distinct_days']}/{metrics['canary_min_days']}` 天",
        "",
        "## 2. 逐筆訂單與公式拆解",
    ]
    if not day_rows:
        lines.append("- 當日無已平倉 Rollout。")
    else:
        lines.append(
            "| Rollout ID | 標的 | 出場原因 | 時間桶 | 進/出場價 | 強平時間戳 / 掛單深度 / 滑價 | 公式拆解 (`gross - fee + funding = net`) | 桶別 |"
        )
        lines.append("| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |")
        for r in day_rows:
            meta = r.get("metadata") or {}
            liq_ts = meta.get("liquidation_ts_utc", "n/a")
            depth = meta.get("bid_depth_atr", "n/a")
            slip = meta.get("slippage_pct", "n/a")
            entry_p = r.get("entry_price", "n/a")
            exit_p = r.get("exit_price", "n/a")
            formula = (
                f"{float(r['gross_pnl_usdt']):+.4f} - {float(r['fee_usdt']):.4f} "
                f"+ {float(r['funding_usdt']):+.4f} ({r.get('funding_interval_hours', 8)}h) "
                f"= {float(r['net_pnl_usdt']):+.4f} ({float(r['r_multiple']):+.2f}R)"
            )
            lines.append(
                f"| `{r['rollout_id']}` | `{r['symbol']}` | `{r['exit_reason']}` | `{r['bucket_window_id']}` "
                f"| `{entry_p}` → `{exit_p}` | liq=`{liq_ts}` / depth=`{depth}` / slip=`{slip}` "
                f"| `{formula}` | `{r['bucket']}` |"
            )

    lines.extend(["", "## 3. `[x] uncertain` 待人工檢視清單（系統未自動改動任何規則）"])
    if uncertain_items:
        for item in uncertain_items:
            lines.append(f"- `{item['file']}`：{item['title']}")
    else:
        lines.append("- 無")

    lines.extend(["", "## 4. 到期未判實驗清單"])
    if overdue_experiments:
        for exp in overdue_experiments:
            lines.append(f"- `{exp['id']}`：{exp['change']}（期限：`{exp['judge_by']}`）")
    else:
        lines.append("- 無")

    target = out_dir / f"{date_cst}_audit.md"
    tmp = out_dir / f".{date_cst}_audit.md.tmp"
    tmp.write_text("\n".join(lines) + "\n", encoding="utf-8")
    os.replace(tmp, target)
    return target


def run_job(
    *,
    settings_path: Path | str = "config/settings.yaml",
    risk_limits_path: Path | str = "config/risk_limits.yaml",
    db_path: Path | str | None = None,
    rollouts_dir: Path | str | None = None,
    registry_path: Path | str | None = None,
    postmortems_dir: Path | str | None = None,
    memos_dir: Path | str | None = None,
    today_cst: str | None = None,
    target_trade_date_cst: str | None = None,
    bridge: CodexAgentBridge | None = None,
    notifier: DiscordWebhookNotifier | None = None,
) -> DailyReportOutput:
    settings = yaml.safe_load(Path(settings_path).read_text(encoding="utf-8"))
    risk = yaml.safe_load(Path(risk_limits_path).read_text(encoding="utf-8"))
    paths = settings["paths"]

    report_date = today_cst or dt.datetime.now(CST).date().isoformat()
    trade_date = target_trade_date_cst or (
        dt.date.fromisoformat(report_date) - dt.timedelta(days=1)
    ).isoformat()

    resolved_db = init_state_db(db_path or paths["state_db"])
    resolved_rollouts_dir = Path(rollouts_dir or paths["rollouts_dir"])
    resolved_memos_dir = Path(memos_dir or paths["memos_dir"])
    resolved_pm_dir = Path(postmortems_dir or paths["postmortems_dir"])

    metrics, enriched_rows = _load_db_metrics(
        db_path=resolved_db,
        rollouts_dir=resolved_rollouts_dir,
        target_trade_date_cst=trade_date,
        initial_equity_usdt=float(risk["account"]["initial_equity_usdt"]),
        canary_min_trades=int(risk["position_sizing"]["canary_min_trades"]),
        canary_min_days=int(risk["position_sizing"]["canary_min_days"]),
    )

    reg = Registry(registry_path or paths["registry_file"])
    overdue_exps = reg.overdue(report_date)
    uncertain_items = list_uncertain_postmortems(resolved_pm_dir)

    # 1. Local / Git traceable line-by-line audit report
    audit_path = _write_audit_markdown(
        out_dir=resolved_memos_dir,
        date_cst=report_date,
        metrics=metrics,
        day_rows=enriched_rows,
        uncertain_items=uncertain_items,
        overdue_experiments=overdue_exps,
    )

    # 2. Discord 1-page decision report (optional Codex read-only narrative + deterministic fallback)
    used_codex = False
    headline = f"交易日 {trade_date} 淨盈虧 {metrics['day_net_pnl_usdt']:+.4f} USDT | 權益 ${metrics['equity_usdt']:.2f}"
    decisions_needed: list[str] = []

    if uncertain_items:
        decisions_needed.append(
            f"檢視 {len(uncertain_items)} 筆 `[x] uncertain` 復盤（首項：{uncertain_items[0]['file']}），手動拍板歸因。"
        )
    if overdue_exps:
        decisions_needed.append(
            f"判定 {len(overdue_exps)} 個到期實驗（首項：{overdue_exps[0]['id']}）。"
        )

    if bridge is not None:
        codex_payload = {
            "report_date_cst": report_date,
            "metrics": metrics,
            "uncertain_postmortems": uncertain_items,
            "overdue_experiments": [{"id": e["id"], "change": e["change"], "judge_by": e["judge_by"]} for e in overdue_exps],
        }
        try:
            summary_obj = bridge.generate_daily_report_summary(
                daily_metrics_payload=codex_payload,
                date_cst=report_date,
            )
            used_codex = True
            headline = str(summary_obj["headline"])
            extra_decisions = [str(x) for x in summary_obj.get("human_decisions_needed", [])]
            for d in extra_decisions:
                if d not in decisions_needed:
                    decisions_needed.append(d)
        except (BudgetExceededError, CodexBridgeError):
            used_codex = False

    if not decisions_needed:
        decisions_needed.append("今日無阻塞項，持續累積金絲雀樣本與 L2 數據。")

    uncertain_summary = (
        "\n".join(f"- `{item['file']}`" for item in uncertain_items[:5])
        if uncertain_items
        else "無"
    )
    canary_str = (
        f"{metrics['canary_completed_trades']}/{metrics['canary_min_trades']} 筆，"
        f"第 {metrics['canary_distinct_days']}/{metrics['canary_min_days']} 天"
    )

    discord_fields: list[dict[str, Any]] = [
        {"name": "昨日淨盈虧", "value": f"{metrics['day_net_pnl_usdt']:+.4f} USDT", "inline": True},
        {"name": "當前權益", "value": f"${metrics['equity_usdt']:.2f} USDT", "inline": True},
        {"name": "Good / Bad 桶", "value": f"{metrics['day_good_count']} / {metrics['day_bad_count']}", "inline": True},
        {"name": "金絲雀進度", "value": canary_str, "inline": True},
        {"name": "單筆上限", "value": f"${metrics['allowed_order_cap_usdt']:.2f} USDT", "inline": True},
        {"name": "溯源審計檔", "value": f"`{audit_path.name}`", "inline": True},
        {"name": "[x] uncertain 待人工檢視", "value": uncertain_summary, "inline": False},
        {
            "name": "今日需人工拍板事項",
            "value": "\n".join(f"{idx}. {txt}" for idx, txt in enumerate(decisions_needed[:2], start=1)),
            "inline": False,
        },
    ]

    title = f"07:53 每日一頁決策日報（{report_date} CST）"
    severity = "warning" if (uncertain_items or overdue_exps or metrics["kill_switch_locked"]) else "info"

    if notifier is not None:
        notifier.send_sync(
            "daily",
            title=title,
            description=headline,
            severity=severity,
            fields=discord_fields,
        )

    return DailyReportOutput(
        date_cst=report_date,
        target_trade_date_cst=trade_date,
        audit_report_path=audit_path,
        discord_title=title,
        discord_description=headline,
        discord_fields=discord_fields,
        uncertain_items=uncertain_items,
        used_codex_summary=used_codex,
        metrics=metrics,
    )


if __name__ == "__main__":
    from dotenv import load_dotenv

    load_dotenv()
    out = run_job(notifier=DiscordWebhookNotifier.from_env())
    print(f"Daily audit written to {out.audit_report_path}")
