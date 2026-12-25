"""
每 5 分鐘 Bad 桶自動三層歸因復盤任務 (jobs/job_bad_rollout_review.py)

流程（對齊 GEMINI.md §3 / §6.2 & PROGRESS.md §2.3 & 驗收標準 D2 / E3）：
  1. 掃描 storage/state.db 中 `bucket = 'bad' AND reviewed = 0`（單筆淨虧超 1.0R = -$0.50U）。
  2. 透過 rsi_core/agent_bridge.py 呼叫無頭唯讀診斷（經 BudgetLedger 跨重啟硬熔斷與 Schema 驗證）。
  3. 依診斷歸因嚴格分流：
     - algorithm  -> 寫入 postmortem，不直接改動運行策略（留待慢圈 PLAN/registry 配對驗證）。
     - model      -> 寫入 postmortem；若附 memory_rule 則寫入 rsi_core/memory/ 並執行 distill.export()。
     - harness    -> 寫入 postmortem 並推送警報提醒走 Git 分支＋pytest＋Discord 審批（絕不直改 main）。
     - uncertain  -> 標記 [x] uncertain 寫入 postmortem，由 07:53 Discord 一頁決策日報待人工檢視；
                     **絕不自動改動策略、風控或記憶**。
     - invalid    -> Schema 重試仍失敗：不寫記憶、不動策略/風控，標記為 invalid 並推送警報。
"""

from __future__ import annotations

import asyncio
import json
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import yaml

from ops.notifier_discord import DiscordWebhookNotifier
from rsi_core import distill, memory, postmortem
from rsi_core.agent_bridge import CodexAgentBridge
from rsi_core.diagnosis import BudgetExceededError
from rsi_core.rules import batch_from_one_release
from trading.harness.rollout_logger import RolloutLogger


@dataclass(frozen=True)
class BadRolloutReviewOutcome:
    rollout_id: str
    status: str  # "reviewed" | "invalid" | "quarantined" | "budget_exhausted"
    cause: str
    postmortem_path: Path | None
    memory_updated: bool
    distill_count: int | None
    action_taken: str


def _load_rollout_json_detail(rollouts_dir: Path, row: dict[str, Any]) -> dict[str, Any]:
    day = str(row.get("trade_date_cst", ""))
    rid = str(row["rollout_id"])
    candidate = rollouts_dir / day / f"{rid}.json"
    if candidate.exists():
        return json.loads(candidate.read_text(encoding="utf-8"))
    return dict(row)


def run_job(
    *,
    bridge: CodexAgentBridge,
    settings_path: Path | str = "config/settings.yaml",
    risk_limits_path: Path | str = "config/risk_limits.yaml",
    db_path: Path | str | None = None,
    rollouts_dir: Path | str | None = None,
    postmortems_dir: Path | str | None = None,
    memory_dir: Path | str | None = None,
    distill_out: Path | str | None = None,
    date_cst: str | None = None,
    notifier: DiscordWebhookNotifier | None = None,
    now_utc: datetime | None = None,
    max_invalid_attempts: int = 2,
    invalid_retry_cooldown_sec: float = 3600.0,
) -> list[BadRolloutReviewOutcome]:
    settings = yaml.safe_load(Path(settings_path).read_text(encoding="utf-8"))
    risk = yaml.safe_load(Path(risk_limits_path).read_text(encoding="utf-8"))
    paths = settings["paths"]

    loss_unit = float(risk["rollout_and_loss_budget"]["loss_unit_r_usdt"])
    bad_r = float(risk["rollout_and_loss_budget"]["bad_rollout_threshold_r"])
    bucket_hours = int(settings["pairing"]["bucket_hours"])

    ts_utc = now_utc or datetime.now(timezone.utc)
    if ts_utc.tzinfo is None:
        ts_utc = ts_utc.replace(tzinfo=timezone.utc)

    resolved_rollouts_dir = Path(rollouts_dir or paths["rollouts_dir"])
    logger = RolloutLogger(
        db_path=db_path or paths["state_db"],
        rollouts_dir=resolved_rollouts_dir,
        loss_unit_r_usdt=loss_unit,
        bad_rollout_threshold_r=bad_r,
        bucket_hours=bucket_hours,
    )

    pending = logger.list_unreviewed_bad_rollouts(
        now_utc=ts_utc,
        retry_cooldown_sec=invalid_retry_cooldown_sec,
    )
    if not pending:
        return []

    pm_dir = Path(postmortems_dir or paths["postmortems_dir"])
    mem_dir = Path(memory_dir or paths["memory_dir"])
    distill_path = Path(distill_out or paths["distill_file"])

    outcomes: list[BadRolloutReviewOutcome] = []
    for row in pending:
        # Validate single-release provenance on each rollout record
        batch_from_one_release([row])
        rid = str(row["rollout_id"])
        detail = _load_rollout_json_detail(resolved_rollouts_dir, row)
        day = date_cst or str(row.get("trade_date_cst")) or None

        try:
            diag_res = bridge.diagnose_bad_rollout(
                episode_id=rid,
                rollout_facts=detail,
                date_cst=day,
            )
        except BudgetExceededError as exc:
            outcomes.append(
                BadRolloutReviewOutcome(
                    rollout_id=rid,
                    status="budget_exhausted",
                    cause="budget_exhausted",
                    postmortem_path=None,
                    memory_updated=False,
                    distill_count=None,
                    action_taken=str(exc),
                )
            )
            if notifier is not None:
                notifier.send_sync(
                    "alerts",
                    title="Codex 每日預算熔斷，暫停 Bad Rollout 自動復盤",
                    description=f"Rollout `{rid}` 延後復盤：{exc}",
                    severity="warning",
                )
            break

        if diag_res.status == "invalid" or diag_res.diagnosis is None:
            attempts, quarantined = logger.record_invalid_review_attempt(
                rid,
                now_utc=ts_utc,
                max_invalid_attempts=max_invalid_attempts,
            )
            status_val = "quarantined" if quarantined else "invalid"
            action_val = (
                f"quarantined_after_{attempts}_invalid_attempts_requires_human_review"
                if quarantined
                else f"invalid_attempt_{attempts}_of_{max_invalid_attempts}_cooldown_{int(invalid_retry_cooldown_sec)}s"
            )
            outcomes.append(
                BadRolloutReviewOutcome(
                    rollout_id=rid,
                    status=status_val,
                    cause="invalid",
                    postmortem_path=None,
                    memory_updated=False,
                    distill_count=None,
                    action_taken=action_val,
                )
            )
            if notifier is not None:
                notifier.send_sync(
                    "alerts" if quarantined else "rollouts",
                    title=(
                        f"Bad Rollout 復盤已隔離（需人工檢視）：{rid}"
                        if quarantined
                        else f"Bad Rollout 復盤 Schema 失敗（invalid #{attempts}）：{rid}"
                    ),
                    description=(
                        f"連續 {attempts} 次 Schema 驗證失敗，已標記為隔離（不再自動重試以防燒光 Codex 預算），未對系統做任何改動。"
                        if quarantined
                        else f"第 {attempts}/{max_invalid_attempts} 次失敗，已進入 {int(invalid_retry_cooldown_sec)}s 冷卻避免重複消耗預算。"
                    ),
                    severity="critical" if quarantined else "warning",
                )
            continue

        diag = diag_res.diagnosis
        facts_md = (
            f"- 進場時間 (UTC)：`{row['entry_ts_utc']}` → 出場時間 (UTC)：`{row['exit_ts_utc']}`\n"
            f"- 淨利公式：`gross={row['gross_pnl_usdt']:+.4f} - fee={row['fee_usdt']:.4f} + funding={row['funding_usdt']:+.4f} = {row['net_pnl_usdt']:+.4f} USDT` (`{row['r_multiple']:+.2f}R`)\n"
            f"- 版本雜湊：`strategy={row['strategy_version']}` / `harness={row['harness_hash'][:12]}` / `memory={row['memory_hash'][:12]}`\n"
            f"- 模型說明：{diag.explanation}"
        )
        pm_path = postmortem.write(
            task=rid,
            pnl=float(row["net_pnl_usdt"]),
            unit=loss_unit,
            facts=facts_md,
            layer=diag.cause,
            fix=diag.recommended_action or diag.explanation,
            out_dir=pm_dir,
            date_cst=day,
            symbol=str(row["symbol"]),
            exit_reason=str(row["exit_reason"]),
            confidence=diag.confidence,
            evidence_hashes={
                "prompt_sha256": diag_res.prompt_sha256,
                "schema_sha256": diag_res.schema_sha256,
                "input_sha256": diag_res.input_sha256,
            },
        )

        memory_updated = False
        distill_count: int | None = None
        action_taken = ""

        if diag.cause == "uncertain":
            # Locked spec: NEVER auto-mutate strategy, harness, or memory on uncertain!
            action_taken = "marked_uncertain_for_0753_human_review_no_mutation"
        elif diag.cause == "model":
            if diag.memory_rule:
                memory.remember(
                    name=diag.memory_rule["name"],
                    rule=diag.memory_rule["rule"],
                    why=diag.memory_rule["why"],
                    how=diag.memory_rule["how"],
                    mem_dir=mem_dir,
                )
                memory_updated = True
            _, distill_count = distill.export(mem_dir=mem_dir, postmortem_dir=pm_dir, out=distill_path)
            action_taken = "model_memory_and_distill_updated" if memory_updated else "model_postmortem_and_distill_updated"
        elif diag.cause == "algorithm":
            _, distill_count = distill.export(mem_dir=mem_dir, postmortem_dir=pm_dir, out=distill_path)
            action_taken = "algorithm_slow_loop_postmortem_recorded"
        elif diag.cause == "harness":
            _, distill_count = distill.export(mem_dir=mem_dir, postmortem_dir=pm_dir, out=distill_path)
            action_taken = "harness_patch_requires_git_branch_and_discord_approval"

        logger.mark_reviewed(rid)

        outcomes.append(
            BadRolloutReviewOutcome(
                rollout_id=rid,
                status="reviewed",
                cause=diag.cause,
                postmortem_path=pm_path,
                memory_updated=memory_updated,
                distill_count=distill_count,
                action_taken=action_taken,
            )
        )

        if notifier is not None:
            channel = "alerts" if diag.cause == "harness" else "rollouts"
            severity = "warning" if diag.cause in ("harness", "uncertain") else "info"
            notifier.send_sync(
                channel,
                title=f"Bad Rollout 復盤完成：{rid} [{diag.cause}]",
                description=diag.explanation[:1000],
                severity=severity,
                fields=[
                    {"name": "標的", "value": str(row["symbol"]), "inline": True},
                    {"name": "淨虧損", "value": f"{float(row['net_pnl_usdt']):+.4f} USDT", "inline": True},
                    {"name": "處理結果", "value": action_taken, "inline": False},
                ],
            )

    return outcomes


if __name__ == "__main__":
    from dotenv import load_dotenv

    load_dotenv()
    bridge = CodexAgentBridge.from_settings()
    results = run_job(bridge=bridge, notifier=DiscordWebhookNotifier.from_env())
    print(f"Reviewed {len(results)} bad rollout(s).")
