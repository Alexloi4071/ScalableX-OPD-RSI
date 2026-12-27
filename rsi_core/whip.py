"""
07:40 純規則自查與鞭策引擎 (rsi_core/whip.py)

對齊 agent-rsi/rsi/whip.py ＋ GEMINI.md §3 / PROGRESS.md §2.3 & D3 全部 5 項硬檢查：
  1. 到期沒判（registry.overdue）
  2. 連 3 日無進展（registry.stale(days=3)）
  3. 單筆淨虧超 1R ($0.50U) 且尚未復盤的 Bad Rollout
  4. Rollout 累計淨利 vs 帳戶權益反算誤差 > $0.05 USDT（軟讀硬算核對）
  5. 改參數後回放「零差異」異常（偵測死參數 / 未接線 / 緩存污染）

輸出至 rsi_core/memos/YYYY-MM-DD.md（進 Git 版控）。
"""

from __future__ import annotations

import datetime as dt
import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Mapping, Sequence

from rsi_core.registry import CST, Registry


@dataclass(frozen=True)
class ReplayDiffCheck:
    """Comparison record for checking whether a parameter/version change produced zero replay diff."""

    experiment_id: str
    incumbent_version: str
    candidate_version: str
    params_changed: bool
    incumbent_pnls: tuple[float, ...]
    candidate_pnls: tuple[float, ...]

    def is_zero_diff_anomaly(self, tol: float = 1e-12) -> bool:
        if not self.params_changed:
            return False
        if not self.incumbent_pnls or len(self.incumbent_pnls) != len(self.candidate_pnls):
            return False
        return all(abs(c - b) <= tol for b, c in zip(self.incumbent_pnls, self.candidate_pnls))


import math


@dataclass(frozen=True)
class WhipReport:
    date_cst: str
    memo_path: Path
    overdue: list[dict[str, Any]]
    stale: list[dict[str, Any]]
    unreviewed_bad: list[dict[str, Any]]
    expected_equity_usdt: float | None
    recorded_equity_usdt: float | None
    equity_drift_usdt: float | None
    equity_drift_alert: bool
    zero_diff_anomalies: list[str] = field(default_factory=list)
    missing_pnl_rollouts: list[str] = field(default_factory=list)
    equity_missing_alert: bool = False

    @property
    def has_alerts(self) -> bool:
        return bool(
            self.overdue
            or self.stale
            or self.unreviewed_bad
            or self.equity_drift_alert
            or self.equity_missing_alert
            or self.missing_pnl_rollouts
            or self.zero_diff_anomalies
        )


def _rollout_pnl_optional(row: Mapping[str, Any]) -> float | None:
    """S7-5: Return finite float PnL or None when missing/invalid (NEVER silently fallback to 0.0!)."""
    raw = row.get("net_pnl_usdt") if "net_pnl_usdt" in row else row.get("pnl")
    if raw is None or raw == "" or isinstance(raw, bool):
        return None
    try:
        val = float(raw)
    except (TypeError, ValueError):
        return None
    return val if math.isfinite(val) else None


def _rollout_id(row: Mapping[str, Any]) -> str:
    return str(row.get("rollout_id") or row.get("task") or "unknown")


def write_memo(
    registry: Registry,
    rollouts: Sequence[Mapping[str, Any]],
    loss_unit: float = 0.50,
    out_dir: Path | str = "rsi_core/memos",
    today: str | None = None,
    *,
    initial_equity_usdt: float | None = None,
    recorded_equity_usdt: float | None = None,
    equity_drift_tolerance_usdt: float = 0.05,
    replay_checks: Sequence[ReplayDiffCheck] = (),
    stale_days: int = 3,
) -> WhipReport:
    """
    Run all 5 deterministic whip checks (plus S7-5 missing-PnL / missing-equity fail-closed alerts)
    and write rsi_core/memos/YYYY-MM-DD.md.
    """
    date_cst = today or dt.datetime.now(CST).date().isoformat()
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)

    # 1. Overdue experiments
    overdue_rows = registry.overdue(date_cst)

    # 2. Stale (>= 3 days without progress)
    stale_rows = registry.stale(days=stale_days, today=date_cst)

    # 3. Unreviewed Bad rollouts & missing-PnL detection (NEVER silently fallback missing PnL to 0.0!)
    unreviewed_bad: list[dict[str, Any]] = []
    missing_pnl_rollouts: list[str] = []
    valid_pnls: list[float] = []
    for x in rollouts:
        pnl = _rollout_pnl_optional(x)
        if pnl is None:
            missing_pnl_rollouts.append(_rollout_id(x))
            if int(x.get("reviewed", 0)) == 0 and str(x.get("bucket", "")).lower() == "bad":
                unreviewed_bad.append(dict(x))
            continue
        valid_pnls.append(pnl)
        if (pnl < -loss_unit - 1e-12 or str(x.get("bucket", "")).lower() == "bad") and int(x.get("reviewed", 0)) == 0:
            unreviewed_bad.append(dict(x))

    # 4. Equity back-calculation drift check (> $0.05 USDT) + missing equity fail-closed alert
    expected_equity: float | None = None
    drift_usdt: float | None = None
    drift_alert = False
    equity_missing_alert = False
    if (
        initial_equity_usdt is None
        or recorded_equity_usdt is None
        or not math.isfinite(float(initial_equity_usdt))
        or not math.isfinite(float(recorded_equity_usdt))
    ):
        equity_missing_alert = True
    elif not missing_pnl_rollouts:
        total_net_pnl = sum(valid_pnls)
        expected_equity = round(float(initial_equity_usdt) + total_net_pnl, 6)
        drift_usdt = round(float(recorded_equity_usdt) - expected_equity, 6)
        drift_alert = abs(drift_usdt) > float(equity_drift_tolerance_usdt) + 1e-12

    # 5. Zero-diff anomaly after parameter change
    zero_diff_anomalies: list[str] = []
    for chk in replay_checks:
        if chk.is_zero_diff_anomaly():
            zero_diff_anomalies.append(
                f"{chk.experiment_id} ({chk.incumbent_version} -> {chk.candidate_version}, n={len(chk.candidate_pnls)})"
            )

    lines: list[str] = [f"# 07:40 自查備忘錄（{date_cst} CST）", ""]

    lines += ["## 1. 到期沒判（Overdue）"]
    lines += (
        [f"- `{r['id']}`: {r['change']}（過線線：{r['gate']}，期限：{r['judge_by']}）" for r in overdue_rows]
        or ["- 沒有"]
    )
    lines.append("")

    lines += [f"## 2. 連續 {stale_days} 天無進展（Stale）"]
    lines += ([f"- `{r['id']}`: {r['change']}" for r in stale_rows] or ["- 沒有"])
    lines.append("")

    lines += [f"## 3. 單筆淨虧超 1R（-${loss_unit:.2f} USDT）尚未復盤（Unreviewed Bad Rollouts）"]
    bad_lines: list[str] = []
    for x in unreviewed_bad:
        pnl = _rollout_pnl_optional(x)
        pnl_str = f"{pnl:+.4f} USDT" if pnl is not None else "MISSING_PNL"
        bad_lines.append(f"- `{_rollout_id(x)}` ({x.get('symbol', '?')}): {pnl_str}")
    lines += (bad_lines or ["- 沒有"])
    if missing_pnl_rollouts:
        lines.append(
            f"- **[ALERT] 缺失或非有限 PnL 欄位（拒絕靜默回退 0.0）**：{', '.join(missing_pnl_rollouts)}"
        )
    lines.append("")

    lines += [f"## 4. Rollout 累計 PnL vs 帳戶權益反算核對（容差 ${equity_drift_tolerance_usdt:.2f} USDT）"]
    if equity_missing_alert:
        lines.append("- **[ALERT] 缺少有效帳戶權益基準（initial_equity 或 recorded_equity 缺失／非有限），無法完成反算核對**")
    elif missing_pnl_rollouts:
        lines.append("- **[ALERT] 因存在缺失 PnL 之 Rollout，拒絕以 0.0 填補進行反算**")
    elif expected_equity is None or recorded_equity_usdt is None or drift_usdt is None:
        lines.append("- **[ALERT] 反算失敗**")
    elif drift_alert:
        lines.append(
            f"- **[ALERT] 帳本漂移超標**：帳本記錄 `${recorded_equity_usdt:.4f}` vs 反算預期 `${expected_equity:.4f}`"
            f"（誤差 `{drift_usdt:+.4f}` USDT，超過 ±`${equity_drift_tolerance_usdt:.2f}`）"
        )
    else:
        lines.append(
            f"- 正常：帳本 `${recorded_equity_usdt:.4f}` vs 反算 `${expected_equity:.4f}`（誤差 `{drift_usdt:+.4f}` USDT）"
        )
    lines.append("")

    lines += ["## 5. 改參數後回放「零差異」異常（Zero-Diff Anomaly）"]
    lines += (
        [f"- **[ALERT] 零差異異常**：{item}（參數已變更但所有配對任務 PnL 完全一致，請檢查接線或快取）" for item in zero_diff_anomalies]
        or ["- 沒有"]
    )

    memo_path = out / f"{date_cst}.md"
    tmp = out / f".{date_cst}.md.tmp"
    tmp.write_text("\n".join(lines) + "\n", encoding="utf-8")
    os.replace(tmp, memo_path)

    return WhipReport(
        date_cst=date_cst,
        memo_path=memo_path,
        overdue=overdue_rows,
        stale=stale_rows,
        unreviewed_bad=unreviewed_bad,
        expected_equity_usdt=expected_equity,
        recorded_equity_usdt=recorded_equity_usdt,
        equity_drift_usdt=drift_usdt,
        equity_drift_alert=drift_alert,
        zero_diff_anomalies=zero_diff_anomalies,
        missing_pnl_rollouts=missing_pnl_rollouts,
        equity_missing_alert=equity_missing_alert,
    )
