"""
統一配對統計判定閘門 (rsi_core/judge.py)

修補 ChokepointPT/agent-rsi 原版 judge.py 漏洞，統一封裝全部 Locked Spec：
  1. 雙尺度防截斷映射：
     - 單筆復盤診斷尺度：DEFAULT_SINGLE_SCALE_USDT = 1.00 (2.0 * 1R)
     - 6h 全組合時間桶配對尺度：DEFAULT_BUCKET_SCALE_USDT = 3.00 (max_concurrent_positions=3 * 2R)
       防止桶內多筆交易加總超過 ±$1.00 時被截斷成 0.0/1.0 導致投注區間對尾端大虧失明。
  2. 雙層配對結構：
     - 主配對單位（進 PairedIntervalSelector / WinLossSelector / NoRegressionSelector）：
       不重疊 6h 全組合時間桶 (YYYY-MM-DD_B0..B3)，順序與數量於評分前鎖死。
     - 輔助診斷維度：symbol × UTC day 拆解，檢查利潤是否過度集中於單一幣種。
  3. 強制內建全部四道加量門檻＋前後兩半各自為正＋延遲檢核：
     - 統計選擇器過關（improve: PairedInterval 或 WinLoss 且不可 Crossed Ends；cut_risk: NoRegression(0.01)）
     - 每筆均利不降（improve）
     - 最差單筆 Rollout 不更差
     - 最差單日 PnL 不更差
     - 前後兩半各自為正（Split-half positive，按時間桶順序切兩半）
     - 回放延遲 >= 真實延遲
"""

from __future__ import annotations

import math
from collections import defaultdict
from dataclasses import dataclass, field
from statistics import fmean
from typing import Any, Mapping, Sequence

from rsi_core.rules import check_paired_tasks_locked, check_replay_latency
from rsi_core.selectors import NoRegressionSelector, PairedIntervalSelector, WinLossSelector
from rsi_core.statistics import EvaluationResult, UpdateCandidate


DEFAULT_SINGLE_SCALE_USDT = 1.00
DEFAULT_BUCKET_SCALE_USDT = 3.00
DEFAULT_MAX_REGRESSION = 0.01
DEFAULT_CONCENTRATION_WARN_SHARE = 0.60


def to_unit(pnl_usdt: float, scale_usdt: float) -> float:
    """Map finite PnL (USDT) to [0.0, 1.0] where 0.5 = break-even so betting interval bounds hold."""
    if not math.isfinite(pnl_usdt):
        raise ValueError(f"pnl_usdt must be finite, got {pnl_usdt}")
    if not math.isfinite(scale_usdt) or scale_usdt <= 0.0:
        raise ValueError(f"scale_usdt must be finite > 0, got {scale_usdt}")
    return min(1.0, max(0.0, 0.5 + pnl_usdt / (2.0 * scale_usdt)))


@dataclass(frozen=True)
class GateEvaluationOutcome:
    selected: bool
    kind: str
    scale_usdt: float
    selector_details: dict[str, dict[str, Any]]
    gates: dict[str, bool]
    gate_reasons: list[str]
    bucket_count: int
    candidate_total_pnl_usdt: float
    incumbent_total_pnl_usdt: float
    candidate_mean_pnl_usdt: float
    incumbent_mean_pnl_usdt: float
    worst_rollout_cand_usdt: float
    worst_rollout_inc_usdt: float
    worst_day_cand_usdt: float
    worst_day_inc_usdt: float
    first_half_mean_diff_usdt: float
    second_half_mean_diff_usdt: float
    symbol_utc_day_diagnostic: dict[str, Any] = field(default_factory=dict)
    zero_diff_anomaly: bool = False


def _filter_locked_rollouts(
    rollouts: Sequence[Mapping[str, Any]],
    locked_set: frozenset[str],
) -> list[Mapping[str, Any]]:
    filtered: list[Mapping[str, Any]] = []
    for r in rollouts:
        bid = str(r["bucket_window_id"])
        if bid in locked_set:
            pnl = float(r["net_pnl_usdt"])
            if not math.isfinite(pnl):
                raise ValueError(f"Rollout net_pnl_usdt must be finite, got {pnl} in bucket {bid}")
            filtered.append(r)
    return filtered


def aggregate_rollouts_by_bucket(
    rollouts: Sequence[Mapping[str, Any]],
    locked_bucket_ids: Sequence[str],
) -> dict[str, float]:
    """Sum net_pnl_usdt across all symbols inside each locked 6h portfolio time bucket."""
    totals: dict[str, float] = {bid: 0.0 for bid in locked_bucket_ids}
    for r in rollouts:
        bid = str(r["bucket_window_id"])
        if bid in totals:
            pnl = float(r["net_pnl_usdt"])
            if not math.isfinite(pnl):
                raise ValueError(f"Rollout net_pnl_usdt must be finite, got {pnl} in bucket {bid}")
            totals[bid] += pnl
    return totals


def build_symbol_utc_day_diagnostic(
    cand_rollouts: Sequence[Mapping[str, Any]],
    inc_rollouts: Sequence[Mapping[str, Any]],
    concentration_warn_share: float = DEFAULT_CONCENTRATION_WARN_SHARE,
) -> dict[str, Any]:
    """Secondary diagnostic: break down PnL diff by (symbol, trade_date_utc) and check concentration."""
    cand_sym_day: dict[str, float] = defaultdict(float)
    inc_sym_day: dict[str, float] = defaultdict(float)
    cand_by_sym: dict[str, float] = defaultdict(float)
    inc_by_sym: dict[str, float] = defaultdict(float)

    for r in cand_rollouts:
        sym = str(r["symbol"]).upper()
        day = str(r.get("trade_date_utc") or str(r["bucket_window_id"]).split("_")[0])
        pnl = float(r["net_pnl_usdt"])
        cand_sym_day[f"{sym}:{day}"] += pnl
        cand_by_sym[sym] += pnl

    for r in inc_rollouts:
        sym = str(r["symbol"]).upper()
        day = str(r.get("trade_date_utc") or str(r["bucket_window_id"]).split("_")[0])
        pnl = float(r["net_pnl_usdt"])
        inc_sym_day[f"{sym}:{day}"] += pnl
        inc_by_sym[sym] += pnl

    all_keys = sorted(set(cand_sym_day) | set(inc_sym_day))
    diff_by_sym_day = {k: round(cand_sym_day.get(k, 0.0) - inc_sym_day.get(k, 0.0), 6) for k in all_keys}

    all_syms = sorted(set(cand_by_sym) | set(inc_by_sym))
    diff_by_sym = {s: round(cand_by_sym.get(s, 0.0) - inc_by_sym.get(s, 0.0), 6) for s in all_syms}

    total_pos = sum(v for v in diff_by_sym.values() if v > 0.0)
    top_sym = max(diff_by_sym, key=lambda s: diff_by_sym[s]) if diff_by_sym else None
    top_share = (diff_by_sym[top_sym] / total_pos) if (top_sym and total_pos > 0.0) else 0.0

    return {
        "diff_by_symbol_utc_day": diff_by_sym_day,
        "diff_by_symbol": diff_by_sym,
        "top_symbol": top_sym,
        "top_symbol_positive_share": round(top_share, 4),
        "single_symbol_concentration_warning": top_share > concentration_warn_share and len(all_syms) > 1,
    }


def _daily_pnls_from_rollouts(rollouts: Sequence[Mapping[str, Any]]) -> dict[str, float]:
    daily: dict[str, float] = defaultdict(float)
    for r in rollouts:
        day = str(r.get("trade_date_cst") or r.get("trade_date_utc") or str(r["bucket_window_id"]).split("_")[0])
        daily[day] += float(r["net_pnl_usdt"])
    return dict(daily)


def detect_zero_diff_anomaly(
    cand_bucket_pnls: Mapping[str, float],
    inc_bucket_pnls: Mapping[str, float],
    tol: float = 1e-12,
) -> bool:
    """Return True if candidate and incumbent produced identical PnL on every single bucket."""
    keys = sorted(set(cand_bucket_pnls) | set(inc_bucket_pnls))
    if not keys:
        return True
    return all(abs(cand_bucket_pnls.get(k, 0.0) - inc_bucket_pnls.get(k, 0.0)) <= tol for k in keys)


def judge_paired_rollouts(
    *,
    cand_rollouts: Sequence[Mapping[str, Any]],
    inc_rollouts: Sequence[Mapping[str, Any]],
    locked_bucket_ids: Sequence[str],
    kind: str = "improve",
    bucket_scale_usdt: float = DEFAULT_BUCKET_SCALE_USDT,
    max_regression: float = DEFAULT_MAX_REGRESSION,
    confidence: float = 0.95,
    planned_tasks: int | None = None,
    replay_latency_ms: float = 250.0,
    real_latency_ms: float = 250.0,
    require_paired_interval: bool = False,
    candidate_meta: UpdateCandidate | None = None,
    tolerance_usdt: float = 1e-9,
) -> GateEvaluationOutcome:
    """
    Unified paired evaluation gate enforcing ALL locked criteria:
      - Pre-locked bucket task order & count (rollouts outside locked_bucket_ids are strictly excluded!)
      - Replay latency >= real latency (finite non-negative)
      - Primary 6h portfolio time-bucket scoring with judge_bucket_scale_usdt (default $3.00)
      - llm-honing selectors (strengthened WinLoss / PairedInterval / NoRegression + Crossed Ends rejection)
      - Four mandatory promotion gates:
          (1) Mean PnL per rollout not worse (for improve)
          (2) Worst single rollout not worse
          (3) Worst single day not worse
          (4) Both chronological halves positive (split-half positive)
      - Secondary symbol × UTC day concentration diagnostic
    """
    if kind not in ("improve", "cut_risk"):
        raise ValueError(f"kind must be 'improve' or 'cut_risk', got {kind!r}")
    if len(locked_bucket_ids) < 2:
        raise ValueError("locked_bucket_ids must have at least 2 time buckets for split-half validation")

    check_replay_latency(replay_latency_ms, real_latency_ms)

    task_ids = tuple(locked_bucket_ids)
    check_paired_tasks_locked(task_ids, task_ids)
    locked_set = frozenset(task_ids)

    # Strictly filter rollouts to pre-locked buckets BEFORE computing any gate metrics!
    scoped_cand = _filter_locked_rollouts(cand_rollouts, locked_set)
    scoped_inc = _filter_locked_rollouts(inc_rollouts, locked_set)

    cand_buckets = aggregate_rollouts_by_bucket(scoped_cand, task_ids)
    inc_buckets = aggregate_rollouts_by_bucket(scoped_inc, task_ids)
    zero_diff = detect_zero_diff_anomaly(cand_buckets, inc_buckets)

    cand_scores = tuple(to_unit(cand_buckets[t], bucket_scale_usdt) for t in task_ids)
    inc_scores = tuple(to_unit(inc_buckets[t], bucket_scale_usdt) for t in task_ids)

    evaluation = EvaluationResult(
        task_ids=task_ids,
        candidate_scores=cand_scores,
        incumbent_scores=inc_scores,
        evaluated_variant="portfolio_6h_bucket",
    )

    wl_dec = WinLossSelector().decide(candidate_meta, evaluation)
    nr_dec = NoRegressionSelector(max_regression=max_regression).decide(candidate_meta, evaluation)
    pi_dec = PairedIntervalSelector(min_effect=0.0, confidence=confidence).decide(
        candidate_meta, evaluation, planned=planned_tasks or len(task_ids)
    )

    selector_details = {
        wl_dec.policy: {"select": wl_dec.outcome == "select", "why": wl_dec.reason, "metrics": dict(wl_dec.metrics)},
        nr_dec.policy: {"select": nr_dec.outcome == "select", "why": nr_dec.reason, "metrics": dict(nr_dec.metrics)},
        pi_dec.policy: {"select": pi_dec.outcome == "select", "why": pi_dec.reason, "metrics": dict(pi_dec.metrics)},
    }

    crossed_ends = bool(pi_dec.metrics.get("crossed_ends", 0.0) > 0.5)
    if kind == "cut_risk":
        selector_ok = nr_dec.outcome == "select" and not crossed_ends
    elif require_paired_interval:
        selector_ok = pi_dec.outcome == "select" and not crossed_ends
    else:
        selector_ok = (wl_dec.outcome == "select" or pi_dec.outcome == "select") and not crossed_ends

    # Gate metrics strictly from locked-bucket scoped rollouts in USDT
    cand_pnls = [float(r["net_pnl_usdt"]) for r in scoped_cand] or [0.0]
    inc_pnls = [float(r["net_pnl_usdt"]) for r in scoped_inc] or [0.0]

    cand_total = sum(cand_buckets.values())
    inc_total = sum(inc_buckets.values())
    cand_mean = fmean(cand_pnls)
    inc_mean = fmean(inc_pnls)

    worst_rollout_cand = min(cand_pnls)
    worst_rollout_inc = min(inc_pnls)

    cand_days = _daily_pnls_from_rollouts(scoped_cand) or {"empty": 0.0}
    inc_days = _daily_pnls_from_rollouts(scoped_inc) or {"empty": 0.0}
    worst_day_cand = min(cand_days.values())
    worst_day_inc = min(inc_days.values())

    # Split-half positive check across ordered locked time buckets
    mid = len(task_ids) // 2
    first_diffs = [cand_buckets[t] - inc_buckets[t] for t in task_ids[:mid]]
    second_diffs = [cand_buckets[t] - inc_buckets[t] for t in task_ids[mid:]]
    first_half_mean = fmean(first_diffs)
    second_half_mean = fmean(second_diffs)

    mean_not_worse = (cand_mean >= inc_mean - tolerance_usdt) if kind == "improve" else True
    worst_rollout_ok = worst_rollout_cand >= worst_rollout_inc - tolerance_usdt
    worst_day_ok = worst_day_cand >= worst_day_inc - tolerance_usdt
    split_half_ok = (
        (first_half_mean > 0.0 and second_half_mean > 0.0)
        if kind == "improve"
        else (first_half_mean >= -max_regression * 2.0 * bucket_scale_usdt and second_half_mean >= -max_regression * 2.0 * bucket_scale_usdt)
    )
    not_zero_diff = not zero_diff

    gates = {
        "selector_passed": selector_ok,
        "no_crossed_ends": not crossed_ends,
        "mean_pnl_not_worse": mean_not_worse,
        "worst_rollout_not_worse": worst_rollout_ok,
        "worst_day_not_worse": worst_day_ok,
        "split_half_positive": split_half_ok,
        "non_zero_diff": not_zero_diff,
    }

    reasons: list[str] = []
    if not selector_ok:
        reasons.append(f"selector_rejected ({kind})")
    if crossed_ends:
        reasons.append("crossed_ends_regime_drift_detected")
    if not mean_not_worse:
        reasons.append(f"mean_pnl_regressed ({cand_mean:+.4f} < {inc_mean:+.4f})")
    if not worst_rollout_ok:
        reasons.append(f"worst_rollout_worse ({worst_rollout_cand:+.4f} < {worst_rollout_inc:+.4f})")
    if not worst_day_ok:
        reasons.append(f"worst_day_worse ({worst_day_cand:+.4f} < {worst_day_inc:+.4f})")
    if not split_half_ok:
        reasons.append(f"split_half_not_both_positive (h1={first_half_mean:+.4f}, h2={second_half_mean:+.4f})")
    if zero_diff:
        reasons.append("zero_diff_anomaly_candidate_identical_to_incumbent")

    selected = all(gates.values())
    sym_diag = build_symbol_utc_day_diagnostic(scoped_cand, scoped_inc)

    return GateEvaluationOutcome(
        selected=selected,
        kind=kind,
        scale_usdt=bucket_scale_usdt,
        selector_details=selector_details,
        gates=gates,
        gate_reasons=reasons,
        bucket_count=len(task_ids),
        candidate_total_pnl_usdt=cand_total,
        incumbent_total_pnl_usdt=inc_total,
        candidate_mean_pnl_usdt=cand_mean,
        incumbent_mean_pnl_usdt=inc_mean,
        worst_rollout_cand_usdt=worst_rollout_cand,
        worst_rollout_inc_usdt=worst_rollout_inc,
        worst_day_cand_usdt=worst_day_cand,
        worst_day_inc_usdt=worst_day_inc,
        first_half_mean_diff_usdt=first_half_mean,
        second_half_mean_diff_usdt=second_half_mean,
        symbol_utc_day_diagnostic=sym_diag,
        zero_diff_anomaly=zero_diff,
    )
