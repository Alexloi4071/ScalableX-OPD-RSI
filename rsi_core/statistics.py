"""
1:1 移植 HectorHHZ/llm-honing (honing/release/statistics.py) 數學核心（零外部依賴）。

Waudby-Smith & Ramdas (2023) 投注信賴序列（Betting Confidence Sequence / Ville 不等式）：
  - 僅依賴分數差 d_i = c_i - b_i ∈ [-1, 1]，無常態分佈假設（抗金融肥尾偏態）。
  - MAX_BET = 0.75、BOUND_TOLERANCE = 1e-6、對數財富 math.log1p、Illinois 割線法求根。
  - 變異數 s_i^2 嚴格只用第 i 筆前歷史數據防未來函數，支援中途偷睇 (looks > 1)。
"""

from __future__ import annotations

import math
import random
from dataclasses import dataclass, field
from itertools import accumulate, chain, repeat
from operator import mul, sub, truediv
from statistics import fmean
from typing import Any, Mapping, Sequence


class ContractError(ValueError):
    """Raised when a statistical or evaluation contract invariant is violated."""


def require(condition: bool, message: str) -> None:
    if not condition:
        raise ContractError(message)


@dataclass(frozen=True)
class UpdateCandidate:
    """Lightweight release candidate metadata passed to selectors."""

    candidate_id: str
    parent_id: str | None = None
    strategy_version: str = ""
    harness_hash: str = ""
    memory_hash: str = ""
    notes: str = ""


@dataclass(frozen=True)
class EvaluationResult:
    """Paired per-task scores in [0, 1] for candidate vs incumbent."""

    task_ids: tuple[str, ...]
    candidate_scores: tuple[float, ...]
    incumbent_scores: tuple[float, ...]
    evaluated_variant: str = "portfolio_6h_bucket"

    def __post_init__(self) -> None:
        require(len(self.task_ids) > 0, "evaluation must contain at least one task")
        require(
            len(self.task_ids) == len(self.candidate_scores) == len(self.incumbent_scores),
            "task_ids, candidate_scores, and incumbent_scores must have equal length",
        )
        require(
            all(isinstance(t, str) and t.strip() != "" for t in self.task_ids),
            "all task_ids must be non-empty strings",
        )
        require(
            len(set(self.task_ids)) == len(self.task_ids),
            "task_ids must be unique (duplicate buckets cannot be double-counted)",
        )
        for idx, (c_score, i_score) in enumerate(zip(self.candidate_scores, self.incumbent_scores, strict=True)):
            require(
                not isinstance(c_score, bool) and math.isfinite(c_score) and 0.0 <= c_score <= 1.0,
                f"candidate_scores[{idx}]={c_score!r} must be a finite non-bool number in [0, 1]",
            )
            require(
                not isinstance(i_score, bool) and math.isfinite(i_score) and 0.0 <= i_score <= 1.0,
                f"incumbent_scores[{idx}]={i_score!r} must be a finite non-bool number in [0, 1]",
            )

    @property
    def candidate_mean(self) -> float:
        return fmean(self.candidate_scores)

    @property
    def incumbent_mean(self) -> float:
        return fmean(self.incumbent_scores)


@dataclass(frozen=True)
class SelectionDecision:
    """Result returned by a selector policy, bound to the evaluated candidate_id when provided."""

    outcome: str  # "select" | "reject"
    policy: str
    reason: str
    metrics: Mapping[str, float] = field(default_factory=dict)
    candidate_id: str | None = None


GATE_METRIC_NAMES = (
    "gate_tasks",
    "gate_candidate_mean",
    "gate_incumbent_mean",
    "gate_difference_low",
    "gate_difference_high",
)

#: The largest share of the capital a betting interval stakes on one task. Below 1, no task can empty it.
MAX_BET = 0.75
#: How far below the exact end of a betting interval the reported end may be.
BOUND_TOLERANCE = 1e-6


@dataclass(frozen=True)
class PairedDifference:
    """The mean of candidate minus incumbent over paired tasks, with an interval on that mean."""

    tasks: int
    mean: float
    low: float
    high: float


def paired_difference(
    evaluation: EvaluationResult,
    *,
    resamples: int = 1000,
    confidence: float = 0.95,
    seed: int = 0,
) -> PairedDifference:
    """Bootstrap the mean per-task difference. The same inputs always give the same interval."""
    require(resamples > 0, f"resamples must be > 0, got {resamples}")
    require(0.0 < confidence < 1.0, f"confidence must be in (0, 1), got {confidence}")
    differences = _differences(evaluation)
    count = len(differences)
    rng = random.Random(seed)
    means = sorted(fmean(rng.choices(differences, k=count)) for _ in range(resamples))
    tail = (1.0 - confidence) / 2.0
    low_index = min(resamples - 1, int(tail * resamples))
    high_index = max(0, min(resamples - 1, int((1.0 - tail) * resamples) - 1))
    return PairedDifference(tasks=count, mean=fmean(differences), low=means[low_index], high=means[high_index])


def betting_paired_difference(
    evaluation: EvaluationResult,
    *,
    confidence: float,
    planned: int | None = None,
) -> PairedDifference:
    """
    Distribution-free betting confidence sequence on the mean per-task difference
    holding at `confidence` simultaneously across all sample sizes (Waudby-Smith & Ramdas, 2023).
    """
    require(0.0 < confidence < 1.0, f"confidence must be in (0, 1), got {confidence}")
    differences = _differences(evaluation)
    tasks = len(differences)
    planned = tasks if planned is None else planned
    require(
        planned >= tasks,
        f"the bets were tuned to {planned} planned tasks, but the evaluation has {tasks}",
    )
    log_level = math.log(2.0 / (1.0 - confidence))
    bets = _bets(differences, log_level, planned)
    low = _low_end(differences, bets, log_level)
    high = -_low_end([-difference for difference in differences], bets, log_level)
    return PairedDifference(tasks=tasks, mean=fmean(differences), low=low, high=high)


def _differences(evaluation: EvaluationResult) -> list[float]:
    """Each task's candidate score less its incumbent score, refused outside [-1, 1]."""
    differences = list(map(sub, evaluation.candidate_scores, evaluation.incumbent_scores))
    if min(differences) < -1.0 or max(differences) > 1.0:
        for task_id, candidate, incumbent, difference in zip(
            evaluation.task_ids,
            evaluation.candidate_scores,
            evaluation.incumbent_scores,
            differences,
            strict=True,
        ):
            require(
                -1.0 <= difference <= 1.0,
                f"task {task_id} scores {candidate} against {incumbent}, a difference of {difference:+g}. "
                "The interval needs every difference in [-1, 1], which scores in [0, 1] give",
            )
    return differences


def _bets(differences: list[float], log_level: float, planned: int) -> list[float]:
    """Each task's stake before the cap, computed strictly from tasks before i (anti-lookahead)."""
    tasks = len(differences)
    means = map(truediv, accumulate(differences), range(2, tasks + 2))
    deviations = map(sub, differences, means)
    squares = accumulate(chain((1.0,), map(pow, deviations, repeat(2))))
    numerators = map(mul, repeat(2.0 * log_level), range(1, tasks + 1))
    return list(map(math.sqrt, map(truediv, numerators, map(mul, repeat(planned), squares))))


def _low_end(differences: list[float], bets: list[float], log_level: float) -> float:
    """Illinois regula falsi root finder for the lower betting confidence bound on [-1, 1]."""
    low, high = -1.0, 1.0
    path_low = _log_capital_path(differences, bets, low)
    peak = max(path_low)
    if peak < log_level:
        return low
    task = path_low.index(peak)
    path_high = _log_capital_path(differences, bets, high)
    scale_low = scale_high = 1.0
    kept = 0
    while high - low > BOUND_TOLERANCE:
        excess_low = (path_low[task] - log_level) * scale_low
        excess_high = (path_high[task] - log_level) * scale_high
        middle = (low * excess_high - high * excess_low) / (excess_high - excess_low)
        if not low < middle < high:
            middle = (low + high) / 2.0
        path = _log_capital_path(differences, bets, middle)
        peak = max(path)
        if peak >= log_level:
            low, path_low, task = middle, path, path.index(peak)
            scale_low, scale_high = 1.0, (scale_high / 2.0 if kept == 1 else scale_high)
            kept = 1
        else:
            high, path_high = middle, path
            scale_low, scale_high = (scale_low / 2.0 if kept == -1 else scale_low), 1.0
            kept = -1
    return low


def _log_capital_path(differences: list[float], bets: list[float], mean: float) -> list[float]:
    """Cumulative log capital using math.log1p with per-task stake capped at MAX_BET / (1 + mean)."""
    cap = MAX_BET / (1.0 + mean) if mean > -1.0 else math.inf
    stakes = map(min, bets, repeat(cap))
    shifts = map(sub, differences, repeat(mean))
    return list(accumulate(map(math.log1p, map(mul, stakes, shifts))))


def gate_metrics(evaluation: EvaluationResult) -> dict[str, float]:
    """Standard summary metrics recorded on every gated evaluation."""
    difference = paired_difference(evaluation)
    return {
        "gate_tasks": float(difference.tasks),
        "gate_candidate_mean": evaluation.candidate_mean,
        "gate_incumbent_mean": evaluation.incumbent_mean,
        "gate_difference_low": difference.low,
        "gate_difference_high": difference.high,
    }
