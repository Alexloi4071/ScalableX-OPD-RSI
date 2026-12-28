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


_EULER_MASCHERONI = 0.5772156649015329


def _norm_cdf(z: float) -> float:
    """Standard normal cumulative distribution function using pure stdlib math.erf."""
    return 0.5 * (1.0 + math.erf(z / math.sqrt(2.0)))


def _norm_ppf(p: float) -> float:
    """
    Inverse standard normal CDF (Acklam rational approximation, |err| < 1.15e-9, pure stdlib).
    """
    require(0.0 < p < 1.0, f"p must be strictly in (0, 1), got {p}")
    a = (
        -3.969683028665376e01,
        2.209460984245205e02,
        -2.759285104469687e02,
        1.383577518672690e02,
        -3.066479806614716e01,
        2.506628277459239e00,
    )
    b = (
        -5.447609879822406e01,
        1.615858368580409e02,
        -1.556989798598866e02,
        6.680131188771972e01,
        -1.328068155288572e01,
    )
    c = (
        -7.784894002430293e-03,
        -3.223964580411365e-01,
        -2.400758277161838e00,
        -2.549732539343734e00,
        4.374664141464968e00,
        2.938163982698783e00,
    )
    d = (
        7.784695709041462e-03,
        3.224671290700398e-01,
        2.445134137142996e00,
        3.754408661907416e00,
    )
    p_low = 0.02425
    p_high = 1.0 - p_low
    if p < p_low:
        q = math.sqrt(-2.0 * math.log(p))
        return (((((c[0] * q + c[1]) * q + c[2]) * q + c[3]) * q + c[4]) * q + c[5]) / (
            (((d[0] * q + d[1]) * q + d[2]) * q + d[3]) * q + 1.0
        )
    if p <= p_high:
        q = p - 0.5
        r = q * q
        return (
            (((((a[0] * r + a[1]) * r + a[2]) * r + a[3]) * r + a[4]) * r + a[5])
            * q
            / (((((b[0] * r + b[1]) * r + b[2]) * r + b[3]) * r + b[4]) * r + 1.0)
        )
    q = math.sqrt(-2.0 * math.log(1.0 - p))
    return -(((((c[0] * q + c[1]) * q + c[2]) * q + c[3]) * q + c[4]) * q + c[5]) / (
        (((d[0] * q + d[1]) * q + d[2]) * q + d[3]) * q + 1.0
    )


@dataclass(frozen=True)
class DeflatedSharpeResult:
    """
    Bailey & López de Prado (2014) Deflated Sharpe Ratio result accounting for multiple testing
    (`n_trials`) and non-normal return moments (`skewness`, `kurtosis`).
    """

    observed_sr: float
    n_obs: int
    n_trials: int
    expected_max_sr: float
    sr_std: float
    z_score: float
    dsr: float
    passed_95: bool


def compute_deflated_sharpe_ratio(
    *,
    observed_sr: float,
    n_obs: int,
    n_trials: int,
    skewness: float = 0.0,
    kurtosis: float = 3.0,
    sr_benchmark: float = 0.0,
    trial_sr_std: float | None = None,
) -> DeflatedSharpeResult:
    """
    Compute the Bailey & López de Prado (2014) Deflated Sharpe Ratio (DSR) in pure stdlib Python.

    Args:
        observed_sr: Non-annualized per-period Sharpe Ratio estimate (e.g. per-6h-bucket SR).
        n_obs: Number of return observations (must be >= 2).
        n_trials: Total cumulative trials searched across strategy iterations (must be >= 1).
        skewness: Sample skewness of returns (0.0 for normal).
        kurtosis: Sample Pearson kurtosis of returns (3.0 for normal; must be >= 1.0).
        sr_benchmark: Baseline Sharpe Ratio floor (default 0.0).
        trial_sr_std: Optional cross-trial standard deviation of Sharpe Ratios. When omitted, uses the
            null-hypothesis sampling std `1 / sqrt(n_obs - 1)`.
    """
    require(not isinstance(observed_sr, bool) and math.isfinite(observed_sr), "observed_sr must be finite")
    require(not isinstance(n_obs, bool) and isinstance(n_obs, int) and n_obs >= 2, f"n_obs must be int >= 2, got {n_obs}")
    require(
        not isinstance(n_trials, bool) and isinstance(n_trials, int) and n_trials >= 1,
        f"n_trials must be int >= 1, got {n_trials}",
    )
    require(not isinstance(skewness, bool) and math.isfinite(skewness), "skewness must be finite")
    require(
        not isinstance(kurtosis, bool) and math.isfinite(kurtosis) and kurtosis >= 1.0,
        f"kurtosis must be finite Pearson kurtosis >= 1.0, got {kurtosis}",
    )
    require(not isinstance(sr_benchmark, bool) and math.isfinite(sr_benchmark), "sr_benchmark must be finite")

    null_scale = 1.0 / math.sqrt(n_obs - 1)
    if trial_sr_std is not None:
        require(
            not isinstance(trial_sr_std, bool) and math.isfinite(trial_sr_std) and trial_sr_std > 0.0,
            f"trial_sr_std must be finite and > 0, got {trial_sr_std}",
        )
        # Irreducible null sampling noise floor prevents adversarial trial_sr_std -> 0 bypass
        scale = max(float(trial_sr_std), null_scale)
    else:
        scale = null_scale

    if n_trials == 1:
        expected_max_sr = float(sr_benchmark)
    else:
        z1 = _norm_ppf(1.0 - (1.0 / n_trials))
        z2 = _norm_ppf(1.0 - (1.0 / (n_trials * math.e)))
        expected_max_sr = float(sr_benchmark) + scale * ((1.0 - _EULER_MASCHERONI) * z1 + _EULER_MASCHERONI * z2)

    # #12: Floor kurtosis at Gaussian baseline (3.0) for SR variance so synthetic 2-point alternating
    # series (kurtosis=1.0) can NEVER zero out the ((kurt - 1)/4)*sr^2 variance term to inflate z_score!
    effective_kurtosis = max(3.0, float(kurtosis))
    var_num = 1.0 - float(skewness) * float(observed_sr) + ((effective_kurtosis - 1.0) / 4.0) * (float(observed_sr) ** 2)
    require(var_num > 0.0, f"Invalid return moments yielding non-positive SR variance numerator: {var_num}")
    sr_std = math.sqrt(var_num / (n_obs - 1))
    z_score = (float(observed_sr) - expected_max_sr) / sr_std
    dsr = _norm_cdf(z_score)
    return DeflatedSharpeResult(
        observed_sr=float(observed_sr),
        n_obs=n_obs,
        n_trials=n_trials,
        expected_max_sr=expected_max_sr,
        sr_std=sr_std,
        z_score=z_score,
        dsr=dsr,
        passed_95=dsr >= 0.95,
    )

