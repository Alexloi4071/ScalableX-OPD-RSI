"""
1:1 移植 HectorHHZ/llm-honing (honing/release/selectors.py) 選擇器核心（零外部依賴）。

包含：
  - WinLossSelector (bootstrap seed=0, resamples=1000)
  - NoRegressionSelector(max_regression=0.01)
  - PairedIntervalSelector (投注信賴序列、looks>1 中途偷睇、Crossed Ends 體制漂移拒絕、rounds_needed + OVERSHOOT=0.5826)
  - AcceptAll
"""

from __future__ import annotations

import math
from statistics import NormalDist

from rsi_core.statistics import (
    MAX_BET,
    EvaluationResult,
    PairedDifference,
    SelectionDecision,
    UpdateCandidate,
    betting_paired_difference,
    paired_difference,
    require,
)

#: Siegmund's discrete monitoring overshoot correction: -zeta(1/2) / sqrt(2 pi).
OVERSHOOT = 0.5826


def _interval_metrics(evaluation: EvaluationResult) -> dict[str, float]:
    difference = paired_difference(evaluation)
    return {
        "tasks": float(difference.tasks),
        "difference_mean": difference.mean,
        "difference_low": difference.low,
        "difference_high": difference.high,
    }


class WinLossSelector:
    """
    Select when the candidate wins more tasks than it loses by > `min_win_margin`,
    AND has at least `min_tasks` paired tasks (default 4, blocking 1-bucket noise),
    AND achieves mean effect >= `min_mean_effect` (default 0.005) with bootstrap 95% CI lower bound > 0.
    """

    name = "win_loss"

    def __init__(
        self,
        min_win_margin: int = 0,
        *,
        min_tasks: int = 4,
        min_mean_effect: float = 0.005,
    ) -> None:
        require(min_win_margin >= 0, f"min_win_margin must be >= 0, got {min_win_margin}")
        require(min_tasks >= 2, f"min_tasks must be >= 2, got {min_tasks}")
        require(math.isfinite(min_mean_effect) and min_mean_effect >= 0.0, f"min_mean_effect must be finite >= 0, got {min_mean_effect}")
        self._min_win_margin = min_win_margin
        self._min_tasks = min_tasks
        self._min_mean_effect = min_mean_effect

    def decide(self, candidate: UpdateCandidate | None, evaluation: EvaluationResult) -> SelectionDecision:
        pairs = list(zip(evaluation.candidate_scores, evaluation.incumbent_scores, strict=True))
        wins = sum(candidate_score > incumbent_score for candidate_score, incumbent_score in pairs)
        losses = sum(candidate_score < incumbent_score for candidate_score, incumbent_score in pairs)
        interval = _interval_metrics(evaluation)
        selected = (
            len(pairs) >= self._min_tasks
            and (wins - losses) > self._min_win_margin
            and interval["difference_mean"] >= self._min_mean_effect
            and interval["difference_low"] > 0.0
        )
        return SelectionDecision(
            outcome="select" if selected else "reject",
            policy=self.name,
            reason=(
                f"{wins} wins, {losses} losses, {len(pairs) - wins - losses} ties "
                f"(tasks={len(pairs)}/{self._min_tasks}, mean_diff={interval['difference_mean']:+.4f}, "
                f"ci_low={interval['difference_low']:+.4f})"
            ),
            metrics={"wins": float(wins), "losses": float(losses), **interval},
            candidate_id=candidate.candidate_id if candidate is not None else None,
        )


class NoRegressionSelector:
    """Select when the mean score drops by no more than `max_regression` (default 0.01)."""

    name = "no_regression"

    def __init__(self, max_regression: float = 0.01) -> None:
        require(math.isfinite(max_regression) and max_regression >= 0.0, f"max_regression must be finite >= 0, got {max_regression}")
        self._max_regression = max_regression

    def decide(self, candidate: UpdateCandidate | None, evaluation: EvaluationResult) -> SelectionDecision:
        interval = _interval_metrics(evaluation)
        regression = -interval["difference_mean"]
        selected = regression <= self._max_regression
        return SelectionDecision(
            outcome="select" if selected else "reject",
            policy=self.name,
            reason=f"mean score changed by {-regression:+.4f}; the limit is -{self._max_regression:.4f}",
            metrics={"regression": regression, **interval},
            candidate_id=candidate.candidate_id if candidate is not None else None,
        )


class PairedIntervalSelector:
    """
    Select when the betting confidence sequence on the mean per-task difference lies strictly above `min_effect`,
    unless the ends crossed (regime drift detection: interval.low > interval.high -> REJECT).
    """

    name = "paired_interval"

    def __init__(self, min_effect: float = 0.0, confidence: float = 0.95, looks: int = 1) -> None:
        require(
            math.isfinite(min_effect) and -1.0 < min_effect < 1.0,
            f"min_effect must be in (-1, 1), where differences of scores lie, got {min_effect}",
        )
        require(math.isfinite(confidence) and 0.0 < confidence < 1.0, f"confidence must be in (0, 1), got {confidence}")
        require(looks >= 1, f"looks must be >= 1, got {looks}")
        self._min_effect = min_effect
        self._confidence = confidence
        self._looks = looks

    @property
    def looks(self) -> int:
        return self._looks

    def look(
        self,
        candidate: UpdateCandidate | None,
        evaluation: EvaluationResult,
        *,
        final: bool,
        planned: int | None = None,
    ) -> SelectionDecision | None:
        if final:
            return self.decide(candidate, evaluation, planned=planned)
        require(self._looks > 1, "a selector with one look has no interim looks")
        require(planned is not None, "an interim look needs the planned rounds, to which every look tunes its stakes")
        interval = betting_paired_difference(evaluation, confidence=self._confidence, planned=planned)
        if interval.low > self._min_effect or interval.high < self._min_effect:
            return self._decision(interval, planned, stopped_early=True, candidate=candidate)
        return None

    def decide(
        self,
        candidate: UpdateCandidate | None,
        evaluation: EvaluationResult,
        *,
        planned: int | None = None,
    ) -> SelectionDecision:
        interval = betting_paired_difference(evaluation, confidence=self._confidence, planned=planned)
        return self._decision(interval, planned, stopped_early=False, candidate=candidate)

    def rounds_needed(self, paired_sd: float, effect: float, power: float = 0.8) -> int:
        """Paired rounds needed to detect `effect` with `power` under Brownian first-passage + Siegmund OVERSHOOT."""
        require(paired_sd > 0.0, f"paired_sd must be > 0, got {paired_sd}")
        require(effect > self._min_effect, f"effect must be above min_effect {self._min_effect}, got {effect}")
        require(0.0 < power < 1.0, f"power must be in (0, 1), got {power}")
        level = math.log(2.0 / (1.0 - self._confidence))
        gap = effect - self._min_effect
        cap = MAX_BET / (1.0 + self._min_effect)

        def enough(blocks: int) -> bool:
            rounds = blocks * self._looks
            bet = min(math.sqrt(2.0 * level / (rounds * paired_sd**2)), cap)
            drift = bet * gap - bet**2 * (paired_sd**2 + gap**2) / 2.0
            spread = bet * paired_sd
            return _reach_chance(drift, spread, level + OVERSHOOT * spread, rounds) >= power

        short, blocks = 1, 2
        while not enough(blocks):
            short, blocks = blocks, blocks * 2
        while blocks - short > 1:
            middle = (short + blocks) // 2
            short, blocks = (short, middle) if enough(middle) else (middle, blocks)
        return blocks * self._looks

    def _decision(
        self,
        interval: PairedDifference,
        planned: int | None,
        *,
        stopped_early: bool,
        candidate: UpdateCandidate | None = None,
    ) -> SelectionDecision:
        crossed = interval.low > interval.high
        selected = interval.low > self._min_effect and not crossed
        planned = interval.tasks if planned is None else planned
        return SelectionDecision(
            outcome="select" if selected else "reject",
            policy=self.name,
            reason=(
                f"the {self._confidence * 100:g}% interval on the mean difference over {interval.tasks} of {planned}"
                f" planned tasks is [{interval.low:+.4f}, {interval.high:+.4f}], and selecting needs it above"
                f" {self._min_effect:+.4f}"
                + (". Its ends crossed, so no single mean fits the differences" if crossed else "")
            ),
            metrics={
                "tasks": float(interval.tasks),
                "planned_tasks": float(planned),
                "difference_mean": interval.mean,
                "difference_low": interval.low,
                "difference_high": interval.high,
                "interval_confidence": self._confidence,
                "min_effect": self._min_effect,
                "stopped_early": float(stopped_early),
                "crossed_ends": float(crossed),
            },
            candidate_id=candidate.candidate_id if candidate is not None else None,
        )


def _reach_chance(drift: float, spread: float, level: float, steps: int) -> float:
    scale = spread * math.sqrt(steps)
    a = (drift * steps - level) / scale
    c = (drift * steps + level) / scale
    normal = NormalDist()
    if drift <= 0.0:
        return normal.cdf(a) + math.exp(2.0 * drift * level / spread**2) * normal.cdf(-c)
    ratio = 1.0 / c if c > 30.0 else math.erfc(c / math.sqrt(2.0)) / 2.0 / normal.pdf(c)
    return normal.cdf(a) + normal.pdf(a) * ratio


class AcceptAll:
    """Testing-only selector; unconditionally blocked in production unless allow_unsafe_testing=True."""

    name = "accept_all"

    def __init__(self, *, allow_unsafe_testing: bool = False) -> None:
        require(
            allow_unsafe_testing is True,
            "AcceptAll is disabled in production gates; pass allow_unsafe_testing=True only in isolated tests",
        )

    def decide(self, candidate: UpdateCandidate | None, evaluation: EvaluationResult) -> SelectionDecision:
        return SelectionDecision(
            outcome="select",
            policy=self.name,
            reason="every candidate is accepted (unsafe testing mode)",
            candidate_id=candidate.candidate_id if candidate is not None else None,
        )
