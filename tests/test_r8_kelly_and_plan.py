"""
R8 Adversarial Red->Green tests for Dimensionally-Correct Kelly & Blind-Set PLAN Verification:
  1. Kelly formula divides by loss fraction L: f_notional* = p/L - q/W = (p - q/b) / L,
     verified on mid-range notional cases strictly inside ($20, $80) without hitting ceiling.
  2. R-multiple / return-pct formulation is 100% invariant to historical USDT position sizes
     (eliminating USDT circularity in kelly_guard.py and job_0310_recalc_size.py).
  3. Path-aware blind-set verifier computes causal fill probability, conservative SL-first
     path tie-breaking, exact fee+slippage break-even win rate, and Wilson 95% confidence intervals.
  4. rsi_core/PLAN.md documents selection-bias correction, exact break-even win rate (72.89%),
     and honest blind-set report with win rate + 95% CI.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from trading.harness.kelly_guard import (
    CST,
    CanaryProgress,
    KellyLimits,
    compute_quarter_kelly_cap_usdt,
)


def test_r8_kelly_divides_by_loss_fraction_and_hits_mid_range_notional() -> None:
    from trading.harness.kelly_guard import compute_kelly_from_returns

    limits = KellyLimits.from_yaml("config/risk_limits.yaml")
    unlocked = CanaryProgress(completed_trades=50, distinct_trade_days=14, four_gates_passed=True)

    # Case 1: Symmetric ±2.5% return, p=0.502, q=0.498
    # f_risk* = 0.502 - 0.498 = 0.004
    # f_notional* = 0.004 / 0.025 = 0.16 (NOT 0.004!)
    # Quarter-Kelly notional = 1000 * 0.25 * 0.16 = $40.00 (strictly inside ($20, $80)!)
    comp_sym = compute_kelly_from_returns(
        equity_usdt=1000.0,
        win_rate=0.502,
        avg_win_return_pct=0.025,
        avg_loss_return_pct=0.025,
        canary=unlocked,
        limits=limits,
    )
    assert comp_sym.full_kelly_risk_fraction == pytest.approx(0.004, rel=1e-6)
    assert comp_sym.full_kelly_notional_fraction == pytest.approx(0.16, rel=1e-6)
    assert comp_sym.capped_notional_usdt == pytest.approx(40.0, rel=1e-4)
    assert 20.0 < comp_sym.capped_notional_usdt < 80.0

    # Case 2: Asymmetric V1 TP/SL profile (W=+0.61% net, L=1.64% net -> break-even = 72.8889%)
    # At p=0.730: f_notional* = 0.73/0.0164 - 0.27/0.0061 = 0.2498996
    # Quarter-Kelly notional = 1000 * 0.25 * 0.2498996 = $62.4749 (strictly mid-range!)
    comp_asym = compute_kelly_from_returns(
        equity_usdt=1000.0,
        win_rate=0.73,
        avg_win_return_pct=0.0061,
        avg_loss_return_pct=0.0164,
        canary=unlocked,
        limits=limits,
    )
    assert comp_asym.break_even_win_rate == pytest.approx(0.0164 / (0.0061 + 0.0164), rel=1e-6)
    assert comp_asym.capped_notional_usdt == pytest.approx(62.4749, abs=0.01)
    assert 20.0 < comp_asym.capped_notional_usdt < 80.0

    # Case 3: Negative expectancy after unlock (p=0.65 < 72.89% break-even) -> MUST allocate $0.00!
    comp_neg = compute_kelly_from_returns(
        equity_usdt=1000.0,
        win_rate=0.65,
        avg_win_return_pct=0.0061,
        avg_loss_return_pct=0.0164,
        canary=unlocked,
        limits=limits,
    )
    assert comp_neg.full_kelly_notional_fraction <= 0.0
    assert comp_neg.capped_notional_usdt == pytest.approx(0.0)

    # Case 4: NaN / Inf / invalid loss fraction > 1.0 -> fail-closed 0.0
    assert (
        compute_quarter_kelly_cap_usdt(
            equity_usdt=1000.0,
            win_rate=float("nan"),
            avg_win_return_pct=0.025,
            avg_loss_return_pct=0.025,
            canary=unlocked,
            limits=limits,
        )
        == 0.0
    )
    assert (
        compute_quarter_kelly_cap_usdt(
            equity_usdt=1000.0,
            win_rate=0.60,
            avg_win_return_pct=0.025,
            avg_loss_return_pct=1.5,  # > 100% notional loss invalid at 1x isolated
            canary=unlocked,
            limits=limits,
        )
        == 0.0
    )


def test_r8_kelly_r_multiples_invariant_to_past_position_size_no_circularity(tmp_path: Path) -> None:
    from jobs import job_0310_recalc_size
    from trading.harness.kelly_guard import compute_kelly_from_r_multiples
    from trading.harness.rollout_logger import RolloutLogger

    limits = KellyLimits.from_yaml("config/risk_limits.yaml")
    unlocked = CanaryProgress(completed_trades=50, distinct_trade_days=14, four_gates_passed=True)

    # R-multiple computation: 1R = 2.5% of notional; avg_win = 1.0R, avg_loss = 1.0R, p = 0.502 -> $40.00
    comp_r = compute_kelly_from_r_multiples(
        equity_usdt=1000.0,
        win_rate=0.502,
        avg_win_r=1.0,
        avg_loss_r=1.0,
        risk_pct_per_r=0.025,
        canary=unlocked,
        limits=limits,
    )
    assert comp_r.capped_notional_usdt == pytest.approx(40.0, rel=1e-4)

    # Job 03:10 scale-invariance check:
    # Build two DBs with identical 50 trades (37 wins @ +0.65% gross / +0.61% net, 13 losses @ -1.50% gross / -1.64% net -> p=74%)
    # DB-A: all trades sized at $20 notional.
    # DB-B: winners sized at $60 notional, losers sized at $20 notional (would massively distort USDT avg_win/avg_loss!).
    # Dimensionless return-based Kelly MUST yield identical win_rate, avg_win_return_pct, avg_loss_return_pct!
    def _populate_db(db_file: Path, win_notional: float, loss_notional: float) -> None:
        rl = RolloutLogger(db_path=db_file, rollouts_dir=tmp_path / f"ro_{db_file.stem}")
        base_dt = datetime(2026, 12, 1, 1, 0, tzinfo=timezone.utc)
        for i in range(50):
            dt_entry = base_dt + timedelta(hours=6 * i)  # spans 12+ distinct days
            dt_exit = dt_entry + timedelta(minutes=10)
            is_win = i < 37  # 37/50 = 74.0%
            notional = win_notional if is_win else loss_notional
            entry_px = 1.0
            qty = notional / entry_px
            if is_win:
                exit_px = 1.0065
                fee = notional * 0.0004  # net = +0.61%
                reason = "TAKE_PROFIT"
            else:
                exit_px = 0.9850
                fee = notional * 0.0014  # net = -1.64%
                reason = "HARD_STOP"
            rl.log_rollout(
                rollout_id=f"R-{db_file.stem}-{i}",
                symbol="WIFUSDT",
                side="BUY",
                entry_price=entry_px,
                exit_price=exit_px,
                qty=qty,
                entry_ts_utc=dt_entry,
                exit_ts_utc=dt_exit,
                exit_reason=reason,
                fee_usdt=fee,
                strategy_version="v1.0.0",
                harness_hash="h1",
                memory_hash="m1",
            )

    db_a = tmp_path / "uniform20.db"
    db_b = tmp_path / "mixed60_20.db"
    _populate_db(db_a, win_notional=20.0, loss_notional=20.0)
    _populate_db(db_b, win_notional=60.0, loss_notional=20.0)

    t_0310 = datetime(2026, 12, 24, 3, 10, tzinfo=CST).astimezone(timezone.utc)
    sum_a = job_0310_recalc_size.run_job(db_path=db_a, four_gates_passed=True, now_utc=t_0310)
    sum_b = job_0310_recalc_size.run_job(db_path=db_b, four_gates_passed=True, now_utc=t_0310)

    assert sum_a.win_rate == pytest.approx(0.74, rel=1e-6)
    assert sum_b.win_rate == pytest.approx(0.74, rel=1e-6)
    assert sum_a.avg_win_return_pct == pytest.approx(0.0061, rel=1e-3)
    assert sum_b.avg_win_return_pct == pytest.approx(0.0061, rel=1e-3)
    assert sum_a.avg_loss_return_pct == pytest.approx(0.0164, rel=1e-3)
    assert sum_b.avg_loss_return_pct == pytest.approx(0.0164, rel=1e-3)


def test_r8_path_aware_blind_evaluator_sl_first_tiebreak_fill_prob_and_wilson_ci() -> None:
    from rsi_core.plan_verifier import (
        BarrierSpec,
        KlineBar,
        compute_break_even_win_rate,
        evaluate_path_aware_bars,
        wilson_ci_95,
    )

    spec = BarrierSpec(
        bid_depth_atr_multiplier=3.0,
        take_profit_pct=0.0065,
        hard_stop_pct=0.015,
        ttl_minutes=30,
        resting_ttl_bars=5,
        maker_fee_rate=0.0002,
        taker_fee_rate=0.0005,
        stop_slippage_pct=0.0007,
    )
    # Break-even: L = 0.015 + 0.0002 + 0.0005 + 0.0007 = 0.0164; W = 0.0065 - 0.0004 = 0.0061
    # p_BE = 0.0164 / 0.0225 = 0.728888...
    assert compute_break_even_win_rate(spec) == pytest.approx(0.0164 / 0.0225, rel=1e-6)

    lo, hi = wilson_ci_95(wins=7, total=10)
    assert 0.35 < lo < 0.70 < hi < 0.95
    assert wilson_ci_95(wins=0, total=0) == (0.0, 1.0)

    # Construct synthetic 1m bars testing:
    #   - 14 warmup bars with TR = 1.0 around price 100.0 (ATR = 1.0)
    #   - Shock bar (bar 14): bearish drop >= 1.5*ATR + high volume -> places resting bid at close - 3*ATR
    #   - Next bar (bar 15): touches EXACT entry price -> MUST NOT FILL (strict trade-through)
    #   - Next bar (bar 16): trades strictly below entry AND hits BOTH SL and TP on same bar -> MUST resolve as HARD_STOP (SL-first!)
    bars: list[KlineBar] = []
    t0 = 1_795_000_000_000
    for i in range(14):
        bars.append(
            KlineBar(
                open_time_ms=t0 + i * 60_000,
                open=100.0,
                high=100.5,
                low=99.5,
                close=100.0,
                volume=100.0,
            )
        )
    # Bar 14: bearish shock bar (close=98.0, drop=2.0, volume=500) -> causal ATR_prev=1.0, entry_px = 98.0 - 3.0 = 95.0
    bars.append(KlineBar(t0 + 14 * 60_000, open=100.0, high=100.0, low=98.0, close=98.0, volume=500.0))
    # Bar 15: touches EXACT 95.0 (must NOT fill under strict trade-through low < entry_px!)
    bars.append(KlineBar(t0 + 15 * 60_000, open=98.0, high=98.2, low=95.0, close=97.0, volume=100.0))
    # Bar 16: strictly breaks below 95.0 (low=93.0 <= SL 93.575) AND rebounds to high=97.0 (> TP 95.6175) -> MUST be HARD_STOP!
    bars.append(KlineBar(t0 + 16 * 60_000, open=97.0, high=97.0, low=93.0, close=96.5, volume=100.0))

    res = evaluate_path_aware_bars(bars, spec, atr_period=14, shock_atr_mult=1.5, shock_vol_mult=2.0)
    assert res.signals_placed >= 1
    assert res.filled_trades == 1
    assert res.hard_stop_count == 1
    assert res.take_profit_count == 0
    assert res.win_rate == 0.0


def test_r8_plan_md_contains_honest_blind_report_win_rate_ci_and_bias_disclosure() -> None:
    from rsi_core.plan_verifier import verify_blind_evidence_bundle

    # S8-2: Recompute every blind-set metric directly from the offline SHA-256 verified bundle
    # (NOT string-only checks — tampering either the bundle or PLAN.md numbers will fail!)
    verified = verify_blind_evidence_bundle("rsi_core/evidence/exp_20261224_01_manifest.json")
    assert verified["verified"] is True
    agg = verified["aggregate"]
    assert isinstance(agg, dict)

    filled_trades = int(agg["filled_trades"])
    signals_placed = int(agg["signals_placed"])
    win_rate_pct = f"{float(agg['win_rate']) * 100.0:.1f}%"
    wr_lo_pct = f"{float(agg['win_rate_ci95'][0]) * 100.0:.1f}%"
    wr_hi_pct = f"{float(agg['win_rate_ci95'][1]) * 100.0:.1f}%"
    mean_ret_pct = f"{float(agg['mean_net_return_pct']) * 100.0:.3f}%"
    binary_be_pct = f"{float(agg['tp_vs_sl_binary_break_even_win_rate']) * 100.0:.2f}%"
    emp_be_pct = f"{float(agg['empirical_ttl_mixed_break_even_win_rate']) * 100.0:.1f}%"

    text = Path("rsi_core/PLAN.md").read_text(encoding="utf-8")
    # Must explicitly disclose old conditional-wick selection bias
    assert "選擇偏差" in text
    # Must match exact recomputed fee+slippage break-even win rates (72.89% & 53.6%)
    assert binary_be_pct in text
    assert emp_be_pct in text
    # Must match exact recomputed blind-set sample size, win rate, 95% CI, and avg net return
    assert str(signals_placed) in text and str(filled_trades) in text
    assert win_rate_pct in text
    assert wr_lo_pct in text and wr_hi_pct in text
    assert mean_ret_pct in text
    assert "2026-11-28" in text and "2026-12-01" in text
    assert "95% CI" in text or "95% 置信區間" in text
    assert "成交率" in text or "fill rate" in text.lower()
    # Must NOT falsely claim edge is already verified if blind-set evidence is insufficient
    assert "已證邊際" not in text
