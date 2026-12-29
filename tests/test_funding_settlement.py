"""Unit tests for trading/data/funding_tracker.py (Acceptance Criteria A3)."""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path

import pytest

from trading.data.funding_tracker import (
    DEFAULT_FUNDING_INTERVAL_HOURS,
    FundingTracker,
    MS_PER_HOUR,
    calculate_funding_cashflow_usdt,
    list_funding_timestamps_ms,
)


def _utc_ms(year: int, month: int, day: int, hour: int, minute: int = 0) -> int:
    return int(datetime(year, month, day, hour, minute, tzinfo=timezone.utc).timestamp() * 1000)


def test_default_8h_when_symbol_absent_from_funding_info(tmp_path: Path) -> None:
    db_path = tmp_path / "state.db"
    tracker = FundingTracker(db_path)

    # /fapi/v1/fundingInfo ONLY returns overridden symbols (e.g., 1h / 4h)
    updated = tracker.apply_funding_info(
        [
            {"symbol": "RIVERUSDT", "fundingIntervalHours": 1},
            {"symbol": "WIFUSDT", "fundingIntervalHours": 4},
            {"symbol": "PEPEUSDT", "fundingIntervalHours": 2},
        ]
    )
    assert updated == 3
    assert tracker.get_interval_hours("RIVERUSDT") == 1
    assert tracker.get_interval_hours("WIFUSDT") == 4
    assert tracker.get_interval_hours("PEPEUSDT") == 2
    # Unlisted symbols MUST default to 8h
    assert tracker.get_interval_hours("BTCUSDT") == DEFAULT_FUNDING_INTERVAL_HOURS == 8
    assert tracker.get_interval_hours("SOLUSDT") == 8

    # Reload from SQLite WAL to verify persistence across restarts
    reloaded = FundingTracker(db_path)
    assert reloaded.get_interval_hours("RIVERUSDT") == 1
    assert reloaded.get_interval_hours("WIFUSDT") == 4
    assert reloaded.get_interval_hours("SOLUSDT") == 8


def test_mark_price_event_updates_rate_and_preserves_interval(tmp_path: Path) -> None:
    tracker = FundingTracker(tmp_path / "state.db")
    tracker.apply_funding_info([{"symbol": "WIFUSDT", "fundingIntervalHours": 4}])

    next_ts = _utc_ms(2026, 12, 1, 8, 0)
    sched_wif = tracker.apply_mark_price_event(
        {"s": "WIFUSDT", "p": "0.1405", "r": "0.0003", "T": next_ts}
    )
    assert sched_wif.funding_interval_hours == 4
    assert sched_wif.last_funding_rate == pytest.approx(0.0003)
    assert sched_wif.next_funding_time_ms == next_ts

    # Symbol never in fundingInfo gets markPrice update -> keeps default 8h
    sched_sol = tracker.apply_mark_price_event(
        {"s": "SOLUSDT", "p": "180.0", "r": "-0.0002", "T": next_ts}
    )
    assert sched_sol.funding_interval_hours == 8
    assert sched_sol.last_funding_rate == pytest.approx(-0.0002)


def test_list_funding_timestamps_for_1h_2h_4h_8h() -> None:
    entry = _utc_ms(2026, 12, 1, 0, 30)
    exit_ = _utc_ms(2026, 12, 1, 8, 30)

    ts_8h = list_funding_timestamps_ms(entry, exit_, interval_hours=8)
    assert ts_8h == [_utc_ms(2026, 12, 1, 8, 0)]

    ts_4h = list_funding_timestamps_ms(entry, exit_, interval_hours=4)
    assert ts_4h == [_utc_ms(2026, 12, 1, 4, 0), _utc_ms(2026, 12, 1, 8, 0)]

    ts_2h = list_funding_timestamps_ms(entry, exit_, interval_hours=2)
    assert len(ts_2h) == 4
    assert ts_2h[0] == _utc_ms(2026, 12, 1, 2, 0)
    assert ts_2h[-1] == _utc_ms(2026, 12, 1, 8, 0)

    ts_1h = list_funding_timestamps_ms(entry, exit_, interval_hours=1)
    assert len(ts_1h) == 8
    assert all(ts_1h[i + 1] - ts_1h[i] == MS_PER_HOUR for i in range(7))

    # No boundary crossed inside same window
    assert list_funding_timestamps_ms(_utc_ms(2026, 12, 1, 0, 10), _utc_ms(2026, 12, 1, 0, 50), 1) == []


def test_calculate_funding_cashflow_long_vs_short_and_negative_rate(tmp_path: Path) -> None:
    entry = _utc_ms(2026, 12, 1, 3, 50)
    exit_ = _utc_ms(2026, 12, 1, 8, 10)
    t4 = _utc_ms(2026, 12, 1, 4, 0)
    t8 = _utc_ms(2026, 12, 1, 8, 0)

    # 4h symbol: crosses 04:00 and 08:00 (2 settlements)
    # Long $100 notional: +0.001 at 04:00 (pay $0.10), -0.0005 at 08:00 (receive $0.05) => net -$0.05
    cashflow, events = calculate_funding_cashflow_usdt(
        notional_usdt=100.0,
        side="BUY",
        entry_ts_ms=entry,
        exit_ts_ms=exit_,
        interval_hours=4,
        rates_by_ts_ms={t4: 0.001, t8: -0.0005},
        rates_by_ts_ms_source="binance_funding_rate_api",
    )
    assert len(events) == 2
    assert cashflow == pytest.approx(-0.05)

    # Same position as SHORT => opposite sign (+$0.05)
    short_cf, _ = calculate_funding_cashflow_usdt(
        notional_usdt=100.0,
        side="SHORT",
        entry_ts_ms=entry,
        exit_ts_ms=exit_,
        interval_hours=4,
        rates_by_ts_ms={t4: 0.001, t8: -0.0005},
        rates_by_ts_ms_source="binance_funding_rate_api",
    )
    assert short_cf == pytest.approx(0.05)

    # End-to-end via FundingTracker
    tracker = FundingTracker(tmp_path / "state.db")
    tracker.apply_funding_info([{"symbol": "FASTUSDT", "fundingIntervalHours": 1}])
    tracker.apply_mark_price_event({"s": "FASTUSDT", "r": "0.0005", "T": t4, "E": _utc_ms(2026, 12, 1, 0, 30)})
    cf, evs = tracker.compute_position_funding(
        symbol="FASTUSDT",
        notional_usdt=20.0,
        side="BUY",
        entry_ts_ms=_utc_ms(2026, 12, 1, 0, 30),
        exit_ts_ms=_utc_ms(2026, 12, 1, 3, 15),
        rates_by_ts_ms={
            _utc_ms(2026, 12, 1, 2, 0): 0.0005,
            _utc_ms(2026, 12, 1, 3, 0): 0.0005,
        },
        rates_by_ts_ms_source="binance_funding_rate_api",
    )
    # Crosses 01:00 (tracked @markPrice), 02:00, 03:00 => 3 * (-20 * 0.0005) = -0.03
    assert len(evs) == 3
    assert cf == pytest.approx(-0.03)
