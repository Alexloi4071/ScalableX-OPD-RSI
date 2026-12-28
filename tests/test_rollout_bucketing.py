"""Unit tests for trading/harness/rollout_logger.py (1.0R bucketing, 6h UTC buckets, dynamic funding deduction, SQLite + JSON dual-write)."""

from __future__ import annotations

import json
import sqlite3
from datetime import datetime, timezone
from pathlib import Path

import pytest

from trading.data.funding_tracker import FundingTracker
from trading.harness.rollout_logger import RolloutLogger, compute_bucket_window_id


def test_6h_utc_bucket_window_ids() -> None:
    assert compute_bucket_window_id(datetime(2026, 12, 1, 0, 15, tzinfo=timezone.utc), 6) == "2026-12-01_B0"
    assert compute_bucket_window_id(datetime(2026, 12, 1, 6, 0, tzinfo=timezone.utc), 6) == "2026-12-01_B1"
    assert compute_bucket_window_id(datetime(2026, 12, 1, 12, 59, tzinfo=timezone.utc), 6) == "2026-12-01_B2"
    assert compute_bucket_window_id(datetime(2026, 12, 1, 23, 59, tzinfo=timezone.utc), 6) == "2026-12-01_B3"


def test_rollout_logger_dual_write_funding_deduction_and_1r_bucketing(tmp_path: Path) -> None:
    db_path = tmp_path / "state.db"
    rollouts_dir = tmp_path / "rollouts"

    tracker = FundingTracker(db_path)
    tracker.apply_funding_info([{"symbol": "WIFUSDT", "fundingIntervalHours": 4}])
    tracker.apply_mark_price_event(
        {"s": "WIFUSDT", "r": "0.001", "T": 1796097600000, "E": int(datetime(2026, 12, 1, 3, 55, tzinfo=timezone.utc).timestamp() * 1000)}
    )

    logger = RolloutLogger(
        db_path=db_path,
        rollouts_dir=rollouts_dir,
        funding_tracker=tracker,
        loss_unit_r_usdt=0.50,
        bad_rollout_threshold_r=1.0,
        bucket_hours=6,
    )

    # Case 1: Bad rollout (net loss > -$0.50U after fee + 4h funding deduction)
    # Entry $0.20 * 100 = $20 notional, exit $0.195 -> gross = -$0.50, fee = $0.014,
    # crosses 04:00 UTC (4h interval) at +0.001 => funding = -$0.02 -> net = -$0.534 (< -$0.50 => BAD)
    bad_rec = logger.log_rollout(
        rollout_id="RO-BAD-001",
        symbol="WIFUSDT",
        side="BUY",
        entry_price=0.20,
        exit_price=0.195,
        qty=100.0,
        entry_ts_utc=datetime(2026, 12, 1, 3, 50, tzinfo=timezone.utc),
        exit_ts_utc=datetime(2026, 12, 1, 4, 15, tzinfo=timezone.utc),
        exit_reason="HARD_STOP",
        fee_usdt=0.014,
        strategy_version="v1.0.0",
        harness_hash="abcd1234",
        memory_hash="mem0001",
    )
    assert bad_rec.funding_interval_hours == 4
    assert bad_rec.funding_usdt == pytest.approx(-0.02)
    assert bad_rec.net_pnl_usdt == pytest.approx(-0.534)
    assert bad_rec.r_multiple == pytest.approx(-0.534 / 0.50)
    assert bad_rec.bucket == "bad"
    assert bad_rec.bucket_window_id == "2026-12-01_B0"

    # Case 2: Good rollout (profit)
    good_rec = logger.log_rollout(
        rollout_id="RO-GOOD-001",
        symbol="SOLUSDT",  # not in fundingInfo -> defaults to 8h
        side="BUY",
        entry_price=100.0,
        exit_price=101.5,
        qty=0.2,
        entry_ts_utc=datetime(2026, 12, 1, 6, 10, tzinfo=timezone.utc),
        exit_ts_utc=datetime(2026, 12, 1, 6, 25, tzinfo=timezone.utc),
        exit_reason="TAKE_PROFIT",
        fee_usdt=0.008,
        strategy_version="v1.0.0",
        harness_hash="abcd1234",
        memory_hash="mem0001",
    )
    assert good_rec.funding_interval_hours == 8
    assert good_rec.funding_usdt == pytest.approx(0.0)
    assert good_rec.net_pnl_usdt == pytest.approx(0.292)
    assert good_rec.bucket == "good"
    assert good_rec.bucket_window_id == "2026-12-01_B1"

    # Verify JSON dual-write exists and matches SQLite WAL
    json_path = rollouts_dir / bad_rec.trade_date_cst / "RO-BAD-001.json"
    assert json_path.exists()
    loaded_json = json.loads(json_path.read_text(encoding="utf-8"))
    assert loaded_json["net_pnl_usdt"] == pytest.approx(-0.534)
    assert loaded_json["bucket"] == "bad"

    unreviewed = logger.list_unreviewed_bad_rollouts()
    assert [r["rollout_id"] for r in unreviewed] == ["RO-BAD-001"]

    logger.mark_reviewed("RO-BAD-001")
    assert logger.list_unreviewed_bad_rollouts() == []

    # Verify SQLite WAL mode is enabled
    with sqlite3.connect(db_path) as conn:
        mode = conn.execute("PRAGMA journal_mode;").fetchone()[0]
    assert str(mode).lower() == "wal"
