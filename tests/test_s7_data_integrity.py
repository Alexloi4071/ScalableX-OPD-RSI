"""
Stage S7 Adversarial Red->Green Tests (S7-1 .. S7-6): Data Credibility & Safe Restore.

Covers:
  - S7-1: Funding fail-closed (missing settlement mark price fail-closed or explicit estimated tag,
          stale rate freshness rejected across settlement intervals, fallback/override requires
          non-empty source, unknown symbol default 8h distinguished from verified fundingInfo).
  - S7-2: Recorder gap_log_path production persistence, 23h handoff drains old WS before close
          with no silent loss/duplication, SUBSCRIBE ACK completeness check alerts on missing batch,
          standby failure never kills active WS, flush failure isolated with alert (gather survives),
          buffer WAL replay & loss-window disclosure.
  - S7-3: Rollout integrity (override_funding range + source check, negative fee rebate floor,
          consistent exit_ts_utc bucket attribution rule, full trade reconstruction from DB without
          JSON sidecar, rollout_id path traversal blocked).
  - S7-4: Universe consumer freshness (stale cache rejected + alert, missing cache never falls back
          to hardcoded 3-coin list: trading halts fail-closed, recorder enters explicit degraded mode).
  - S7-5: Untouched P1 modules hardened (whip missing PnL & missing equity alerts; memory missing dir
          rejected; distill robust uncertain regex & secret redaction; infra_watch never overwrites
          snapshot before diff/notify succeeds; reef_client removes default token fallback & validates
          URL; hist_downloader records truncation, full-scan precision inference, UTF-8 replacement
          count & SHA-256 checksum).
  - S7-6: Restore security (unified PID/flock lock detection, stale lock raises explicit error
          without silent auto-delete + operator-approved clear helper, unsigned/mismatched archive
          cannot overwrite protected risk/config files).
"""

from __future__ import annotations

import asyncio
import gzip
import hashlib
import io
import json
import os
import sqlite3
import tarfile
import zipfile
from datetime import date, datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import pytest


def _utc_ms(y: int, m: int, d: int, h: int, minute: int = 0) -> int:
    return int(datetime(y, m, d, h, minute, tzinfo=timezone.utc).timestamp() * 1000)


# ---------------------------------------------------------------------------
# S7-1: Funding fail-closed completion
# ---------------------------------------------------------------------------


def test_s7_1_funding_mark_missing_rate_freshness_override_source_and_default_distinction(
    tmp_path: Path,
) -> None:
    from trading.data.funding_tracker import (
        FundingTracker,
        MissingFundingDataError,
        calculate_funding_cashflow_usdt,
    )

    tracker = FundingTracker(tmp_path / "state.db")

    # 1. Distinguish unknown default 8h vs fundingInfo-verified schedule
    sched_unknown = tracker.get_schedule("UNKNOWNUSDT")
    assert sched_unknown.funding_interval_hours == 8
    assert sched_unknown.interval_source == "default_8h"
    assert sched_unknown.is_default_interval is True

    tracker.apply_funding_info([{"symbol": "FASTUSDT", "fundingIntervalHours": 1}], full_snapshot=True)
    sched_override = tracker.get_schedule("FASTUSDT")
    assert sched_override.interval_source == "funding_info_override"
    assert sched_override.is_default_interval is False

    # When removed from a subsequent full_snapshot, resets to 8h with verified snapshot source
    tracker.apply_funding_info([], full_snapshot=True)
    sched_verified_8h = tracker.get_schedule("FASTUSDT")
    assert sched_verified_8h.funding_interval_hours == 8
    assert sched_verified_8h.interval_source == "funding_info_snapshot_8h"
    assert sched_verified_8h.is_default_interval is False

    # 2. Missing settlement mark price:
    # (a) Strict fail-closed when require_settlement_mark_price=True (or mark_prices_by_ts_ms provided but missing ts)
    t8 = _utc_ms(2026, 12, 1, 8, 0)
    with pytest.raises(MissingFundingDataError, match="(?i)mark"):
        calculate_funding_cashflow_usdt(
            notional_usdt=20.0,
            side="BUY",
            entry_ts_ms=_utc_ms(2026, 12, 1, 7, 50),
            exit_ts_ms=_utc_ms(2026, 12, 1, 8, 10),
            interval_hours=8,
            rates_by_ts_ms={t8: 0.001},
            rates_by_ts_ms_source="binance_funding_rate_api",
            qty=100.0,
            mark_prices_by_ts_ms={},
            require_settlement_mark_price=True,
        )

    # (b) When legacy/estimated fallback is allowed, MUST explicitly mark as estimated (never silent!)
    cf_est, evs_est = calculate_funding_cashflow_usdt(
        notional_usdt=20.0,
        side="BUY",
        entry_ts_ms=_utc_ms(2026, 12, 1, 7, 50),
        exit_ts_ms=_utc_ms(2026, 12, 1, 8, 10),
        interval_hours=8,
        rates_by_ts_ms={t8: 0.001},
        rates_by_ts_ms_source="binance_funding_rate_api",
        qty=100.0,
        mark_prices_by_ts_ms=None,
    )
    assert cf_est == pytest.approx(-0.02)
    assert evs_est[0]["mark_price_status"] == "unknown_estimated_from_entry_notional"
    assert evs_est[0]["is_estimated"] is True

    # 3. Stale funding rate freshness: rate observed 20h before 08:00 settlement MUST be rejected!
    tracker.apply_funding_info([{"symbol": "STALEUSDT", "fundingIntervalHours": 1}])
    tracker.apply_mark_price_event(
        {
            "s": "STALEUSDT",
            "E": _utc_ms(2026, 12, 1, 1, 0),
            "r": "0.0005",
            "T": _utc_ms(2026, 12, 1, 2, 0),
        }
    )
    # Crosses 04:00 UTC (3h after 01:00 observation > 1h interval freshness!) -> MUST raise!
    with pytest.raises(MissingFundingDataError, match="(?i)stale|age|fresh"):
        tracker.compute_position_funding(
            symbol="STALEUSDT",
            notional_usdt=20.0,
            side="BUY",
            entry_ts_ms=_utc_ms(2026, 12, 1, 3, 50),
            exit_ts_ms=_utc_ms(2026, 12, 1, 4, 10),
        )

    # 4. Explicit fallback_rate without fallback_rate_source MUST be rejected
    with pytest.raises(ValueError, match="(?i)source"):
        tracker.compute_position_funding(
            symbol="SOLUSDT",
            notional_usdt=20.0,
            side="BUY",
            entry_ts_ms=_utc_ms(2026, 12, 1, 7, 50),
            exit_ts_ms=_utc_ms(2026, 12, 1, 8, 10),
            fallback_rate=0.0001,
        )

    # With explicit allowlisted source, succeeds and records rate_source in event
    cf_fb, evs_fb = tracker.compute_position_funding(
        symbol="SOLUSDT",
        notional_usdt=20.0,
        side="BUY",
        entry_ts_ms=_utc_ms(2026, 12, 1, 7, 50),
        exit_ts_ms=_utc_ms(2026, 12, 1, 8, 10),
        fallback_rate=0.0001,
        fallback_rate_source="binance_funding_rate_api",
    )
    assert cf_fb == pytest.approx(-0.002)
    assert evs_fb[0]["rate_source"] == "binance_funding_rate_api"


# ---------------------------------------------------------------------------
# S7-2: Recorder gap persistence, handoff drain, SUBSCRIBE ACK, standby & flush isolation, WAL
# ---------------------------------------------------------------------------


async def test_s7_2_recorder_gap_disk_ack_completeness_standby_flush_isolation_handoff_drain_and_wal(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from trading.data.live_recorder import (
        DualConnectionEndpoint,
        LiveMarketRecorder,
        ParquetBufferWriter,
        ParsedStreamEvent,
        RecorderConfig,
        parse_ws_message,
    )

    def _agg_frame(agg_id: int, ts_ms: int) -> str:
        return json.dumps(
            {
                "stream": "btcusdt@aggTrade",
                "data": {
                    "e": "aggTrade",
                    "E": ts_ms,
                    "s": "BTCUSDT",
                    "a": agg_id,
                    "p": "90000",
                    "q": "0.1",
                    "T": ts_ms,
                    "m": True,
                },
            }
        )

    # (a) Production LiveMarketRecorder defaults gap_log_path on disk and persists disconnect gaps
    class _DropWS:
        def __init__(self, frames: list[str], drop_after: bool = False) -> None:
            self._frames = list(frames)
            self._drop_after = drop_after
            self.sent: list[dict[str, Any]] = []
            self.closed = False

        async def send(self, payload: str) -> None:
            self.sent.append(json.loads(payload))

        async def recv(self) -> str:
            if self._frames:
                return self._frames.pop(0)
            if self._drop_after:
                raise ConnectionError("simulated_stream_drop")
            await asyncio.sleep(0.05)
            raise asyncio.TimeoutError

        async def close(self) -> None:
            self.closed = True

    rec = LiveMarketRecorder(symbols=["WIFUSDT"], catalog_dir=tmp_path / "cat")
    assert rec.public_endpoint._gap_log_path is not None
    assert rec.market_endpoint._gap_log_path is not None

    # Simulate disconnect gap persisted to disk
    gap_file = tmp_path / "ws_gaps.jsonl"
    pool_drop = [
        _DropWS([json.dumps({"result": None, "id": 1})], drop_after=True),
        _DropWS([json.dumps({"result": None, "id": 11})], drop_after=False),
    ]

    async def _conn_drop(_url: str) -> Any:
        ws = pool_drop.pop(0)
        if not pool_drop:
            asyncio.get_running_loop().call_later(0.15, ep_drop.stop)
        return ws

    ep_drop = DualConnectionEndpoint(
        name="market",
        url="wss://fstream.binance.com/market/stream",
        streams=["btcusdt@aggTrade"],
        on_event=lambda _: None,
        config=RecorderConfig(reconnect_backoff_sec=0.02, subscribe_ack_timeout_sec=0.2),
        connect_fn=_conn_drop,
        gap_log_path=gap_file,
    )
    await asyncio.wait_for(ep_drop.run(), timeout=2.0)
    assert gap_file.exists()
    persisted_gaps = [json.loads(l) for l in gap_file.read_text(encoding="utf-8").splitlines() if l.strip()]
    assert any("simulated_stream_drop" in g["reason"] for g in persisted_gaps)

    # (b) SUBSCRIBE ACK missing one batch (2 batches sent: id=1, id=2; only id=1 ACKed) -> alerts, NOT treated as complete!
    alerts_ack: list[dict[str, Any]] = []
    streams_105 = [f"sym{i}usdt@aggTrade" for i in range(105)]  # 2 batches (100 + 5) -> ids 1 and 2
    ws_partial_ack = _DropWS([json.dumps({"result": None, "id": 1})], drop_after=False)

    async def _conn_ack(_url: str) -> Any:
        asyncio.get_running_loop().call_later(0.35, ep_ack.stop)
        return ws_partial_ack

    ep_ack = DualConnectionEndpoint(
        name="market",
        url="wss://fstream.binance.com/market/stream",
        streams=streams_105,
        on_event=lambda _: None,
        config=RecorderConfig(subscribe_ack_timeout_sec=0.12, reconnect_backoff_sec=0.05),
        connect_fn=_conn_ack,
        on_gap=alerts_ack.append,
        gap_log_path=tmp_path / "ack_gaps.jsonl",
    )
    await asyncio.wait_for(ep_ack.run(), timeout=2.0)
    assert ep_ack.subscribe_fully_confirmed is False
    assert any("subscribe_ack_incomplete" in g["reason"] for g in alerts_ack)

    # (c) Standby failure during 23h handoff MUST NOT kill active WS!
    received_standby: list[int] = []
    ws_active_survives = _DropWS(
        [
            json.dumps({"result": None, "id": 1}),
            _agg_frame(101, 1796083200100),
            _agg_frame(102, 1796083200200),
        ]
    )
    standby_calls = {"n": 0}
    standby_gaps: list[dict[str, Any]] = []

    async def _conn_standby_fail(_url: str) -> Any:
        standby_calls["n"] += 1
        if standby_calls["n"] == 1:
            return ws_active_survives
        asyncio.get_running_loop().call_later(0.15, ep_standby.stop)
        raise ConnectionError("standby_handshake_failed")

    ep_standby = DualConnectionEndpoint(
        name="market",
        url="wss://fstream.binance.com/market/stream",
        streams=["btcusdt@aggTrade"],
        on_event=lambda ev: received_standby.append(int(ev.record["agg_trade_id"])),
        config=RecorderConfig(
            ws_reconnect_hours=0.00002,  # ~72ms
            handoff_confirm_timeout_sec=0.2,
            reconnect_backoff_sec=0.5,
        ),
        connect_fn=_conn_standby_fail,
        on_gap=standby_gaps.append,
    )
    await asyncio.wait_for(ep_standby.run(), timeout=2.0)
    assert standby_calls["n"] >= 2
    assert any("standby" in g["reason"] for g in standby_gaps)
    # Active WS kept delivering frames instead of getting torn down on standby error!
    assert 101 in received_standby and 102 in received_standby

    # (d) Handoff drains old WS remaining in-flight frame before closing (no duplicate, no silent drop!)
    class _TimedWS:
        def __init__(self, initial: list[str], drain_extra: list[str] | None = None) -> None:
            self._q: list[str] = list(initial)
            self._drain_extra: list[str] = list(drain_extra or [])
            self.closed = False
            self._yielded_initial = False

        async def send(self, payload: str) -> None:
            pass

        async def recv(self) -> str:
            if self._q:
                return self._q.pop(0)
            if not self._yielded_initial:
                self._yielded_initial = True
                await asyncio.sleep(0.08)
                if self._drain_extra:
                    return self._drain_extra.pop(0)
                raise asyncio.TimeoutError
            if self._drain_extra:
                return self._drain_extra.pop(0)
            await asyncio.sleep(0.05)
            raise asyncio.TimeoutError

        async def close(self) -> None:
            self.closed = True

    ws_old = _TimedWS(
        initial=[json.dumps({"result": None, "id": 1}), _agg_frame(1, 1796083200100)],
        drain_extra=[_agg_frame(2, 1796083200200)],  # arrives right around handoff on old WS only!
    )
    ws_new = _TimedWS(
        initial=[json.dumps({"result": None, "id": 1}), _agg_frame(3, 1796083200300)],
    )
    drain_pool = [ws_old, ws_new]
    drain_ids: list[int] = []

    async def _conn_drain(_url: str) -> Any:
        return drain_pool.pop(0)

    ep_drain = DualConnectionEndpoint(
        name="market",
        url="wss://fstream.binance.com/market/stream",
        streams=["btcusdt@aggTrade"],
        on_event=lambda ev: drain_ids.append(int(ev.record["agg_trade_id"])),
        config=RecorderConfig(
            ws_reconnect_hours=0.000015,  # ~54ms
            handoff_confirm_timeout_sec=1.0,
            handoff_drain_sec=0.15,
        ),
        connect_fn=_conn_drain,
    )
    await asyncio.wait_for(ep_drain.run(max_handoffs=1), timeout=3.0)
    assert ws_old.closed is True
    assert set(drain_ids) == {1, 2, 3}
    assert len(drain_ids) == len(set(drain_ids))

    # (e) Flush failure inside LiveMarketRecorder._flush_loop is isolated + alerts (does NOT kill gather!)
    import pyarrow.parquet as pq

    flush_alerts: list[dict[str, Any]] = []
    rec_flush = LiveMarketRecorder(
        symbols=["WIFUSDT"],
        catalog_dir=tmp_path / "cat_flush",
        config=RecorderConfig(parquet_flush_interval_sec=0.05),
        on_gap=flush_alerts.append,
    )
    ev_sample = parse_ws_message(_agg_frame(999, 1796083200999))
    assert ev_sample is not None
    rec_flush.writer.append(ev_sample)

    fail_once = {"done": False}
    orig_write = pq.write_table

    def _flaky_write(*a: Any, **k: Any) -> Any:
        if not fail_once["done"]:
            fail_once["done"] = True
            raise OSError("injected_disk_flush_error")
        return orig_write(*a, **k)

    monkeypatch.setattr(pq, "write_table", _flaky_write)

    async def _stop_soon() -> None:
        await asyncio.sleep(0.18)
        rec_flush.stop()

    await asyncio.wait_for(asyncio.gather(rec_flush._flush_loop(), _stop_soon()), timeout=2.0)
    assert rec_flush.flush_error_count >= 1
    assert any("flush_failed" in a["reason"] for a in flush_alerts)
    assert rec_flush.writer.pending_count() == 0  # recovered on subsequent flush!

    # (f) Buffer WAL recovers un-flushed rows across crash/restart
    wal_dir = tmp_path / "cat_wal"
    w1 = ParquetBufferWriter(wal_dir, enable_wal=True)
    w1.append(ev_sample)
    assert w1.pending_count() == 1
    assert w1.wal_path is not None and w1.wal_path.exists()
    # Crash before flush -> new writer replays WAL automatically!
    w2 = ParquetBufferWriter(wal_dir, enable_wal=True)
    assert w2.pending_count() == 1
    flushed = w2.flush()
    assert len(flushed) == 1
    assert w2.pending_count() == 0


# ---------------------------------------------------------------------------
# S7-3: Rollout integrity (override range/source, rebate floor, path traversal, DB reconstruction)
# ---------------------------------------------------------------------------


def test_s7_3_rollout_override_bounds_rebate_floor_path_traversal_and_db_reconstruction(
    tmp_path: Path,
) -> None:
    from trading.harness.rollout_logger import BUCKET_ATTRIBUTION_RULE, RolloutLogger

    assert BUCKET_ATTRIBUTION_RULE == "exit_ts_utc"
    db = tmp_path / "state.db"
    rl = RolloutLogger(db_path=db, rollouts_dir=tmp_path / "rollouts")
    t0 = datetime(2026, 12, 1, 6, 10, tzinfo=timezone.utc)
    t1 = datetime(2026, 12, 1, 6, 20, tzinfo=timezone.utc)

    # (a) override_funding without source -> rejected
    with pytest.raises(ValueError, match="(?i)source"):
        rl.log_rollout(
            rollout_id="RO-OVR-NOSRC",
            symbol="WIFUSDT",
            side="BUY",
            entry_price=0.20,
            exit_price=0.201,
            qty=100.0,
            entry_ts_utc=t0,
            exit_ts_utc=t1,
            exit_reason="TAKE_PROFIT",
            fee_usdt=0.008,
            strategy_version="v1.0.0",
            harness_hash="h1",
            memory_hash="m1",
            override_funding_usdt=-0.01,
        )

    # (a2) override_funding out of range (> 5% of $20 notional = $1.00) -> rejected
    with pytest.raises(ValueError, match="(?i)range|override_funding"):
        rl.log_rollout(
            rollout_id="RO-OVR-HUGE",
            symbol="WIFUSDT",
            side="BUY",
            entry_price=0.20,
            exit_price=0.201,
            qty=100.0,
            entry_ts_utc=t0,
            exit_ts_utc=t1,
            exit_reason="TAKE_PROFIT",
            fee_usdt=0.008,
            strategy_version="v1.0.0",
            harness_hash="h1",
            memory_hash="m1",
            override_funding_usdt=50.0,
            override_funding_source="injected_fake_funding",
        )

    # (b) Negative fee exceeding Maker rebate cap (trying to fabricate PnL with fee=-5.0) -> rejected
    with pytest.raises(ValueError, match="(?i)rebate|fee"):
        rl.log_rollout(
            rollout_id="RO-FAKE-REBATE",
            symbol="WIFUSDT",
            side="BUY",
            entry_price=0.20,
            exit_price=0.201,
            qty=100.0,
            entry_ts_utc=t0,
            exit_ts_utc=t1,
            exit_reason="TAKE_PROFIT",
            fee_usdt=-5.0,
            strategy_version="v1.0.0",
            harness_hash="h1",
            memory_hash="m1",
        )

    # (c) rollout_id path traversal blocked
    for bad_id in ("../escape", "sub/dir", "a\\b", "..", "id with spaces"):
        with pytest.raises(ValueError, match="(?i)rollout_id|invalid|traversal"):
            rl.log_rollout(
                rollout_id=bad_id,
                symbol="WIFUSDT",
                side="BUY",
                entry_price=0.20,
                exit_price=0.201,
                qty=100.0,
                entry_ts_utc=t0,
                exit_ts_utc=t1,
                exit_reason="TAKE_PROFIT",
                fee_usdt=0.008,
                strategy_version="v1.0.0",
                harness_hash="h1",
                memory_hash="m1",
            )

    # (d) Full trade reconstruction from SQLite DB ALONE even when JSON sidecar is deleted!
    rec = rl.log_rollout(
        rollout_id="RO-RECONSTRUCT-1",
        symbol="WIFUSDT",
        side="BUY",
        entry_price=0.20,
        exit_price=0.205,
        qty=100.0,
        entry_ts_utc=t0,
        exit_ts_utc=t1,
        exit_reason="TAKE_PROFIT",
        fee_usdt=0.008,
        strategy_version="v1.0.0",
        harness_hash="h1",
        memory_hash="m1",
        override_funding_usdt=-0.01,
        override_funding_source="exchange_income_api",
    )
    json_sidecar = tmp_path / "rollouts" / rec.trade_date_cst / "RO-RECONSTRUCT-1.json"
    assert json_sidecar.exists()
    json_sidecar.unlink()  # Delete JSON sidecar completely!

    rebuilt = rl.get_rollout("RO-RECONSTRUCT-1")
    assert rebuilt is not None
    assert rebuilt.entry_price == pytest.approx(0.20)
    assert rebuilt.exit_price == pytest.approx(0.205)
    assert rebuilt.qty == pytest.approx(100.0)
    assert rebuilt.notional_usdt == pytest.approx(20.0)
    assert rebuilt.gross_pnl_usdt == pytest.approx(0.50)
    assert rebuilt.fee_usdt == pytest.approx(0.008)
    assert rebuilt.funding_usdt == pytest.approx(-0.01)
    assert rebuilt.net_pnl_usdt == pytest.approx(0.482)
    assert rebuilt.bucket_window_id == "2026-12-01_B1"
    # Verify side & funding_source & bucket_attribution_rule persisted in DB
    with sqlite3.connect(db) as conn:
        conn.row_factory = sqlite3.Row
        row = conn.execute("SELECT * FROM rollouts WHERE rollout_id = ?", ("RO-RECONSTRUCT-1",)).fetchone()
    assert row["side"] == "BUY"
    assert row["entry_price"] == pytest.approx(0.20)
    assert row["exit_price"] == pytest.approx(0.205)
    assert row["qty"] == pytest.approx(100.0)
    assert row["funding_source"] == "exchange_income_api"
    assert row["bucket_attribution_rule"] == "exit_ts_utc"


# ---------------------------------------------------------------------------
# S7-4: Universe consumer freshness & removal of hardcoded 3-coin fallback
# ---------------------------------------------------------------------------


def test_s7_4_universe_consumer_rejects_stale_cache_and_removes_hardcoded_three_coins(
    tmp_path: Path,
) -> None:
    from trading.data.live_recorder import _load_symbols_for_cli
    from trading.data.universe_selector import (
        StaleUniverseError,
        load_universe_for_consumer,
    )

    now = datetime(2026, 12, 26, 12, 0, tzinfo=timezone.utc)
    stale_cache = tmp_path / "stale_universe.json"
    stale_cache.write_text(
        json.dumps(
            {
                "generated_at_utc": (now - timedelta(hours=36)).isoformat(),
                "selected_symbols": ["WIFUSDT", "SOLUSDT"],
                "benchmark_symbols": ["BTCUSDT"],
            }
        ),
        encoding="utf-8",
    )

    alerts: list[str] = []
    # 1. Stale cache (> 26h old) MUST be rejected + alert!
    with pytest.raises(StaleUniverseError, match="(?i)stale|age"):
        load_universe_for_consumer(
            cache_file=stale_cache,
            max_age_hours=26.0,
            now_utc=now,
            allow_degraded_recorder=False,
            on_alert=alerts.append,
        )
    assert len(alerts) == 1

    # 2. Missing cache:
    # (a) Trading consumer (allow_degraded_recorder=False) -> fail-closed StaleUniverseError + alert!
    missing_cache = tmp_path / "missing_universe.json"
    alerts_missing: list[str] = []
    with pytest.raises(StaleUniverseError, match="(?i)missing|fresh"):
        load_universe_for_consumer(
            cache_file=missing_cache,
            now_utc=now,
            allow_degraded_recorder=False,
            on_alert=alerts_missing.append,
        )
    assert len(alerts_missing) == 1

    # (b) Recorder consumer (allow_degraded_recorder=True) -> explicit degraded_benchmark_only, NEVER 3 hardcoded alts!
    alerts_deg: list[str] = []
    outcome = load_universe_for_consumer(
        cache_file=missing_cache,
        now_utc=now,
        allow_degraded_recorder=True,
        on_alert=alerts_deg.append,
    )
    assert outcome.status == "degraded_benchmark_only"
    assert outcome.symbols == []
    assert outcome.benchmark_symbols == ["BTCUSDT"]
    assert len(alerts_deg) == 1

    # (c) Verify _load_symbols_for_cli NEVER returns hardcoded ["WIFUSDT", "DOGEUSDT", "SUIUSDT"]
    # when cache is absent and REST refresh fails!
    bad_settings = tmp_path / "settings.yaml"
    bad_settings.write_text("binance:\n  rest_base_url: http://127.0.0.1:1\n", encoding="utf-8")
    syms, bench = _load_symbols_for_cli(
        explicit_symbols=None,
        settings_path=bad_settings,
        universe_path="config/universe.yaml",
        cache_file=missing_cache,
        allow_degraded_recorder=True,
    )
    assert syms == []
    assert bench == ["BTCUSDT"]


# ---------------------------------------------------------------------------
# S7-5: Untouched P1 modules (whip, memory, distill, infra_watch, reef_client, hist_downloader)
# ---------------------------------------------------------------------------


async def test_s7_5_untouched_p1_modules_fail_closed_hardening(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from rsi_core import distill, infra_watch, memory, reef_client
    from rsi_core.registry import Registry
    from rsi_core.whip import write_memo
    from trading.data import hist_downloader

    # 1. whip.py: missing PnL field MUST NOT fallback to 0.0, and missing equity MUST alert!
    reg = Registry(tmp_path / "registry.json")
    reg.save()
    rep = write_memo(
        registry=reg,
        rollouts=[{"rollout_id": "R-NO-PNL", "symbol": "WIFUSDT", "reviewed": 1}],
        out_dir=tmp_path / "memos",
        today="2026-12-26",
        initial_equity_usdt=1000.0,
        recorded_equity_usdt=None,
    )
    assert rep.has_alerts is True
    assert "R-NO-PNL" in rep.missing_pnl_rollouts
    assert rep.equity_missing_alert is True
    memo_txt = rep.memo_path.read_text(encoding="utf-8")
    assert "ALERT" in memo_txt

    # 2. memory.py: missing memory directory MUST raise FileNotFoundError (NOT valid empty hash!)
    with pytest.raises(FileNotFoundError):
        memory.compute_memory_hash(tmp_path / "nonexistent_memory_dir")

    # 3. distill.py: robust uncertain detection (case/format variants) AND secret redaction before export
    mem_dir = tmp_path / "mem"
    mem_dir.mkdir()
    memory.remember(
        "rule_with_secret",
        "Never leak sk-proj-ABC12345678901234567890 or https://discord.com/api/webhooks/12345/secret_tok_abcdef",
        "Security policy",
        "Redact before training",
        mem_dir=mem_dir,
    )
    pm_dir = tmp_path / "pm"
    pm_dir.mkdir()
    # Variant 1: uppercase [X] uncertain
    (pm_dir / "2026-12-26_u1.md").write_text("# PM\n## 錯在哪一層\n- [X] **uncertain**\n", encoding="utf-8")
    # Variant 2: cause: uncertain
    (pm_dir / "2026-12-26_u2.md").write_text("---\ncause: uncertain\n---\n## 錯在哪一層\n待確認\n", encoding="utf-8")
    # Variant 3: valid model postmortem containing an API key leak
    (pm_dir / "2026-12-26_m1.md").write_text(
        "# PM\nAPI_SECRET=supersecretvalue12345678\n## 錯在哪一層\n- [x] model\nFix rule.\n",
        encoding="utf-8",
    )
    out_jsonl = tmp_path / "distill.jsonl"
    _, count = distill.export(mem_dir=mem_dir, postmortem_dir=pm_dir, out=out_jsonl)
    assert count == 2  # rule_with_secret + m1 ONLY; both u1 and u2 excluded!
    exported_text = out_jsonl.read_text(encoding="utf-8")
    assert "u1" not in exported_text and "u2" not in exported_text
    assert "sk-proj-ABC12345678901234567890" not in exported_text
    assert "secret_tok_abcdef" not in exported_text
    assert "supersecretvalue12345678" not in exported_text
    assert "[REDACTED]" in exported_text

    # 4. infra_watch.py: if notification fails, snapshot MUST NOT be overwritten (change not swallowed!)
    snap_dir = tmp_path / "infra_snap"
    infra_watch.check_sources(
        sources={"binance": "https://example.com/cl"},
        snap_dir=snap_dir,
        fetcher=lambda _u: "<p>line 1</p>",
        today="2026-12-25",
    )
    with pytest.raises(RuntimeError, match="discord_down"):
        infra_watch.check_sources(
            sources={"binance": "https://example.com/cl"},
            snap_dir=snap_dir,
            fetcher=lambda _u: "<p>line 1</p><p>BREAKING CHANGE</p>",
            today="2026-12-26",
            on_diff=lambda _r: (_ for _ in ()).throw(RuntimeError("discord_down")),
        )
    # Snapshot on disk MUST still be the previous baseline so next run STILL sees BREAKING CHANGE!
    assert "BREAKING CHANGE" not in (snap_dir / "binance.txt").read_text(encoding="utf-8")
    res_retry = infra_watch.check_sources(
        sources={"binance": "https://example.com/cl"},
        snap_dir=snap_dir,
        fetcher=lambda _u: "<p>line 1</p><p>BREAKING CHANGE</p>",
        today="2026-12-26",
    )
    assert res_retry[0].added_lines == ("BREAKING CHANGE",)

    # 5. reef_client.py: remove hardcoded default token fallback & validate URL scheme/host
    monkeypatch.setenv("REEF_URL", "https://reef.example.com")
    monkeypatch.delenv("REEF_TOKEN", raising=False)
    with pytest.raises(ValueError, match="REEF_TOKEN"):
        reef_client.record("r1", "p", "pred")

    monkeypatch.setenv("REEF_TOKEN", "real-token")
    for bad_reef_url in ("file:///etc/passwd", "http://evil.example.com", "https://user:pass@reef.example.com"):
        monkeypatch.setenv("REEF_URL", bad_reef_url)
        with pytest.raises(ValueError, match="(?i)url|scheme|https|cred"):
            reef_client.record("r1", "p", "pred")

    # 6. hist_downloader.py: record truncation, UTF-8 replacement count, full precision scan, SHA-256 checksum
    csv_raw = (
        "exchange,symbol,timestamp,local_timestamp,asks[0].price,asks[0].amount,bids[0].price,bids[0].amount\n"
        "binance-futures,WIFUSDT,1764547200000000,1764547200001000,0.2001,100,0.2000,100\n"
        "binance-futures,WIFUSDT,1764547201000000,1764547201001000,0.2002,100,0.2001,100\n"
    ).encode("utf-8") + b"binance-futures,WIFUSDT,1764547202000000,1764547202001000,0.2003,100,0.2002,100\xff\n"
    gz_bytes = gzip.compress(csv_raw)

    class _FakeResp:
        def __init__(self, data: bytes) -> None:
            self._data = data
            self.content = self

        def raise_for_status(self) -> None:
            pass

        async def __aenter__(self) -> "_FakeResp":
            return self

        async def __aexit__(self, *a: Any) -> None:
            pass

        async def iter_chunked(self, size: int):
            for i in range(0, len(self._data), size):
                yield self._data[i : i + size]

    class _FakeSession:
        def get(self, url: str, headers: Any = None) -> _FakeResp:
            return _FakeResp(gz_bytes)

    summary = await hist_downloader.download_tardis_free_sample(
        symbol="WIFUSDT",
        target_date=date(2026, 12, 1),
        catalog_dir=tmp_path / "hist_cat",
        data_type="book_snapshot_25",
        max_rows=2,  # truncates 3rd row!
        session=_FakeSession(),  # type: ignore[arg-type]
    )
    assert summary.truncated is True
    assert summary.inferred_precision is True
    assert len(summary.sha256_checksum) == 64

    # Also test invalid UTF-8 bytes in binance.vision zip recorded in decode_replacement_count + checksum
    zip_buf = io.BytesIO()
    with zipfile.ZipFile(zip_buf, "w") as zf:
        zf.writestr(
            "WIFUSDT-1m-2026-12-01.csv",
            b"open_time,open,high,low,close,volume,close_time,qvol,trades,tbv,tbqv,ignore\n"
            b"1764547200000,0.2,0.21,0.19,0.205,1000,1764547259999,200,50,500,100,\xff\n",
        )
    zip_data = zip_buf.getvalue()

    class _FakeZipResp:
        def raise_for_status(self) -> None:
            pass

        async def read(self) -> bytes:
            return zip_data

        async def __aenter__(self) -> "_FakeZipResp":
            return self

        async def __aexit__(self, *a: Any) -> None:
            pass

    class _FakeZipSession:
        def get(self, url: str) -> _FakeZipResp:
            return _FakeZipResp()

    bv_summary = await hist_downloader.download_binance_vision_daily(
        symbol="WIFUSDT",
        target_date=date(2026, 12, 1),
        catalog_dir=tmp_path / "bv_cat",
        dataset="klines",
        session=_FakeZipSession(),  # type: ignore[arg-type]
    )
    assert bv_summary.decode_replacement_count >= 1
    assert len(bv_summary.sha256_checksum) == 64


# ---------------------------------------------------------------------------
# S7-6: Restore security (HMAC/manifest hash required for risk_limits, stale lock safe path)
# ---------------------------------------------------------------------------


def test_s7_6_restore_requires_signature_or_manifest_hash_for_risk_files_and_handles_stale_lock(
    tmp_path: Path,
) -> None:
    from scripts.backup_state import (
        BackupIntegrityError,
        StaleEngineLockError,
        clear_stale_engine_lock,
        create_backup,
        restore_backup,
    )

    src = tmp_path / "src_risk"
    (src / "config").mkdir(parents=True)
    (src / "config/risk_limits.yaml").write_text("account:\n  leverage: 1\n", encoding="utf-8")
    (src / "storage").mkdir(parents=True)
    with sqlite3.connect(src / "storage/state.db") as conn:
        conn.execute("CREATE TABLE t (x INT)")
        conn.execute("INSERT INTO t VALUES (1)")
        conn.commit()

    # 1. Unsigned archive containing config/risk_limits.yaml -> MUST refuse restore without HMAC or expected_manifest_sha256!
    unsigned_bak = create_backup(project_root=src, out_dir=tmp_path / "baks_unsigned")
    with pytest.raises(BackupIntegrityError, match="(?i)unsigned|signature|manifest_sha256|risk"):
        restore_backup(unsigned_bak.archive_path, tmp_path / "dst_unsigned")

    # Wrong expected_manifest_sha256 -> MUST refuse!
    with pytest.raises(BackupIntegrityError, match="(?i)manifest.*sha256|mismatch"):
        restore_backup(
            unsigned_bak.archive_path,
            tmp_path / "dst_bad_hash",
            expected_manifest_sha256="0" * 64,
        )

    # Matching expected_manifest_sha256 -> succeeds!
    ok_res = restore_backup(
        unsigned_bak.archive_path,
        tmp_path / "dst_hash_ok",
        expected_manifest_sha256=unsigned_bak.manifest_sha256,
    )
    assert ok_res.verified_sha256 is True

    # 2. Stale lock (dead PID, unlocked) -> explicit StaleEngineLockError, does NOT auto-delete!
    dst_stale = tmp_path / "dst_stale"
    lock_file = dst_stale / "storage/logs/engine.pid.lock"
    lock_file.parent.mkdir(parents=True)
    lock_file.write_text(json.dumps({"pid": 999_999_999, "state": "locked"}), encoding="utf-8")

    signed_bak = create_backup(project_root=src, out_dir=tmp_path / "baks_signed", hmac_key="k-secret")
    with pytest.raises(StaleEngineLockError, match="(?i)stale"):
        restore_backup(signed_bak.archive_path, dst_stale, hmac_key="k-secret")
    # Stale lock MUST still exist (NOT auto-deleted silently!)
    assert lock_file.exists()

    # Clearing without explicit approval MUST be rejected!
    with pytest.raises(BackupIntegrityError, match="(?i)approve"):
        clear_stale_engine_lock(dst_stale, approve_clear=False)
    assert lock_file.exists()

    # Clearing WITH explicit operator approval removes stale lock and unblocks restore!
    cleared = clear_stale_engine_lock(dst_stale, approve_clear=True)
    assert cleared is True
    assert not lock_file.exists()

    res_after = restore_backup(signed_bak.archive_path, dst_stale, hmac_key="k-secret")
    assert res_after.verified_sha256 is True
