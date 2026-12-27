"""Unit tests for trading/data/live_recorder.py (4 streams, JSON SUBSCRIBE, 23h dual-connection handoff, Zstd Parquet & DuckDB)."""

from __future__ import annotations

import asyncio
import json
from datetime import date
from pathlib import Path

import duckdb
import pytest

from trading.data.live_recorder import (
    DualConnectionEndpoint,
    ParquetBufferWriter,
    ParsedStreamEvent,
    RecorderConfig,
    build_stream_lists,
    build_subscribe_messages,
    parse_ws_message,
)


def test_build_stream_lists_splits_public_and_market_routes() -> None:
    pub, mkt = build_stream_lists(["WIFUSDT", "SOLUSDT"], benchmark_symbols=("BTCUSDT",))
    assert pub == [
        "wifusdt@depth20@100ms",
        "solusdt@depth20@100ms",
        "btcusdt@depth20@100ms",
    ]
    assert "wifusdt@aggTrade" in mkt
    assert "wifusdt@markPrice@1s" in mkt
    assert "btcusdt@aggTrade" in mkt
    assert "btcusdt@markPrice@1s" in mkt
    assert "!forceOrder@arr" in mkt

    batches = build_subscribe_messages(mkt, batch_size=3, start_id=10)
    assert len(batches) == 3
    assert batches[0]["method"] == "SUBSCRIBE"
    assert batches[0]["id"] == 10
    assert sum(len(b["params"]) for b in batches) == len(mkt)


def test_parse_all_four_binance_ws_streams() -> None:
    # Subscribe ACK is ignored
    assert parse_ws_message(json.dumps({"result": None, "id": 1})) is None

    # 1. depth20@100ms (combined stream)
    depth_msg = {
        "stream": "wifusdt@depth20@100ms",
        "data": {
            "e": "depthUpdate",
            "E": 1796083200100,
            "T": 1796083200095,
            "s": "WIFUSDT",
            "u": 999001,
            "b": [["0.1403", "1000.0"], ["0.1402", "2000.0"]],
            "a": [["0.1404", "1500.0"], ["0.1405", "2500.0"]],
        },
    }
    ev_depth = parse_ws_message(json.dumps(depth_msg))
    assert ev_depth is not None
    assert ev_depth.stream_type == "depth20"
    assert ev_depth.symbol == "WIFUSDT"
    assert ev_depth.record["best_bid_price"] == pytest.approx(0.1403)
    assert ev_depth.record["best_ask_price"] == pytest.approx(0.1404)

    # 2. aggTrade
    trade_msg = {
        "stream": "wifusdt@aggTrade",
        "data": {
            "e": "aggTrade",
            "E": 1796083200200,
            "s": "WIFUSDT",
            "a": 123456,
            "p": "0.1403",
            "q": "500.0",
            "T": 1796083200198,
            "m": True,
        },
    }
    ev_trade = parse_ws_message(json.dumps(trade_msg))
    assert ev_trade is not None
    assert ev_trade.stream_type == "agg_trade"
    assert ev_trade.record["is_buyer_maker"] is True
    assert ev_trade.record["notional_usdt"] == pytest.approx(70.15)

    # 3. markPrice@1s
    mark_msg = {
        "stream": "wifusdt@markPrice@1s",
        "data": {
            "e": "markPriceUpdate",
            "E": 1796083201000,
            "s": "WIFUSDT",
            "p": "0.14035",
            "i": "0.14030",
            "r": "0.00010000",
            "T": 1796097600000,
        },
    }
    ev_mark = parse_ws_message(json.dumps(mark_msg))
    assert ev_mark is not None
    assert ev_mark.stream_type == "mark_price"
    assert ev_mark.record["funding_rate"] == pytest.approx(0.0001)
    assert ev_mark.record["next_funding_time_ms"] == 1796097600000

    # 4. !forceOrder@arr (Binance 2026 USDS-M UM event includes st=1)
    liq_msg = {
        "stream": "!forceOrder@arr",
        "data": {
            "e": "forceOrder",
            "E": 1796083202000,
            "st": 1,
            "o": {
                "s": "WIFUSDT",
                "S": "SELL",
                "p": "0.1390",
                "ap": "0.1392",
                "q": "10000.0",
                "z": "10000.0",
                "X": "FILLED",
                "T": 1796083201999,
            },
        },
    }
    ev_liq = parse_ws_message(json.dumps(liq_msg))
    assert ev_liq is not None
    assert ev_liq.stream_type == "force_order"
    assert ev_liq.record["side"] == "SELL"
    assert ev_liq.record["notional_usdt"] == pytest.approx(1392.0)


class _FakeWS:
    def __init__(self, frames: list[str]) -> None:
        self._frames = list(frames)
        self.sent: list[dict] = []
        self.closed = False

    async def send(self, payload: str) -> None:
        self.sent.append(json.loads(payload))

    async def recv(self) -> str:
        if self._frames:
            return self._frames.pop(0)
        await asyncio.sleep(0.05)
        raise asyncio.TimeoutError

    async def close(self) -> None:
        self.closed = True


async def test_dual_connection_seamless_handoff_deduplicates_and_closes_old() -> None:
    """Verify 23h rolling reconnect opens standby, confirms data, deduplicates overlap, and closes old WS."""
    frame_1 = json.dumps({
        "stream": "btcusdt@aggTrade",
        "data": {"e": "aggTrade", "E": 1796083200100, "s": "BTCUSDT", "a": 1, "p": "90000", "q": "0.1", "T": 1796083200100, "m": True},
    })
    frame_2 = json.dumps({
        "stream": "btcusdt@aggTrade",
        "data": {"e": "aggTrade", "E": 1796083200200, "s": "BTCUSDT", "a": 2, "p": "90001", "q": "0.2", "T": 1796083200200, "m": False},
    })
    frame_3 = json.dumps({
        "stream": "btcusdt@aggTrade",
        "data": {"e": "aggTrade", "E": 1796083200300, "s": "BTCUSDT", "a": 3, "p": "90002", "q": "0.3", "T": 1796083200300, "m": True},
    })
    ack = json.dumps({"result": None, "id": 1})

    ws_old = _FakeWS([ack, frame_1, frame_2])
    # Standby receives overlapping frame_2 (duplicate!) and new frame_3
    ws_new = _FakeWS([ack, frame_2, frame_3])
    pool = [ws_old, ws_new]

    async def fake_connect(_url: str) -> _FakeWS:
        return pool.pop(0)

    received: list[ParsedStreamEvent] = []
    cfg = RecorderConfig(
        ws_reconnect_hours=0.00005,  # ~0.18s for fast test
        handoff_confirm_timeout_sec=2.0,
    )

    def _on_event(ev: ParsedStreamEvent) -> None:
        received.append(ev)
        if ev.record.get("agg_trade_id") == 3:
            ep.stop()

    ep = DualConnectionEndpoint(
        name="market",
        url="wss://fstream.binance.com/market/stream",
        streams=["btcusdt@aggTrade"],
        on_event=_on_event,
        config=cfg,
        connect_fn=fake_connect,
    )

    await asyncio.wait_for(ep.run(max_handoffs=None), timeout=3.0)

    assert ep.handoff_count == 1
    assert ws_old.closed is True
    assert ws_new.closed is True  # closed on graceful exit
    assert ws_old.sent[0]["method"] == "SUBSCRIBE"
    assert ws_new.sent[0]["method"] == "SUBSCRIBE"
    # S8-2: Strict zero-loss & zero-duplicate verification (never tolerate dropping frame_3!)
    agg_ids = [ev.record["agg_trade_id"] for ev in received]
    assert agg_ids == [1, 2, 3]
    assert len(agg_ids) == len(set(agg_ids))
    assert ep.duplicates_dropped == 1
    assert ep.gap_events == []

    # S8-2: When an error interrupts old_ws drain during handoff, a gap MUST be recorded (never silent!)
    import time as _time

    class _BrokenDrainWS(_FakeWS):
        def __init__(self, frames: list[str]) -> None:
            super().__init__(frames)
            self._opened_mono = _time.monotonic()

        async def recv(self) -> str:
            if self._frames:
                return self._frames.pop(0)
            if _time.monotonic() - self._opened_mono < 0.19:
                await asyncio.sleep(0.05)
                raise asyncio.TimeoutError
            raise ConnectionError("injected drain socket reset")

    ws_broken_old = _BrokenDrainWS([ack, frame_1])
    ws_clean_new = _FakeWS([ack, frame_2, frame_3])
    pool2 = [ws_broken_old, ws_clean_new]
    received2: list[ParsedStreamEvent] = []

    def _on_event2(ev: ParsedStreamEvent) -> None:
        received2.append(ev)
        if ev.record.get("agg_trade_id") == 3:
            ep2.stop()

    async def fake_connect2(_url: str) -> _FakeWS:
        return pool2.pop(0)

    ep2 = DualConnectionEndpoint(
        name="market_gap",
        url="wss://fstream.binance.com/market/stream",
        streams=["btcusdt@aggTrade"],
        on_event=_on_event2,
        config=cfg,
        connect_fn=fake_connect2,
    )
    await asyncio.wait_for(ep2.run(max_handoffs=None), timeout=3.0)
    assert any("handoff_drain_error" in g["reason"] for g in ep2.gap_events)


def test_parquet_buffer_writer_zstd_duckdb_and_45d_cleanup(tmp_path: Path) -> None:
    writer = ParquetBufferWriter(tmp_path, retention_days=45)

    ev = parse_ws_message(
        json.dumps(
            {
                "stream": "wifusdt@aggTrade",
                "data": {
                    "e": "aggTrade",
                    "E": 1764547200000,  # 2025-12-01 UTC
                    "s": "WIFUSDT",
                    "a": 42,
                    "p": "0.14",
                    "q": "100",
                    "T": 1764547200000,
                    "m": True,
                },
            }
        )
    )
    assert ev is not None
    writer.append(ev)
    files = writer.flush()
    assert len(files) == 1
    assert files[0].exists()

    # Verify readable via DuckDB
    con = duckdb.connect(":memory:")
    count, sym = con.execute("SELECT COUNT(*), MIN(symbol) FROM read_parquet(?)", [str(files[0])]).fetchone()
    con.close()
    assert count == 1
    assert sym == "WIFUSDT"

    # Create an old partition (> 45 days before 2026-12-24) and a recent one
    old_part = tmp_path / "live" / "agg_trade" / "date=2026-10-01"
    recent_part = tmp_path / "live" / "agg_trade" / "date=2026-12-20"
    old_part.mkdir(parents=True)
    recent_part.mkdir(parents=True)
    removed = writer.cleanup_old_partitions(today_utc=date(2026, 12, 24))
    assert old_part in removed
    assert not old_part.exists()
    assert recent_part.exists()
