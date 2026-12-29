"""
R7 Adversarial Red->Green tests for Data Integrity & Fail-Closed Data Pipelines:
  1. FundingTracker: missing funding rate on crossed settlement raises MissingFundingDataError
     (never silently 0.0), future-rate backfill rejected, settlement-time mark price notional used,
     invalid interval rejected, stale override cleared on full_snapshot.
  2. RolloutLogger: append-only (duplicate rollout_id rejected, never INSERT OR REPLACE),
     signed fee_usdt preserves Maker rebates (never abs(fee)), NaN/invalid inputs rejected.
  3. LiveMarketRecorder: missing markPrice funding_rate stays None (never fake 0.0),
     malformed aggTrade/depth rejected instead of fake 0.0, ParquetBufferWriter preserves buffer
     on write failure (no pop-before-write data loss), SUBSCRIBE error rejected & gap markers recorded.
  4. UniverseSelector: missing pricePrecision/quantityPrecision or missing klines are filtered out
     (never defaulted to 0 passing guardrails), atomic snapshot write.
  5. Testnet checker (P0 #18): strict HTTPS exact-hostname URL parse blocks substring/HTTP/evil-host
     bypass, Step 1 failure aborts before placing orders, arbitrary HTTP 500 does not pass GTX check.
"""

from __future__ import annotations

import asyncio
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Mapping

import pytest

from trading.data.funding_tracker import FundingTracker, calculate_funding_cashflow_usdt
from trading.data.live_recorder import (
    DualConnectionEndpoint,
    ParquetBufferWriter,
    RecorderConfig,
    parse_ws_message,
)
from trading.data.universe_selector import UniverseConfig, select_universe
from trading.harness.rollout_logger import RolloutLogger
from trading.nodes.run_testnet_check import (
    TESTNET_BASE_URL,
    BinanceTestnetClient,
    HttpResponse,
    TestnetSafetyError,
    run_testnet_acceptance_check,
)


def _utc_ms(y: int, m: int, d: int, h: int, minute: int = 0) -> int:
    return int(datetime(y, m, d, h, minute, tzinfo=timezone.utc).timestamp() * 1000)


def test_r7_funding_missing_rate_fail_closed_future_rate_blocked_and_settlement_mark_price(tmp_path: Path) -> None:
    from trading.data.funding_tracker import MissingFundingDataError

    tracker = FundingTracker(tmp_path / "state.db")

    # 1. Crosses 08:00 UTC settlement with NO funding rate recorded and NO fallback -> MUST FAIL CLOSED!
    with pytest.raises(MissingFundingDataError):
        tracker.compute_position_funding(
            symbol="SOLUSDT",
            notional_usdt=20.0,
            side="BUY",
            entry_ts_ms=_utc_ms(2026, 12, 1, 7, 50),
            exit_ts_ms=_utc_ms(2026, 12, 1, 8, 10),
        )

    # 2. Invalid fundingIntervalHours (0 or 3 or -1) MUST be rejected
    with pytest.raises(ValueError, match="interval"):
        tracker.apply_funding_info([{"symbol": "BADUSDT", "fundingIntervalHours": 0}])

    # 3. Future-rate lookahead protection: markPrice event observed at 10:00 UTC MUST NOT backfill 08:00 UTC settlement!
    tracker.apply_mark_price_event(
        {"s": "WIFUSDT", "E": _utc_ms(2026, 12, 1, 10, 0), "r": "0.001", "T": _utc_ms(2026, 12, 1, 16, 0)}
    )
    with pytest.raises(MissingFundingDataError, match="future|missing"):
        tracker.compute_position_funding(
            symbol="WIFUSDT",
            notional_usdt=20.0,
            side="BUY",
            entry_ts_ms=_utc_ms(2026, 12, 1, 7, 50),
            exit_ts_ms=_utc_ms(2026, 12, 1, 8, 10),
        )

    # 4. Settlement-time mark price notional: qty=100, entry=$0.20 ($20), mark price at 08:00 = $0.25 ($25 notional!)
    t8 = _utc_ms(2026, 12, 1, 8, 0)
    cf, evs = calculate_funding_cashflow_usdt(
        notional_usdt=20.0,
        side="BUY",
        entry_ts_ms=_utc_ms(2026, 12, 1, 7, 50),
        exit_ts_ms=_utc_ms(2026, 12, 1, 8, 10),
        interval_hours=8,
        rates_by_ts_ms={t8: 0.001},
        rates_by_ts_ms_source="binance_funding_rate_api",
        qty=100.0,
        mark_prices_by_ts_ms={t8: 0.25},
    )
    # 100 * 0.25 * 0.001 = $0.025 paid (NOT entry notional 20 * 0.001 = $0.020!)
    assert cf == pytest.approx(-0.025)
    assert evs[0]["settlement_notional_usdt"] == pytest.approx(25.0)

    # 5. Full snapshot clears stale override when symbol is removed from /fapi/v1/fundingInfo
    tracker.apply_funding_info([{"symbol": "FASTUSDT", "fundingIntervalHours": 1}])
    assert tracker.get_interval_hours("FASTUSDT") == 1
    tracker.apply_funding_info([{"symbol": "OTHERUSDT", "fundingIntervalHours": 4}], full_snapshot=True)
    assert tracker.get_interval_hours("FASTUSDT") == 8
    assert tracker.get_interval_hours("OTHERUSDT") == 4


def test_r7_rollout_logger_append_only_preserves_rebates_and_rejects_bad_inputs(tmp_path: Path) -> None:
    db = tmp_path / "state.db"
    rl = RolloutLogger(db_path=db, rollouts_dir=tmp_path / "rollouts")

    # 1. Negative fee_usdt (Maker rebate = -$0.005) MUST ADD to net PnL, NOT be flipped by abs()!
    rec = rl.log_rollout(
        rollout_id="RO-REBATE-1",
        symbol="WIFUSDT",
        side="BUY",
        entry_price=0.20,
        exit_price=0.201,
        qty=100.0,  # gross = +$0.10
        entry_ts_utc=datetime(2026, 12, 1, 6, 10, tzinfo=timezone.utc),
        exit_ts_utc=datetime(2026, 12, 1, 6, 20, tzinfo=timezone.utc),
        exit_reason="TAKE_PROFIT",
        fee_usdt=-0.005,  # Maker rebate!
        strategy_version="v1.0.0",
        harness_hash="h1",
        memory_hash="m1",
    )
    assert rec.fee_usdt == pytest.approx(-0.005)
    assert rec.net_pnl_usdt == pytest.approx(0.105)

    # 2. Append-only: duplicate rollout_id MUST raise ValueError (never silently overwrite / reset reviewed!)
    with pytest.raises(ValueError, match="Duplicate|already exists"):
        rl.log_rollout(
            rollout_id="RO-REBATE-1",
            symbol="WIFUSDT",
            side="BUY",
            entry_price=0.20,
            exit_price=0.201,
            qty=100.0,
            entry_ts_utc=datetime(2026, 12, 1, 6, 10, tzinfo=timezone.utc),
            exit_ts_utc=datetime(2026, 12, 1, 6, 20, tzinfo=timezone.utc),
            exit_reason="TAKE_PROFIT",
            fee_usdt=0.01,
            strategy_version="v1.0.0",
            harness_hash="h1",
            memory_hash="m1",
        )

    # 3. Non-finite or invalid price/qty/timestamps rejected
    with pytest.raises(ValueError):
        rl.log_rollout(
            rollout_id="RO-NAN",
            symbol="WIFUSDT",
            side="BUY",
            entry_price=float("nan"),
            exit_price=0.20,
            qty=100.0,
            entry_ts_utc=datetime(2026, 12, 1, 6, 10, tzinfo=timezone.utc),
            exit_ts_utc=datetime(2026, 12, 1, 6, 20, tzinfo=timezone.utc),
            exit_reason="HARD_STOP",
            fee_usdt=0.01,
            strategy_version="v1.0.0",
            harness_hash="h1",
            memory_hash="m1",
        )


def test_r7_live_recorder_missing_fields_not_zero_flush_preserves_buffer_and_gap_markers(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    # 1. markPriceUpdate missing 'r' (funding rate) MUST yield funding_rate=None (NEVER fake 0.0!)
    ev_mp = parse_ws_message(json.dumps({
        "stream": "wifusdt@markPrice@1s",
        "data": {"e": "markPriceUpdate", "E": 1796083201000, "s": "WIFUSDT", "p": "0.1403", "i": "0.1402", "T": 1796097600000},
    }))
    assert ev_mp is not None
    assert ev_mp.record["funding_rate"] is None

    # 2. Malformed aggTrade missing price/qty MUST return None (never fake price=0.0, qty=0.0)
    ev_bad_trade = parse_ws_message(json.dumps({
        "stream": "wifusdt@aggTrade",
        "data": {"e": "aggTrade", "E": 1796083200200, "s": "WIFUSDT", "a": 1},
    }))
    assert ev_bad_trade is None

    # 3. ParquetBufferWriter: if disk write fails, buffered rows MUST NOT be lost (no pop-before-write!)
    writer = ParquetBufferWriter(tmp_path)
    ev_ok = parse_ws_message(json.dumps({
        "stream": "wifusdt@aggTrade",
        "data": {"e": "aggTrade", "E": 1796083200200, "s": "WIFUSDT", "a": 99, "p": "0.14", "q": "50", "T": 1796083200200, "m": True},
    }))
    assert ev_ok is not None
    writer.append(ev_ok)
    assert writer.pending_count() == 1

    import pyarrow.parquet as pq
    monkeypatch.setattr(pq, "write_table", lambda *a, **k: (_ for _ in ()).throw(OSError("disk_full")))
    with pytest.raises(OSError, match="disk_full"):
        writer.flush()
    assert writer.pending_count() == 1, "Buffer rows were popped and lost on failed flush!"

    # 4. DualConnectionEndpoint: SUBSCRIBE error frame rejected & disconnect emits gap marker
    class _ErrorWS:
        def __init__(self, frames: list[str], fail_after: bool = False) -> None:
            self._frames = list(frames)
            self._fail_after = fail_after
            self.closed = False

        async def send(self, payload: str) -> None:
            pass

        async def recv(self) -> str:
            if self._frames:
                return self._frames.pop(0)
            if self._fail_after:
                raise ConnectionError("ws_dropped")
            await asyncio.sleep(0.05)
            raise asyncio.TimeoutError

        async def close(self) -> None:
            self.closed = True

    # Disconnect triggers gap marker recording
    gaps: list[dict] = []
    ws1 = _ErrorWS([json.dumps({"result": None, "id": 1})], fail_after=True)
    ws2 = _ErrorWS([json.dumps({"result": None, "id": 11})], fail_after=False)
    pool = [ws1, ws2]

    async def _run_gap_test() -> None:
        async def _conn(_url: str):
            if not pool:
                ep.stop()
                raise ConnectionError("done")
            ws = pool.pop(0)
            if not pool:
                asyncio.get_running_loop().call_later(0.15, ep.stop)
            return ws

        ep = DualConnectionEndpoint(
            name="market",
            url="wss://fstream.binance.com/market/stream",
            streams=["btcusdt@aggTrade"],
            on_event=lambda _: None,
            config=RecorderConfig(reconnect_backoff_sec=0.05),
            connect_fn=_conn,
            on_gap=gaps.append,
        )
        await asyncio.wait_for(ep.run(), timeout=2.0)

    asyncio.run(_run_gap_test())
    assert len(gaps) >= 1, "Disconnect did not record any gap marker!"

    # 5. S8-1: Binance SUBSCRIBE error frame ({"code": -2, ...} or non-null result) MUST raise & record error gap!
    ep_err = DualConnectionEndpoint(
        name="market",
        url="wss://fstream.binance.com/market/stream",
        streams=["btcusdt@aggTrade"],
        on_event=lambda _: None,
        config=RecorderConfig(),
    )
    with pytest.raises(RuntimeError, match="SUBSCRIBE/control error"):
        ep_err._inspect_control_frame(json.dumps({"code": -2, "msg": "Invalid params", "id": 1}))
    with pytest.raises(RuntimeError, match="non-null error result"):
        ep_err._inspect_control_frame(json.dumps({"id": 1, "result": "error_detail"}))


def test_r7_universe_selector_rejects_missing_precision_and_missing_klines(tmp_path: Path) -> None:
    from trading.data.universe_selector import save_universe_snapshot

    cfg = UniverseConfig(
        min_24h_quote_volume_usdt=20_000_000,
        max_24h_quote_volume_usdt=300_000_000,
        volatility_top_percentile=1.0,
        max_symbols=10,
        max_price_decimals=8,
        max_qty_decimals=8,
        exclude_symbols=("BTCUSDT",),
        benchmark_symbols=("BTCUSDT",),
    )
    exchange_info = {
        "symbols": [
            # Missing pricePrecision -> MUST NOT default to 0 and pass <= 8 guardrail!
            {"symbol": "NOPRECUSDT", "quoteAsset": "USDT", "contractType": "PERPETUAL", "status": "TRADING", "quantityPrecision": 2},
            # Valid precision, but NO klines provided -> MUST NOT be scored vol=0.0 and selected!
            {"symbol": "NOKLINEUSDT", "quoteAsset": "USDT", "contractType": "PERPETUAL", "status": "TRADING", "pricePrecision": 4, "quantityPrecision": 2},
            # Fully valid symbol
            {"symbol": "GOODUSDT", "quoteAsset": "USDT", "contractType": "PERPETUAL", "status": "TRADING", "pricePrecision": 4, "quantityPrecision": 2},
        ]
    }
    tickers = [
        {"symbol": "NOPRECUSDT", "quoteVolume": "80000000"},
        {"symbol": "NOKLINEUSDT", "quoteVolume": "80000000"},
        {"symbol": "GOODUSDT", "quoteVolume": "80000000"},
    ]
    klines = {
        "GOODUSDT": [[i * 3_600_000, "1.0", "1.1", "0.9", str(1.0 + 0.05 * (i % 2)), "100"] for i in range(5)],
    }
    res = select_universe(exchange_info, tickers, klines, cfg)
    assert res.selected_symbols == ["GOODUSDT"]
    assert "NOPRECUSDT" not in res.selected_symbols
    assert "NOKLINEUSDT" not in res.selected_symbols
    assert res.stats["filtered_out_by_precision"] == 1
    assert res.stats["filtered_out_by_missing_klines"] == 1

    # S8-1: Atomic snapshot write leaves valid JSON and ZERO leftover .tmp files
    snap_path = tmp_path / "universe.json"
    saved = save_universe_snapshot(res, snap_path)
    assert saved == snap_path and snap_path.exists()
    assert list(tmp_path.glob("*.tmp")) == []
    loaded = json.loads(snap_path.read_text(encoding="utf-8"))
    assert loaded["selected_symbols"] == ["GOODUSDT"]


def test_r7_testnet_strict_url_parse_blocks_bypass_and_step1_failure_aborts() -> None:
    # 1. Substring bypass, HTTP, evil subdomain, query trick ALL MUST raise TestnetSafetyError!
    for evil_url in (
        "https://fapi.binance.com/?ref=testnet.binancefuture.com",
        "https://testnet.binancefuture.com.evil.com",
        "http://testnet.binancefuture.com",
        "https://user:pass@testnet.binancefuture.com",
        "https://fapi.binance.com/testnet.binancefuture.com",
    ):
        with pytest.raises(TestnetSafetyError):
            BinanceTestnetClient(api_key="k", api_secret="s", base_url=evil_url)

    # 2. If Step 1 (1x isolated) fails, MUST abort immediately and NEVER place orders!
    placed_orders: list[str] = []

    def failing_margin_transport(method: str, url: str, headers: Mapping[str, str], timeout: float) -> HttpResponse:
        if "/fapi/v1/marginType" in url:
            return HttpResponse(500, {"code": -1000, "msg": "internal_error"})
        if "/fapi/v1/leverage" in url:
            return HttpResponse(500, {"code": -1000, "msg": "internal_error"})
        if "/fapi/v1/order" in url:
            placed_orders.append(url)
        return HttpResponse(200, {})

    c = BinanceTestnetClient(api_key="k", api_secret="s", base_url=TESTNET_BASE_URL, transport=failing_margin_transport)
    rep = run_testnet_acceptance_check(c, symbol="BTCUSDT")
    assert rep.passed is False
    assert placed_orders == [], "Testnet check placed orders even after Step 1 1x/ISOLATED setup failed!"

    # 3. Arbitrary HTTP 500 on GTX cross MUST NOT count as valid Post-Only -5022 rejection!
    def http500_gtx_transport(method: str, url: str, headers: Mapping[str, str], timeout: float) -> HttpResponse:
        if "/fapi/v1/marginType" in url:
            return HttpResponse(200, {"code": 200})
        if "/fapi/v1/leverage" in url:
            return HttpResponse(200, {"leverage": 1})
        if "/fapi/v1/ticker/bookTicker" in url:
            return HttpResponse(200, {"bidPrice": "95000.0", "askPrice": "95001.0"})
        if "/fapi/v1/order" in url and method == "POST":
            if "95001" in url:
                return HttpResponse(500, {"code": -1001, "msg": "DISCONNECTED"})  # NOT -5022!
            return HttpResponse(200, {"orderId": 1, "status": "NEW"})
        if "/fapi/v1/order" in url and method == "DELETE":
            return HttpResponse(200, {"orderId": 1, "status": "CANCELED"})
        if "/fapi/v2/positionRisk" in url:
            return HttpResponse(200, [{"symbol": "BTCUSDT", "positionAmt": "0"}])
        if "/fapi/v1/openOrders" in url:
            return HttpResponse(200, [])
        if "/fapi/v1/allOpenOrders" in url:
            return HttpResponse(200, {"code": 200})
        return HttpResponse(200, {})

    c2 = BinanceTestnetClient(api_key="k", api_secret="s", base_url=TESTNET_BASE_URL, transport=http500_gtx_transport)
    rep2 = run_testnet_acceptance_check(c2, symbol="BTCUSDT")
    gtx_step = next(s for s in rep2.steps if s.name == "gtx_reject_and_stepback_retry")
    assert gtx_step.passed is False, "HTTP 500 DISCONNECTED falsely passed as GTX Post-Only rejection!"
