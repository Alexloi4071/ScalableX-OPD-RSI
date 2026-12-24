"""Unit tests for trading/data/hist_downloader.py (Tardis -> Nautilus ParquetDataCatalog + DuckDB & bookDepth guardrail)."""

from __future__ import annotations

from datetime import date
from pathlib import Path

import duckdb
import pytest

from trading.data.hist_downloader import (
    build_binance_vision_url,
    build_tardis_free_url,
    convert_tardis_book_snapshot_25_rows_to_catalog,
    convert_tardis_liquidations_rows_to_parquet,
    parse_binance_vision_agg_trades_csv,
    parse_binance_vision_klines_csv,
    verify_catalog_with_duckdb,
)


def test_tardis_free_url_enforces_first_of_month() -> None:
    url = build_tardis_free_url("WIFUSDT", date(2026, 12, 1), data_type="book_snapshot_25")
    assert url == "https://datasets.tardis.dev/v1/binance-futures/book_snapshot_25/2026/12/01/WIFUSDT.csv.gz"

    with pytest.raises(ValueError, match="每月 1 號"):
        build_tardis_free_url("WIFUSDT", date(2026, 12, 2), data_type="book_snapshot_25")


def test_binance_vision_url_strictly_rejects_book_depth() -> None:
    kl_url = build_binance_vision_url("BTCUSDT", date(2026, 12, 1), dataset="klines", interval="1m")
    assert kl_url.endswith("/klines/BTCUSDT/1m/BTCUSDT-1m-2026-12-01.zip")

    at_url = build_binance_vision_url("BTCUSDT", date(2026, 12, 1), dataset="aggTrades")
    assert at_url.endswith("/aggTrades/BTCUSDT/BTCUSDT-aggTrades-2026-12-01.zip")

    with pytest.raises(ValueError, match="bookDepth"):
        build_binance_vision_url("BTCUSDT", date(2026, 12, 1), dataset="bookDepth")


def test_tardis_book_snapshot_25_to_nautilus_catalog_and_duckdb(tmp_path: Path) -> None:
    rows = [
        {
            "exchange": "binance-futures",
            "symbol": "WIFUSDT",
            "timestamp": "1796083199506000",
            "local_timestamp": "1796083200141761",
            "asks[0].price": "0.1404",
            "asks[0].amount": "11258.7",
            "bids[0].price": "0.1403",
            "bids[0].amount": "28930.5",
            "asks[1].price": "0.1405",
            "asks[1].amount": "105404",
            "bids[1].price": "0.1402",
            "bids[1].amount": "132287.2",
        },
        {
            "exchange": "binance-futures",
            "symbol": "WIFUSDT",
            "timestamp": "1796083200506000",
            "local_timestamp": "1796083200600000",
            "asks[0].price": "0.1405",
            "asks[0].amount": "12000.0",
            "bids[0].price": "0.1403",
            "bids[0].amount": "30000.0",
            "asks[1].price": "0.1406",
            "asks[1].amount": "90000.0",
            "bids[1].price": "0.1401",
            "bids[1].amount": "80000.0",
        },
    ]

    summary = convert_tardis_book_snapshot_25_rows_to_catalog(
        rows=rows,
        symbol="WIFUSDT",
        catalog_dir=tmp_path,
        levels=2,
    )
    assert summary.rows_processed == 2
    # Each snapshot has 1 CLEAR + 4 ADD = 5 deltas => 10 total
    assert summary.deltas_written == 10
    assert summary.instrument_id == "WIFUSDT-PERP.BINANCE"

    verified = verify_catalog_with_duckdb(tmp_path)
    assert verified["parquet_files"] >= 1
    assert verified["duckdb_row_count"] == 10
    assert verified["catalog_delta_count"] == 10
    assert verified["catalog_instruments"] == ["WIFUSDT-PERP.BINANCE"]


def test_tardis_liquidations_and_binance_vision_parsers(tmp_path: Path) -> None:
    liq_rows = [
        {
            "exchange": "binance-futures",
            "symbol": "WIFUSDT",
            "timestamp": "1796083524226000",
            "local_timestamp": "1796083525232248",
            "id": "",
            "side": "buy",
            "price": "0.1412",
            "amount": "3564.8",
        }
    ]
    res = convert_tardis_liquidations_rows_to_parquet(
        rows=liq_rows,
        symbol="WIFUSDT",
        catalog_dir=tmp_path,
        target_date=date(2026, 12, 1),
    )
    assert Path(res.output_path).exists()
    con = duckdb.connect(":memory:")
    cnt, side, notional = con.execute(
        "SELECT COUNT(*), MIN(side), SUM(notional_usdt) FROM read_parquet(?)",
        [res.output_path],
    ).fetchone()
    con.close()
    assert cnt == 1
    assert side == "BUY"
    assert notional == pytest.approx(0.1412 * 3564.8)

    kl_csv = (
        "open_time,open,high,low,close,volume,close_time,quote_volume,count,taker_buy_volume,taker_buy_quote_volume,ignore\n"
        "1796083200000,90000,90100,89900,90050,12.5,1796083259999,1125000,200,6.2,558000,0\n"
    )
    kl = parse_binance_vision_klines_csv(kl_csv, "BTCUSDT")
    assert len(kl) == 1
    assert kl[0]["close"] == pytest.approx(90050.0)

    at_csv = "agg_trade_id,price,quantity,first_trade_id,last_trade_id,transact_time,is_buyer_maker\n1,0.14,100,10,11,1796083200000,true\n"
    at = parse_binance_vision_agg_trades_csv(at_csv, "WIFUSDT")
    assert len(at) == 1
    assert at[0]["is_buyer_maker"] is True
    assert at[0]["notional_usdt"] == pytest.approx(14.0)
