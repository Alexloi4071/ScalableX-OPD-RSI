"""Unit tests for trading/data/universe_selector.py."""

from __future__ import annotations

from pathlib import Path

from trading.data.universe_selector import (
    UniverseConfig,
    compute_realized_volatility,
    select_universe,
)


def _make_symbol(sym: str, p_prec: int = 4, q_prec: int = 2, status: str = "TRADING", ctype: str = "PERPETUAL") -> dict:
    return {
        "symbol": sym,
        "quoteAsset": "USDT",
        "contractType": ctype,
        "status": status,
        "pricePrecision": p_prec,
        "quantityPrecision": q_prec,
    }


def _make_klines(closes: list[float]) -> list[list]:
    return [[i * 3_600_000, str(c), str(c), str(c), str(c), "100"] for i, c in enumerate(closes)]


def test_universe_config_loads_project_yaml() -> None:
    cfg = UniverseConfig.from_yaml(Path("config/universe.yaml"))
    assert cfg.max_symbols == 15
    assert cfg.max_price_decimals == 8
    assert cfg.max_qty_decimals == 8
    assert "BTCUSDT" in cfg.exclude_symbols
    assert "BTCUSDT" in cfg.benchmark_symbols


def test_universe_filters_precision_excludes_volume_and_ranks_volatility() -> None:
    cfg = UniverseConfig(
        min_24h_quote_volume_usdt=20_000_000,
        max_24h_quote_volume_usdt=300_000_000,
        volatility_top_percentile=0.50,
        max_symbols=2,
        max_price_decimals=8,
        max_qty_decimals=8,
        exclude_symbols=("BTCUSDT", "ETHUSDT", "USDCUSDT"),
        benchmark_symbols=("BTCUSDT",),
    )

    exchange_info = {
        "symbols": [
            _make_symbol("BTCUSDT"),                     # excluded
            _make_symbol("PREC9USDT", p_prec=9),         # precision > 8 filtered
            _make_symbol("QPREC9USDT", q_prec=9),        # qty precision > 8 filtered
            _make_symbol("LOWVOLUSDT"),                  # below 20M volume
            _make_symbol("HIGHVOLUSDT"),                 # above 300M volume
            _make_symbol("ALT1USDT"),                    # candidate (low vol)
            _make_symbol("ALT2USDT"),                    # candidate (mid vol)
            _make_symbol("ALT3USDT"),                    # candidate (high vol)
            _make_symbol("ALT4USDT"),                    # candidate (highest vol)
            _make_symbol("HALTUSDT", status="BREAK"),    # not TRADING
        ]
    }
    tickers = [
        {"symbol": "BTCUSDT", "quoteVolume": "100000000"},
        {"symbol": "PREC9USDT", "quoteVolume": "80000000"},
        {"symbol": "QPREC9USDT", "quoteVolume": "80000000"},
        {"symbol": "LOWVOLUSDT", "quoteVolume": "10000000"},
        {"symbol": "HIGHVOLUSDT", "quoteVolume": "500000000"},
        {"symbol": "ALT1USDT", "quoteVolume": "50000000"},
        {"symbol": "ALT2USDT", "quoteVolume": "60000000"},
        {"symbol": "ALT3USDT", "quoteVolume": "70000000"},
        {"symbol": "ALT4USDT", "quoteVolume": "80000000"},
        {"symbol": "HALTUSDT", "quoteVolume": "80000000"},
    ]
    klines = {
        "ALT1USDT": _make_klines([1.0, 1.001, 1.000, 1.001, 1.000]),
        "ALT2USDT": _make_klines([1.0, 1.02, 0.99, 1.01, 0.98]),
        "ALT3USDT": _make_klines([1.0, 1.08, 0.94, 1.07, 0.95]),
        "ALT4USDT": _make_klines([1.0, 1.20, 0.85, 1.18, 0.82]),
    }

    res = select_universe(exchange_info, tickers, klines, cfg)
    assert res.selected_symbols == ["ALT4USDT", "ALT3USDT"]
    assert res.benchmark_symbols == ["BTCUSDT"]
    assert res.stats["filtered_out_by_precision"] == 2
    assert res.stats["volume_window_candidates"] == 4
    assert res.stats["selected_count"] == 2
    assert compute_realized_volatility([1.0, 1.2, 0.85]) > compute_realized_volatility([1.0, 1.01, 0.99])
