"""
每日動態選幣器 (trading/data/universe_selector.py)
規則對齊 config/universe.yaml 與 GEMINI.md §4.3：
  - Binance USDS-M 永續合約 (USDT / PERPETUAL / TRADING)
  - 強制過濾 pricePrecision <= 8 且 quantityPrecision <= 8 (Windows 64-bit 精度護欄)
  - 剔除 BTC/ETH/BNB 與穩定幣 (exclude_symbols)
  - 24h 成交額介於 [min_24h_quote_volume_usdt, max_24h_quote_volume_usdt]
  - 以過去 7 日已實現波動率取前 30%，最多選 15 隻
  - 強制保留 benchmark_symbols (如 BTCUSDT) 僅供監控大盤熔斷，不參與交易
"""

from __future__ import annotations

import asyncio
import json
import math
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Sequence

import aiohttp
import yaml


@dataclass(frozen=True)
class UniverseConfig:
    quote_asset: str = "USDT"
    contract_type: str = "PERPETUAL"
    status: str = "TRADING"
    min_24h_quote_volume_usdt: float = 20_000_000.0
    max_24h_quote_volume_usdt: float = 300_000_000.0
    volatility_lookback_days: int = 7
    volatility_top_percentile: float = 0.30
    max_symbols: int = 15
    max_price_decimals: int = 8
    max_qty_decimals: int = 8
    exclude_symbols: tuple[str, ...] = (
        "BTCUSDT",
        "ETHUSDT",
        "BNBUSDT",
        "USDCUSDT",
        "FDUSDUSDT",
        "TUSDUSDT",
        "USDPUSDT",
        "BUSDUSDT",
        "EURUSDT",
    )
    benchmark_symbols: tuple[str, ...] = ("BTCUSDT",)

    @classmethod
    def from_yaml(cls, path: Path | str) -> "UniverseConfig":
        from trading.harness.kelly_guard import validate_finite_yaml_tree

        raw = yaml.safe_load(Path(path).read_text(encoding="utf-8"))
        validate_finite_yaml_tree(raw, source=str(path))
        u = raw["universe"]
        return cls(
            quote_asset=str(u["quote_asset"]),
            contract_type=str(u["contract_type"]),
            status=str(u["status"]),
            min_24h_quote_volume_usdt=float(u["min_24h_quote_volume_usdt"]),
            max_24h_quote_volume_usdt=float(u["max_24h_quote_volume_usdt"]),
            volatility_lookback_days=int(u["volatility_lookback_days"]),
            volatility_top_percentile=float(u["volatility_top_percentile"]),
            max_symbols=int(u["max_symbols"]),
            max_price_decimals=int(u["max_price_decimals"]),
            max_qty_decimals=int(u["max_qty_decimals"]),
            exclude_symbols=tuple(str(s).upper() for s in u.get("exclude_symbols", [])),
            benchmark_symbols=tuple(str(s).upper() for s in u.get("benchmark_symbols", [])),
        )


@dataclass(frozen=True)
class SymbolMetrics:
    symbol: str
    price_precision: int
    qty_precision: int
    quote_volume_24h: float
    realized_vol_7d: float


@dataclass(frozen=True)
class UniverseSelectionResult:
    generated_at_utc: str
    selected_symbols: list[str]
    benchmark_symbols: list[str]
    metrics_by_symbol: dict[str, SymbolMetrics]
    stats: dict[str, int] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "generated_at_utc": self.generated_at_utc,
            "selected_symbols": list(self.selected_symbols),
            "benchmark_symbols": list(self.benchmark_symbols),
            "metrics_by_symbol": {k: asdict(v) for k, v in self.metrics_by_symbol.items()},
            "stats": dict(self.stats),
        }


def compute_realized_volatility(closes: Sequence[float]) -> float:
    """Compute sample standard deviation of log returns from a close price series."""
    valid = [float(p) for p in closes if float(p) > 0.0]
    if len(valid) < 2:
        return 0.0
    log_rets = [math.log(valid[i] / valid[i - 1]) for i in range(1, len(valid))]
    n = len(log_rets)
    if n < 2:
        return abs(log_rets[0]) if n == 1 else 0.0
    mean = sum(log_rets) / n
    variance = sum((r - mean) ** 2 for r in log_rets) / (n - 1)
    return math.sqrt(max(0.0, variance))


def extract_close_prices(klines: Sequence[Any]) -> list[float]:
    """Extract close prices from Binance REST kline rows ([openTime, o, h, l, c, ...]) or dicts."""
    closes: list[float] = []
    for row in klines:
        if isinstance(row, dict):
            val = row.get("close")
            if val is not None:
                closes.append(float(val))
        elif isinstance(row, (list, tuple)) and len(row) >= 5:
            closes.append(float(row[4]))
        else:
            closes.append(float(row))
    return closes


def filter_volume_candidates(
    exchange_info: dict[str, Any],
    tickers_24hr: Sequence[dict[str, Any]],
    config: UniverseConfig,
) -> tuple[list[tuple[str, int, int, float]], dict[str, int]]:
    """Apply contract, precision <= 8, exclude list, and 24h quote volume filters."""
    vol_map = {
        str(t["symbol"]).upper(): float(t.get("quoteVolume", 0.0))
        for t in tickers_24hr
        if isinstance(t, dict) and "symbol" in t
    }
    excludes = {s.upper() for s in config.exclude_symbols}

    total_perp = 0
    filtered_precision = 0
    filtered_excluded = 0
    candidates: list[tuple[str, int, int, float]] = []

    for s in exchange_info.get("symbols", []):
        if (
            s.get("quoteAsset") != config.quote_asset
            or s.get("contractType") != config.contract_type
            or s.get("status") != config.status
        ):
            continue

        total_perp += 1
        sym = str(s["symbol"]).upper()
        p_raw = s.get("pricePrecision")
        q_raw = s.get("quantityPrecision")
        if p_raw is None or q_raw is None or isinstance(p_raw, bool) or isinstance(q_raw, bool):
            filtered_precision += 1
            continue
        try:
            p_prec = int(p_raw)
            q_prec = int(q_raw)
        except (TypeError, ValueError):
            filtered_precision += 1
            continue

        if p_prec < 0 or q_prec < 0 or p_prec > config.max_price_decimals or q_prec > config.max_qty_decimals:
            filtered_precision += 1
            continue

        if sym in excludes:
            filtered_excluded += 1
            continue

        qv = vol_map.get(sym, 0.0)
        if not math.isfinite(qv):
            continue
        if config.min_24h_quote_volume_usdt <= qv <= config.max_24h_quote_volume_usdt:
            candidates.append((sym, p_prec, q_prec, qv))

    stats = {
        "total_usdt_perpetual_trading": total_perp,
        "filtered_out_by_precision": filtered_precision,
        "filtered_out_by_exclude": filtered_excluded,
        "volume_window_candidates": len(candidates),
    }
    return candidates, stats


def select_universe(
    exchange_info: dict[str, Any],
    tickers_24hr: Sequence[dict[str, Any]],
    klines_by_symbol: dict[str, Sequence[Any]],
    config: UniverseConfig,
    now_utc: datetime | None = None,
) -> UniverseSelectionResult:
    """Deterministically rank volume candidates by 7d realized volatility; exclude symbols with missing klines."""
    candidates, stats = filter_volume_candidates(exchange_info, tickers_24hr, config)

    scored: list[SymbolMetrics] = []
    filtered_missing_klines = 0
    for sym, p_prec, q_prec, qv in candidates:
        closes = [c for c in extract_close_prices(klines_by_symbol.get(sym, [])) if math.isfinite(c) and c > 0.0]
        if len(closes) < 2:
            filtered_missing_klines += 1
            continue
        vol_7d = compute_realized_volatility(closes)
        if not math.isfinite(vol_7d):
            filtered_missing_klines += 1
            continue
        scored.append(
            SymbolMetrics(
                symbol=sym,
                price_precision=p_prec,
                qty_precision=q_prec,
                quote_volume_24h=qv,
                realized_vol_7d=vol_7d,
            )
        )

    stats["filtered_out_by_missing_klines"] = filtered_missing_klines

    # Sort by realized volatility desc, tie-break deterministically by symbol asc
    scored.sort(key=lambda m: (-m.realized_vol_7d, m.symbol))

    if scored:
        top_n = max(1, math.ceil(len(scored) * config.volatility_top_percentile))
        capped_n = min(top_n, config.max_symbols)
        selected = scored[:capped_n]
    else:
        selected = []

    stats["selected_count"] = len(selected)
    ts = (now_utc or datetime.now(timezone.utc)).isoformat()
    return UniverseSelectionResult(
        generated_at_utc=ts,
        selected_symbols=[m.symbol for m in selected],
        benchmark_symbols=list(config.benchmark_symbols),
        metrics_by_symbol={m.symbol: m for m in selected},
        stats=stats,
    )


async def fetch_and_select_universe(
    config: UniverseConfig,
    rest_base_url: str = "https://fapi.binance.com",
    proxy_url: str | None = None,
    session: aiohttp.ClientSession | None = None,
    kline_interval: str = "1h",
    max_concurrency: int = 8,
) -> UniverseSelectionResult:
    """Fetch live Binance USDS-M REST metadata + 7d klines and compute the daily universe."""
    own_session = session is None
    if own_session:
        session = aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=20))

    assert session is not None
    try:
        async with session.get(f"{rest_base_url}/fapi/v1/exchangeInfo", proxy=proxy_url) as r:
            r.raise_for_status()
            exchange_info = await r.json()

        async with session.get(f"{rest_base_url}/fapi/v1/ticker/24hr", proxy=proxy_url) as r:
            r.raise_for_status()
            tickers_24hr = await r.json()

        candidates, _ = filter_volume_candidates(exchange_info, tickers_24hr, config)
        limit = max(2, config.volatility_lookback_days * 24)
        sem = asyncio.Semaphore(max_concurrency)
        klines_by_symbol: dict[str, list[Any]] = {}

        async def _fetch_kline(sym: str) -> None:
            url = f"{rest_base_url}/fapi/v1/klines?symbol={sym}&interval={kline_interval}&limit={limit}"
            async with sem:
                async with session.get(url, proxy=proxy_url) as resp:
                    resp.raise_for_status()
                    klines_by_symbol[sym] = await resp.json()

        await asyncio.gather(*(_fetch_kline(sym) for sym, _, _, _ in candidates))
        return select_universe(exchange_info, tickers_24hr, klines_by_symbol, config)
    finally:
        if own_session:
            await session.close()


def save_universe_snapshot(result: UniverseSelectionResult, output_path: Path | str) -> Path:
    import os

    path = Path(output_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.tmp")
    with open(tmp, "w", encoding="utf-8") as fh:
        fh.write(json.dumps(result.to_dict(), indent=2, ensure_ascii=False))
        fh.flush()
        os.fsync(fh.fileno())
    os.replace(tmp, path)
    return path


DEFAULT_UNIVERSE_MAX_AGE_HOURS = 26.0


class StaleUniverseError(RuntimeError):
    """Raised fail-closed when universe cache is missing, malformed, or exceeds freshness ceiling."""


@dataclass(frozen=True)
class UniverseLoadOutcome:
    symbols: list[str]
    benchmark_symbols: list[str]
    status: str  # "fresh_cache" | "live_refreshed" | "explicit" | "degraded_benchmark_only"
    age_hours: float | None = None
    generated_at_utc: str | None = None
    reason: str = ""


def load_universe_for_consumer(
    *,
    cache_file: Path | str = "storage/universe.json",
    max_age_hours: float = DEFAULT_UNIVERSE_MAX_AGE_HOURS,
    now_utc: datetime | None = None,
    allow_degraded_recorder: bool = False,
    on_alert: Any | None = None,
) -> UniverseLoadOutcome:
    """
    S7-4 Fail-Closed Universe Consumer Loader:
      - Enforces freshness cap (`max_age_hours`, default 26h) on cached universe snapshots.
      - Stale or malformed cache ALWAYS fires `on_alert` and raises `StaleUniverseError`.
      - Missing cache NEVER falls back to hardcoded 3-coin lists:
          * Trading consumers (`allow_degraded_recorder=False`) halt fail-closed (`StaleUniverseError`).
          * Recorder consumers (`allow_degraded_recorder=True`) emit an explicit alert and return
            `status="degraded_benchmark_only"` (`symbols=[]`, `benchmark_symbols=["BTCUSDT"]`).
    """
    if not math.isfinite(max_age_hours) or max_age_hours <= 0.0:
        raise ValueError(f"max_age_hours must be finite > 0, got {max_age_hours}")

    ref_now = now_utc or datetime.now(timezone.utc)
    if ref_now.tzinfo is None:
        ref_now = ref_now.replace(tzinfo=timezone.utc)

    cache = Path(cache_file)
    if not cache.exists():
        msg = f"Universe cache missing at {cache}; refusing silent hardcoded altcoin fallback."
        if on_alert is not None:
            on_alert(msg)
        if allow_degraded_recorder:
            return UniverseLoadOutcome(
                symbols=[],
                benchmark_symbols=["BTCUSDT"],
                status="degraded_benchmark_only",
                age_hours=None,
                generated_at_utc=None,
                reason=msg,
            )
        raise StaleUniverseError(msg)

    try:
        data = json.loads(cache.read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            raise ValueError("universe cache JSON root must be an object")
        gen_raw = str(data.get("generated_at_utc") or "").strip()
        if not gen_raw:
            raise ValueError("universe cache missing generated_at_utc")
        gen_dt = datetime.fromisoformat(gen_raw)
        if gen_dt.tzinfo is None:
            gen_dt = gen_dt.replace(tzinfo=timezone.utc)
        selected = [str(s).upper().strip() for s in data.get("selected_symbols", []) if str(s).strip()]
        bench = [str(s).upper().strip() for s in data.get("benchmark_symbols", ["BTCUSDT"]) if str(s).strip()] or ["BTCUSDT"]
    except Exception as exc:
        msg = f"Malformed universe cache {cache}: {exc}"
        if on_alert is not None:
            on_alert(msg)
        raise StaleUniverseError(msg) from exc

    age_hours = (ref_now - gen_dt).total_seconds() / 3600.0
    if age_hours < -0.25 or age_hours > max_age_hours:
        msg = (
            f"Stale or future universe cache {cache}: generated_at_utc={gen_raw}, "
            f"age_hours={age_hours:.2f}h (limit={max_age_hours:.2f}h)"
        )
        if on_alert is not None:
            on_alert(msg)
        raise StaleUniverseError(msg)

    if not selected:
        msg = f"Universe cache {cache} contains zero selected_symbols."
        if on_alert is not None:
            on_alert(msg)
        if allow_degraded_recorder:
            return UniverseLoadOutcome(
                symbols=[],
                benchmark_symbols=bench,
                status="degraded_benchmark_only",
                age_hours=age_hours,
                generated_at_utc=gen_raw,
                reason=msg,
            )
        raise StaleUniverseError(msg)

    return UniverseLoadOutcome(
        symbols=selected,
        benchmark_symbols=bench,
        status="fresh_cache",
        age_hours=age_hours,
        generated_at_utc=gen_raw,
        reason="ok",
    )


async def refresh_universe_file(
    config: UniverseConfig,
    output_path: Path | str = "storage/universe.json",
    *,
    base_url: str = "https://fapi.binance.com",
    proxy_url: str | None = None,
) -> UniverseSelectionResult:
    """Fetch live Binance USDS-M universe and save snapshot atomically to disk."""
    import os

    effective_proxy = proxy_url or (os.environ.get("BINANCE_PROXY_URL", "").strip() or None)
    result = await fetch_and_select_universe(
        config=config,
        rest_base_url=base_url,
        proxy_url=effective_proxy,
    )
    save_universe_snapshot(result, output_path)
    return result


