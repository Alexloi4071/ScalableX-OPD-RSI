"""
動態資金費率追蹤與補扣計算 (trading/data/funding_tracker.py)
核心規則（已實機內省確認 Nautilus 1.231.0 native_funding_settlement_supported=false）：
  1. /fapi/v1/fundingInfo 僅回傳有調整過 cap/floor/interval 的異動幣種；
     未出現的幣種一律預設為 8 小時結算週期 (DEFAULT_FUNDING_INTERVAL_HOURS = 8)。
  2. 透過 @markPrice WebSocket 實時更新各幣種 last_funding_rate 與 next_funding_time_ms。
  3. 持久化至 storage/state.db (SQLite WAL 模式) 的 funding_intervals 資料表。
  4. 提供確定性補扣公式供 rollout_logger.py 在回放與影子盤精準扣減/計入 Funding。
"""

from __future__ import annotations

import sqlite3
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Mapping, Sequence

import aiohttp


DEFAULT_FUNDING_INTERVAL_HOURS = 8
MS_PER_HOUR = 3_600_000

FUNDING_TABLE_SQL = """
CREATE TABLE IF NOT EXISTS funding_intervals (
    symbol TEXT PRIMARY KEY,
    funding_interval_hours INTEGER NOT NULL DEFAULT 8,
    last_funding_rate REAL,
    next_funding_time_ms INTEGER,
    updated_ts_utc TEXT NOT NULL
);
"""


@dataclass(frozen=True)
class FundingSchedule:
    symbol: str
    funding_interval_hours: int = DEFAULT_FUNDING_INTERVAL_HOURS
    last_funding_rate: float | None = None
    next_funding_time_ms: int | None = None
    updated_ts_utc: str = ""


def list_funding_timestamps_ms(
    entry_ts_ms: int,
    exit_ts_ms: int,
    interval_hours: int = DEFAULT_FUNDING_INTERVAL_HOURS,
) -> list[int]:
    """
    Return all UTC funding settlement timestamps (ms) strictly in (entry_ts_ms, exit_ts_ms].
    Binance USDS-M settlements occur on UTC hour multiples of interval_hours (1, 2, 4, or 8).
    """
    if interval_hours <= 0:
        raise ValueError(f"interval_hours must be positive, got {interval_hours}")
    if exit_ts_ms <= entry_ts_ms:
        return []

    step_ms = interval_hours * MS_PER_HOUR
    first_after_entry = ((entry_ts_ms // step_ms) + 1) * step_ms
    if first_after_entry > exit_ts_ms:
        return []

    out: list[int] = []
    ts = first_after_entry
    while ts <= exit_ts_ms:
        out.append(ts)
        ts += step_ms
    return out


def calculate_funding_cashflow_usdt(
    notional_usdt: float,
    side: str,
    entry_ts_ms: int,
    exit_ts_ms: int,
    interval_hours: int = DEFAULT_FUNDING_INTERVAL_HOURS,
    funding_rate: float = 0.0,
    rates_by_ts_ms: Mapping[int, float] | None = None,
) -> tuple[float, list[dict[str, Any]]]:
    """
    Calculate deterministic funding cashflow (USDT) across all crossed settlement timestamps.

    Sign convention:
      - Negative value = trader PAYS funding (e.g., LONG when rate > 0)
      - Positive value = trader RECEIVES funding (e.g., LONG when rate < 0)
    So net_pnl_usdt = gross_pnl_usdt - fee_usdt + funding_cashflow_usdt.
    """
    side_norm = side.strip().upper()
    if side_norm in ("BUY", "LONG"):
        direction = -1.0  # Long pays positive funding rate
    elif side_norm in ("SELL", "SHORT"):
        direction = 1.0   # Short receives positive funding rate
    else:
        raise ValueError(f"Unsupported side: {side!r}")

    if notional_usdt < 0:
        raise ValueError(f"notional_usdt must be non-negative, got {notional_usdt}")

    settlement_times = list_funding_timestamps_ms(entry_ts_ms, exit_ts_ms, interval_hours)
    events: list[dict[str, Any]] = []
    total_cashflow = 0.0

    for ts_ms in settlement_times:
        rate = float(rates_by_ts_ms[ts_ms]) if (rates_by_ts_ms and ts_ms in rates_by_ts_ms) else float(funding_rate)
        cashflow = direction * notional_usdt * rate
        total_cashflow += cashflow
        events.append(
            {
                "settlement_ts_ms": ts_ms,
                "interval_hours": interval_hours,
                "funding_rate": rate,
                "cashflow_usdt": cashflow,
            }
        )

    return total_cashflow, events


class FundingTracker:
    """Maintains per-symbol dynamic funding intervals (default 8h) and markPrice funding state in SQLite WAL."""

    def __init__(self, db_path: Path | str) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._cache: dict[str, FundingSchedule] = {}
        self._init_db()
        self._load_cache()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path)
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA synchronous=NORMAL;")
        return conn

    def _init_db(self) -> None:
        with self._connect() as conn:
            conn.execute(FUNDING_TABLE_SQL)
            conn.commit()

    def _load_cache(self) -> None:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT symbol, funding_interval_hours, last_funding_rate, next_funding_time_ms, updated_ts_utc "
                "FROM funding_intervals"
            ).fetchall()
        self._cache = {
            row[0]: FundingSchedule(
                symbol=row[0],
                funding_interval_hours=int(row[1]),
                last_funding_rate=float(row[2]) if row[2] is not None else None,
                next_funding_time_ms=int(row[3]) if row[3] is not None else None,
                updated_ts_utc=str(row[4]),
            )
            for row in rows
        }

    def apply_funding_info(
        self,
        funding_info_rows: Sequence[Mapping[str, Any]],
        now_utc: datetime | None = None,
    ) -> int:
        """
        Ingest /fapi/v1/fundingInfo overrides.
        Note: Binance returns ONLY symbols with adjusted cap/floor/interval;
        symbols absent from this response stay at DEFAULT_FUNDING_INTERVAL_HOURS (8h).
        """
        ts_str = (now_utc or datetime.now(timezone.utc)).isoformat()
        updated = 0
        with self._connect() as conn:
            for item in funding_info_rows:
                sym = str(item.get("symbol", "")).upper().strip()
                if not sym:
                    continue
                hrs_raw = item.get("fundingIntervalHours", DEFAULT_FUNDING_INTERVAL_HOURS)
                hrs = int(hrs_raw) if hrs_raw is not None else DEFAULT_FUNDING_INTERVAL_HOURS
                existing = self._cache.get(sym)
                rate = existing.last_funding_rate if existing else None
                next_ts = existing.next_funding_time_ms if existing else None
                conn.execute(
                    """
                    INSERT INTO funding_intervals (symbol, funding_interval_hours, last_funding_rate, next_funding_time_ms, updated_ts_utc)
                    VALUES (?, ?, ?, ?, ?)
                    ON CONFLICT(symbol) DO UPDATE SET
                        funding_interval_hours = excluded.funding_interval_hours,
                        updated_ts_utc = excluded.updated_ts_utc
                    """,
                    (sym, hrs, rate, next_ts, ts_str),
                )
                self._cache[sym] = FundingSchedule(
                    symbol=sym,
                    funding_interval_hours=hrs,
                    last_funding_rate=rate,
                    next_funding_time_ms=next_ts,
                    updated_ts_utc=ts_str,
                )
                updated += 1
            conn.commit()
        return updated

    def apply_mark_price_event(
        self,
        payload: Mapping[str, Any],
        now_utc: datetime | None = None,
    ) -> FundingSchedule:
        """
        Update real-time funding rate & nextFundingTime from a Binance @markPrice WS payload.
        Expected Binance fields: 's' (symbol), 'r' (funding rate str), 'T' (nextFundingTime ms).
        """
        sym = str(payload.get("s") or payload.get("symbol") or "").upper().strip()
        if not sym:
            raise ValueError("markPrice payload missing symbol ('s')")

        rate_raw = payload.get("r", payload.get("fundingRate", payload.get("funding_rate")))
        next_raw = payload.get("T", payload.get("nextFundingTime", payload.get("next_funding_time_ms")))
        rate = float(rate_raw) if rate_raw is not None and rate_raw != "" else None
        next_ts = int(next_raw) if next_raw is not None else None
        ts_str = (now_utc or datetime.now(timezone.utc)).isoformat()

        existing = self._cache.get(sym)
        hrs = existing.funding_interval_hours if existing else DEFAULT_FUNDING_INTERVAL_HOURS

        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO funding_intervals (symbol, funding_interval_hours, last_funding_rate, next_funding_time_ms, updated_ts_utc)
                VALUES (?, ?, ?, ?, ?)
                ON CONFLICT(symbol) DO UPDATE SET
                    last_funding_rate = COALESCE(excluded.last_funding_rate, funding_intervals.last_funding_rate),
                    next_funding_time_ms = COALESCE(excluded.next_funding_time_ms, funding_intervals.next_funding_time_ms),
                    updated_ts_utc = excluded.updated_ts_utc
                """,
                (sym, hrs, rate, next_ts, ts_str),
            )
            conn.commit()

        sched = FundingSchedule(
            symbol=sym,
            funding_interval_hours=hrs,
            last_funding_rate=rate if rate is not None else (existing.last_funding_rate if existing else None),
            next_funding_time_ms=next_ts if next_ts is not None else (existing.next_funding_time_ms if existing else None),
            updated_ts_utc=ts_str,
        )
        self._cache[sym] = sched
        return sched

    def get_schedule(self, symbol: str) -> FundingSchedule:
        """Return stored schedule or an explicit default 8h schedule when symbol has no override."""
        sym = symbol.upper().strip()
        if sym in self._cache:
            return self._cache[sym]
        return FundingSchedule(symbol=sym, funding_interval_hours=DEFAULT_FUNDING_INTERVAL_HOURS)

    def get_interval_hours(self, symbol: str) -> int:
        return self.get_schedule(symbol).funding_interval_hours

    def compute_position_funding(
        self,
        symbol: str,
        notional_usdt: float,
        side: str,
        entry_ts_ms: int,
        exit_ts_ms: int,
        rates_by_ts_ms: Mapping[int, float] | None = None,
        fallback_rate: float | None = None,
    ) -> tuple[float, list[dict[str, Any]]]:
        """Compute funding cashflow using the symbol's tracked interval (default 8h) and rate."""
        sched = self.get_schedule(symbol)
        rate = fallback_rate if fallback_rate is not None else (sched.last_funding_rate or 0.0)
        return calculate_funding_cashflow_usdt(
            notional_usdt=notional_usdt,
            side=side,
            entry_ts_ms=entry_ts_ms,
            exit_ts_ms=exit_ts_ms,
            interval_hours=sched.funding_interval_hours,
            funding_rate=rate,
            rates_by_ts_ms=rates_by_ts_ms,
        )

    async def refresh_from_rest(
        self,
        rest_base_url: str = "https://fapi.binance.com",
        proxy_url: str | None = None,
        session: aiohttp.ClientSession | None = None,
    ) -> int:
        """Fetch /fapi/v1/fundingInfo from Binance USDS-M and update SQLite overrides."""
        own_session = session is None
        if own_session:
            session = aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=15))

        assert session is not None
        try:
            async with session.get(f"{rest_base_url}/fapi/v1/fundingInfo", proxy=proxy_url) as resp:
                resp.raise_for_status()
                rows = await resp.json()
            if not isinstance(rows, list):
                raise ValueError(f"Expected list from /fapi/v1/fundingInfo, got {type(rows).__name__}")
            return self.apply_funding_info(rows)
        finally:
            if own_session:
                await session.close()
