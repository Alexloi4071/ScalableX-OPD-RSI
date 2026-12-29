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

import math
import sqlite3
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Mapping, Sequence

import aiohttp


DEFAULT_FUNDING_INTERVAL_HOURS = 8
ALLOWED_FUNDING_INTERVAL_HOURS = frozenset({1, 2, 4, 8})
MS_PER_HOUR = 3_600_000
ALLOWED_ADL_RISK_RATINGS = frozenset({"low", "medium", "high"})
DEFAULT_ADL_RISK_MAX_AGE_SEC: float = 3600.0  # 2x Binance 30m /fapi/v1/symbolAdlRisk cadence
HARD_MAX_ADL_RISK_AGE_SEC: float = 3600.0  # #17: Hard ceiling preventing unbounded max_age_sec bypass
HARD_MAX_FUNDING_RATE_ABS: float = 0.05  # 5% per settlement ceiling
# #16a: Strict allowlist for explicit/fallback funding rates (prevents arbitrary source-name bypass & 0.0 fabrication)
ALLOWED_FUNDING_RATE_FALLBACK_SOURCES = frozenset(
    {
        "exchange_funding_history_api",
        "binance_funding_rate_api",
        "binance_mark_price_rest_api",
        "simulator_explicit_funding_rate",
        "binance_funding_rate_verified_zero",
    }
)
DEFAULT_ISOLATED_1X_MAINTENANCE_MARGIN_RATE: float = 0.05  # Conservative altcoin MMR tier for 1x isolated
# 暫定門檻（未經真實 L2 數據驗證，錄盤後重估；不得弱化，非最終拍板值）
PROVISIONAL_MIN_LIQUIDATION_DISTANCE_PCT = 0.25


def validate_explicit_funding_rate(rate: Any, source: str | None) -> tuple[float, str]:
    """
    Validate an explicit/fallback funding rate & source against #16a anti-bypass rules:
      - Rejects bool, non-finite, or absurdly large rates (|rate| > 5%).
      - Rejects missing or non-allowlisted source strings.
      - Rejects 0.0 unless source == 'binance_funding_rate_verified_zero'.
    """
    if isinstance(rate, bool) or not isinstance(rate, (int, float)):
        raise ValueError(f"Explicit/fallback funding rate must be a finite number, got {rate!r}")
    val = float(rate)
    if not math.isfinite(val) or abs(val) > HARD_MAX_FUNDING_RATE_ABS:
        raise ValueError(
            f"Explicit/fallback funding rate ({val!r}) must be finite with |rate| <= {HARD_MAX_FUNDING_RATE_ABS}"
        )
    src = str(source or "").strip()
    if not src:
        raise ValueError(
            "Explicit/fallback funding rate requires a non-empty allowlisted source for audit traceability"
        )
    if src not in ALLOWED_FUNDING_RATE_FALLBACK_SOURCES:
        raise ValueError(
            f"Funding rate source {src!r} is not in ALLOWED_FUNDING_RATE_FALLBACK_SOURCES "
            f"({sorted(ALLOWED_FUNDING_RATE_FALLBACK_SOURCES)}; #16a)"
        )
    if abs(val) <= 1e-12 and src != "binance_funding_rate_verified_zero":
        raise ValueError(
            "Explicit/fallback funding rate 0.0 is forbidden without "
            "source='binance_funding_rate_verified_zero' (fail-closed, #16a)"
        )
    return val, src


def validate_funding_max_rate_age_ms(max_rate_age_ms: int | None, interval_hours: int) -> int:
    """Enforce hard upper bound `1 <= max_rate_age_ms <= interval_hours * MS_PER_HOUR` (#16a)."""
    hard_cap_ms = int(interval_hours * MS_PER_HOUR)
    if max_rate_age_ms is None:
        return hard_cap_ms
    if isinstance(max_rate_age_ms, bool) or not isinstance(max_rate_age_ms, int):
        raise ValueError(f"max_rate_age_ms must be a positive int, got {max_rate_age_ms!r}")
    if max_rate_age_ms <= 0 or max_rate_age_ms > hard_cap_ms:
        raise ValueError(
            f"max_rate_age_ms ({max_rate_age_ms}) must be in 1..{hard_cap_ms} "
            f"(1 funding interval hard ceiling, #16a)"
        )
    return max_rate_age_ms


def validate_adl_risk_max_age_sec(max_age_sec: float) -> float:
    """Enforce hard upper bound `0 < max_age_sec <= HARD_MAX_ADL_RISK_AGE_SEC` (#17)."""
    if isinstance(max_age_sec, bool) or not isinstance(max_age_sec, (int, float)) or not math.isfinite(max_age_sec):
        raise ValueError(f"max_age_sec must be finite > 0, got {max_age_sec!r}")
    val = float(max_age_sec)
    if val <= 0.0 or val > HARD_MAX_ADL_RISK_AGE_SEC:
        raise ValueError(
            f"max_age_sec ({val}) must be in (0, {HARD_MAX_ADL_RISK_AGE_SEC}] "
            "(hard ADL freshness ceiling, #17)"
        )
    return val


class MissingFundingDataError(ValueError):
    """Raised fail-closed when a position crosses a funding settlement with missing/future-only rate data."""


FUNDING_TABLE_SQL = """
CREATE TABLE IF NOT EXISTS funding_intervals (
    symbol TEXT PRIMARY KEY,
    funding_interval_hours INTEGER NOT NULL DEFAULT 8,
    last_funding_rate REAL,
    next_funding_time_ms INTEGER,
    rate_event_ts_ms INTEGER,
    is_override INTEGER NOT NULL DEFAULT 0,
    interval_source TEXT NOT NULL DEFAULT 'default_8h',
    updated_ts_utc TEXT NOT NULL
);
"""


@dataclass(frozen=True)
class FundingSchedule:
    symbol: str
    funding_interval_hours: int = DEFAULT_FUNDING_INTERVAL_HOURS
    last_funding_rate: float | None = None
    next_funding_time_ms: int | None = None
    rate_event_ts_ms: int | None = None
    is_override: bool = False
    interval_source: str = "default_8h"  # "default_8h" | "funding_info_override" | "funding_info_snapshot_8h"
    updated_ts_utc: str = ""

    @property
    def is_default_interval(self) -> bool:
        return self.interval_source == "default_8h"


def _validate_interval_hours(interval_hours: int) -> int:
    if not isinstance(interval_hours, int) or isinstance(interval_hours, bool) or interval_hours not in ALLOWED_FUNDING_INTERVAL_HOURS:
        raise ValueError(
            f"Invalid funding interval_hours={interval_hours!r}; allowed={sorted(ALLOWED_FUNDING_INTERVAL_HOURS)}"
        )
    return interval_hours


def list_funding_timestamps_ms(
    entry_ts_ms: int,
    exit_ts_ms: int,
    interval_hours: int = DEFAULT_FUNDING_INTERVAL_HOURS,
) -> list[int]:
    """
    Return all UTC funding settlement timestamps (ms) strictly in (entry_ts_ms, exit_ts_ms].
    Binance USDS-M settlements occur on UTC hour multiples of interval_hours (1, 2, 4, or 8).
    """
    _validate_interval_hours(interval_hours)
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
    funding_rate: float | None = None,
    rates_by_ts_ms: Mapping[int, float] | None = None,
    *,
    qty: float | None = None,
    mark_prices_by_ts_ms: Mapping[int, float] | None = None,
    require_settlement_mark_price: bool = False,
    rate_source: str | None = None,
    rates_by_ts_ms_source: str | None = None,
) -> tuple[float, list[dict[str, Any]]]:
    """
    Calculate deterministic funding cashflow (USDT) across all crossed settlement timestamps.

    R7 + S7-1 + #16a Fail-Closed Guarantees:
      - If any settlement timestamp is crossed without a valid finite rate in `rates_by_ts_ms`
        and without an explicit finite `funding_rate`, raises `MissingFundingDataError` (never 0.0!).
      - Enforces non-bool, |rate| <= HARD_MAX_FUNDING_RATE_ABS (5%), allowlisted source names,
        and forbids 0.0 unless explicitly verified (`binance_funding_rate_verified_zero` or
        `tracked_mark_price_ws`) on BOTH `funding_rate` AND `rates_by_ts_ms` (#16a).
      - When `qty` and `mark_prices_by_ts_ms[ts_ms]` are provided, uses true Binance USDS-M
        settlement-time mark notional (`qty * mark_price_at_settlement`) with
        `mark_price_status="observed"`, `is_estimated=False`.
      - When settlement mark price is missing:
          * If `require_settlement_mark_price=True`, fails closed with `MissingFundingDataError`.
          * Otherwise NEVER silently pretends mark price was observed: tags the event with
            `mark_price_status="unknown_estimated_from_entry_notional"`, `is_estimated=True`,
            `settlement_mark_price=None`.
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

    if isinstance(notional_usdt, bool) or not math.isfinite(notional_usdt) or notional_usdt < 0:
        raise ValueError(f"notional_usdt must be finite and non-negative, got {notional_usdt}")
    if qty is not None and (isinstance(qty, bool) or not math.isfinite(qty) or qty <= 0.0):
        raise ValueError(f"qty must be finite and positive when provided, got {qty}")

    allowed_direct_sources = ALLOWED_FUNDING_RATE_FALLBACK_SOURCES | {"tracked_mark_price_ws"}
    norm_rate_source: str | None = None
    if rate_source is not None:
        norm_rate_source = str(rate_source).strip()
        if norm_rate_source not in allowed_direct_sources:
            raise ValueError(
                f"Funding rate_source {norm_rate_source!r} is not allowed "
                f"(allowed={sorted(allowed_direct_sources)}; #16a)"
            )
    norm_map_source: str | None = None
    if rates_by_ts_ms_source is not None:
        norm_map_source = str(rates_by_ts_ms_source).strip()
        if norm_map_source not in allowed_direct_sources:
            raise ValueError(
                f"Funding rates_by_ts_ms_source {norm_map_source!r} is not allowed "
                f"(allowed={sorted(allowed_direct_sources)}; #16a)"
            )

    if funding_rate is not None:
        if isinstance(funding_rate, bool) or not isinstance(funding_rate, (int, float)):
            raise ValueError(f"funding_rate must be a finite number, got {funding_rate!r}")
        fr_f = float(funding_rate)
        if not math.isfinite(fr_f) or abs(fr_f) > HARD_MAX_FUNDING_RATE_ABS:
            raise ValueError(
                f"funding_rate ({fr_f!r}) must be finite with |rate| <= {HARD_MAX_FUNDING_RATE_ABS} (#16a)"
            )
        if abs(fr_f) <= 1e-12 and norm_rate_source not in (
            "binance_funding_rate_verified_zero",
            "tracked_mark_price_ws",
        ):
            raise ValueError(
                "funding_rate=0.0 is forbidden without rate_source='binance_funding_rate_verified_zero' "
                "or 'tracked_mark_price_ws' (fail-closed, #16a)"
            )
        if not norm_rate_source:
            raise ValueError(
                "Explicit funding_rate (zero or non-zero) requires an allowlisted rate_source "
                f"(allowed={sorted(allowed_direct_sources)}; fail-closed, #16a)"
            )

    settlement_times = list_funding_timestamps_ms(entry_ts_ms, exit_ts_ms, interval_hours)
    events: list[dict[str, Any]] = []
    total_cashflow = 0.0

    for ts_ms in settlement_times:
        if rates_by_ts_ms and ts_ms in rates_by_ts_ms:
            raw_r = rates_by_ts_ms[ts_ms]
            if isinstance(raw_r, bool) or not isinstance(raw_r, (int, float)):
                raise ValueError(
                    f"rates_by_ts_ms[{ts_ms}] must be a finite non-bool number, got {raw_r!r} (#16a)"
                )
            rate = float(raw_r)
            if not math.isfinite(rate) or abs(rate) > HARD_MAX_FUNDING_RATE_ABS:
                raise ValueError(
                    f"rates_by_ts_ms[{ts_ms}]={rate!r} violates finite |rate| <= {HARD_MAX_FUNDING_RATE_ABS} (#16a)"
                )
            if abs(rate) <= 1e-12 and norm_map_source != "binance_funding_rate_verified_zero":
                raise ValueError(
                    f"rates_by_ts_ms[{ts_ms}]=0.0 is forbidden without "
                    "rates_by_ts_ms_source='binance_funding_rate_verified_zero' (fail-closed, #16a)"
                )
            if not norm_map_source:
                raise ValueError(
                    f"rates_by_ts_ms[{ts_ms}] requires an allowlisted rates_by_ts_ms_source "
                    f"(allowed={sorted(allowed_direct_sources)}; fail-closed, #16a)"
                )
            ev_rate_source = norm_map_source
        elif funding_rate is not None:
            rate = float(funding_rate)
            ev_rate_source = norm_rate_source or "explicit_funding_rate"
        else:
            raise MissingFundingDataError(
                f"Missing funding rate for crossed settlement ts_ms={ts_ms} (fail-closed; refusing silent 0.0)"
            )

        if qty is not None and mark_prices_by_ts_ms is not None and ts_ms in mark_prices_by_ts_ms:
            mp = float(mark_prices_by_ts_ms[ts_ms])
            if not math.isfinite(mp) or mp <= 0.0:
                raise MissingFundingDataError(f"Invalid settlement mark price at ts_ms={ts_ms}: {mp}")
            settlement_notional = qty * mp
            mark_price_status = "observed"
            settlement_mark_price: float | None = mp
            is_estimated = False
        else:
            if require_settlement_mark_price:
                raise MissingFundingDataError(
                    f"Missing settlement mark price at ts_ms={ts_ms} "
                    f"(fail-closed; refusing silent fallback to entry notional)"
                )
            settlement_notional = notional_usdt
            mark_price_status = "unknown_estimated_from_entry_notional"
            settlement_mark_price = None
            is_estimated = True

        cashflow = direction * settlement_notional * rate
        total_cashflow += cashflow
        events.append(
            {
                "settlement_ts_ms": ts_ms,
                "interval_hours": interval_hours,
                "funding_rate": rate,
                "rate_source": ev_rate_source,
                "settlement_mark_price": settlement_mark_price,
                "mark_price_status": mark_price_status,
                "is_estimated": is_estimated,
                "settlement_notional_usdt": settlement_notional,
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
        self._adl_risk_cache: dict[str, str] = {}
        self._adl_risk_updated_by_symbol: dict[str, datetime] = {}
        self._adl_risk_updated_utc: datetime | None = None
        self._adl_snapshot_generation: int = 0
        self._init_db()
        self._load_cache()

    @property
    def adl_snapshot_generation(self) -> int:
        return self._adl_snapshot_generation

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path)
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA synchronous=FULL;")
        return conn

    def _init_db(self) -> None:
        with self._connect() as conn:
            conn.execute(FUNDING_TABLE_SQL)
            # Lightweight schema migration for existing DBs created before R7/S7
            cols = {row[1] for row in conn.execute("PRAGMA table_info(funding_intervals)").fetchall()}
            if "rate_event_ts_ms" not in cols:
                conn.execute("ALTER TABLE funding_intervals ADD COLUMN rate_event_ts_ms INTEGER")
            if "is_override" not in cols:
                conn.execute("ALTER TABLE funding_intervals ADD COLUMN is_override INTEGER NOT NULL DEFAULT 0")
            if "interval_source" not in cols:
                conn.execute(
                    "ALTER TABLE funding_intervals ADD COLUMN interval_source TEXT NOT NULL DEFAULT 'default_8h'"
                )
            conn.commit()

    def _load_cache(self) -> None:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT symbol, funding_interval_hours, last_funding_rate, next_funding_time_ms, "
                "rate_event_ts_ms, is_override, interval_source, updated_ts_utc FROM funding_intervals"
            ).fetchall()
        self._cache = {
            row[0]: FundingSchedule(
                symbol=row[0],
                funding_interval_hours=int(row[1]),
                last_funding_rate=float(row[2]) if row[2] is not None else None,
                next_funding_time_ms=int(row[3]) if row[3] is not None else None,
                rate_event_ts_ms=int(row[4]) if row[4] is not None else None,
                is_override=bool(int(row[5] or 0)),
                interval_source=str(row[6] or ("funding_info_override" if int(row[5] or 0) else "default_8h")),
                updated_ts_utc=str(row[7]),
            )
            for row in rows
        }

    def apply_funding_info(
        self,
        funding_info_rows: Sequence[Mapping[str, Any]],
        now_utc: datetime | None = None,
        *,
        full_snapshot: bool = False,
    ) -> int:
        """
        Ingest /fapi/v1/fundingInfo overrides.
        Note: Binance returns ONLY symbols with adjusted cap/floor/interval;
        symbols absent from a full snapshot are reset back to DEFAULT_FUNDING_INTERVAL_HOURS (8h)
        with interval_source='funding_info_snapshot_8h' (distinguished from unverified 'default_8h').
        """
        ts_str = (now_utc or datetime.now(timezone.utc)).isoformat()
        seen_override_syms: set[str] = set()
        updated = 0
        with self._connect() as conn:
            for item in funding_info_rows:
                sym = str(item.get("symbol", "")).upper().strip()
                if not sym:
                    continue
                hrs_raw = item.get("fundingIntervalHours", DEFAULT_FUNDING_INTERVAL_HOURS)
                if hrs_raw is None:
                    raise ValueError(f"fundingIntervalHours cannot be None for {sym}")
                hrs = _validate_interval_hours(int(hrs_raw))
                seen_override_syms.add(sym)
                existing = self._cache.get(sym)
                rate = existing.last_funding_rate if existing else None
                next_ts = existing.next_funding_time_ms if existing else None
                rate_ev_ts = existing.rate_event_ts_ms if existing else None
                conn.execute(
                    """
                    INSERT INTO funding_intervals (
                        symbol, funding_interval_hours, last_funding_rate,
                        next_funding_time_ms, rate_event_ts_ms, is_override, interval_source, updated_ts_utc
                    ) VALUES (?, ?, ?, ?, ?, 1, 'funding_info_override', ?)
                    ON CONFLICT(symbol) DO UPDATE SET
                        funding_interval_hours = excluded.funding_interval_hours,
                        is_override = 1,
                        interval_source = 'funding_info_override',
                        updated_ts_utc = excluded.updated_ts_utc
                    """,
                    (sym, hrs, rate, next_ts, rate_ev_ts, ts_str),
                )
                self._cache[sym] = FundingSchedule(
                    symbol=sym,
                    funding_interval_hours=hrs,
                    last_funding_rate=rate,
                    next_funding_time_ms=next_ts,
                    rate_event_ts_ms=rate_ev_ts,
                    is_override=True,
                    interval_source="funding_info_override",
                    updated_ts_utc=ts_str,
                )
                updated += 1

            if full_snapshot:
                for sym, sched in list(self._cache.items()):
                    if sched.is_override and sym not in seen_override_syms:
                        conn.execute(
                            """
                            UPDATE funding_intervals
                            SET funding_interval_hours = ?, is_override = 0,
                                interval_source = 'funding_info_snapshot_8h', updated_ts_utc = ?
                            WHERE symbol = ?
                            """,
                            (DEFAULT_FUNDING_INTERVAL_HOURS, ts_str, sym),
                        )
                        self._cache[sym] = FundingSchedule(
                            symbol=sym,
                            funding_interval_hours=DEFAULT_FUNDING_INTERVAL_HOURS,
                            last_funding_rate=sched.last_funding_rate,
                            next_funding_time_ms=sched.next_funding_time_ms,
                            rate_event_ts_ms=sched.rate_event_ts_ms,
                            is_override=False,
                            interval_source="funding_info_snapshot_8h",
                            updated_ts_utc=ts_str,
                        )
            conn.commit()
        return updated

    def apply_mark_price_event(
        self,
        payload: Mapping[str, Any],
        now_utc: datetime | None = None,
    ) -> FundingSchedule:
        """
        Update real-time funding rate & nextFundingTime from a Binance @markPrice WS payload.
        Expected Binance fields: 's' (symbol), 'r' (funding rate str), 'T' (nextFundingTime ms), 'E' (event_time_ms).
        Missing 'r' preserves existing stored rate (never overwrites with fake 0.0!).
        """
        sym = str(payload.get("s") or payload.get("symbol") or "").upper().strip()
        if not sym:
            raise ValueError("markPrice payload missing symbol ('s')")

        rate_raw = payload.get("r", payload.get("fundingRate", payload.get("funding_rate")))
        next_raw = payload.get("T", payload.get("nextFundingTime", payload.get("next_funding_time_ms")))
        ev_ts_raw = payload.get("E", payload.get("event_time_ms"))

        rate: float | None = None
        if rate_raw is not None and rate_raw != "":
            if isinstance(rate_raw, bool):
                raise ValueError(f"Boolean funding rate in markPrice payload for {sym}: {rate_raw!r} (#16a)")
            r_val = float(rate_raw)
            if not math.isfinite(r_val) or abs(r_val) > HARD_MAX_FUNDING_RATE_ABS:
                raise ValueError(
                    f"Out-of-bounds or non-finite funding rate in markPrice payload for {sym}: {rate_raw!r} "
                    f"(|rate| must be <= {HARD_MAX_FUNDING_RATE_ABS}; #16a)"
                )
            rate = r_val
        next_ts = int(next_raw) if next_raw is not None else None
        ev_ts = int(ev_ts_raw) if ev_ts_raw is not None and int(ev_ts_raw) > 0 else None
        ts_str = (now_utc or datetime.now(timezone.utc)).isoformat()

        existing = self._cache.get(sym)
        hrs = existing.funding_interval_hours if existing else DEFAULT_FUNDING_INTERVAL_HOURS
        is_ovr = existing.is_override if existing else False
        interval_source = existing.interval_source if existing else "default_8h"

        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO funding_intervals (
                    symbol, funding_interval_hours, last_funding_rate,
                    next_funding_time_ms, rate_event_ts_ms, is_override, interval_source, updated_ts_utc
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(symbol) DO UPDATE SET
                    last_funding_rate = COALESCE(excluded.last_funding_rate, funding_intervals.last_funding_rate),
                    next_funding_time_ms = COALESCE(excluded.next_funding_time_ms, funding_intervals.next_funding_time_ms),
                    rate_event_ts_ms = CASE
                        WHEN excluded.last_funding_rate IS NOT NULL THEN excluded.rate_event_ts_ms
                        ELSE funding_intervals.rate_event_ts_ms
                    END,
                    updated_ts_utc = excluded.updated_ts_utc
                """,
                (sym, hrs, rate, next_ts, ev_ts, 1 if is_ovr else 0, interval_source, ts_str),
            )
            conn.commit()

        sched = FundingSchedule(
            symbol=sym,
            funding_interval_hours=hrs,
            last_funding_rate=rate if rate is not None else (existing.last_funding_rate if existing else None),
            next_funding_time_ms=next_ts if next_ts is not None else (existing.next_funding_time_ms if existing else None),
            rate_event_ts_ms=ev_ts if rate is not None else (existing.rate_event_ts_ms if existing else None),
            is_override=is_ovr,
            interval_source=interval_source,
            updated_ts_utc=ts_str,
        )
        self._cache[sym] = sched
        return sched

    def get_schedule(self, symbol: str) -> FundingSchedule:
        """Return stored schedule or an explicit default 8h schedule (interval_source='default_8h')."""
        sym = symbol.upper().strip()
        if sym in self._cache:
            return self._cache[sym]
        return FundingSchedule(
            symbol=sym,
            funding_interval_hours=DEFAULT_FUNDING_INTERVAL_HOURS,
            interval_source="default_8h",
        )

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
        *,
        fallback_rate_source: str | None = None,
        rates_by_ts_ms_source: str | None = None,
        qty: float | None = None,
        mark_prices_by_ts_ms: Mapping[int, float] | None = None,
        require_settlement_mark_price: bool = False,
        max_rate_age_ms: int | None = None,
    ) -> tuple[float, list[dict[str, Any]]]:
        """
        Compute funding cashflow using the symbol's tracked interval (default 8h) and rate.

        S7-1 + #16a Fail-Closed Guarantees:
          - Rejects explicit `fallback_rate` when `fallback_rate_source` is missing/empty.
          - Rejects missing funding rates on crossed settlements (never silently 0.0).
          - Validates `rates_by_ts_ms` values against bool, 5% ceiling, and verified-zero source rules.
          - Rejects future-rate lookahead backfill (`rate_event_ts_ms > settlement_ts + 60s`).
          - Enforces funding rate freshness (`settlement_ts - rate_event_ts_ms <= max_rate_age_ms`,
            defaulting to `interval_hours * 3_600_000` so one stale rate cannot be reused across
            subsequent funding intervals).
          - Rejects or explicitly marks missing settlement mark prices.
        """
        sched = self.get_schedule(symbol)
        age_limit_ms = validate_funding_max_rate_age_ms(max_rate_age_ms, sched.funding_interval_hours)
        settlement_times = list_funding_timestamps_ms(entry_ts_ms, exit_ts_ms, sched.funding_interval_hours)
        if not settlement_times:
            return 0.0, []

        effective_fallback: float | None = None
        effective_rate_source: str | None = None

        if fallback_rate is not None:
            effective_fallback, effective_rate_source = validate_explicit_funding_rate(
                fallback_rate, fallback_rate_source
            )
        elif sched.last_funding_rate is not None:
            missing_settlements = [
                ts for ts in settlement_times if not rates_by_ts_ms or ts not in rates_by_ts_ms
            ]
            if missing_settlements:
                # #16a: Fail-closed on missing/NULL rate_event_ts_ms — never silently reuse an unverified rate!
                if sched.rate_event_ts_ms is None or sched.rate_event_ts_ms <= 0:
                    raise MissingFundingDataError(
                        f"Tracked funding rate for {symbol} has missing/NULL rate_event_ts_ms "
                        "(fail-closed; refusing unverified stale rate reuse)"
                    )
                # 1. Guard against future-rate lookahead backfill
                if any(sched.rate_event_ts_ms > ts + 60_000 for ts in missing_settlements):
                    raise MissingFundingDataError(
                        f"Refusing future-rate backfill for {symbol}: tracked rate observed at "
                        f"{sched.rate_event_ts_ms} is strictly after settlement {missing_settlements}"
                    )
                # 2. S7-1 + #16a: Guard against stale rate reuse across intervals (hard capped at 1 interval)
                for ts in missing_settlements:
                    age_ms = ts - sched.rate_event_ts_ms
                    if age_ms > age_limit_ms:
                        raise MissingFundingDataError(
                            f"Stale funding rate for {symbol}: rate observed at {sched.rate_event_ts_ms} "
                            f"is {age_ms}ms older than settlement {ts} (max_rate_age_ms={age_limit_ms}ms)"
                        )
            effective_fallback = sched.last_funding_rate
            effective_rate_source = "tracked_mark_price_ws"

        return calculate_funding_cashflow_usdt(
            notional_usdt=notional_usdt,
            side=side,
            entry_ts_ms=entry_ts_ms,
            exit_ts_ms=exit_ts_ms,
            interval_hours=sched.funding_interval_hours,
            funding_rate=effective_fallback,
            rates_by_ts_ms=rates_by_ts_ms,
            qty=qty,
            mark_prices_by_ts_ms=mark_prices_by_ts_ms,
            require_settlement_mark_price=require_settlement_mark_price,
            rate_source=effective_rate_source,
            rates_by_ts_ms_source=rates_by_ts_ms_source,
        )

    async def refresh_from_rest(
        self,
        rest_base_url: str = "https://fapi.binance.com",
        proxy_url: str | None = None,
        session: aiohttp.ClientSession | None = None,
    ) -> int:
        """Fetch /fapi/v1/fundingInfo from Binance USDS-M and update SQLite overrides (clearing stale ones)."""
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
            return self.apply_funding_info(rows, full_snapshot=True)
        finally:
            if own_session:
                await session.close()

    def estimate_expected_funding(
        self,
        *,
        symbol: str,
        notional_usdt: float,
        side: str,
        entry_ts_ms: int,
        expected_hold_minutes: int,
        explicit_rate: float | None = None,
        explicit_rate_source: str | None = None,
        max_rate_age_ms: int | None = None,
    ) -> "ExpectedFundingEstimate":
        """
        Compute expected funding cost snapshot for accounting at entry (Batch 1 / 1b / 1c #16a):
          - Uses fresh tracked `@markPrice` funding rate (`sched.last_funding_rate` with valid non-NULL,
            non-stale `rate_event_ts_ms`, hard-capped `max_rate_age_ms <= 1 interval`) or an explicitly
            provided allowlisted non-zero rate (`binance_funding_rate_verified_zero` required for 0.0).
          - High-funding-rate entry rejection filtering is intentionally NOT performed here (deferred to EXP-02).
        """
        if isinstance(notional_usdt, bool) or not isinstance(notional_usdt, (int, float)) or not math.isfinite(float(notional_usdt)) or float(notional_usdt) < 0.0:
            raise ValueError(f"notional_usdt must be finite and non-negative, got {notional_usdt!r} (#16a)")
        if isinstance(expected_hold_minutes, bool) or not isinstance(expected_hold_minutes, (int, float)) or not math.isfinite(float(expected_hold_minutes)) or float(expected_hold_minutes) < 0.0:
            raise ValueError(f"expected_hold_minutes must be finite and non-negative, got {expected_hold_minutes!r} (#16a)")
        side_norm = str(side).upper().strip()
        if side_norm not in ("BUY", "LONG", "SELL", "SHORT"):
            raise ValueError(f"Unsupported side for estimate_expected_funding: {side!r} (#16a)")
        sym = symbol.upper().strip()
        sched = self.get_schedule(sym)
        interval_hours = sched.funding_interval_hours or DEFAULT_FUNDING_INTERVAL_HOURS
        age_limit_ms = validate_funding_max_rate_age_ms(max_rate_age_ms, interval_hours)
        hold_ms = max(0, int(expected_hold_minutes)) * 60_000
        settlements = list_funding_timestamps_ms(
            entry_ts_ms=entry_ts_ms,
            exit_ts_ms=entry_ts_ms + hold_ms,
            interval_hours=interval_hours,
        )
        rate: float | None
        rate_source: str
        if explicit_rate is not None:
            rate, rate_source = validate_explicit_funding_rate(explicit_rate, explicit_rate_source)
        elif sched.last_funding_rate is not None:
            if isinstance(sched.last_funding_rate, bool) or not math.isfinite(float(sched.last_funding_rate)) or abs(float(sched.last_funding_rate)) > HARD_MAX_FUNDING_RATE_ABS:
                raise ValueError(
                    f"Tracked funding rate ({sched.last_funding_rate!r}) for {sym} violates finite "
                    f"|rate| <= {HARD_MAX_FUNDING_RATE_ABS} (fail-closed, #16a)"
                )
            # #16a: Enforce non-NULL timestamp & freshness on tracked rate (no silent stale reuse)
            if sched.rate_event_ts_ms is None or sched.rate_event_ts_ms <= 0:
                return ExpectedFundingEstimate(
                    symbol=sym,
                    funding_rate=None,
                    funding_interval_hours=interval_hours,
                    settlements_within_ttl=len(settlements),
                    expected_settlement_funding_usdt=None,
                    prorata_funding_usdt=None,
                    rate_source="missing_rate_timestamp",
                )
            age_ms = int(entry_ts_ms) - int(sched.rate_event_ts_ms)
            if age_ms > age_limit_ms or int(sched.rate_event_ts_ms) > int(entry_ts_ms) + 60_000:
                return ExpectedFundingEstimate(
                    symbol=sym,
                    funding_rate=None,
                    funding_interval_hours=interval_hours,
                    settlements_within_ttl=len(settlements),
                    expected_settlement_funding_usdt=None,
                    prorata_funding_usdt=None,
                    rate_source="stale_or_future_rate",
                )
            rate = float(sched.last_funding_rate)
            rate_source = "tracked_mark_price_ws"
        else:
            return ExpectedFundingEstimate(
                symbol=sym,
                funding_rate=None,
                funding_interval_hours=interval_hours,
                settlements_within_ttl=len(settlements),
                expected_settlement_funding_usdt=None,
                prorata_funding_usdt=None,
                rate_source="missing",
            )

        sign = 1.0 if side_norm in ("BUY", "LONG") else -1.0
        # Signed cashflow convention matching calculate_funding_cashflow_usdt:
        # LONG pays positive funding rate -> negative cashflow (-notional * rate)
        settlement_cf = -sign * float(notional_usdt) * rate * float(len(settlements))
        interval_ms = float(interval_hours * MS_PER_HOUR)
        prorata_cf = -sign * float(notional_usdt) * rate * (float(hold_ms) / interval_ms) if interval_ms > 0.0 else 0.0
        return ExpectedFundingEstimate(
            symbol=sym,
            funding_rate=rate,
            funding_interval_hours=interval_hours,
            settlements_within_ttl=len(settlements),
            expected_settlement_funding_usdt=round(settlement_cf, 8),
            prorata_funding_usdt=round(prorata_cf, 8),
            rate_source=rate_source,
        )

    def evict_adl_risk_rating(self, symbol: str) -> None:
        """Immediately evict a symbol's cached ADL rating fail-closed (e.g. on invalid rating, #17)."""
        sym = str(symbol).upper().strip()
        if sym:
            self._adl_risk_cache.pop(sym, None)
            self._adl_risk_updated_by_symbol.pop(sym, None)
            self._adl_snapshot_generation += 1

    def update_adl_risk_ratings(
        self,
        ratings: Mapping[str, str],
        *,
        updated_at_utc: datetime | None = None,
        full_snapshot: bool = False,
    ) -> int:
        """
        Store validated `{SYMBOL: 'low'|'medium'|'high'}` ADL risk ratings with per-symbol timestamps.
        #17 Fail-Closed Guarantees:
          - Malformed non-Mapping `ratings`, blank symbol keys, or empty non-full `{}` updates
            immediately clear the entire ADL cache, bump `adl_snapshot_generation`, and raise ValueError
            (stale `'low'` NEVER survives!).
          - When `full_snapshot=True` (REST refresh), evicts absent symbols and clears the entire cache on
            empty response or invalid entry, bumping `adl_snapshot_generation`.
          - On a mixed non-full batch (`valid` + `invalid`), IMMEDIATELY applies ALL valid ratings (e.g.
            `'high'` takes effect!) AND evicts every invalid symbol, bumps `adl_snapshot_generation`,
            and raises ValueError so stale `'low'` NEVER survives on either valid or invalid symbols!
          - EVERY valid non-full update ALSO bumps `adl_snapshot_generation` so downstream simulator
            local caches invalidate immediately in lockstep!
        """
        ts_now = updated_at_utc or datetime.now(timezone.utc)
        if ts_now.tzinfo is None:
            ts_now = ts_now.replace(tzinfo=timezone.utc)
        ts_now = ts_now.astimezone(timezone.utc)

        if not isinstance(ratings, Mapping):
            self._adl_risk_cache.clear()
            self._adl_risk_updated_by_symbol.clear()
            self._adl_risk_updated_utc = None
            self._adl_snapshot_generation += 1
            raise ValueError(
                f"Malformed ADL ratings payload type {type(ratings).__name__} "
                "(stale ADL cache cleared fail-closed, #17)"
            )

        validated: dict[str, str] = {}
        invalid_syms: list[tuple[str, Any]] = []
        for raw_sym, raw_rating in ratings.items():
            sym = str(raw_sym).upper().strip()
            if not sym:
                invalid_syms.append(("<blank_symbol>", raw_rating))
                continue
            rating = str(raw_rating).strip().lower()
            if rating not in ALLOWED_ADL_RISK_RATINGS:
                invalid_syms.append((sym, raw_rating))
            else:
                validated[sym] = rating

        if invalid_syms:
            if full_snapshot or any(bs == "<blank_symbol>" for bs, _ in invalid_syms):
                self._adl_risk_cache.clear()
                self._adl_risk_updated_by_symbol.clear()
                self._adl_risk_updated_utc = None
            else:
                # #17(2): Apply ALL valid ratings in mixed batch (e.g. 'high' MUST not be discarded!)
                # AND evict every invalid symbol so stale 'low' cannot survive on any symbol!
                for ok_sym, ok_rating in validated.items():
                    self._adl_risk_cache[ok_sym] = ok_rating
                    self._adl_risk_updated_by_symbol[ok_sym] = ts_now
                if validated:
                    self._adl_risk_updated_utc = ts_now
                for bad_sym, _ in invalid_syms:
                    self._adl_risk_cache.pop(bad_sym, None)
                    self._adl_risk_updated_by_symbol.pop(bad_sym, None)
            self._adl_snapshot_generation += 1
            bad_sym, bad_val = invalid_syms[0]
            raise ValueError(
                f"Invalid ADL rating {bad_val!r} for {bad_sym} (stale rating evicted fail-closed, #17); "
                f"allowed={sorted(ALLOWED_ADL_RISK_RATINGS)}"
            )

        if full_snapshot:
            self._adl_risk_cache.clear()
            self._adl_risk_updated_by_symbol.clear()
            self._adl_snapshot_generation += 1
            if not validated:
                self._adl_risk_updated_utc = None
                return 0
            self._adl_risk_cache.update(validated)
            for sym in validated:
                self._adl_risk_updated_by_symbol[sym] = ts_now
            self._adl_risk_updated_utc = ts_now
            return len(validated)

        if not validated:
            # #17: Empty non-full update `{}` MUST clear stale cache & bump generation fail-closed!
            self._adl_risk_cache.clear()
            self._adl_risk_updated_by_symbol.clear()
            self._adl_risk_updated_utc = None
            self._adl_snapshot_generation += 1
            raise ValueError(
                "Empty non-full ADL ratings update is malformed (stale ADL cache cleared fail-closed, #17)"
            )
        for sym, rating in validated.items():
            self._adl_risk_cache[sym] = rating
            self._adl_risk_updated_by_symbol[sym] = ts_now
        self._adl_risk_updated_utc = ts_now
        # #17(1): ALWAYS bump generation on non-full valid updates too so simulator local caches sync!
        self._adl_snapshot_generation += 1
        return len(validated)

    def get_adl_risk_rating(
        self,
        symbol: str,
        *,
        now_utc: datetime | None = None,
        max_age_sec: float = DEFAULT_ADL_RISK_MAX_AGE_SEC,
    ) -> str | None:
        """
        Return cached ADL risk rating ONLY if fresh (`0 < age <= max_age_sec <= HARD_MAX_ADL_RISK_AGE_SEC`).
        Expired or missing timestamps return `None` fail-closed (#17).
        """
        eff_max_age = validate_adl_risk_max_age_sec(max_age_sec)
        sym = symbol.upper().strip()
        rating = self._adl_risk_cache.get(sym)
        if rating is None:
            return None
        updated_at = self._adl_risk_updated_by_symbol.get(sym) or self._adl_risk_updated_utc
        if updated_at is None:
            return None
        ref_now = now_utc or datetime.now(timezone.utc)
        if ref_now.tzinfo is None:
            ref_now = ref_now.replace(tzinfo=timezone.utc)
        ref_now = ref_now.astimezone(timezone.utc)
        age_sec = (ref_now - updated_at).total_seconds()
        if age_sec > eff_max_age or age_sec < -300.0:
            return None
        return rating

    async def refresh_adl_risk_from_rest(
        self,
        rest_base_url: str = "https://fapi.binance.com",
        proxy_url: str | None = None,
        session: aiohttp.ClientSession | None = None,
        *,
        fetcher: Any = None,
        now_utc: datetime | None = None,
    ) -> dict[str, str]:
        """
        Production refresh calling official `GET /fapi/v1/symbolAdlRisk` via `fetch_symbol_adl_risk`.
        Applies `full_snapshot=True` and clears stale ADL cache fail-closed on fetch/parse errors or
        empty/malformed payloads (#17).
        """
        fetch_fn = fetcher or fetch_symbol_adl_risk
        try:
            ratings = await fetch_fn(rest_base_url=rest_base_url, proxy_url=proxy_url, session=session)
        except Exception:
            self.update_adl_risk_ratings({}, updated_at_utc=now_utc, full_snapshot=True)
            raise
        if not isinstance(ratings, Mapping):
            self.update_adl_risk_ratings({}, updated_at_utc=now_utc, full_snapshot=True)
            raise RuntimeError(f"Invalid /fapi/v1/symbolAdlRisk payload type: {type(ratings).__name__}")
        count = self.update_adl_risk_ratings(ratings, updated_at_utc=now_utc, full_snapshot=True)
        if count == 0:
            raise RuntimeError("Empty /fapi/v1/symbolAdlRisk snapshot received (fail-closed; stale ADL cache cleared)")
        return dict(self._adl_risk_cache)


def estimate_isolated_1x_liquidation_price(
    entry_price: float,
    *,
    side: str = "BUY",
    maintenance_margin_rate: float = DEFAULT_ISOLATED_1X_MAINTENANCE_MARGIN_RATE,
) -> float:
    """
    Deterministic conservative 1x isolated perpetual liquidation price estimate (#17):
    For 1x isolated LONG entered at `entry_price` with maintenance margin rate `m` (default 5% conservative tier):
      `equity_at_liq = entry_price * qty - (entry_price - liq_px) * qty = liq_px * qty`
      Liquidation occurs when `liq_px * qty == m * liq_px * qty`? No — in Binance isolated 1x:
      initial margin = `entry_price * qty`, unrealized loss = `(entry_price - liq_px) * qty`,
      remaining wallet = `liq_px * qty`, maintenance margin = `m * liq_px * qty`, so with extra fee/buffer
      conservative 1x isolated liquidation price = `entry_price * m / (1.0 - m)` (for BUY/LONG).
    """
    px = float(entry_price)
    mmr = float(maintenance_margin_rate)
    if not math.isfinite(px) or px <= 0.0:
        raise ValueError(f"entry_price must be finite > 0, got {entry_price!r}")
    if not math.isfinite(mmr) or mmr <= 0.0 or mmr >= 0.5:
        raise ValueError(f"maintenance_margin_rate must be in (0, 0.5), got {maintenance_margin_rate!r}")
    side_norm = str(side).upper().strip()
    if side_norm in ("BUY", "LONG"):
        return round(px * (mmr / (1.0 - mmr)), 8)
    if side_norm in ("SELL", "SHORT"):
        return round(px * (2.0 - mmr) / (1.0 + mmr), 8)
    raise ValueError(f"Unsupported side for liquidation estimate: {side!r}")


@dataclass(frozen=True)
class ExpectedFundingEstimate:
    """Deterministic expected funding cost snapshot for accounting (never fabricates 0.0 when rate is missing)."""

    symbol: str
    funding_rate: float | None
    funding_interval_hours: int
    settlements_within_ttl: int
    expected_settlement_funding_usdt: float | None
    prorata_funding_usdt: float | None
    rate_source: str


@dataclass(frozen=True)
class PerpetualTailRiskReport:
    """Perpetual contract tail-risk assessment combining Mark/Last divergence and Binance ADL risk rating."""

    symbol: str
    mark_price: float
    last_price: float
    mark_last_divergence_pct: float
    adl_risk_rating: str | None
    block_new_entry: bool
    alerts: tuple[str, ...]


def parse_symbol_adl_risk(rows: Sequence[Mapping[str, Any]]) -> dict[str, str]:
    """
    Parse Binance USDS-M public `GET /fapi/v1/symbolAdlRisk` response into `{SYMBOL: 'low'|'medium'|'high'}`.
    Official endpoint updates every ~30 minutes; invalid ratings fail closed with ValueError.
    """
    result: dict[str, str] = {}
    for row in rows:
        if not isinstance(row, Mapping):
            raise ValueError(f"Expected mapping item in /fapi/v1/symbolAdlRisk response, got {type(row).__name__}")
        sym = str(row.get("symbol", "")).upper().strip()
        if not sym:
            continue
        raw_rating = row.get("adlRisk", row.get("adl_risk", row.get("riskLevel", "")))
        rating = str(raw_rating).strip().lower()
        if rating not in ALLOWED_ADL_RISK_RATINGS:
            raise ValueError(
                f"Unexpected adlRisk rating {raw_rating!r} for {sym} (allowed={sorted(ALLOWED_ADL_RISK_RATINGS)})"
            )
        result[sym] = rating
    return result


async def fetch_symbol_adl_risk(
    rest_base_url: str = "https://fapi.binance.com",
    proxy_url: str | None = None,
    session: aiohttp.ClientSession | None = None,
) -> dict[str, str]:
    """Fetch public Binance USDS-M `GET /fapi/v1/symbolAdlRisk` ratings."""
    own_session = session is None
    if own_session:
        session = aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=15))
    assert session is not None
    try:
        async with session.get(f"{rest_base_url}/fapi/v1/symbolAdlRisk", proxy=proxy_url) as resp:
            resp.raise_for_status()
            rows = await resp.json()
        if not isinstance(rows, list):
            raise ValueError(f"Expected list from /fapi/v1/symbolAdlRisk, got {type(rows).__name__}")
        return parse_symbol_adl_risk(rows)
    finally:
        if own_session:
            await session.close()


def assess_perpetual_tail_risk(
    *,
    symbol: str,
    mark_price: float,
    last_price: float,
    adl_risk_rating: str | None = None,
    max_mark_last_divergence_pct: float = 0.01,
    block_on_medium_adl: bool = False,
    require_adl_rating: bool = False,
    liquidation_price: float | None = None,
    min_liquidation_distance_pct: float = PROVISIONAL_MIN_LIQUIDATION_DISTANCE_PCT,
) -> PerpetualTailRiskReport:
    """
    Evaluate perpetual-specific tail risks absent in spot markets:
      1. Mark/Last price divergence exceeding `max_mark_last_divergence_pct` (default 1.0%) — guards against
         wick/depeg traps where Mark-based liquidation/funding diverges sharply from Last trade price.
      2. Official Binance `GET /fapi/v1/symbolAdlRisk` rating (`high` unconditionally blocks new entries;
         when `require_adl_rating=True`, missing rating also fails closed).
      3. Optional `1x` isolated liquidation distance check (`(mark_price - liquidation_price) / mark_price`);
         `min_liquidation_distance_pct` defaults to PROVISIONAL_MIN_LIQUIDATION_DISTANCE_PCT (0.25 暫定未經數據驗證，
         錄盤後重估，不得弱化).
    """
    sym = str(symbol).upper().strip()
    if not sym:
        raise ValueError("symbol must be non-empty")
    mp = float(mark_price)
    lp = float(last_price)
    if not math.isfinite(mp) or mp <= 0.0:
        raise ValueError(f"mark_price must be finite and positive, got {mark_price!r}")
    if not math.isfinite(lp) or lp <= 0.0:
        raise ValueError(f"last_price must be finite and positive, got {last_price!r}")
    if not math.isfinite(max_mark_last_divergence_pct) or max_mark_last_divergence_pct <= 0.0:
        raise ValueError(f"max_mark_last_divergence_pct must be > 0, got {max_mark_last_divergence_pct!r}")

    norm_adl: str | None = None
    if adl_risk_rating is not None and str(adl_risk_rating).strip() != "":
        norm_adl = str(adl_risk_rating).strip().lower()
        if norm_adl not in ALLOWED_ADL_RISK_RATINGS:
            raise ValueError(
                f"Invalid adl_risk_rating={adl_risk_rating!r}; allowed={sorted(ALLOWED_ADL_RISK_RATINGS)}"
            )

    divergence_pct = abs(lp - mp) / mp
    alerts: list[str] = []
    block = False

    if divergence_pct > max_mark_last_divergence_pct:
        alerts.append(
            f"mark_last_divergence_exceeded:{divergence_pct * 100.0:.3f}%>{max_mark_last_divergence_pct * 100.0:.3f}%"
        )
        block = True

    if norm_adl is None and require_adl_rating:
        alerts.append("adl_risk_missing_fail_closed")
        block = True
    elif norm_adl == "high":
        alerts.append("adl_risk_high")
        block = True
    elif norm_adl == "medium":
        alerts.append("adl_risk_medium")
        if block_on_medium_adl:
            block = True

    if liquidation_price is not None:
        liq_px = float(liquidation_price)
        if not math.isfinite(liq_px) or liq_px < 0.0:
            raise ValueError(f"liquidation_price must be finite and >= 0, got {liquidation_price!r}")
        if (
            isinstance(min_liquidation_distance_pct, bool)
            or not math.isfinite(min_liquidation_distance_pct)
            or min_liquidation_distance_pct < PROVISIONAL_MIN_LIQUIDATION_DISTANCE_PCT
            or min_liquidation_distance_pct >= 1.0
        ):
            raise ValueError(
                f"min_liquidation_distance_pct must be in [{PROVISIONAL_MIN_LIQUIDATION_DISTANCE_PCT}, 1.0) "
                f"(provisional anti-weakening floor), got {min_liquidation_distance_pct!r}"
            )
        liq_dist = (mp - liq_px) / mp
        if liq_dist < min_liquidation_distance_pct:
            alerts.append(
                f"liquidation_distance_too_close:{liq_dist * 100.0:.2f}%<{min_liquidation_distance_pct * 100.0:.2f}%"
            )
            block = True

    return PerpetualTailRiskReport(
        symbol=sym,
        mark_price=mp,
        last_price=lp,
        mark_last_divergence_pct=divergence_pct,
        adl_risk_rating=norm_adl,
        block_new_entry=block,
        alerts=tuple(alerts),
    )

