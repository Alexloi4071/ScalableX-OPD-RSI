"""
不可繞過硬風控：防相關性共振鎖、BTC 急跌/斷流撤單、單日虧損熔斷與跨進程曝險預留 (trading/harness/correlation_guard.py)
Codex CLI 唯讀區域（Immutable Harness）— S5 Fail-Closed 強化版。

已鎖定規格（config/risk_limits.yaml + 審計 R3 / S5）：
  1. 同時最多持倉 3 隻山寨幣（含 active + resting + 跨進程 SQLite 預留額度；第 4 隻強制拒絕）。
  2. 全帳總名義曝險上限 min($250.0 USDT, equity * 25%)（含 active + resting + partial 餘量預留）。
  3. 預留操作採跨進程檔案鎖 + SQLite BEGIN IMMEDIATE + PRAGMA synchronous=FULL；
     consume 不釋放全部預留，partial fill 後 resting 餘量持續計入曝險直至訂單終結；
     所有預留到期與釋放均寫入 exposure_reservation_events 審計表。
  4. BTCUSDT 5 分鐘跌幅 > 2.0% 或 15 分鐘跌幅 > 3.5% -> 撤銷所有未成交深掛買單並冷卻 30 分鐘（持久化跨重啟）；
     BTC feed 新鮮度一律以接收時間 (received_at_utc) 判定並記錄事件/接收時間偏差；
     缺失或斷流超過 60 秒一律主動撤 resting 買單並禁止新入場，直至恢復且驗證新鮮。
  5. 單日已實現 PnL 持久化於 daily_realized_pnl_ledger (PRAGMA synchronous=FULL)，重啟不歸零；
     已實現 + 未實現虧損達 -$30.0 USDT (-3%) -> 立即平倉撤單、鎖死至翌日 08:00 (UTC+8)。
  6. YAML 上限欄位任何 NaN / Inf 載入即拒啟動；所有數值輸入必過 math.isfinite() 校驗；
     無 allow_ephemeral_memory 後門，db_path 一律必填。
"""

from __future__ import annotations

import contextlib
import logging
import math
import os
import sqlite3
import threading
from collections import deque
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Iterator, Mapping

import yaml

from trading.harness.kelly_guard import (
    ACCOUNT_STATE_TABLE_SQL,
    CST,
    require_finite_float,
    require_int_in_range,
    validate_finite_yaml_tree,
)

if os.name == "nt":
    import msvcrt  # type: ignore[import-not-found]
else:
    import fcntl


logger = logging.getLogger(__name__)

_PROCESS_LOCKS_GUARD = threading.Lock()
_PROCESS_LOCKS: dict[str, threading.RLock] = {}


def _get_thread_lock(lock_path: Path) -> threading.RLock:
    key = str(lock_path.resolve())
    with _PROCESS_LOCKS_GUARD:
        lock = _PROCESS_LOCKS.get(key)
        if lock is None:
            lock = threading.RLock()
            _PROCESS_LOCKS[key] = lock
        return lock


@contextlib.contextmanager
def _cross_process_lock(lock_path: Path) -> Iterator[None]:
    """Serialize multi-thread AND multi-process access via RLock + OS flock/msvcrt lock."""
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    t_lock = _get_thread_lock(lock_path)
    with t_lock:
        fh = open(lock_path, "a+b")
        try:
            if os.name == "nt":
                fh.seek(0)
                if fh.tell() == 0:
                    fh.write(b"0")
                    fh.flush()
                    fh.seek(0)
                msvcrt.locking(fh.fileno(), msvcrt.LK_LOCK, 1)  # type: ignore[attr-defined]
            else:
                fcntl.flock(fh.fileno(), fcntl.LOCK_EX)
            try:
                yield
            finally:
                if os.name == "nt":
                    fh.seek(0)
                    msvcrt.locking(fh.fileno(), msvcrt.LK_UNLCK, 1)  # type: ignore[attr-defined]
                else:
                    fcntl.flock(fh.fileno(), fcntl.LOCK_UN)
        finally:
            fh.close()


def _ensure_utc(dt: datetime) -> datetime:
    return dt if dt.tzinfo is not None else dt.replace(tzinfo=timezone.utc)


HARD_MAX_CONCURRENT_POSITIONS: int = 3
HARD_MAX_TOTAL_EXPOSURE_USDT: float = 250.0
HARD_MAX_TOTAL_EXPOSURE_PCT: float = 0.25
HARD_MAX_DAILY_LOSS_USDT: float = 30.0
HARD_MAX_DAILY_LOSS_PCT: float = 0.03
HARD_MAX_BTC_CRASH_5M_DROP_PCT: float = 0.02
HARD_MAX_BTC_CRASH_15M_DROP_PCT: float = 0.035
HARD_MIN_BTC_CRASH_COOLDOWN_MINUTES: int = 30
HARD_MAX_BTC_FEED_AGE_SEC: float = 60.0


@dataclass(frozen=True)
class CorrelationLimits:
    max_concurrent_positions: int = 3
    max_total_exposure_pct: float = 0.25
    max_total_exposure_usdt: float = 250.0
    btc_crash_5m_drop_pct: float = 0.02
    btc_crash_15m_drop_pct: float = 0.035
    btc_crash_cooldown_minutes: int = 30
    btc_feed_max_age_sec: float = 60.0
    daily_loss_limit_usdt: float = 30.0
    daily_loss_limit_pct: float = 0.03
    lock_until_hour_cst: int = 8

    def __post_init__(self) -> None:
        require_int_in_range(
            "max_concurrent_positions",
            self.max_concurrent_positions,
            min_value=1,
            max_value=HARD_MAX_CONCURRENT_POSITIONS,
        )
        require_finite_float(
            "max_total_exposure_pct",
            self.max_total_exposure_pct,
            min_value=0.0,
            max_value=HARD_MAX_TOTAL_EXPOSURE_PCT,
            strict_min=True,
        )
        require_finite_float(
            "max_total_exposure_usdt",
            self.max_total_exposure_usdt,
            min_value=0.0,
            max_value=HARD_MAX_TOTAL_EXPOSURE_USDT,
            strict_min=True,
        )
        require_finite_float(
            "btc_crash_5m_drop_pct",
            self.btc_crash_5m_drop_pct,
            min_value=0.0,
            max_value=HARD_MAX_BTC_CRASH_5M_DROP_PCT,
            strict_min=True,
        )
        require_finite_float(
            "btc_crash_15m_drop_pct",
            self.btc_crash_15m_drop_pct,
            min_value=0.0,
            max_value=HARD_MAX_BTC_CRASH_15M_DROP_PCT,
            strict_min=True,
        )
        require_int_in_range(
            "btc_crash_cooldown_minutes",
            self.btc_crash_cooldown_minutes,
            min_value=HARD_MIN_BTC_CRASH_COOLDOWN_MINUTES,
        )
        require_finite_float(
            "btc_feed_max_age_sec",
            self.btc_feed_max_age_sec,
            min_value=0.0,
            max_value=HARD_MAX_BTC_FEED_AGE_SEC,
            strict_min=True,
        )
        require_finite_float(
            "daily_loss_limit_usdt",
            self.daily_loss_limit_usdt,
            min_value=0.0,
            max_value=HARD_MAX_DAILY_LOSS_USDT,
            strict_min=True,
        )
        require_finite_float(
            "daily_loss_limit_pct",
            self.daily_loss_limit_pct,
            min_value=0.0,
            max_value=HARD_MAX_DAILY_LOSS_PCT,
            strict_min=True,
        )
        require_int_in_range("lock_until_hour_cst", self.lock_until_hour_cst, min_value=0, max_value=23)

    @classmethod
    def from_yaml(cls, path: Path | str = "config/risk_limits.yaml") -> "CorrelationLimits":
        raw = yaml.safe_load(Path(path).read_text(encoding="utf-8"))
        validate_finite_yaml_tree(raw, source=str(path))
        ce = raw["correlation_and_exposure"]
        ks = raw["kill_switch"]
        return cls(
            max_concurrent_positions=require_int_in_range("correlation_and_exposure.max_concurrent_positions", ce["max_concurrent_positions"], min_value=1),
            max_total_exposure_pct=require_finite_float("correlation_and_exposure.max_total_exposure_pct", ce["max_total_exposure_pct"], min_value=0.0, max_value=1.0, strict_min=True),
            max_total_exposure_usdt=require_finite_float("correlation_and_exposure.max_total_exposure_usdt", ce["max_total_exposure_usdt"], min_value=0.0, strict_min=True),
            btc_crash_5m_drop_pct=require_finite_float("correlation_and_exposure.btc_crash_5m_drop_pct", ce["btc_crash_5m_drop_pct"], min_value=0.0, max_value=1.0, strict_min=True),
            btc_crash_15m_drop_pct=require_finite_float("correlation_and_exposure.btc_crash_15m_drop_pct", ce["btc_crash_15m_drop_pct"], min_value=0.0, max_value=1.0, strict_min=True),
            btc_crash_cooldown_minutes=require_int_in_range("correlation_and_exposure.btc_crash_cooldown_minutes", ce["btc_crash_cooldown_minutes"], min_value=1),
            btc_feed_max_age_sec=require_finite_float("correlation_and_exposure.btc_feed_max_age_sec", ce.get("btc_feed_max_age_sec", 60.0), min_value=0.0, strict_min=True),
            daily_loss_limit_usdt=require_finite_float("kill_switch.daily_loss_limit_usdt", ks["daily_loss_limit_usdt"], min_value=0.0, strict_min=True),
            daily_loss_limit_pct=require_finite_float("kill_switch.daily_loss_limit_pct", ks["daily_loss_limit_pct"], min_value=0.0, max_value=1.0, strict_min=True),
            lock_until_hour_cst=require_int_in_range("kill_switch.lock_until_hour_cst", ks["lock_until_hour_cst"], min_value=0, max_value=23),
        )


@dataclass(frozen=True)
class BtcCrashCheckResult:
    triggered: bool
    cancel_all_resting_buys: bool
    drop_5m_pct: float
    drop_15m_pct: float
    cooldown_until_utc: datetime | None
    reason: str


@dataclass(frozen=True)
class BtcFeedHealthResult:
    fresh: bool
    stalled: bool
    age_sec: float | None
    cancel_all_resting_buys: bool
    reason: str


@dataclass(frozen=True)
class KillSwitchResult:
    triggered: bool
    locked: bool
    flatten_all_and_cancel: bool
    total_daily_pnl_usdt: float
    lock_until_cst: str | None
    reason: str


@dataclass(frozen=True)
class GuardCheckResult:
    allowed: bool
    reason: str


def compute_next_unlock_cst(now_utc: datetime, unlock_hour_cst: int = 8) -> datetime:
    """Compute next day's 08:00 (UTC+8) lock expiration timestamp."""
    now_utc = _ensure_utc(now_utc)
    now_cst = now_utc.astimezone(CST)
    next_day = (now_cst + timedelta(days=1)).date()
    return datetime(next_day.year, next_day.month, next_day.day, unlock_hour_cst, 0, 0, tzinfo=CST)


CONTROL_STATE_TABLE_SQL = """
CREATE TABLE IF NOT EXISTS control_state (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    paused INTEGER NOT NULL DEFAULT 0,
    btc_cooldown_until_utc TEXT,
    updated_ts_utc TEXT NOT NULL
);
"""

EXPOSURE_RESERVATIONS_TABLE_SQL = """
CREATE TABLE IF NOT EXISTS exposure_reservations (
    reservation_id TEXT PRIMARY KEY,
    symbol TEXT NOT NULL,
    reserved_notional_usdt REAL NOT NULL,
    initial_notional_usdt REAL NOT NULL,
    filled_notional_usdt REAL NOT NULL DEFAULT 0.0,
    state TEXT NOT NULL DEFAULT 'PENDING',
    created_ts_utc TEXT NOT NULL,
    expires_at_utc TEXT NOT NULL,
    updated_ts_utc TEXT NOT NULL,
    release_reason TEXT
);
"""

EXPOSURE_RESERVATION_EVENTS_TABLE_SQL = """
CREATE TABLE IF NOT EXISTS exposure_reservation_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    reservation_id TEXT NOT NULL,
    symbol TEXT NOT NULL,
    event_type TEXT NOT NULL,
    delta_notional_usdt REAL NOT NULL,
    remaining_notional_usdt REAL NOT NULL,
    reason TEXT NOT NULL,
    ts_utc TEXT NOT NULL
);
"""

DAILY_REALIZED_PNL_LEDGER_TABLE_SQL = """
CREATE TABLE IF NOT EXISTS daily_realized_pnl_ledger (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    trade_date_cst TEXT NOT NULL,
    ts_utc TEXT NOT NULL,
    pnl_usdt REAL NOT NULL,
    source TEXT NOT NULL,
    reference_id TEXT,
    cumulative_daily_pnl_usdt REAL NOT NULL
);
"""

_ACTIVE_RESERVATION_STATES = ("PENDING", "CONSUMED_RESTING", "PARTIAL")


class CorrelationGuard:
    """
    Fail-closed guard enforcing:
      - 3-symbol concurrency & $250U exposure cap with cross-process locked SQLite reservations
        (partial-fill resting remainder retained until order terminal, with expiry & release audit log),
      - BTC feed freshness strictly by receipt time (recording event/receipt deviation) & stall cancel,
      - BTC 5m/15m crash cooldown persisted across restarts,
      - Persistent CST daily realized PnL ledger (PRAGMA synchronous=FULL) & -$30U kill switch.
    """

    def __init__(
        self,
        limits: CorrelationLimits,
        db_path: Path | str | None = None,
        *,
        require_fresh_btc_feed: bool = True,
    ) -> None:
        if db_path is None:
            raise ValueError(
                "CorrelationGuard requires a persistent db_path (SQLite WAL) so kill-switch, "
                "exposure reservations, cooldown, and daily realized PnL survive restarts."
            )
        self.limits = limits
        self.db_path = Path(db_path)
        self._lock_path = self.db_path.with_suffix(self.db_path.suffix + ".exposure.lock")
        self.require_fresh_btc_feed = bool(require_fresh_btc_feed)

        self._btc_prices: deque[tuple[datetime, float]] = deque()
        self.last_btc_event_utc: datetime | None = None
        self.last_btc_received_utc: datetime | None = None
        self.last_btc_tick_utc: datetime | None = None
        self.last_btc_clock_skew_sec: float | None = None
        self.btc_clock_skew_events: deque[dict[str, Any]] = deque(maxlen=200)

        self.btc_cooldown_until_utc: datetime | None = None
        self.kill_switch_locked: bool = False
        self.lock_until_cst: datetime | None = None
        self._paused: bool = False
        self._daily_pnl_date_cst: str | None = None
        self._daily_realized_pnl_usdt: float = 0.0

        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_db()
        self._load_kill_switch_state()
        self._load_control_state()
        self._load_daily_realized_pnl(datetime.now(timezone.utc))

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path, timeout=15.0, isolation_level=None)
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA synchronous=FULL;")
        conn.execute("PRAGMA busy_timeout=10000;")
        return conn

    def _init_db(self) -> None:
        with _cross_process_lock(self._lock_path):
            conn = self._connect()
            try:
                conn.execute("BEGIN IMMEDIATE;")
                conn.execute(ACCOUNT_STATE_TABLE_SQL)
                conn.execute(CONTROL_STATE_TABLE_SQL)
                conn.execute(EXPOSURE_RESERVATIONS_TABLE_SQL)
                conn.execute(EXPOSURE_RESERVATION_EVENTS_TABLE_SQL)
                conn.execute(DAILY_REALIZED_PNL_LEDGER_TABLE_SQL)
                conn.execute(
                    "CREATE INDEX IF NOT EXISTS idx_daily_pnl_date ON daily_realized_pnl_ledger(trade_date_cst);"
                )
                conn.execute(
                    "CREATE UNIQUE INDEX IF NOT EXISTS idx_daily_pnl_ref ON daily_realized_pnl_ledger(reference_id) "
                    "WHERE reference_id IS NOT NULL;"
                )
                conn.execute("COMMIT;")
            except Exception:
                if conn.in_transaction:
                    conn.execute("ROLLBACK;")
                raise
            finally:
                conn.close()

    def _load_kill_switch_state(self) -> None:
        conn = self._connect()
        try:
            row = conn.execute(
                "SELECT daily_kill_switch_locked, lock_until_cst "
                "FROM account_state ORDER BY id DESC LIMIT 1"
            ).fetchone()
        finally:
            conn.close()
        if row is not None:
            self.kill_switch_locked = bool(int(row[0]))
            self.lock_until_cst = datetime.fromisoformat(row[1]) if row[1] else None

    def _load_control_state(self) -> None:
        conn = self._connect()
        try:
            row = conn.execute(
                "SELECT paused, btc_cooldown_until_utc FROM control_state WHERE id = 1"
            ).fetchone()
        finally:
            conn.close()
        if row is not None:
            self._paused = bool(int(row[0]))
            self.btc_cooldown_until_utc = datetime.fromisoformat(row[1]) if row[1] else None

    def _load_daily_realized_pnl(self, now_utc: datetime) -> float:
        now_utc = _ensure_utc(now_utc)
        day_cst = now_utc.astimezone(CST).date().isoformat()
        conn = self._connect()
        try:
            row = conn.execute(
                "SELECT COALESCE(SUM(pnl_usdt), 0.0) FROM daily_realized_pnl_ledger WHERE trade_date_cst = ?",
                (day_cst,),
            ).fetchone()
        finally:
            conn.close()
        total = round(float(row[0] or 0.0), 6) if row is not None else 0.0
        self._daily_pnl_date_cst = day_cst
        self._daily_realized_pnl_usdt = total
        return total

    def _persist_control_state(self, now_utc: datetime) -> None:
        ts = _ensure_utc(now_utc).astimezone(timezone.utc).isoformat()
        cd = (
            self.btc_cooldown_until_utc.astimezone(timezone.utc).isoformat()
            if self.btc_cooldown_until_utc is not None
            else None
        )
        with _cross_process_lock(self._lock_path):
            conn = self._connect()
            try:
                conn.execute("BEGIN IMMEDIATE;")
                conn.execute(
                    """
                    INSERT INTO control_state (id, paused, btc_cooldown_until_utc, updated_ts_utc)
                    VALUES (1, ?, ?, ?)
                    ON CONFLICT(id) DO UPDATE SET
                        paused = excluded.paused,
                        btc_cooldown_until_utc = excluded.btc_cooldown_until_utc,
                        updated_ts_utc = excluded.updated_ts_utc
                    """,
                    (1 if self._paused else 0, cd, ts),
                )
                conn.execute("COMMIT;")
            except Exception:
                if conn.in_transaction:
                    conn.execute("ROLLBACK;")
                raise
            finally:
                conn.close()

    def set_paused(self, paused: bool, now_utc: datetime | None = None) -> None:
        ref = _ensure_utc(now_utc or datetime.now(timezone.utc))
        self._paused = bool(paused)
        self._persist_control_state(ref)

    def is_paused(self) -> bool:
        self._load_control_state()
        return self._paused

    def _persist_account_state_in_tx(
        self,
        conn: sqlite3.Connection,
        *,
        now_utc: datetime,
        daily_pnl_usdt: float,
        locked: bool,
        lock_until_cst: datetime | None,
        equity_usdt: float = 1000.0,
    ) -> None:
        safe_pnl = float(daily_pnl_usdt) if math.isfinite(daily_pnl_usdt) else -999_999.0
        safe_eq = float(equity_usdt) if math.isfinite(equity_usdt) else 0.0
        prev = conn.execute(
            "SELECT equity_usdt, allowed_order_cap_usdt FROM account_state ORDER BY id DESC LIMIT 1"
        ).fetchone()
        eq = float(prev[0]) if prev else safe_eq
        cap = float(prev[1]) if prev else 20.0
        conn.execute(
            """
            INSERT INTO account_state (
                ts_utc, equity_usdt, allowed_order_cap_usdt,
                daily_realized_pnl, daily_kill_switch_locked, lock_until_cst
            ) VALUES (?, ?, ?, ?, ?, ?)
            """,
            (
                _ensure_utc(now_utc).astimezone(timezone.utc).isoformat(),
                eq,
                cap,
                safe_pnl,
                1 if locked else 0,
                lock_until_cst.isoformat() if lock_until_cst else None,
            ),
        )

    def _persist_kill_switch(
        self,
        now_utc: datetime,
        daily_pnl_usdt: float,
        locked: bool,
        lock_until_cst: datetime | None,
        equity_usdt: float = 1000.0,
    ) -> None:
        with _cross_process_lock(self._lock_path):
            conn = self._connect()
            try:
                conn.execute("BEGIN IMMEDIATE;")
                self._persist_account_state_in_tx(
                    conn,
                    now_utc=now_utc,
                    daily_pnl_usdt=daily_pnl_usdt,
                    locked=locked,
                    lock_until_cst=lock_until_cst,
                    equity_usdt=equity_usdt,
                )
                conn.execute("COMMIT;")
            except Exception:
                if conn.in_transaction:
                    conn.execute("ROLLBACK;")
                raise
            finally:
                conn.close()

    def record_realized_pnl(
        self,
        pnl_usdt: float,
        now_utc: datetime,
        *,
        source: str = "trade_exit",
        reference_id: str | None = None,
    ) -> float:
        """
        Persistently accumulate CST trading-day realized PnL in SQLite WAL (synchronous=FULL).
        Automatically resets at 00:00 CST and survives process restarts.
        Idempotent when a non-None reference_id is supplied (prevents double-booking).
        """
        if not math.isfinite(pnl_usdt):
            raise ValueError(f"Realized PnL must be finite, got {pnl_usdt}")
        now_utc = _ensure_utc(now_utc)
        day_cst = now_utc.astimezone(CST).date().isoformat()
        ts_str = now_utc.astimezone(timezone.utc).isoformat()
        ref_clean = str(reference_id).strip() if reference_id is not None and str(reference_id).strip() else None

        with _cross_process_lock(self._lock_path):
            conn = self._connect()
            try:
                conn.execute("BEGIN IMMEDIATE;")
                if ref_clean is not None:
                    existing = conn.execute(
                        "SELECT id FROM daily_realized_pnl_ledger WHERE reference_id = ?",
                        (ref_clean,),
                    ).fetchone()
                    if existing is not None:
                        cur_row = conn.execute(
                            "SELECT COALESCE(SUM(pnl_usdt), 0.0) FROM daily_realized_pnl_ledger WHERE trade_date_cst = ?",
                            (day_cst,),
                        ).fetchone()
                        cur_total = round(float(cur_row[0] or 0.0), 6) if cur_row else 0.0
                        conn.execute("COMMIT;")
                        self._daily_pnl_date_cst = day_cst
                        self._daily_realized_pnl_usdt = cur_total
                        return cur_total

                prev_row = conn.execute(
                    "SELECT COALESCE(SUM(pnl_usdt), 0.0) FROM daily_realized_pnl_ledger WHERE trade_date_cst = ?",
                    (day_cst,),
                ).fetchone()
                prev_sum = float(prev_row[0] or 0.0) if prev_row else 0.0
                new_cum = round(prev_sum + float(pnl_usdt), 6)
                conn.execute(
                    """
                    INSERT INTO daily_realized_pnl_ledger (
                        trade_date_cst, ts_utc, pnl_usdt, source, reference_id, cumulative_daily_pnl_usdt
                    ) VALUES (?, ?, ?, ?, ?, ?)
                    """,
                    (day_cst, ts_str, float(pnl_usdt), str(source), ref_clean, new_cum),
                )
                # Keep account_state synchronized without altering existing kill-switch lock
                ks_row = conn.execute(
                    "SELECT daily_kill_switch_locked, lock_until_cst FROM account_state ORDER BY id DESC LIMIT 1"
                ).fetchone()
                cur_locked = bool(int(ks_row[0])) if ks_row else self.kill_switch_locked
                cur_until = datetime.fromisoformat(ks_row[1]) if (ks_row and ks_row[1]) else self.lock_until_cst
                self._persist_account_state_in_tx(
                    conn,
                    now_utc=now_utc,
                    daily_pnl_usdt=new_cum,
                    locked=cur_locked,
                    lock_until_cst=cur_until,
                )
                conn.execute("COMMIT;")
            except Exception:
                if conn.in_transaction:
                    conn.execute("ROLLBACK;")
                raise
            finally:
                conn.close()

        self._daily_pnl_date_cst = day_cst
        self._daily_realized_pnl_usdt = new_cum
        return new_cum

    def current_daily_realized_pnl(self, now_utc: datetime) -> float:
        """Read persistent CST trading-day realized PnL sum from SQLite (survives restarts)."""
        return self._load_daily_realized_pnl(now_utc)

    # ------------------------------------------------------------------
    # S5-1: Cross-process locked exposure reservations & partial fills
    # ------------------------------------------------------------------

    def _expire_stale_reservations_in_tx(self, conn: sqlite3.Connection, now_utc: datetime) -> list[str]:
        now_utc = _ensure_utc(now_utc)
        now_iso = now_utc.astimezone(timezone.utc).isoformat()
        rows = conn.execute(
            """
            SELECT reservation_id, symbol, reserved_notional_usdt, expires_at_utc
            FROM exposure_reservations
            WHERE state IN ('PENDING', 'CONSUMED_RESTING', 'PARTIAL')
            """
        ).fetchall()
        expired_ids: list[str] = []
        for rid, sym, rem_notional, exp_iso in rows:
            exp_dt = _ensure_utc(datetime.fromisoformat(str(exp_iso)))
            if now_utc > exp_dt:
                conn.execute(
                    """
                    UPDATE exposure_reservations
                    SET reserved_notional_usdt = 0.0,
                        state = 'EXPIRED',
                        updated_ts_utc = ?,
                        release_reason = 'expired'
                    WHERE reservation_id = ?
                    """,
                    (now_iso, str(rid)),
                )
                conn.execute(
                    """
                    INSERT INTO exposure_reservation_events (
                        reservation_id, symbol, event_type, delta_notional_usdt,
                        remaining_notional_usdt, reason, ts_utc
                    ) VALUES (?, ?, 'EXPIRED', ?, 0.0, 'expired', ?)
                    """,
                    (str(rid), str(sym), -float(rem_notional), now_iso),
                )
                expired_ids.append(str(rid))
        return expired_ids

    def expire_stale_reservations(self, now_utc: datetime) -> list[str]:
        now_utc = _ensure_utc(now_utc)
        with _cross_process_lock(self._lock_path):
            conn = self._connect()
            try:
                conn.execute("BEGIN IMMEDIATE;")
                expired = self._expire_stale_reservations_in_tx(conn, now_utc)
                conn.execute("COMMIT;")
                return expired
            except Exception:
                if conn.in_transaction:
                    conn.execute("ROLLBACK;")
                raise
            finally:
                conn.close()

    def _active_reservations_in_tx(self, conn: sqlite3.Connection) -> dict[str, dict[str, Any]]:
        rows = conn.execute(
            """
            SELECT reservation_id, symbol, reserved_notional_usdt, initial_notional_usdt,
                   filled_notional_usdt, state, expires_at_utc
            FROM exposure_reservations
            WHERE state IN ('PENDING', 'CONSUMED_RESTING', 'PARTIAL')
              AND reserved_notional_usdt > 1e-12
            """
        ).fetchall()
        return {
            str(r[0]): {
                "reservation_id": str(r[0]),
                "symbol": str(r[1]),
                "reserved_notional_usdt": float(r[2]),
                "initial_notional_usdt": float(r[3]),
                "filled_notional_usdt": float(r[4]),
                "state": str(r[5]),
                "expires_at_utc": str(r[6]),
            }
            for r in rows
        }

    def get_active_reservations(self, now_utc: datetime) -> dict[str, dict[str, Any]]:
        now_utc = _ensure_utc(now_utc)
        with _cross_process_lock(self._lock_path):
            conn = self._connect()
            try:
                conn.execute("BEGIN IMMEDIATE;")
                self._expire_stale_reservations_in_tx(conn, now_utc)
                res = self._active_reservations_in_tx(conn)
                conn.execute("COMMIT;")
                return res
            except Exception:
                if conn.in_transaction:
                    conn.execute("ROLLBACK;")
                raise
            finally:
                conn.close()

    def get_reservation_events(self, reservation_id: str | None = None) -> list[dict[str, Any]]:
        conn = self._connect()
        try:
            if reservation_id is not None:
                rows = conn.execute(
                    """
                    SELECT reservation_id, symbol, event_type, delta_notional_usdt,
                           remaining_notional_usdt, reason, ts_utc
                    FROM exposure_reservation_events
                    WHERE reservation_id = ?
                    ORDER BY id ASC
                    """,
                    (str(reservation_id),),
                ).fetchall()
            else:
                rows = conn.execute(
                    """
                    SELECT reservation_id, symbol, event_type, delta_notional_usdt,
                           remaining_notional_usdt, reason, ts_utc
                    FROM exposure_reservation_events
                    ORDER BY id ASC
                    """
                ).fetchall()
        finally:
            conn.close()
        return [
            {
                "reservation_id": str(r[0]),
                "symbol": str(r[1]),
                "event_type": str(r[2]),
                "delta_notional_usdt": float(r[3]),
                "remaining_notional_usdt": float(r[4]),
                "reason": str(r[5]),
                "ts_utc": str(r[6]),
            }
            for r in rows
        ]

    def reserve_exposure(
        self,
        reservation_id: str,
        symbol: str,
        notional_usdt: float,
        now_utc: datetime,
        *,
        ttl_sec: float = 15.0,
    ) -> None:
        if not math.isfinite(notional_usdt) or notional_usdt <= 0.0:
            raise ValueError(f"Reservation notional must be finite and positive, got {notional_usdt}")
        now_utc = _ensure_utc(now_utc)
        sym = symbol.upper().strip()
        exp = now_utc + timedelta(seconds=max(1.0, float(ttl_sec)))
        now_iso = now_utc.astimezone(timezone.utc).isoformat()
        exp_iso = exp.astimezone(timezone.utc).isoformat()

        with _cross_process_lock(self._lock_path):
            conn = self._connect()
            try:
                conn.execute("BEGIN IMMEDIATE;")
                self._expire_stale_reservations_in_tx(conn, now_utc)
                conn.execute(
                    """
                    INSERT OR REPLACE INTO exposure_reservations (
                        reservation_id, symbol, reserved_notional_usdt, initial_notional_usdt,
                        filled_notional_usdt, state, created_ts_utc, expires_at_utc, updated_ts_utc, release_reason
                    ) VALUES (?, ?, ?, ?, 0.0, 'PENDING', ?, ?, ?, NULL)
                    """,
                    (reservation_id, sym, float(notional_usdt), float(notional_usdt), now_iso, exp_iso, now_iso),
                )
                conn.execute(
                    """
                    INSERT INTO exposure_reservation_events (
                        reservation_id, symbol, event_type, delta_notional_usdt,
                        remaining_notional_usdt, reason, ts_utc
                    ) VALUES (?, ?, 'RESERVED', ?, ?, 'approved_pending_submit', ?)
                    """,
                    (reservation_id, sym, float(notional_usdt), float(notional_usdt), now_iso),
                )
                conn.execute("COMMIT;")
            except Exception:
                if conn.in_transaction:
                    conn.execute("ROLLBACK;")
                raise
            finally:
                conn.close()

    def mark_reservation_consumed(
        self,
        reservation_id: str,
        now_utc: datetime,
        *,
        order_expires_at_utc: datetime | None = None,
    ) -> None:
        """
        Transition an approved reservation from PENDING -> CONSUMED_RESTING without releasing exposure.
        Resting order notional remains reserved until partial/full fill or terminal cancel/expiry.
        """
        now_utc = _ensure_utc(now_utc)
        now_iso = now_utc.astimezone(timezone.utc).isoformat()
        with _cross_process_lock(self._lock_path):
            conn = self._connect()
            try:
                conn.execute("BEGIN IMMEDIATE;")
                row = conn.execute(
                    """
                    SELECT symbol, reserved_notional_usdt, state, expires_at_utc
                    FROM exposure_reservations
                    WHERE reservation_id = ?
                    """,
                    (reservation_id,),
                ).fetchone()
                if row is not None and str(row[2]) in _ACTIVE_RESERVATION_STATES:
                    sym = str(row[0])
                    rem = float(row[1])
                    new_exp_iso = (
                        _ensure_utc(order_expires_at_utc).astimezone(timezone.utc).isoformat()
                        if order_expires_at_utc is not None
                        else str(row[3])
                    )
                    conn.execute(
                        """
                        UPDATE exposure_reservations
                        SET state = 'CONSUMED_RESTING',
                            expires_at_utc = ?,
                            updated_ts_utc = ?
                        WHERE reservation_id = ?
                        """,
                        (new_exp_iso, now_iso, reservation_id),
                    )
                    conn.execute(
                        """
                        INSERT INTO exposure_reservation_events (
                            reservation_id, symbol, event_type, delta_notional_usdt,
                            remaining_notional_usdt, reason, ts_utc
                        ) VALUES (?, ?, 'CONSUMED', 0.0, ?, 'order_resting_exposure_retained', ?)
                        """,
                        (reservation_id, sym, rem, now_iso),
                    )
                conn.execute("COMMIT;")
            except Exception:
                if conn.in_transaction:
                    conn.execute("ROLLBACK;")
                raise
            finally:
                conn.close()

    def record_partial_fill(
        self,
        reservation_id: str,
        filled_notional_usdt: float,
        now_utc: datetime,
    ) -> float:
        """
        Reduce resting reservation by the newly filled notional (which moves into active_positions_notional).
        The unfilled resting remainder stays reserved until full fill or cancel/terminal.
        Returns remaining reserved notional.
        """
        if not math.isfinite(filled_notional_usdt) or filled_notional_usdt <= 0.0:
            raise ValueError(f"filled_notional_usdt must be finite and positive, got {filled_notional_usdt}")
        now_utc = _ensure_utc(now_utc)
        now_iso = now_utc.astimezone(timezone.utc).isoformat()

        with _cross_process_lock(self._lock_path):
            conn = self._connect()
            try:
                conn.execute("BEGIN IMMEDIATE;")
                row = conn.execute(
                    """
                    SELECT symbol, reserved_notional_usdt, filled_notional_usdt, state
                    FROM exposure_reservations
                    WHERE reservation_id = ?
                    """,
                    (reservation_id,),
                ).fetchone()
                if row is None or str(row[3]) not in _ACTIVE_RESERVATION_STATES:
                    conn.execute("COMMIT;")
                    return 0.0

                sym = str(row[0])
                cur_rem = float(row[1])
                cur_filled = float(row[2])
                delta = min(cur_rem, float(filled_notional_usdt))
                new_rem = max(0.0, round(cur_rem - delta, 8))
                new_filled = round(cur_filled + delta, 8)

                if new_rem <= 1e-9:
                    conn.execute(
                        """
                        UPDATE exposure_reservations
                        SET reserved_notional_usdt = 0.0,
                            filled_notional_usdt = ?,
                            state = 'RELEASED',
                            updated_ts_utc = ?,
                            release_reason = 'fully_filled'
                        WHERE reservation_id = ?
                        """,
                        (new_filled, now_iso, reservation_id),
                    )
                    conn.execute(
                        """
                        INSERT INTO exposure_reservation_events (
                            reservation_id, symbol, event_type, delta_notional_usdt,
                            remaining_notional_usdt, reason, ts_utc
                        ) VALUES (?, ?, 'PARTIAL_FILL', ?, 0.0, 'fully_filled', ?)
                        """,
                        (reservation_id, sym, -delta, now_iso),
                    )
                    conn.execute(
                        """
                        INSERT INTO exposure_reservation_events (
                            reservation_id, symbol, event_type, delta_notional_usdt,
                            remaining_notional_usdt, reason, ts_utc
                        ) VALUES (?, ?, 'RELEASED', 0.0, 0.0, 'fully_filled', ?)
                        """,
                        (reservation_id, sym, now_iso),
                    )
                    new_rem = 0.0
                else:
                    conn.execute(
                        """
                        UPDATE exposure_reservations
                        SET reserved_notional_usdt = ?,
                            filled_notional_usdt = ?,
                            state = 'PARTIAL',
                            updated_ts_utc = ?
                        WHERE reservation_id = ?
                        """,
                        (new_rem, new_filled, now_iso, reservation_id),
                    )
                    conn.execute(
                        """
                        INSERT INTO exposure_reservation_events (
                            reservation_id, symbol, event_type, delta_notional_usdt,
                            remaining_notional_usdt, reason, ts_utc
                        ) VALUES (?, ?, 'PARTIAL_FILL', ?, ?, 'resting_remainder_retained', ?)
                        """,
                        (reservation_id, sym, -delta, new_rem, now_iso),
                    )
                conn.execute("COMMIT;")
                return new_rem
            except Exception:
                if conn.in_transaction:
                    conn.execute("ROLLBACK;")
                raise
            finally:
                conn.close()

    def release_reservation(
        self,
        reservation_id: str,
        *,
        reason: str = "released",
        now_utc: datetime | None = None,
    ) -> None:
        now_dt = _ensure_utc(now_utc or datetime.now(timezone.utc))
        now_iso = now_dt.astimezone(timezone.utc).isoformat()
        with _cross_process_lock(self._lock_path):
            conn = self._connect()
            try:
                conn.execute("BEGIN IMMEDIATE;")
                row = conn.execute(
                    """
                    SELECT symbol, reserved_notional_usdt, state
                    FROM exposure_reservations
                    WHERE reservation_id = ?
                    """,
                    (reservation_id,),
                ).fetchone()
                if row is not None and str(row[2]) in _ACTIVE_RESERVATION_STATES:
                    sym = str(row[0])
                    rem = float(row[1])
                    conn.execute(
                        """
                        UPDATE exposure_reservations
                        SET reserved_notional_usdt = 0.0,
                            state = 'RELEASED',
                            updated_ts_utc = ?,
                            release_reason = ?
                        WHERE reservation_id = ?
                        """,
                        (now_iso, str(reason), reservation_id),
                    )
                    conn.execute(
                        """
                        INSERT INTO exposure_reservation_events (
                            reservation_id, symbol, event_type, delta_notional_usdt,
                            remaining_notional_usdt, reason, ts_utc
                        ) VALUES (?, ?, 'RELEASED', ?, 0.0, ?, ?)
                        """,
                        (reservation_id, sym, -rem, str(reason), now_iso),
                    )
                conn.execute("COMMIT;")
            except Exception:
                if conn.in_transaction:
                    conn.execute("ROLLBACK;")
                raise
            finally:
                conn.close()

    # ------------------------------------------------------------------
    # S5-4: BTC price, receipt-time freshness, skew recording & stall
    # ------------------------------------------------------------------

    def record_btc_price(
        self,
        price: float,
        ts_utc: datetime,
        *,
        received_at_utc: datetime | None = None,
    ) -> BtcCrashCheckResult:
        """
        Record a BTCUSDT price tick and evaluate 5m (>2.0%) & 15m (>3.5%) drop circuit breakers.
        Freshness is ALWAYS judged by received_at_utc (receipt time), NOT event time.
        Records event-vs-receipt clock skew when received_at_utc differs from ts_utc.
        Fail-closed on non-finite or non-positive prices.
        """
        if not math.isfinite(price) or price <= 0.0:
            raise ValueError(f"BTC price must be finite and positive, got {price}")
        event_ts = _ensure_utc(ts_utc)
        receipt_ts = _ensure_utc(received_at_utc) if received_at_utc is not None else event_ts
        skew_sec = (receipt_ts - event_ts).total_seconds()

        self.last_btc_event_utc = event_ts
        self.last_btc_received_utc = receipt_ts
        self.last_btc_tick_utc = receipt_ts
        self.last_btc_clock_skew_sec = skew_sec

        if received_at_utc is not None and abs(skew_sec) > 1e-6:
            skew_entry = {
                "event_ts_utc": event_ts.astimezone(timezone.utc).isoformat(),
                "received_at_utc": receipt_ts.astimezone(timezone.utc).isoformat(),
                "skew_sec": round(skew_sec, 6),
            }
            self.btc_clock_skew_events.append(skew_entry)
            if abs(skew_sec) > 5.0:
                logger.warning(
                    "BTC feed event/receipt time deviation detected: skew=%.2fs (event=%s, received=%s)",
                    skew_sec,
                    skew_entry["event_ts_utc"],
                    skew_entry["received_at_utc"],
                )

        self._btc_prices.append((receipt_ts, float(price)))
        cutoff_15m = receipt_ts - timedelta(minutes=15)
        while self._btc_prices and self._btc_prices[0][0] < cutoff_15m:
            self._btc_prices.popleft()

        cutoff_5m = receipt_ts - timedelta(minutes=5)
        high_5m = max((p for t, p in self._btc_prices if t >= cutoff_5m), default=price)
        high_15m = max((p for _, p in self._btc_prices), default=price)

        drop_5m = (high_5m - price) / high_5m if high_5m > 0 else 0.0
        drop_15m = (high_15m - price) / high_15m if high_15m > 0 else 0.0

        triggered_5m = drop_5m > self.limits.btc_crash_5m_drop_pct
        triggered_15m = drop_15m > self.limits.btc_crash_15m_drop_pct

        if triggered_5m or triggered_15m:
            self.btc_cooldown_until_utc = receipt_ts + timedelta(minutes=self.limits.btc_crash_cooldown_minutes)
            self._persist_control_state(receipt_ts)
            reason = (
                f"btc_crash_5m_drop ({drop_5m:.4f} > {self.limits.btc_crash_5m_drop_pct})"
                if triggered_5m
                else f"btc_crash_15m_drop ({drop_15m:.4f} > {self.limits.btc_crash_15m_drop_pct})"
            )
            return BtcCrashCheckResult(
                triggered=True,
                cancel_all_resting_buys=True,
                drop_5m_pct=drop_5m,
                drop_15m_pct=drop_15m,
                cooldown_until_utc=self.btc_cooldown_until_utc,
                reason=reason,
            )

        cooldown_active = self.is_btc_cooldown_active(receipt_ts)
        return BtcCrashCheckResult(
            triggered=False,
            cancel_all_resting_buys=cooldown_active,
            drop_5m_pct=drop_5m,
            drop_15m_pct=drop_15m,
            cooldown_until_utc=self.btc_cooldown_until_utc,
            reason="btc_cooldown_active_enforce_cancel" if cooldown_active else "ok",
        )

    def is_btc_cooldown_active(self, now_utc: datetime) -> bool:
        self._load_control_state()
        if self.btc_cooldown_until_utc is None:
            return False
        now_utc = _ensure_utc(now_utc)
        return now_utc < self.btc_cooldown_until_utc

    def is_btc_feed_fresh(self, now_utc: datetime) -> bool:
        """Judge BTC feed freshness strictly by receipt timestamp (last_btc_received_utc)."""
        if self.last_btc_received_utc is None:
            return False
        now_utc = _ensure_utc(now_utc)
        age = (now_utc - self.last_btc_received_utc).total_seconds()
        return -30.0 <= age <= self.limits.btc_feed_max_age_sec

    def check_btc_feed_stall(self, now_utc: datetime) -> BtcFeedHealthResult:
        """
        Evaluate whether BTC feed has stalled beyond btc_feed_max_age_sec (default 60s)
        and therefore requires actively canceling resting buys and blocking new entries.
        """
        now_utc = _ensure_utc(now_utc)
        if self.last_btc_received_utc is None:
            return BtcFeedHealthResult(
                fresh=False,
                stalled=True,
                age_sec=None,
                cancel_all_resting_buys=True,
                reason="btc_feed_missing_cancel_resting",
            )
        age = (now_utc - self.last_btc_received_utc).total_seconds()
        if age > self.limits.btc_feed_max_age_sec:
            return BtcFeedHealthResult(
                fresh=False,
                stalled=True,
                age_sec=age,
                cancel_all_resting_buys=True,
                reason=f"btc_feed_stalled_cancel_resting (age={age:.1f}s > {self.limits.btc_feed_max_age_sec:.1f}s)",
            )
        if age < -30.0:
            return BtcFeedHealthResult(
                fresh=False,
                stalled=True,
                age_sec=age,
                cancel_all_resting_buys=True,
                reason=f"btc_feed_clock_anomaly_cancel_resting (age={age:.1f}s < -30.0s)",
            )
        return BtcFeedHealthResult(
            fresh=True,
            stalled=False,
            age_sec=age,
            cancel_all_resting_buys=False,
            reason="ok",
        )

    def is_kill_switch_locked(self, now_utc: datetime) -> bool:
        self._load_kill_switch_state()
        if not self.kill_switch_locked:
            return False
        if self.lock_until_cst is None:
            return True
        now_utc = _ensure_utc(now_utc)
        if now_utc.astimezone(CST) >= self.lock_until_cst:
            self.kill_switch_locked = False
            self.lock_until_cst = None
            return False
        return True

    def evaluate_daily_loss(
        self,
        daily_realized_pnl_usdt: float,
        unrealized_pnl_usdt: float,
        equity_usdt: float,
        now_utc: datetime,
    ) -> KillSwitchResult:
        """
        Check if realized + unrealized PnL breached -$30U (-3%) daily kill switch.
        Fail-closed:
          - Any NaN/Inf input immediately locks kill switch and demands flatten+cancel.
          - Always incorporates persisted CST daily realized PnL from SQLite (cannot reset on restart).
          - Even when ALREADY locked (including after restart), returns flatten_all_and_cancel=True.
        """
        now_utc = _ensure_utc(now_utc)

        if not (
            math.isfinite(daily_realized_pnl_usdt)
            and math.isfinite(unrealized_pnl_usdt)
            and math.isfinite(equity_usdt)
        ):
            self.kill_switch_locked = True
            self.lock_until_cst = compute_next_unlock_cst(now_utc, self.limits.lock_until_hour_cst)
            self._persist_kill_switch(
                now_utc=now_utc,
                daily_pnl_usdt=-self.limits.daily_loss_limit_usdt,
                locked=True,
                lock_until_cst=self.lock_until_cst,
                equity_usdt=0.0,
            )
            return KillSwitchResult(
                triggered=True,
                locked=True,
                flatten_all_and_cancel=True,
                total_daily_pnl_usdt=float("-inf"),
                lock_until_cst=self.lock_until_cst.isoformat(),
                reason="non_finite_pnl_or_equity_fail_closed",
            )

        persisted_realized = self.current_daily_realized_pnl(now_utc)
        effective_realized = min(float(daily_realized_pnl_usdt), persisted_realized)
        total_pnl = round(effective_realized + float(unrealized_pnl_usdt), 6)
        loss_threshold = min(
            self.limits.daily_loss_limit_usdt,
            max(0.0, float(equity_usdt)) * self.limits.daily_loss_limit_pct,
        )

        if self.is_kill_switch_locked(now_utc):
            return KillSwitchResult(
                triggered=False,
                locked=True,
                flatten_all_and_cancel=True,
                total_daily_pnl_usdt=total_pnl,
                lock_until_cst=self.lock_until_cst.isoformat() if self.lock_until_cst else None,
                reason="already_locked_reconfirm_flat",
            )

        if total_pnl <= -loss_threshold + 1e-9:
            self.kill_switch_locked = True
            self.lock_until_cst = compute_next_unlock_cst(now_utc, self.limits.lock_until_hour_cst)
            self._persist_kill_switch(
                now_utc=now_utc,
                daily_pnl_usdt=total_pnl,
                locked=True,
                lock_until_cst=self.lock_until_cst,
                equity_usdt=equity_usdt,
            )
            return KillSwitchResult(
                triggered=True,
                locked=True,
                flatten_all_and_cancel=True,
                total_daily_pnl_usdt=total_pnl,
                lock_until_cst=self.lock_until_cst.isoformat(),
                reason=f"daily_loss_limit_breached ({total_pnl:.2f} <= -{loss_threshold:.2f})",
            )

        return KillSwitchResult(
            triggered=False,
            locked=False,
            flatten_all_and_cancel=False,
            total_daily_pnl_usdt=total_pnl,
            lock_until_cst=None,
            reason="ok",
        )

    def force_manual_kill_lock(self, now_utc: datetime, reason: str = "manual_discord_kill") -> KillSwitchResult:
        """Manually engage the kill switch (e.g., via Discord /kill or Watchdog), preserving daily PnL."""
        now_utc = _ensure_utc(now_utc)
        persisted_pnl = self.current_daily_realized_pnl(now_utc)
        self.kill_switch_locked = True
        self.lock_until_cst = compute_next_unlock_cst(now_utc, self.limits.lock_until_hour_cst)
        self._persist_kill_switch(
            now_utc=now_utc,
            daily_pnl_usdt=persisted_pnl,
            locked=True,
            lock_until_cst=self.lock_until_cst,
        )
        return KillSwitchResult(
            triggered=True,
            locked=True,
            flatten_all_and_cancel=True,
            total_daily_pnl_usdt=persisted_pnl,
            lock_until_cst=self.lock_until_cst.isoformat(),
            reason=reason,
        )

    def _evaluate_entry_in_tx(
        self,
        conn: sqlite3.Connection,
        *,
        symbol: str,
        new_notional_usdt: float,
        active_positions_notional: Mapping[str, float],
        equity_usdt: float,
        now_utc: datetime,
        resting_orders_notional: Mapping[str, float] | None = None,
    ) -> GuardCheckResult:
        now_utc = _ensure_utc(now_utc)

        if not (math.isfinite(new_notional_usdt) and math.isfinite(equity_usdt)):
            return GuardCheckResult(allowed=False, reason="non_finite_notional_or_equity_fail_closed")
        if new_notional_usdt <= 0.0 or equity_usdt <= 0.0:
            return GuardCheckResult(allowed=False, reason="non_positive_notional_or_equity")

        sym = symbol.upper().strip()
        if not sym:
            return GuardCheckResult(allowed=False, reason="empty_symbol")

        # Read kill-switch & control state consistently inside the locked transaction
        ks_row = conn.execute(
            "SELECT daily_kill_switch_locked, lock_until_cst FROM account_state ORDER BY id DESC LIMIT 1"
        ).fetchone()
        if ks_row is not None:
            self.kill_switch_locked = bool(int(ks_row[0]))
            self.lock_until_cst = datetime.fromisoformat(ks_row[1]) if ks_row[1] else None
        if self.kill_switch_locked:
            if self.lock_until_cst is None or now_utc.astimezone(CST) < self.lock_until_cst:
                return GuardCheckResult(
                    allowed=False,
                    reason=f"daily_kill_switch_locked_until_{self.lock_until_cst.isoformat() if self.lock_until_cst else 'manual'}",
                )
            self.kill_switch_locked = False
            self.lock_until_cst = None

        ctrl_row = conn.execute(
            "SELECT paused, btc_cooldown_until_utc FROM control_state WHERE id = 1"
        ).fetchone()
        if ctrl_row is not None:
            self._paused = bool(int(ctrl_row[0]))
            self.btc_cooldown_until_utc = datetime.fromisoformat(ctrl_row[1]) if ctrl_row[1] else None

        if self._paused:
            return GuardCheckResult(allowed=False, reason="trading_paused_by_operator")

        if self.btc_cooldown_until_utc is not None and now_utc < self.btc_cooldown_until_utc:
            return GuardCheckResult(
                allowed=False,
                reason=f"btc_crash_cooldown_active_until_{self.btc_cooldown_until_utc.isoformat()}",
            )

        if self.require_fresh_btc_feed and not self.is_btc_feed_fresh(now_utc):
            return GuardCheckResult(allowed=False, reason="btc_feed_stale_or_missing_fail_closed")

        # Expire stale reservations and read active DB reservations atomically
        self._expire_stale_reservations_in_tx(conn, now_utc)
        active_res = self._active_reservations_in_tx(conn)

        combined: dict[str, float] = {}
        for source in (active_positions_notional, resting_orders_notional or {}):
            for s, v in source.items():
                fv = float(v)
                if not math.isfinite(fv) or fv < 0.0:
                    return GuardCheckResult(allowed=False, reason=f"non_finite_or_negative_exposure ({s}={v})")
                if fv > 0.0:
                    key = s.upper().strip()
                    combined[key] = combined.get(key, 0.0) + fv
        for rec in active_res.values():
            r_sym = rec["symbol"]
            r_notional = float(rec["reserved_notional_usdt"])
            if r_notional > 0.0:
                combined[r_sym] = combined.get(r_sym, 0.0) + r_notional

        if sym not in combined and len(combined) >= self.limits.max_concurrent_positions:
            return GuardCheckResult(
                allowed=False,
                reason=f"max_concurrent_positions_reached ({len(combined)} >= {self.limits.max_concurrent_positions})",
            )

        current_total_exposure = sum(combined.values())
        max_exposure = min(
            self.limits.max_total_exposure_usdt,
            max(0.0, float(equity_usdt)) * self.limits.max_total_exposure_pct,
        )
        if current_total_exposure + new_notional_usdt > max_exposure + 1e-9:
            return GuardCheckResult(
                allowed=False,
                reason=(
                    f"max_total_exposure_exceeded "
                    f"({current_total_exposure + new_notional_usdt:.2f} > {max_exposure:.2f})"
                ),
            )

        return GuardCheckResult(allowed=True, reason="ok")

    def check_new_entry(
        self,
        symbol: str,
        new_notional_usdt: float,
        active_positions_notional: Mapping[str, float],
        equity_usdt: float,
        now_utc: datetime,
        *,
        resting_orders_notional: Mapping[str, float] | None = None,
    ) -> GuardCheckResult:
        """Validate concurrency, total exposure (active + resting + DB reservations), BTC freshness/cooldown, pause, and kill switch."""
        now_utc = _ensure_utc(now_utc)
        with _cross_process_lock(self._lock_path):
            conn = self._connect()
            try:
                conn.execute("BEGIN IMMEDIATE;")
                res = self._evaluate_entry_in_tx(
                    conn,
                    symbol=symbol,
                    new_notional_usdt=new_notional_usdt,
                    active_positions_notional=active_positions_notional,
                    equity_usdt=equity_usdt,
                    now_utc=now_utc,
                    resting_orders_notional=resting_orders_notional,
                )
                conn.execute("COMMIT;")
                return res
            except Exception:
                if conn.in_transaction:
                    conn.execute("ROLLBACK;")
                raise
            finally:
                conn.close()

    def check_and_reserve_entry(
        self,
        *,
        reservation_id: str,
        symbol: str,
        new_notional_usdt: float,
        active_positions_notional: Mapping[str, float],
        equity_usdt: float,
        now_utc: datetime,
        resting_orders_notional: Mapping[str, float] | None = None,
        ttl_sec: float = 15.0,
    ) -> GuardCheckResult:
        """
        Atomically check exposure/concurrency limits AND insert a persistent PENDING reservation
        inside a single cross-process OS lock + SQLite BEGIN IMMEDIATE transaction.
        Guarantees concurrent processes can never breach $250 or 3-symbol caps.
        """
        now_utc = _ensure_utc(now_utc)
        sym = symbol.upper().strip()
        exp = now_utc + timedelta(seconds=max(1.0, float(ttl_sec)))
        now_iso = now_utc.astimezone(timezone.utc).isoformat()
        exp_iso = exp.astimezone(timezone.utc).isoformat()

        with _cross_process_lock(self._lock_path):
            conn = self._connect()
            try:
                conn.execute("BEGIN IMMEDIATE;")
                res = self._evaluate_entry_in_tx(
                    conn,
                    symbol=sym,
                    new_notional_usdt=new_notional_usdt,
                    active_positions_notional=active_positions_notional,
                    equity_usdt=equity_usdt,
                    now_utc=now_utc,
                    resting_orders_notional=resting_orders_notional,
                )
                if not res.allowed:
                    conn.execute("COMMIT;")
                    return res

                conn.execute(
                    """
                    INSERT OR REPLACE INTO exposure_reservations (
                        reservation_id, symbol, reserved_notional_usdt, initial_notional_usdt,
                        filled_notional_usdt, state, created_ts_utc, expires_at_utc, updated_ts_utc, release_reason
                    ) VALUES (?, ?, ?, ?, 0.0, 'PENDING', ?, ?, ?, NULL)
                    """,
                    (reservation_id, sym, float(new_notional_usdt), float(new_notional_usdt), now_iso, exp_iso, now_iso),
                )
                conn.execute(
                    """
                    INSERT INTO exposure_reservation_events (
                        reservation_id, symbol, event_type, delta_notional_usdt,
                        remaining_notional_usdt, reason, ts_utc
                    ) VALUES (?, ?, 'RESERVED', ?, ?, 'approved_pending_submit', ?)
                    """,
                    (reservation_id, sym, float(new_notional_usdt), float(new_notional_usdt), now_iso),
                )
                conn.execute("COMMIT;")
                return res
            except Exception:
                if conn.in_transaction:
                    conn.execute("ROLLBACK;")
                raise
            finally:
                conn.close()
