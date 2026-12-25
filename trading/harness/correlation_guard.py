"""
不可繞過硬風控：防相關性共振鎖、BTC 急跌撤單、單日虧損熔斷與曝險預留 (trading/harness/correlation_guard.py)
Codex CLI 唯讀區域（Immutable Harness）— R3 Fail-Closed 強化版。

已鎖定規格（config/risk_limits.yaml + 審計 R3）：
  1. 同時最多持倉 3 隻山寨幣（含 active + resting + 並發預留額度；第 4 隻強制拒絕）。
  2. 全帳總名義曝險上限 min($250.0 USDT, equity * 25%)（含 active + resting + 預留額度）。
  3. BTCUSDT 5 分鐘跌幅 > 2.0% 或 15 分鐘跌幅 > 3.5% -> 撤銷所有未成交深掛買單並冷卻 30 分鐘（持久化跨重啟）；
     且 BTC feed 缺失或超過 60 秒未更新一律拒單（fail-closed）。
  4. 單日已實現 + 未實現虧損達 -$30.0 USDT (-3%) -> 立即平倉撤單、鎖死至翌日 08:00 (UTC+8)，
     重啟後已鎖定仍要求平倉確認；且按 CST 交易日自動重置當日已實現 PnL。
  5. 所有數值輸入必過 math.isfinite() 校驗，任何 NaN/Inf 一律拒單或立即觸發熔斷。
  6. 預設強制要求 db_path 持久化至 SQLite WAL（禁止漏傳 db_path=None 靜默退回記憶體）。
"""

from __future__ import annotations

import math
import sqlite3
from collections import deque
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Mapping

import yaml

from trading.harness.kelly_guard import ACCOUNT_STATE_TABLE_SQL, CST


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

    @classmethod
    def from_yaml(cls, path: Path | str = "config/risk_limits.yaml") -> "CorrelationLimits":
        raw = yaml.safe_load(Path(path).read_text(encoding="utf-8"))
        ce = raw["correlation_and_exposure"]
        ks = raw["kill_switch"]
        return cls(
            max_concurrent_positions=int(ce["max_concurrent_positions"]),
            max_total_exposure_pct=float(ce["max_total_exposure_pct"]),
            max_total_exposure_usdt=float(ce["max_total_exposure_usdt"]),
            btc_crash_5m_drop_pct=float(ce["btc_crash_5m_drop_pct"]),
            btc_crash_15m_drop_pct=float(ce["btc_crash_15m_drop_pct"]),
            btc_crash_cooldown_minutes=int(ce["btc_crash_cooldown_minutes"]),
            btc_feed_max_age_sec=float(ce.get("btc_feed_max_age_sec", 60.0)),
            daily_loss_limit_usdt=float(ks["daily_loss_limit_usdt"]),
            daily_loss_limit_pct=float(ks["daily_loss_limit_pct"]),
            lock_until_hour_cst=int(ks["lock_until_hour_cst"]),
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
    if now_utc.tzinfo is None:
        now_utc = now_utc.replace(tzinfo=timezone.utc)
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


class CorrelationGuard:
    """
    Fail-closed guard enforcing 3-symbol concurrency, $250U exposure cap (with concurrent/resting
    reservations), BTC feed freshness & crash cooldown, pause, CST daily PnL reset, and -$30U kill switch.
    """

    def __init__(
        self,
        limits: CorrelationLimits,
        db_path: Path | str | None = None,
        *,
        require_fresh_btc_feed: bool = True,
        allow_ephemeral_memory: bool = False,
    ) -> None:
        if db_path is None and not allow_ephemeral_memory:
            raise ValueError(
                "CorrelationGuard requires a persistent db_path (SQLite WAL) so kill-switch & cooldown "
                "survive restarts; pass allow_ephemeral_memory=True only for isolated tests."
            )
        self.limits = limits
        self.db_path = Path(db_path) if db_path is not None else None
        self.require_fresh_btc_feed = bool(require_fresh_btc_feed)
        self._btc_prices: deque[tuple[datetime, float]] = deque()
        self.last_btc_tick_utc: datetime | None = None
        self.btc_cooldown_until_utc: datetime | None = None
        self.kill_switch_locked: bool = False
        self.lock_until_cst: datetime | None = None
        self._paused: bool = False
        self._reservations: dict[str, tuple[str, float, datetime]] = {}
        self._daily_pnl_date_cst: str | None = None
        self._daily_realized_pnl_usdt: float = 0.0

        if self.db_path is not None:
            self.db_path.parent.mkdir(parents=True, exist_ok=True)
            self._init_db()
            self._load_kill_switch_state()
            self._load_control_state()

    def _connect(self) -> sqlite3.Connection:
        assert self.db_path is not None
        conn = sqlite3.connect(self.db_path)
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA synchronous=NORMAL;")
        return conn

    def _init_db(self) -> None:
        with self._connect() as conn:
            conn.execute(ACCOUNT_STATE_TABLE_SQL)
            conn.execute(CONTROL_STATE_TABLE_SQL)
            conn.commit()

    def _load_kill_switch_state(self) -> None:
        if self.db_path is None:
            return
        with self._connect() as conn:
            row = conn.execute(
                "SELECT daily_kill_switch_locked, lock_until_cst "
                "FROM account_state ORDER BY id DESC LIMIT 1"
            ).fetchone()
        if row is not None:
            self.kill_switch_locked = bool(int(row[0]))
            self.lock_until_cst = datetime.fromisoformat(row[1]) if row[1] else None

    def _load_control_state(self) -> None:
        if self.db_path is None:
            return
        with self._connect() as conn:
            row = conn.execute(
                "SELECT paused, btc_cooldown_until_utc FROM control_state WHERE id = 1"
            ).fetchone()
        if row is not None:
            self._paused = bool(int(row[0]))
            self.btc_cooldown_until_utc = datetime.fromisoformat(row[1]) if row[1] else None

    def _persist_control_state(self, now_utc: datetime) -> None:
        if self.db_path is None:
            return
        ts = now_utc.astimezone(timezone.utc).isoformat()
        cd = (
            self.btc_cooldown_until_utc.astimezone(timezone.utc).isoformat()
            if self.btc_cooldown_until_utc is not None
            else None
        )
        with self._connect() as conn:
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
            conn.commit()

    def set_paused(self, paused: bool, now_utc: datetime | None = None) -> None:
        ref = now_utc or datetime.now(timezone.utc)
        if ref.tzinfo is None:
            ref = ref.replace(tzinfo=timezone.utc)
        self._paused = bool(paused)
        self._persist_control_state(ref)

    def is_paused(self) -> bool:
        if self.db_path is not None:
            self._load_control_state()
        return self._paused

    def record_realized_pnl(self, pnl_usdt: float, now_utc: datetime) -> float:
        """Accumulate CST trading-day realized PnL, automatically resetting at 00:00 CST."""
        if not math.isfinite(pnl_usdt):
            raise ValueError(f"Realized PnL must be finite, got {pnl_usdt}")
        if now_utc.tzinfo is None:
            now_utc = now_utc.replace(tzinfo=timezone.utc)
        day_cst = now_utc.astimezone(CST).date().isoformat()
        if self._daily_pnl_date_cst != day_cst:
            self._daily_pnl_date_cst = day_cst
            self._daily_realized_pnl_usdt = 0.0
        self._daily_realized_pnl_usdt = round(self._daily_realized_pnl_usdt + float(pnl_usdt), 6)
        return self._daily_realized_pnl_usdt

    def current_daily_realized_pnl(self, now_utc: datetime) -> float:
        if now_utc.tzinfo is None:
            now_utc = now_utc.replace(tzinfo=timezone.utc)
        day_cst = now_utc.astimezone(CST).date().isoformat()
        if self._daily_pnl_date_cst != day_cst:
            self._daily_pnl_date_cst = day_cst
            self._daily_realized_pnl_usdt = 0.0
        return self._daily_realized_pnl_usdt

    def _persist_kill_switch(
        self,
        now_utc: datetime,
        daily_pnl_usdt: float,
        locked: bool,
        lock_until_cst: datetime | None,
        equity_usdt: float = 1000.0,
    ) -> None:
        if self.db_path is None:
            return
        safe_pnl = float(daily_pnl_usdt) if math.isfinite(daily_pnl_usdt) else -999_999.0
        safe_eq = float(equity_usdt) if math.isfinite(equity_usdt) else 0.0
        with self._connect() as conn:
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
                    now_utc.astimezone(timezone.utc).isoformat(),
                    eq,
                    cap,
                    safe_pnl,
                    1 if locked else 0,
                    lock_until_cst.isoformat() if lock_until_cst else None,
                ),
            )
            conn.commit()

    def expire_stale_reservations(self, now_utc: datetime) -> None:
        if now_utc.tzinfo is None:
            now_utc = now_utc.replace(tzinfo=timezone.utc)
        stale = [rid for rid, (_, _, exp) in self._reservations.items() if now_utc > exp]
        for rid in stale:
            self._reservations.pop(rid, None)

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
        if now_utc.tzinfo is None:
            now_utc = now_utc.replace(tzinfo=timezone.utc)
        self.expire_stale_reservations(now_utc)
        self._reservations[reservation_id] = (
            symbol.upper().strip(),
            float(notional_usdt),
            now_utc + timedelta(seconds=max(1.0, float(ttl_sec))),
        )

    def release_reservation(self, reservation_id: str) -> None:
        self._reservations.pop(reservation_id, None)

    def record_btc_price(self, price: float, ts_utc: datetime) -> BtcCrashCheckResult:
        """
        Record a BTCUSDT price tick and evaluate 5m (>2.0%) & 15m (>3.5%) drop circuit breakers.
        Fail-closed on non-finite or non-positive prices. Persists btc_cooldown_until_utc to SQLite WAL.
        """
        if not math.isfinite(price) or price <= 0.0:
            raise ValueError(f"BTC price must be finite and positive, got {price}")
        if ts_utc.tzinfo is None:
            ts_utc = ts_utc.replace(tzinfo=timezone.utc)

        self.last_btc_tick_utc = ts_utc
        self._btc_prices.append((ts_utc, float(price)))
        cutoff_15m = ts_utc - timedelta(minutes=15)
        while self._btc_prices and self._btc_prices[0][0] < cutoff_15m:
            self._btc_prices.popleft()

        cutoff_5m = ts_utc - timedelta(minutes=5)
        high_5m = max((p for t, p in self._btc_prices if t >= cutoff_5m), default=price)
        high_15m = max((p for _, p in self._btc_prices), default=price)

        drop_5m = (high_5m - price) / high_5m if high_5m > 0 else 0.0
        drop_15m = (high_15m - price) / high_15m if high_15m > 0 else 0.0

        triggered_5m = drop_5m > self.limits.btc_crash_5m_drop_pct
        triggered_15m = drop_15m > self.limits.btc_crash_15m_drop_pct

        if triggered_5m or triggered_15m:
            self.btc_cooldown_until_utc = ts_utc + timedelta(minutes=self.limits.btc_crash_cooldown_minutes)
            self._persist_control_state(ts_utc)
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

        cooldown_active = self.is_btc_cooldown_active(ts_utc)
        return BtcCrashCheckResult(
            triggered=False,
            cancel_all_resting_buys=cooldown_active,
            drop_5m_pct=drop_5m,
            drop_15m_pct=drop_15m,
            cooldown_until_utc=self.btc_cooldown_until_utc,
            reason="btc_cooldown_active_enforce_cancel" if cooldown_active else "ok",
        )

    def is_btc_cooldown_active(self, now_utc: datetime) -> bool:
        if self.db_path is not None:
            self._load_control_state()
        if self.btc_cooldown_until_utc is None:
            return False
        if now_utc.tzinfo is None:
            now_utc = now_utc.replace(tzinfo=timezone.utc)
        return now_utc < self.btc_cooldown_until_utc

    def is_btc_feed_fresh(self, now_utc: datetime) -> bool:
        if self.last_btc_tick_utc is None:
            return False
        if now_utc.tzinfo is None:
            now_utc = now_utc.replace(tzinfo=timezone.utc)
        age = (now_utc - self.last_btc_tick_utc).total_seconds()
        return -30.0 <= age <= self.limits.btc_feed_max_age_sec

    def is_kill_switch_locked(self, now_utc: datetime) -> bool:
        if self.db_path is not None:
            self._load_kill_switch_state()
        if not self.kill_switch_locked:
            return False
        if self.lock_until_cst is None:
            return True
        if now_utc.tzinfo is None:
            now_utc = now_utc.replace(tzinfo=timezone.utc)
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
        Fail-closed on any NaN/Inf input (immediately locks kill switch and demands flatten+cancel).
        Even when ALREADY locked (including after restart), returns flatten_all_and_cancel=True.
        """
        if now_utc.tzinfo is None:
            now_utc = now_utc.replace(tzinfo=timezone.utc)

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

        total_pnl = daily_realized_pnl_usdt + unrealized_pnl_usdt
        loss_threshold = min(
            self.limits.daily_loss_limit_usdt,
            max(0.0, equity_usdt) * self.limits.daily_loss_limit_pct,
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
        """Manually engage the kill switch (e.g., via Discord /kill command)."""
        if now_utc.tzinfo is None:
            now_utc = now_utc.replace(tzinfo=timezone.utc)
        self.kill_switch_locked = True
        self.lock_until_cst = compute_next_unlock_cst(now_utc, self.limits.lock_until_hour_cst)
        self._persist_kill_switch(
            now_utc=now_utc,
            daily_pnl_usdt=0.0,
            locked=True,
            lock_until_cst=self.lock_until_cst,
        )
        return KillSwitchResult(
            triggered=True,
            locked=True,
            flatten_all_and_cancel=True,
            total_daily_pnl_usdt=0.0,
            lock_until_cst=self.lock_until_cst.isoformat(),
            reason=reason,
        )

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
        """Validate concurrency, total exposure (active + resting + reservations), BTC freshness/cooldown, pause, and kill switch."""
        if now_utc.tzinfo is None:
            now_utc = now_utc.replace(tzinfo=timezone.utc)

        if not (math.isfinite(new_notional_usdt) and math.isfinite(equity_usdt)):
            return GuardCheckResult(allowed=False, reason="non_finite_notional_or_equity_fail_closed")
        if new_notional_usdt <= 0.0 or equity_usdt <= 0.0:
            return GuardCheckResult(allowed=False, reason="non_positive_notional_or_equity")

        sym = symbol.upper().strip()
        if not sym:
            return GuardCheckResult(allowed=False, reason="empty_symbol")

        if self.is_kill_switch_locked(now_utc):
            return GuardCheckResult(
                allowed=False,
                reason=f"daily_kill_switch_locked_until_{self.lock_until_cst.isoformat() if self.lock_until_cst else 'manual'}",
            )

        if self.is_paused():
            return GuardCheckResult(allowed=False, reason="trading_paused_by_operator")

        if self.is_btc_cooldown_active(now_utc):
            return GuardCheckResult(
                allowed=False,
                reason=f"btc_crash_cooldown_active_until_{self.btc_cooldown_until_utc.isoformat()}",
            )

        if self.require_fresh_btc_feed and not self.is_btc_feed_fresh(now_utc):
            return GuardCheckResult(allowed=False, reason="btc_feed_stale_or_missing_fail_closed")

        # Merge active positions + resting buy orders + live pending reservations (all validated finite!)
        self.expire_stale_reservations(now_utc)
        combined: dict[str, float] = {}
        for source in (active_positions_notional, resting_orders_notional or {}):
            for s, v in source.items():
                fv = float(v)
                if not math.isfinite(fv) or fv < 0.0:
                    return GuardCheckResult(allowed=False, reason=f"non_finite_or_negative_exposure ({s}={v})")
                if fv > 0.0:
                    key = s.upper().strip()
                    combined[key] = combined.get(key, 0.0) + fv
        for _, (r_sym, r_notional, _) in self._reservations.items():
            combined[r_sym] = combined.get(r_sym, 0.0) + r_notional

        if sym not in combined and len(combined) >= self.limits.max_concurrent_positions:
            return GuardCheckResult(
                allowed=False,
                reason=f"max_concurrent_positions_reached ({len(combined)} >= {self.limits.max_concurrent_positions})",
            )

        current_total_exposure = sum(combined.values())
        max_exposure = min(
            self.limits.max_total_exposure_usdt,
            max(0.0, equity_usdt) * self.limits.max_total_exposure_pct,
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
