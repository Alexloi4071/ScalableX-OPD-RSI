"""
不可繞過硬風控：防相關性共振鎖、BTC 急跌撤單與單日虧損熔斷 (trading/harness/correlation_guard.py)
Codex CLI 唯讀區域（Immutable Harness）。

已鎖定規格（config/risk_limits.yaml）：
  1. 同時最多持倉 3 隻山寨幣（第 4 隻強制拒絕）。
  2. 全帳總名義曝險上限 min($250.0 USDT, equity * 25%)。
  3. BTCUSDT 5 分鐘跌幅 > 2.0% 或 15 分鐘跌幅 > 3.5% -> 立即要求撤銷所有未成交深掛買單並冷卻 30 分鐘。
  4. 單日已實現 + 未實現虧損達 -$30.0 USDT (-3%) -> 立即平倉撤單、鎖死至翌日 08:00 (UTC+8)，
     並持久化至 SQLite WAL account_state，防止重啟繞過熔斷鎖。
"""

from __future__ import annotations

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


class CorrelationGuard:
    """Enforces 3-symbol concurrency, $250U exposure cap, BTC crash cooldown, and -$30U daily kill switch."""

    def __init__(
        self,
        limits: CorrelationLimits,
        db_path: Path | str | None = None,
    ) -> None:
        self.limits = limits
        self.db_path = Path(db_path) if db_path is not None else None
        self._btc_prices: deque[tuple[datetime, float]] = deque()
        self.btc_cooldown_until_utc: datetime | None = None
        self.kill_switch_locked: bool = False
        self.lock_until_cst: datetime | None = None

        if self.db_path is not None:
            self.db_path.parent.mkdir(parents=True, exist_ok=True)
            self._init_db()
            self._load_kill_switch_state()

    def _connect(self) -> sqlite3.Connection:
        assert self.db_path is not None
        conn = sqlite3.connect(self.db_path)
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA synchronous=NORMAL;")
        return conn

    def _init_db(self) -> None:
        with self._connect() as conn:
            conn.execute(ACCOUNT_STATE_TABLE_SQL)
            conn.commit()

    def _load_kill_switch_state(self) -> None:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT daily_kill_switch_locked, lock_until_cst "
                "FROM account_state ORDER BY id DESC LIMIT 1"
            ).fetchone()
        if row is not None:
            self.kill_switch_locked = bool(int(row[0]))
            self.lock_until_cst = datetime.fromisoformat(row[1]) if row[1] else None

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
        with self._connect() as conn:
            prev = conn.execute(
                "SELECT equity_usdt, allowed_order_cap_usdt FROM account_state ORDER BY id DESC LIMIT 1"
            ).fetchone()
            eq = float(prev[0]) if prev else equity_usdt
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
                    daily_pnl_usdt,
                    1 if locked else 0,
                    lock_until_cst.isoformat() if lock_until_cst else None,
                ),
            )
            conn.commit()

    def record_btc_price(self, price: float, ts_utc: datetime) -> BtcCrashCheckResult:
        """
        Record a BTCUSDT price tick and evaluate 5m (>2.0%) & 15m (>3.5%) drop circuit breakers.
        Drop is measured from the rolling high within the last 5m / 15m window to catch flash crashes.
        """
        if price <= 0.0:
            raise ValueError(f"BTC price must be positive, got {price}")
        if ts_utc.tzinfo is None:
            ts_utc = ts_utc.replace(tzinfo=timezone.utc)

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

        return BtcCrashCheckResult(
            triggered=False,
            cancel_all_resting_buys=False,
            drop_5m_pct=drop_5m,
            drop_15m_pct=drop_15m,
            cooldown_until_utc=self.btc_cooldown_until_utc,
            reason="ok",
        )

    def is_btc_cooldown_active(self, now_utc: datetime) -> bool:
        if self.btc_cooldown_until_utc is None:
            return False
        if now_utc.tzinfo is None:
            now_utc = now_utc.replace(tzinfo=timezone.utc)
        return now_utc < self.btc_cooldown_until_utc

    def is_kill_switch_locked(self, now_utc: datetime) -> bool:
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
        """Check if realized + unrealized PnL breached -$30U (-3%) daily kill switch."""
        if now_utc.tzinfo is None:
            now_utc = now_utc.replace(tzinfo=timezone.utc)

        total_pnl = daily_realized_pnl_usdt + unrealized_pnl_usdt
        loss_threshold = min(
            self.limits.daily_loss_limit_usdt,
            max(0.0, equity_usdt) * self.limits.daily_loss_limit_pct,
        )

        if self.is_kill_switch_locked(now_utc):
            return KillSwitchResult(
                triggered=False,
                locked=True,
                flatten_all_and_cancel=False,
                total_daily_pnl_usdt=total_pnl,
                lock_until_cst=self.lock_until_cst.isoformat() if self.lock_until_cst else None,
                reason="already_locked",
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
    ) -> GuardCheckResult:
        """Validate all correlation, concurrency, exposure, BTC cooldown, and kill-switch locks."""
        sym = symbol.upper().strip()

        if self.is_kill_switch_locked(now_utc):
            return GuardCheckResult(
                allowed=False,
                reason=f"daily_kill_switch_locked_until_{self.lock_until_cst.isoformat() if self.lock_until_cst else 'manual'}",
            )

        if self.is_btc_cooldown_active(now_utc):
            return GuardCheckResult(
                allowed=False,
                reason=f"btc_crash_cooldown_active_until_{self.btc_cooldown_until_utc.isoformat()}",
            )

        active_syms = {s.upper(): float(v) for s, v in active_positions_notional.items() if float(v) > 0.0}
        if sym not in active_syms and len(active_syms) >= self.limits.max_concurrent_positions:
            return GuardCheckResult(
                allowed=False,
                reason=f"max_concurrent_positions_reached ({len(active_syms)} >= {self.limits.max_concurrent_positions})",
            )

        current_total_exposure = sum(active_syms.values())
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
