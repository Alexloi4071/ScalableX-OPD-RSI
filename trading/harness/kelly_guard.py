"""
不可繞過硬風控：1/4 凱利與單向升倉棘輪 (trading/harness/kelly_guard.py)
Codex CLI 唯讀區域（Immutable Harness）。

已鎖定規格（config/risk_limits.yaml）：
  - 金絲雀門檻：單筆限 $20.0 USDT (2%)，必須跑滿 40 筆真實成交、橫跨 >= 10 個不同交易日，
    且通過四道加量門檻後，方解鎖凱利加倉。
  - 1/4 凱利上限：kelly_fraction = 0.25，單筆硬封頂 min($80.0 USDT, equity * 8%)。
  - 單向升倉棘輪（Ratchet）：僅允許於 UTC+8 (Asia/Macau) 03:00–03:59 向上調整倉位上限；
    其餘任何盤中時段「只降不升」，任何調高請求 100% 攔截拒絕。
"""

from __future__ import annotations

import sqlite3
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import yaml


CST = timezone(timedelta(hours=8))

ACCOUNT_STATE_TABLE_SQL = """
CREATE TABLE IF NOT EXISTS account_state (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts_utc TEXT NOT NULL,
    equity_usdt REAL NOT NULL,
    allowed_order_cap_usdt REAL NOT NULL,
    daily_realized_pnl REAL NOT NULL DEFAULT 0.0,
    daily_kill_switch_locked INTEGER NOT NULL DEFAULT 0,
    lock_until_cst TEXT
);
"""


@dataclass(frozen=True)
class KellyLimits:
    initial_equity_usdt: float = 1000.0
    canary_order_usdt: float = 20.0
    canary_min_trades: int = 40
    canary_min_days: int = 10
    kelly_fraction: float = 0.25
    kelly_max_order_pct: float = 0.08
    kelly_max_order_usdt: float = 80.0
    ratchet_scale_up_hour_cst: int = 3

    @classmethod
    def from_yaml(cls, path: Path | str = "config/risk_limits.yaml") -> "KellyLimits":
        raw = yaml.safe_load(Path(path).read_text(encoding="utf-8"))
        acct = raw["account"]
        ps = raw["position_sizing"]
        return cls(
            initial_equity_usdt=float(acct["initial_equity_usdt"]),
            canary_order_usdt=float(ps["canary_order_usdt"]),
            canary_min_trades=int(ps["canary_min_trades"]),
            canary_min_days=int(ps["canary_min_days"]),
            kelly_fraction=float(ps["kelly_fraction"]),
            kelly_max_order_pct=float(ps["kelly_max_order_pct"]),
            kelly_max_order_usdt=float(ps["kelly_max_order_usdt"]),
            ratchet_scale_up_hour_cst=int(ps["ratchet_scale_up_hour_cst"]),
        )


@dataclass(frozen=True)
class CanaryProgress:
    completed_trades: int
    distinct_trade_days: int
    four_gates_passed: bool = False

    def is_unlocked(self, limits: KellyLimits) -> bool:
        return (
            self.completed_trades >= limits.canary_min_trades
            and self.distinct_trade_days >= limits.canary_min_days
            and self.four_gates_passed
        )


@dataclass(frozen=True)
class KellyUpdateDecision:
    allowed: bool
    previous_cap_usdt: float
    proposed_cap_usdt: float
    effective_cap_usdt: float
    reason: str
    canary_unlocked: bool


def compute_quarter_kelly_cap_usdt(
    equity_usdt: float,
    win_rate: float,
    avg_win_usdt: float,
    avg_loss_usdt: float,
    canary: CanaryProgress,
    limits: KellyLimits,
) -> float:
    """
    Deterministically compute target single-order notional cap (USDT).
    - Before canary unlock: hard-capped at canary_order_usdt ($20.0).
    - After canary unlock: 1/4 Kelly * equity, bounded to [canary_order_usdt, min($80, equity * 8%)]
      when positive edge exists, or scaled down when edge <= 0.
    """
    if equity_usdt <= 0.0:
        return 0.0

    if not canary.is_unlocked(limits):
        return min(limits.canary_order_usdt, equity_usdt)

    if avg_loss_usdt <= 0.0 or avg_win_usdt <= 0.0 or not (0.0 < win_rate < 1.0):
        return min(limits.canary_order_usdt, equity_usdt)

    payoff_ratio = avg_win_usdt / avg_loss_usdt  # b = avg_win / avg_loss
    q = 1.0 - win_rate
    full_kelly = (win_rate * payoff_ratio - q) / payoff_ratio
    if full_kelly <= 0.0:
        # Negative or zero edge -> shrink back to canary floor
        return min(limits.canary_order_usdt, equity_usdt)

    raw_notional = equity_usdt * limits.kelly_fraction * full_kelly
    hard_cap = min(limits.kelly_max_order_usdt, equity_usdt * limits.kelly_max_order_pct)
    return round(max(0.0, min(raw_notional, hard_cap)), 4)


def is_scale_up_window_cst(now_utc: datetime, limits: KellyLimits) -> bool:
    """Return True strictly when UTC+8 hour == ratchet_scale_up_hour_cst (03:00-03:59 CST)."""
    if now_utc.tzinfo is None:
        now_utc = now_utc.replace(tzinfo=timezone.utc)
    now_cst = now_utc.astimezone(CST)
    return now_cst.hour == limits.ratchet_scale_up_hour_cst


class KellyGuard:
    """Enforces canary cap, 1/4 Kelly cap, and the 03:00-03:59 CST one-way scale-up ratchet."""

    def __init__(
        self,
        limits: KellyLimits,
        db_path: Path | str | None = None,
        initial_cap_usdt: float | None = None,
    ) -> None:
        self.limits = limits
        self.db_path = Path(db_path) if db_path is not None else None
        self.current_cap_usdt: float = (
            float(initial_cap_usdt) if initial_cap_usdt is not None else limits.canary_order_usdt
        )
        self.current_equity_usdt: float = limits.initial_equity_usdt

        if self.db_path is not None:
            self.db_path.parent.mkdir(parents=True, exist_ok=True)
            self._init_db()
            self._load_latest_state()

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

    def _load_latest_state(self) -> None:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT equity_usdt, allowed_order_cap_usdt FROM account_state ORDER BY id DESC LIMIT 1"
            ).fetchone()
        if row is not None:
            self.current_equity_usdt = float(row[0])
            self.current_cap_usdt = float(row[1])

    def _persist_state(self, equity_usdt: float, cap_usdt: float, now_utc: datetime) -> None:
        if self.db_path is None:
            return
        with self._connect() as conn:
            prev = conn.execute(
                "SELECT daily_realized_pnl, daily_kill_switch_locked, lock_until_cst "
                "FROM account_state ORDER BY id DESC LIMIT 1"
            ).fetchone()
            daily_pnl = float(prev[0]) if prev else 0.0
            locked = int(prev[1]) if prev else 0
            lock_until = prev[2] if prev else None
            conn.execute(
                """
                INSERT INTO account_state (
                    ts_utc, equity_usdt, allowed_order_cap_usdt,
                    daily_realized_pnl, daily_kill_switch_locked, lock_until_cst
                ) VALUES (?, ?, ?, ?, ?, ?)
                """,
                (now_utc.astimezone(timezone.utc).isoformat(), equity_usdt, cap_usdt, daily_pnl, locked, lock_until),
            )
            conn.commit()

    def update_cap(
        self,
        proposed_cap_usdt: float,
        equity_usdt: float,
        now_utc: datetime,
        canary: CanaryProgress,
    ) -> KellyUpdateDecision:
        """
        Apply the one-way intraday ratchet:
          - Hard-clamp proposed_cap_usdt by canary / 8% / $80U ceiling first.
          - If clamped > current_cap_usdt and NOT in 03:00-03:59 CST -> REJECT scale-up, keep current_cap_usdt.
          - Decreasing or maintaining cap is ALWAYS allowed at any hour.
        """
        if now_utc.tzinfo is None:
            now_utc = now_utc.replace(tzinfo=timezone.utc)

        prev_cap = self.current_cap_usdt
        unlocked = canary.is_unlocked(self.limits)

        ceiling = (
            min(self.limits.kelly_max_order_usdt, max(0.0, equity_usdt) * self.limits.kelly_max_order_pct)
            if unlocked
            else min(self.limits.canary_order_usdt, max(0.0, equity_usdt))
        )
        clamped = round(max(0.0, min(float(proposed_cap_usdt), ceiling)), 4)

        if clamped > prev_cap + 1e-9:
            if not is_scale_up_window_cst(now_utc, self.limits):
                return KellyUpdateDecision(
                    allowed=False,
                    previous_cap_usdt=prev_cap,
                    proposed_cap_usdt=clamped,
                    effective_cap_usdt=prev_cap,
                    reason=(
                        f"ratchet_blocked_scale_up_outside_window "
                        f"(cst_hour={now_utc.astimezone(CST).hour}, allowed_hour={self.limits.ratchet_scale_up_hour_cst})"
                    ),
                    canary_unlocked=unlocked,
                )
            self.current_cap_usdt = clamped
            self.current_equity_usdt = equity_usdt
            self._persist_state(equity_usdt, clamped, now_utc)
            return KellyUpdateDecision(
                allowed=True,
                previous_cap_usdt=prev_cap,
                proposed_cap_usdt=clamped,
                effective_cap_usdt=clamped,
                reason="scale_up_approved_in_03_cst_window",
                canary_unlocked=unlocked,
            )

        # Decreasing or equal is always permitted
        self.current_cap_usdt = clamped
        self.current_equity_usdt = equity_usdt
        self._persist_state(equity_usdt, clamped, now_utc)
        reason = "scaled_down_intraday" if clamped < prev_cap - 1e-9 else "unchanged"
        return KellyUpdateDecision(
            allowed=True,
            previous_cap_usdt=prev_cap,
            proposed_cap_usdt=clamped,
            effective_cap_usdt=clamped,
            reason=reason,
            canary_unlocked=unlocked,
        )

    def recalculate_from_stats(
        self,
        equity_usdt: float,
        win_rate: float,
        avg_win_usdt: float,
        avg_loss_usdt: float,
        canary: CanaryProgress,
        now_utc: datetime,
    ) -> KellyUpdateDecision:
        target = compute_quarter_kelly_cap_usdt(
            equity_usdt=equity_usdt,
            win_rate=win_rate,
            avg_win_usdt=avg_win_usdt,
            avg_loss_usdt=avg_loss_usdt,
            canary=canary,
            limits=self.limits,
        )
        return self.update_cap(
            proposed_cap_usdt=target,
            equity_usdt=equity_usdt,
            now_utc=now_utc,
            canary=canary,
        )

    def check_order_notional(self, requested_notional_usdt: float) -> tuple[bool, str]:
        if requested_notional_usdt <= 0.0:
            return False, "non_positive_order_notional"
        if requested_notional_usdt > self.current_cap_usdt + 1e-9:
            return (
                False,
                f"order_notional_exceeds_kelly_cap ({requested_notional_usdt:.2f} > {self.current_cap_usdt:.2f})",
            )
        return True, "ok"
