"""
不可繞過硬風控：Rollout 雙寫記錄器、動態 Funding 補扣與 1.0R / 6h 時間桶標記 (trading/harness/rollout_logger.py)
Codex CLI 唯讀區域（Immutable Harness）。

已鎖定規格（GEMINI.md §4 & §6）：
  1. 雙寫持久化：原子寫入 SQLite WAL (storage/state.db rollouts 表) ＋ storage/rollouts/YYYY-MM-DD/{rollout_id}.json。
  2. 動態 Funding 補扣：因應 Nautilus 1.231.0 native_funding_settlement_supported=false，
     由 FundingTracker 依各幣種實際週期 (1h/2h/4h/8h，預設 8h) 精準結算並寫入 funding_usdt。
  3. 單筆快圈分桶：1R = $0.50 USDT (loss_unit_r_usdt=0.50)；net_pnl_usdt < -0.50 標記 bucket="bad"，其餘為 "good"。
  4. 主配對時間桶：預設 bucket_hours=6 (UTC 00/06/12/18 -> YYYY-MM-DD_B0..B3)，供 PairedIntervalSelector 檢驗。
"""

from __future__ import annotations

import json
import os
import sqlite3
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Mapping

from trading.data.funding_tracker import (
    DEFAULT_FUNDING_INTERVAL_HOURS,
    FUNDING_TABLE_SQL,
    FundingTracker,
)
from trading.harness.kelly_guard import ACCOUNT_STATE_TABLE_SQL, CST


VALID_EXIT_REASONS = frozenset({"TAKE_PROFIT", "HARD_STOP", "TTL_FLATTEN", "KILL_SWITCH"})

POSITIONS_TABLE_SQL = """
CREATE TABLE IF NOT EXISTS positions (
    rollout_id TEXT PRIMARY KEY,
    symbol TEXT NOT NULL,
    state TEXT NOT NULL,
    side TEXT NOT NULL,
    entry_price REAL,
    qty REAL,
    notional_usdt REAL,
    tp_price REAL,
    sl_price REAL,
    opened_ts_utc TEXT,
    ttl_deadline_utc TEXT,
    strategy_version TEXT NOT NULL,
    harness_hash TEXT NOT NULL,
    memory_hash TEXT NOT NULL,
    updated_ts_utc TEXT NOT NULL
);
"""

ROLLOUTS_TABLE_SQL = """
CREATE TABLE IF NOT EXISTS rollouts (
    rollout_id TEXT PRIMARY KEY,
    trade_date_cst TEXT NOT NULL,
    trade_date_utc TEXT NOT NULL,
    bucket_window_id TEXT NOT NULL,
    symbol TEXT NOT NULL,
    entry_ts_utc TEXT NOT NULL,
    exit_ts_utc TEXT NOT NULL,
    exit_reason TEXT NOT NULL,
    gross_pnl_usdt REAL NOT NULL,
    fee_usdt REAL NOT NULL,
    funding_usdt REAL NOT NULL,
    funding_interval_hours INTEGER NOT NULL DEFAULT 8,
    net_pnl_usdt REAL NOT NULL,
    r_multiple REAL NOT NULL,
    bucket TEXT NOT NULL,
    reviewed INTEGER NOT NULL DEFAULT 0,
    strategy_version TEXT NOT NULL,
    harness_hash TEXT NOT NULL,
    memory_hash TEXT NOT NULL
);
"""

RECONCILE_LOGS_TABLE_SQL = """
CREATE TABLE IF NOT EXISTS reconcile_logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts_utc TEXT NOT NULL,
    drift_detected INTEGER NOT NULL,
    detail_json TEXT
);
"""


def init_state_db(db_path: Path | str) -> Path:
    """Initialize all 5 canonical SQLite WAL tables defined in GEMINI.md §6.1."""
    path = Path(db_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with sqlite3.connect(path) as conn:
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA synchronous=NORMAL;")
        conn.execute(ACCOUNT_STATE_TABLE_SQL)
        conn.execute(POSITIONS_TABLE_SQL)
        conn.execute(ROLLOUTS_TABLE_SQL)
        conn.execute(FUNDING_TABLE_SQL)
        conn.execute(RECONCILE_LOGS_TABLE_SQL)
        conn.commit()
    return path


def compute_bucket_window_id(ts_utc: datetime, bucket_hours: int = 6) -> str:
    """
    Compute non-overlapping UTC portfolio time-bucket ID.
    Default bucket_hours=6 -> UTC 00/06/12/18 => YYYY-MM-DD_B0..B3 (4 buckets/day).
    """
    if bucket_hours <= 0 or 24 % bucket_hours != 0:
        raise ValueError(f"bucket_hours must evenly divide 24, got {bucket_hours}")
    if ts_utc.tzinfo is None:
        ts_utc = ts_utc.replace(tzinfo=timezone.utc)
    utc = ts_utc.astimezone(timezone.utc)
    bucket_idx = utc.hour // bucket_hours
    return f"{utc.strftime('%Y-%m-%d')}_B{bucket_idx}"


@dataclass(frozen=True)
class RolloutRecord:
    rollout_id: str
    trade_date_cst: str
    trade_date_utc: str
    bucket_window_id: str
    symbol: str
    entry_ts_utc: str
    exit_ts_utc: str
    exit_reason: str
    entry_price: float
    exit_price: float
    qty: float
    notional_usdt: float
    gross_pnl_usdt: float
    fee_usdt: float
    funding_usdt: float
    funding_interval_hours: int
    net_pnl_usdt: float
    r_multiple: float
    bucket: str
    reviewed: int
    strategy_version: str
    harness_hash: str
    memory_hash: str
    funding_events: list[dict[str, Any]] = field(default_factory=list)
    metadata: dict[str, Any] = field(default_factory=dict)


class RolloutLogger:
    """Dual-writes completed rollouts to SQLite WAL and JSON with dynamic funding deduction & 1.0R bucketing."""

    def __init__(
        self,
        db_path: Path | str,
        rollouts_dir: Path | str,
        funding_tracker: FundingTracker | None = None,
        loss_unit_r_usdt: float = 0.50,
        bad_rollout_threshold_r: float = 1.0,
        bucket_hours: int = 6,
    ) -> None:
        self.db_path = init_state_db(db_path)
        self.rollouts_dir = Path(rollouts_dir)
        self.rollouts_dir.mkdir(parents=True, exist_ok=True)
        self.funding_tracker = funding_tracker or FundingTracker(self.db_path)
        self.loss_unit_r_usdt = float(loss_unit_r_usdt)
        self.bad_rollout_threshold_r = float(bad_rollout_threshold_r)
        self.bucket_hours = int(bucket_hours)

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path)
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA synchronous=NORMAL;")
        return conn

    def log_rollout(
        self,
        *,
        rollout_id: str,
        symbol: str,
        side: str,
        entry_price: float,
        exit_price: float,
        qty: float,
        entry_ts_utc: datetime,
        exit_ts_utc: datetime,
        exit_reason: str,
        fee_usdt: float,
        strategy_version: str,
        harness_hash: str,
        memory_hash: str,
        funding_rates_by_ts_ms: Mapping[int, float] | None = None,
        fallback_funding_rate: float | None = None,
        override_funding_usdt: float | None = None,
        metadata: dict[str, Any] | None = None,
    ) -> RolloutRecord:
        if exit_reason not in VALID_EXIT_REASONS:
            raise ValueError(f"Invalid exit_reason {exit_reason!r}; allowed={sorted(VALID_EXIT_REASONS)}")
        if entry_ts_utc.tzinfo is None:
            entry_ts_utc = entry_ts_utc.replace(tzinfo=timezone.utc)
        if exit_ts_utc.tzinfo is None:
            exit_ts_utc = exit_ts_utc.replace(tzinfo=timezone.utc)

        sym = symbol.upper().strip()
        notional_usdt = entry_price * qty
        side_norm = side.upper().strip()
        if side_norm in ("BUY", "LONG"):
            gross_pnl_usdt = (exit_price - entry_price) * qty
        elif side_norm in ("SELL", "SHORT"):
            gross_pnl_usdt = (entry_price - exit_price) * qty
        else:
            raise ValueError(f"Unsupported side {side!r}")

        interval_hours = self.funding_tracker.get_interval_hours(sym)
        if override_funding_usdt is not None:
            funding_usdt = float(override_funding_usdt)
            funding_events: list[dict[str, Any]] = []
        else:
            entry_ms = int(entry_ts_utc.timestamp() * 1000)
            exit_ms = int(exit_ts_utc.timestamp() * 1000)
            funding_usdt, funding_events = self.funding_tracker.compute_position_funding(
                symbol=sym,
                notional_usdt=notional_usdt,
                side=side_norm,
                entry_ts_ms=entry_ms,
                exit_ts_ms=exit_ms,
                rates_by_ts_ms=funding_rates_by_ts_ms,
                fallback_rate=fallback_funding_rate,
            )

        # fee_usdt is a positive cost; funding_usdt is signed cashflow (<0 paid, >0 received)
        net_pnl_usdt = gross_pnl_usdt - abs(fee_usdt) + funding_usdt
        r_multiple = net_pnl_usdt / self.loss_unit_r_usdt if self.loss_unit_r_usdt > 0 else 0.0
        bad_threshold_usdt = -(self.loss_unit_r_usdt * self.bad_rollout_threshold_r)
        bucket = "bad" if net_pnl_usdt < bad_threshold_usdt - 1e-12 else "good"

        trade_date_cst = exit_ts_utc.astimezone(CST).strftime("%Y-%m-%d")
        trade_date_utc = exit_ts_utc.astimezone(timezone.utc).strftime("%Y-%m-%d")
        bucket_window_id = compute_bucket_window_id(exit_ts_utc, bucket_hours=self.bucket_hours)

        record = RolloutRecord(
            rollout_id=rollout_id,
            trade_date_cst=trade_date_cst,
            trade_date_utc=trade_date_utc,
            bucket_window_id=bucket_window_id,
            symbol=sym,
            entry_ts_utc=entry_ts_utc.astimezone(timezone.utc).isoformat(),
            exit_ts_utc=exit_ts_utc.astimezone(timezone.utc).isoformat(),
            exit_reason=exit_reason,
            entry_price=entry_price,
            exit_price=exit_price,
            qty=qty,
            notional_usdt=notional_usdt,
            gross_pnl_usdt=gross_pnl_usdt,
            fee_usdt=abs(fee_usdt),
            funding_usdt=funding_usdt,
            funding_interval_hours=interval_hours or DEFAULT_FUNDING_INTERVAL_HOURS,
            net_pnl_usdt=net_pnl_usdt,
            r_multiple=r_multiple,
            bucket=bucket,
            reviewed=0,
            strategy_version=strategy_version,
            harness_hash=harness_hash,
            memory_hash=memory_hash,
            funding_events=funding_events,
            metadata=dict(metadata or {}),
        )

        # 1. Write to SQLite WAL
        with self._connect() as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO rollouts (
                    rollout_id, trade_date_cst, trade_date_utc, bucket_window_id, symbol,
                    entry_ts_utc, exit_ts_utc, exit_reason, gross_pnl_usdt, fee_usdt,
                    funding_usdt, funding_interval_hours, net_pnl_usdt, r_multiple,
                    bucket, reviewed, strategy_version, harness_hash, memory_hash
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    record.rollout_id,
                    record.trade_date_cst,
                    record.trade_date_utc,
                    record.bucket_window_id,
                    record.symbol,
                    record.entry_ts_utc,
                    record.exit_ts_utc,
                    record.exit_reason,
                    record.gross_pnl_usdt,
                    record.fee_usdt,
                    record.funding_usdt,
                    record.funding_interval_hours,
                    record.net_pnl_usdt,
                    record.r_multiple,
                    record.bucket,
                    record.reviewed,
                    record.strategy_version,
                    record.harness_hash,
                    record.memory_hash,
                ),
            )
            conn.commit()

        # 2. Atomically write JSON file under storage/rollouts/YYYY-MM-DD/{rollout_id}.json
        day_dir = self.rollouts_dir / record.trade_date_cst
        day_dir.mkdir(parents=True, exist_ok=True)
        final_json = day_dir / f"{record.rollout_id}.json"
        tmp_json = day_dir / f".{record.rollout_id}.json.tmp"
        tmp_json.write_text(json.dumps(asdict(record), indent=2, ensure_ascii=False), encoding="utf-8")
        os.replace(tmp_json, final_json)

        return record

    def list_unreviewed_bad_rollouts(self) -> list[dict[str, Any]]:
        with self._connect() as conn:
            conn.row_factory = sqlite3.Row
            rows = conn.execute(
                "SELECT * FROM rollouts WHERE bucket = 'bad' AND reviewed = 0 ORDER BY exit_ts_utc ASC"
            ).fetchall()
        return [dict(r) for r in rows]

    def mark_reviewed(self, rollout_id: str) -> None:
        with self._connect() as conn:
            conn.execute("UPDATE rollouts SET reviewed = 1 WHERE rollout_id = ?", (rollout_id,))
            conn.commit()
