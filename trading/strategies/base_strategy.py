"""
統一策略基類、完整有限狀態機 (FSM)、3 秒斷電恢復與 10 秒對帳守護 (trading/strategies/base_strategy.py)

規格對齊 GEMINI.md §5 & §6.1：
  - 完整 FSM：IDLE -> PLACING -> RESTING -> (CANCELING -> IDLE | ERROR_RETRY | IN_POSITION -> CLOSING -> CLOSED)
  - CLOSED 原因僅限：TAKE_PROFIT / HARD_STOP / TTL_FLATTEN / KILL_SWITCH
  - 每次狀態切換立即寫入 SQLite WAL (positions 表)；重啟後 <= 3 秒完整恢復未平倉位止損線與 TTL 倒數。
  - 10 秒 REST/本地狀態對帳守護寫入 reconcile_logs，消滅幽靈裸倉。
  - 強制透過 OrderGuard（含 KellyGuard & CorrelationGuard）核准進場，並以 RolloutLogger 雙寫結算。
"""

from __future__ import annotations

import json
import logging
import sqlite3
import threading
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from enum import Enum
from pathlib import Path
from typing import Any, Mapping

from nautilus_trader.trading.strategy import Strategy

from trading.harness.order_guard import EntryOrderIntent, OrderApproval, OrderGuard
from trading.harness.rollout_logger import (
    VALID_EXIT_REASONS,
    RolloutLogger,
    RolloutRecord,
    init_state_db,
)


logger = logging.getLogger(__name__)

ROLLOUT_SEQ_TABLE_SQL = """
CREATE TABLE IF NOT EXISTS rollout_id_seq (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    last_seq INTEGER NOT NULL DEFAULT 0
);
"""


class PositionState(str, Enum):
    IDLE = "IDLE"
    PLACING = "PLACING"
    RESTING = "RESTING"
    CANCELING = "CANCELING"
    ERROR_RETRY = "ERROR_RETRY"
    IN_POSITION = "IN_POSITION"
    CLOSING = "CLOSING"
    CLOSED = "CLOSED"


ALLOWED_TRANSITIONS: dict[PositionState, frozenset[PositionState]] = {
    PositionState.IDLE: frozenset({PositionState.PLACING}),
    PositionState.PLACING: frozenset({
        PositionState.RESTING,
        PositionState.IN_POSITION,
        PositionState.ERROR_RETRY,
        PositionState.CANCELING,
        PositionState.IDLE,
    }),
    PositionState.RESTING: frozenset({
        PositionState.IN_POSITION,
        PositionState.CANCELING,
        PositionState.ERROR_RETRY,
    }),
    PositionState.CANCELING: frozenset({
        PositionState.IDLE,
        PositionState.IN_POSITION,  # Filled during cancel race
        PositionState.ERROR_RETRY,
    }),
    PositionState.ERROR_RETRY: frozenset({
        PositionState.PLACING,
        PositionState.RESTING,
        PositionState.IN_POSITION,
        PositionState.CLOSING,
        PositionState.IDLE,
        PositionState.CLOSED,
    }),
    PositionState.IN_POSITION: frozenset({
        PositionState.CLOSING,
        PositionState.ERROR_RETRY,
    }),
    PositionState.CLOSING: frozenset({
        PositionState.CLOSED,
        PositionState.ERROR_RETRY,
    }),
    PositionState.CLOSED: frozenset(),
}


@dataclass
class ManagedPosition:
    rollout_id: str
    symbol: str
    state: PositionState
    side: str
    entry_price: float | None
    qty: float | None
    notional_usdt: float | None
    tp_price: float | None
    sl_price: float | None
    opened_ts_utc: datetime | None
    ttl_deadline_utc: datetime | None
    strategy_version: str
    harness_hash: str
    memory_hash: str
    updated_ts_utc: datetime
    expected_funding_usdt: float | None = None
    expected_funding_json: str = ""


@dataclass(frozen=True)
class RecoveryReport:
    elapsed_ms: float
    recovered_positions: list[ManagedPosition]
    immediately_expired_ttl_ids: list[str]
    expired_resting_ids: list[str] = ()  # type: ignore[assignment]
    stuck_recovery_ids: list[str] = ()   # type: ignore[assignment]


@dataclass(frozen=True)
class ReconcileReport:
    ts_utc: str
    drift_detected: bool
    phantom_remote_symbols: list[str]
    missing_remote_symbols: list[str]
    qty_mismatch_symbols: dict[str, dict[str, float]]


class PositionStateMachineStore:
    """
    Persistent FSM store backed by SQLite WAL (`positions` & `reconcile_logs`).
    Shared 100% identically between backtest, sandbox shadow paper, and live execution.
    R4/S6 Hardening:
      - PRAGMA synchronous=FULL + busy_timeout=10000 for crash durability.
      - DB write executes BEFORE in-memory mutation (prevents memory/disk divergence).
      - Persistent monotonic rollout_id_seq prevents restart ID collisions.
      - Stuck-state recovery handles expired RESTING zombies & CLOSING remote>0 timeouts.
    """

    def __init__(self, db_path: Path | str) -> None:
        self.db_path = init_state_db(db_path)
        self._positions: dict[str, ManagedPosition] = {}
        with self._connect() as conn:
            conn.execute(ROLLOUT_SEQ_TABLE_SQL)
            conn.commit()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path, timeout=15.0)
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA synchronous=FULL;")
        conn.execute("PRAGMA busy_timeout=10000;")
        return conn

    def next_rollout_sequence(self) -> int:
        """Atomically increment and persist monotonic rollout_id sequence across restarts."""
        conn = sqlite3.connect(self.db_path, timeout=15.0, isolation_level=None)
        try:
            conn.execute("PRAGMA journal_mode=WAL;")
            conn.execute("PRAGMA synchronous=FULL;")
            conn.execute("PRAGMA busy_timeout=10000;")
            conn.execute("BEGIN IMMEDIATE;")
            conn.execute(ROLLOUT_SEQ_TABLE_SQL)
            row = conn.execute("SELECT last_seq FROM rollout_id_seq WHERE id = 1").fetchone()
            next_val = (int(row[0]) + 1) if row is not None else 1
            conn.execute(
                """
                INSERT INTO rollout_id_seq (id, last_seq) VALUES (1, ?)
                ON CONFLICT(id) DO UPDATE SET last_seq = excluded.last_seq
                """,
                (next_val,),
            )
            conn.execute("COMMIT;")
            return next_val
        except Exception:
            if conn.in_transaction:
                conn.execute("ROLLBACK;")
            raise
        finally:
            conn.close()

    @staticmethod
    def _row_to_position(row: sqlite3.Row) -> ManagedPosition:
        keys = set(row.keys())
        opened = datetime.fromisoformat(row["opened_ts_utc"]) if row["opened_ts_utc"] else None
        ttl = datetime.fromisoformat(row["ttl_deadline_utc"]) if row["ttl_deadline_utc"] else None
        updated = datetime.fromisoformat(row["updated_ts_utc"])
        if updated.tzinfo is None:
            updated = updated.replace(tzinfo=timezone.utc)
        exp_val = (
            float(row["expected_funding_usdt"])
            if ("expected_funding_usdt" in keys and row["expected_funding_usdt"] is not None)
            else None
        )
        exp_json = str(row["expected_funding_json"] or "") if "expected_funding_json" in keys else ""
        return ManagedPosition(
            rollout_id=str(row["rollout_id"]),
            symbol=str(row["symbol"]),
            state=PositionState(str(row["state"])),
            side=str(row["side"]),
            entry_price=float(row["entry_price"]) if row["entry_price"] is not None else None,
            qty=float(row["qty"]) if row["qty"] is not None else None,
            notional_usdt=float(row["notional_usdt"]) if row["notional_usdt"] is not None else None,
            tp_price=float(row["tp_price"]) if row["tp_price"] is not None else None,
            sl_price=float(row["sl_price"]) if row["sl_price"] is not None else None,
            opened_ts_utc=opened,
            ttl_deadline_utc=ttl,
            strategy_version=str(row["strategy_version"]),
            harness_hash=str(row["harness_hash"]),
            memory_hash=str(row["memory_hash"]),
            updated_ts_utc=updated,
            expected_funding_usdt=exp_val,
            expected_funding_json=exp_json,
        )

    def get_fresh(self, rollout_id: str) -> ManagedPosition | None:
        """Read latest committed FSM state directly from SQLite WAL for race-safe checks."""
        with self._connect() as conn:
            conn.row_factory = sqlite3.Row
            row = conn.execute("SELECT * FROM positions WHERE rollout_id = ?", (rollout_id,)).fetchone()
        if row is None:
            return self._positions.get(rollout_id)
        pos = self._row_to_position(row)
        self._positions[rollout_id] = pos
        return pos

    def _insert_new_position(self, pos: ManagedPosition) -> None:
        with self._connect() as conn:
            try:
                conn.execute(
                    """
                    INSERT INTO positions (
                        rollout_id, symbol, state, side, entry_price, qty, notional_usdt,
                        tp_price, sl_price, opened_ts_utc, ttl_deadline_utc,
                        strategy_version, harness_hash, memory_hash,
                        expected_funding_usdt, expected_funding_json, updated_ts_utc
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        pos.rollout_id,
                        pos.symbol,
                        pos.state.value,
                        pos.side,
                        pos.entry_price,
                        pos.qty,
                        pos.notional_usdt,
                        pos.tp_price,
                        pos.sl_price,
                        pos.opened_ts_utc.astimezone(timezone.utc).isoformat() if pos.opened_ts_utc else None,
                        pos.ttl_deadline_utc.astimezone(timezone.utc).isoformat() if pos.ttl_deadline_utc else None,
                        pos.strategy_version,
                        pos.harness_hash,
                        pos.memory_hash,
                        pos.expected_funding_usdt,
                        pos.expected_funding_json,
                        pos.updated_ts_utc.astimezone(timezone.utc).isoformat(),
                    ),
                )
                conn.commit()
            except sqlite3.IntegrityError as exc:
                raise ValueError(f"Duplicate rollout_id={pos.rollout_id!r} already exists in positions table") from exc

    def _update_position(self, pos: ManagedPosition) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                UPDATE positions SET
                    state = ?,
                    entry_price = ?,
                    qty = ?,
                    notional_usdt = ?,
                    tp_price = ?,
                    sl_price = ?,
                    opened_ts_utc = ?,
                    ttl_deadline_utc = ?,
                    expected_funding_usdt = ?,
                    expected_funding_json = ?,
                    updated_ts_utc = ?
                WHERE rollout_id = ?
                """,
                (
                    pos.state.value,
                    pos.entry_price,
                    pos.qty,
                    pos.notional_usdt,
                    pos.tp_price,
                    pos.sl_price,
                    pos.opened_ts_utc.astimezone(timezone.utc).isoformat() if pos.opened_ts_utc else None,
                    pos.ttl_deadline_utc.astimezone(timezone.utc).isoformat() if pos.ttl_deadline_utc else None,
                    pos.expected_funding_usdt,
                    pos.expected_funding_json,
                    pos.updated_ts_utc.astimezone(timezone.utc).isoformat(),
                    pos.rollout_id,
                ),
            )
            conn.commit()

    def set_expected_funding(
        self,
        rollout_id: str,
        expected_funding: Mapping[str, Any],
        now_utc: datetime,
    ) -> ManagedPosition:
        """Durably persist expected_funding_at_entry into SQLite positions table so crash before exit never loses it (#16a)."""
        import math

        cur = self.get_fresh(rollout_id)
        if cur is None:
            raise KeyError(f"Unknown rollout_id={rollout_id!r}")
        if now_utc.tzinfo is None:
            now_utc = now_utc.replace(tzinfo=timezone.utc)
        exp_json = json.dumps(dict(expected_funding), sort_keys=True, ensure_ascii=False)
        exp_usdt: float | None = None
        cand_val = expected_funding.get("expected_settlement_funding_usdt")
        if cand_val is None:
            cand_val = expected_funding.get("prorata_funding_usdt")
        if cand_val is not None and not isinstance(cand_val, bool):
            try:
                num = float(cand_val)
                if math.isfinite(num):
                    exp_usdt = num
            except (TypeError, ValueError):
                pass
        updated = ManagedPosition(
            rollout_id=cur.rollout_id,
            symbol=cur.symbol,
            state=cur.state,
            side=cur.side,
            entry_price=cur.entry_price,
            qty=cur.qty,
            notional_usdt=cur.notional_usdt,
            tp_price=cur.tp_price,
            sl_price=cur.sl_price,
            opened_ts_utc=cur.opened_ts_utc,
            ttl_deadline_utc=cur.ttl_deadline_utc,
            strategy_version=cur.strategy_version,
            harness_hash=cur.harness_hash,
            memory_hash=cur.memory_hash,
            updated_ts_utc=now_utc,
            expected_funding_usdt=exp_usdt,
            expected_funding_json=exp_json,
        )
        self._update_position(updated)
        self._positions[rollout_id] = updated
        return updated

    def create_placing(
        self,
        *,
        rollout_id: str,
        symbol: str,
        side: str,
        limit_price: float,
        qty: float,
        tp_price: float | None,
        sl_price: float,
        ttl_deadline_utc: datetime,
        strategy_version: str,
        harness_hash: str,
        memory_hash: str,
        now_utc: datetime,
    ) -> ManagedPosition:
        if rollout_id in self._positions:
            raise ValueError(f"Duplicate rollout_id={rollout_id!r} already exists in FSM store")
        if now_utc.tzinfo is None:
            now_utc = now_utc.replace(tzinfo=timezone.utc)
        if ttl_deadline_utc.tzinfo is None:
            ttl_deadline_utc = ttl_deadline_utc.replace(tzinfo=timezone.utc)
        pos = ManagedPosition(
            rollout_id=rollout_id,
            symbol=symbol.upper().strip(),
            state=PositionState.PLACING,
            side=side.upper().strip(),
            entry_price=limit_price,
            qty=qty,
            notional_usdt=limit_price * qty,
            tp_price=tp_price,
            sl_price=sl_price,
            opened_ts_utc=None,
            ttl_deadline_utc=ttl_deadline_utc,
            strategy_version=strategy_version,
            harness_hash=harness_hash,
            memory_hash=memory_hash,
            updated_ts_utc=now_utc,
        )
        # DB-first write so memory never diverges from WAL on write failure
        self._insert_new_position(pos)
        self._positions[rollout_id] = pos
        return pos

    def transition(
        self,
        rollout_id: str,
        target_state: PositionState,
        now_utc: datetime,
        *,
        entry_price: float | None = None,
        qty: float | None = None,
        opened_ts_utc: datetime | None = None,
        ttl_deadline_utc: datetime | None = None,
    ) -> ManagedPosition:
        if rollout_id not in self._positions:
            raise KeyError(f"Unknown rollout_id={rollout_id!r}")
        cur = self._positions[rollout_id]
        if target_state not in ALLOWED_TRANSITIONS[cur.state]:
            raise ValueError(
                f"Illegal FSM transition for {rollout_id}: {cur.state.value} -> {target_state.value}"
            )
        if now_utc.tzinfo is None:
            now_utc = now_utc.replace(tzinfo=timezone.utc)

        new_entry = entry_price if entry_price is not None else cur.entry_price
        new_qty = qty if qty is not None else cur.qty
        new_notional = (new_entry * new_qty) if (new_entry is not None and new_qty is not None) else cur.notional_usdt
        new_opened = cur.opened_ts_utc
        if opened_ts_utc is not None:
            new_opened = opened_ts_utc if opened_ts_utc.tzinfo else opened_ts_utc.replace(tzinfo=timezone.utc)
        new_ttl = cur.ttl_deadline_utc
        if ttl_deadline_utc is not None:
            new_ttl = ttl_deadline_utc if ttl_deadline_utc.tzinfo else ttl_deadline_utc.replace(tzinfo=timezone.utc)

        candidate = ManagedPosition(
            rollout_id=cur.rollout_id,
            symbol=cur.symbol,
            state=target_state,
            side=cur.side,
            entry_price=new_entry,
            qty=new_qty,
            notional_usdt=new_notional,
            tp_price=cur.tp_price,
            sl_price=cur.sl_price,
            opened_ts_utc=new_opened,
            ttl_deadline_utc=new_ttl,
            strategy_version=cur.strategy_version,
            harness_hash=cur.harness_hash,
            memory_hash=cur.memory_hash,
            updated_ts_utc=now_utc,
            expected_funding_usdt=cur.expected_funding_usdt,
            expected_funding_json=cur.expected_funding_json,
        )
        # DB-first write so failed persistence never mutates in-memory FSM state
        self._update_position(candidate)
        self._positions[rollout_id] = candidate
        return candidate

    def update_filled_qty(self, rollout_id: str, new_qty: float, now_utc: datetime) -> ManagedPosition:
        """Persist incremental partial fill qty update while already IN_POSITION."""
        if rollout_id not in self._positions:
            raise KeyError(f"Unknown rollout_id={rollout_id!r}")
        cur = self._positions[rollout_id]
        if cur.state != PositionState.IN_POSITION:
            raise ValueError(f"update_filled_qty requires IN_POSITION, got {cur.state.value}")
        if now_utc.tzinfo is None:
            now_utc = now_utc.replace(tzinfo=timezone.utc)
        new_notional = (cur.entry_price * new_qty) if cur.entry_price is not None else cur.notional_usdt
        candidate = ManagedPosition(
            rollout_id=cur.rollout_id,
            symbol=cur.symbol,
            state=cur.state,
            side=cur.side,
            entry_price=cur.entry_price,
            qty=new_qty,
            notional_usdt=new_notional,
            tp_price=cur.tp_price,
            sl_price=cur.sl_price,
            opened_ts_utc=cur.opened_ts_utc,
            ttl_deadline_utc=cur.ttl_deadline_utc,
            strategy_version=cur.strategy_version,
            harness_hash=cur.harness_hash,
            memory_hash=cur.memory_hash,
            updated_ts_utc=now_utc,
            expected_funding_usdt=cur.expected_funding_usdt,
            expected_funding_json=cur.expected_funding_json,
        )
        self._update_position(candidate)
        self._positions[rollout_id] = candidate
        return candidate

    def get(self, rollout_id: str) -> ManagedPosition | None:
        return self._positions.get(rollout_id)

    def open_positions(self) -> list[ManagedPosition]:
        """Return all non-IDLE, non-CLOSED positions currently managed by the FSM."""
        return [
            pos
            for pos in self._positions.values()
            if pos.state not in (PositionState.IDLE, PositionState.CLOSED)
        ]

    def active_positions_notional(self) -> dict[str, float]:
        """Return notional exposure by symbol for all live/resting/pending positions."""
        active_states = {
            PositionState.PLACING,
            PositionState.RESTING,
            PositionState.CANCELING,
            PositionState.ERROR_RETRY,
            PositionState.IN_POSITION,
            PositionState.CLOSING,
        }
        exposure: dict[str, float] = {}
        for pos in self._positions.values():
            if pos.state in active_states and pos.notional_usdt:
                exposure[pos.symbol] = exposure.get(pos.symbol, 0.0) + float(pos.notional_usdt)
        return exposure

    def active_in_position_qty(self) -> dict[str, float]:
        """Return filled open qty by symbol for reconciliation against exchange/sandbox."""
        qty_map: dict[str, float] = {}
        for pos in self._positions.values():
            if pos.state in (PositionState.IN_POSITION, PositionState.CLOSING) and pos.qty:
                qty_map[pos.symbol] = qty_map.get(pos.symbol, 0.0) + float(pos.qty)
        return qty_map

    def recover_open_positions(
        self,
        now_utc: datetime | None = None,
        *,
        resting_timeout_sec: float = 60.0,
    ) -> RecoveryReport:
        """
        Crash / restart recovery (must complete well within 3 seconds):
        Reads SQLite WAL into a fresh map BEFORE swapping memory (atomic swap),
        and explicitly flags expired TTLs, expired resting zombie orders (by both TTL and
        resting_timeout_sec), and stuck states.
        """
        t0 = time.perf_counter()
        ref_now = now_utc or datetime.now(timezone.utc)
        if ref_now.tzinfo is None:
            ref_now = ref_now.replace(tzinfo=timezone.utc)

        with self._connect() as conn:
            conn.row_factory = sqlite3.Row
            rows = conn.execute(
                "SELECT * FROM positions WHERE state NOT IN ('IDLE', 'CLOSED') ORDER BY updated_ts_utc ASC"
            ).fetchall()

        new_map: dict[str, ManagedPosition] = {}
        recovered: list[ManagedPosition] = []
        expired_ttl_ids: list[str] = []
        expired_resting_ids: list[str] = []
        stuck_ids: list[str] = []

        for row in rows:
            pos = self._row_to_position(row)
            updated = pos.updated_ts_utc
            new_map[pos.rollout_id] = pos
            recovered.append(pos)
            if pos.state == PositionState.IN_POSITION and pos.ttl_deadline_utc is not None:
                if OrderGuard.is_ttl_expired(pos.ttl_deadline_utc, ref_now):
                    expired_ttl_ids.append(pos.rollout_id)
            elif pos.state == PositionState.RESTING:
                ttl_expired = pos.ttl_deadline_utc is not None and OrderGuard.is_ttl_expired(pos.ttl_deadline_utc, ref_now)
                age_expired = resting_timeout_sec > 0.0 and (ref_now - updated).total_seconds() >= resting_timeout_sec
                if ttl_expired or age_expired:
                    expired_resting_ids.append(pos.rollout_id)
            elif pos.state in (
                PositionState.PLACING,
                PositionState.CANCELING,
                PositionState.ERROR_RETRY,
                PositionState.CLOSING,
            ):
                stuck_ids.append(pos.rollout_id)

        # Swap in-memory store ONLY after DB read succeeded completely
        self._positions = new_map

        elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 3)
        return RecoveryReport(
            elapsed_ms=elapsed_ms,
            recovered_positions=recovered,
            immediately_expired_ttl_ids=expired_ttl_ids,
            expired_resting_ids=expired_resting_ids,
            stuck_recovery_ids=stuck_ids,
        )

    def resolve_recovered_stuck_states(
        self,
        remote_qty_by_symbol: Mapping[str, float],
        now_utc: datetime | None = None,
        qty_tol: float = 1e-6,
        *,
        closing_timeout_sec: float = 300.0,
        resting_timeout_sec: float = 60.0,
    ) -> dict[str, list[str]]:
        """
        Reconcile stuck transient states (PLACING, CANCELING, ERROR_RETRY, expired RESTING zombies,
        CLOSING) against an INDEPENDENT broker/exchange position snapshot so symbols are never
        permanently bricked after crash:
          - Expired RESTING (past ttl_deadline_utc OR resting_timeout_sec) with remote==0 -> CANCELING -> IDLE.
          - CLOSING with remote==0 -> needs_exit_finalization.
          - CLOSING with remote>0 past closing_timeout_sec -> escalates to ERROR_RETRY (never stuck forever).
        """
        ref_now = now_utc or datetime.now(timezone.utc)
        if ref_now.tzinfo is None:
            ref_now = ref_now.replace(tzinfo=timezone.utc)
        remote = {k.upper(): float(v) for k, v in remote_qty_by_symbol.items() if abs(float(v)) > qty_tol}

        released_to_idle: list[str] = []
        recovered_to_in_position: list[str] = []
        needs_exit_finalization: list[str] = []
        closing_timed_out_escalated: list[str] = []

        for pos in list(self.open_positions()):
            rem_qty = remote.get(pos.symbol, 0.0)
            pos_updated = pos.updated_ts_utc
            if pos_updated.tzinfo is None:
                pos_updated = pos_updated.replace(tzinfo=timezone.utc)

            if pos.state in (PositionState.PLACING, PositionState.CANCELING, PositionState.ERROR_RETRY):
                if rem_qty > qty_tol:
                    self.transition(
                        pos.rollout_id,
                        PositionState.IN_POSITION,
                        ref_now,
                        qty=rem_qty,
                        opened_ts_utc=pos.opened_ts_utc or ref_now,
                    )
                    recovered_to_in_position.append(pos.rollout_id)
                else:
                    self.transition(pos.rollout_id, PositionState.IDLE, ref_now)
                    released_to_idle.append(pos.rollout_id)
            elif pos.state == PositionState.RESTING:
                ttl_expired = pos.ttl_deadline_utc is not None and OrderGuard.is_ttl_expired(pos.ttl_deadline_utc, ref_now)
                age_expired = resting_timeout_sec > 0.0 and (ref_now - pos_updated).total_seconds() >= resting_timeout_sec
                expired = ttl_expired or age_expired
                if rem_qty > qty_tol:
                    self.transition(
                        pos.rollout_id,
                        PositionState.IN_POSITION,
                        ref_now,
                        qty=rem_qty,
                        opened_ts_utc=pos.opened_ts_utc or ref_now,
                    )
                    recovered_to_in_position.append(pos.rollout_id)
                elif expired:
                    self.transition(pos.rollout_id, PositionState.CANCELING, ref_now)
                    self.transition(pos.rollout_id, PositionState.IDLE, ref_now)
                    released_to_idle.append(pos.rollout_id)
            elif pos.state == PositionState.CLOSING:
                if rem_qty <= qty_tol:
                    needs_exit_finalization.append(pos.rollout_id)
                else:
                    elapsed_closing = (ref_now - pos_updated).total_seconds()
                    if closing_timeout_sec >= 0.0 and elapsed_closing >= closing_timeout_sec:
                        logger.critical(
                            "CLOSING position %s (%s) timed out with remote_qty=%.6f after %.1fs >= %.1fs; "
                            "escalating to ERROR_RETRY for emergency flatten / operator action.",
                            pos.rollout_id,
                            pos.symbol,
                            rem_qty,
                            elapsed_closing,
                            closing_timeout_sec,
                        )
                        self.transition(pos.rollout_id, PositionState.ERROR_RETRY, ref_now)
                        closing_timed_out_escalated.append(pos.rollout_id)

        return {
            "released_to_idle": released_to_idle,
            "recovered_to_in_position": recovered_to_in_position,
            "needs_exit_finalization": needs_exit_finalization,
            "closing_timed_out_escalated": closing_timed_out_escalated,
        }

    def reconcile_positions(
        self,
        remote_qty_by_symbol: Mapping[str, float],
        now_utc: datetime | None = None,
        qty_tol: float = 1e-6,
    ) -> ReconcileReport:
        """
        10-second reconciliation check comparing local SQLite FSM state against exchange/sandbox positions.
        Persists every audit entry into `reconcile_logs`.
        """
        ref_now = now_utc or datetime.now(timezone.utc)
        if ref_now.tzinfo is None:
            ref_now = ref_now.replace(tzinfo=timezone.utc)

        local = self.active_in_position_qty()
        remote = {k.upper(): float(v) for k, v in remote_qty_by_symbol.items() if abs(float(v)) > qty_tol}

        phantom_remote = sorted(s for s in remote if s not in local)
        missing_remote = sorted(s for s in local if s not in remote)
        qty_mismatch: dict[str, dict[str, float]] = {}
        for s in sorted(set(local) & set(remote)):
            if abs(local[s] - remote[s]) > qty_tol:
                qty_mismatch[s] = {"local_qty": local[s], "remote_qty": remote[s]}

        drift = bool(phantom_remote or missing_remote or qty_mismatch)
        detail = {
            "phantom_remote_symbols": phantom_remote,
            "missing_remote_symbols": missing_remote,
            "qty_mismatch_symbols": qty_mismatch,
        }
        ts_str = ref_now.astimezone(timezone.utc).isoformat()
        with self._connect() as conn:
            conn.execute(
                "INSERT INTO reconcile_logs (ts_utc, drift_detected, detail_json) VALUES (?, ?, ?)",
                (ts_str, 1 if drift else 0, json.dumps(detail, ensure_ascii=False)),
            )
            conn.commit()

        return ReconcileReport(
            ts_utc=ts_str,
            drift_detected=drift,
            phantom_remote_symbols=phantom_remote,
            missing_remote_symbols=missing_remote,
            qty_mismatch_symbols=qty_mismatch,
        )


class StrategyExecutionCoordinator:
    """
    Unified harness-enforced coordinator shared by backtest, sandbox shadow paper, and live strategies.
    Every entry MUST pass OrderGuard; every state transition persists via PositionStateMachineStore;
    every exit MUST settle atomically through RolloutLogger BEFORE transitioning to CLOSED.
    """

    def __init__(
        self,
        order_guard: OrderGuard,
        fsm_store: PositionStateMachineStore,
        rollout_logger: RolloutLogger,
        strategy_version: str,
        memory_hash: str = "genesis",
        risk_limits_hash: str | None = None,
    ) -> None:
        self.order_guard = order_guard
        self.fsm_store = fsm_store
        self.rollout_logger = rollout_logger
        self.strategy_version = strategy_version
        self.memory_hash = memory_hash
        self._reservation_tokens: dict[str, str] = {}
        self._finalize_lock = threading.RLock()
        if risk_limits_hash is not None and str(risk_limits_hash).strip():
            self.risk_limits_hash = str(risk_limits_hash).strip()
        else:
            from rsi_core.chain import compute_risk_limits_hash

            self.risk_limits_hash = compute_risk_limits_hash("config/risk_limits.yaml")

    def on_order_fill(self, rollout_id: str, filled_notional_usdt: float, now_utc: datetime) -> float:
        """Reduce resting exposure reservation by incremental fill notional while retaining resting remainder."""
        token = self._reservation_tokens.get(rollout_id)
        if token is None:
            return 0.0
        rem = self.order_guard.record_partial_fill(token, filled_notional_usdt, now_utc)
        if rem <= 1e-9:
            self._reservation_tokens.pop(rollout_id, None)
        return rem

    def on_order_terminal(self, rollout_id: str, reason: str, now_utc: datetime | None = None) -> None:
        """Release any remaining resting exposure reservation when an order reaches a terminal state."""
        token = self._reservation_tokens.pop(rollout_id, None)
        if token is not None:
            self.order_guard.release_reservation(token, reason=reason, now_utc=now_utc)

    def _split_exposure_without_double_counting(self) -> tuple[dict[str, float], dict[str, float]]:
        """
        Split open FSM exposure into filled positions vs unreserved resting orders so orders
        already tracked in CorrelationGuard's exposure_reservations table are never double-counted,
        while recovered orders without a reservation token remain fully counted.
        """
        filled_active: dict[str, float] = {}
        unreserved_resting: dict[str, float] = {}
        for pos in self.fsm_store.open_positions():
            if not pos.notional_usdt or pos.notional_usdt <= 0.0:
                continue
            if pos.state in (PositionState.IN_POSITION, PositionState.CLOSING):
                filled_active[pos.symbol] = filled_active.get(pos.symbol, 0.0) + float(pos.notional_usdt)
            elif pos.rollout_id not in self._reservation_tokens:
                unreserved_resting[pos.symbol] = unreserved_resting.get(pos.symbol, 0.0) + float(pos.notional_usdt)
        return filled_active, unreserved_resting

    def request_entry(
        self,
        rollout_id: str,
        intent: EntryOrderIntent,
        equity_usdt: float,
        now_utc: datetime,
        *,
        exchange_leverage: int | None = None,
        exchange_margin_type: str | None = None,
    ) -> tuple[OrderApproval, ManagedPosition | None]:
        active, unreserved_resting = self._split_exposure_without_double_counting()
        approval = self.order_guard.validate_entry(
            intent=intent,
            active_positions_notional=active,
            resting_orders_notional=unreserved_resting,
            equity_usdt=equity_usdt,
            now_utc=now_utc,
        )
        if not approval.approved:
            return approval, None

        assert (
            approval.hard_stop_price is not None
            and approval.ttl_deadline_utc is not None
            and approval.approval_token is not None
        )
        consumed, consume_reason = self.order_guard.consume_approval(
            approval.approval_token,
            intent,
            now_utc,
            exchange_leverage=exchange_leverage,
            exchange_margin_type=exchange_margin_type,
        )
        if not consumed:
            self.order_guard.release_reservation(
                approval.approval_token, reason=f"consume_failed:{consume_reason}", now_utc=now_utc
            )
            return OrderApproval(approved=False, reason=consume_reason), None

        try:
            pos = self.fsm_store.create_placing(
                rollout_id=rollout_id,
                symbol=intent.symbol,
                side=intent.side,
                limit_price=intent.limit_price,
                qty=intent.qty,
                tp_price=intent.take_profit_price,
                sl_price=approval.hard_stop_price,
                ttl_deadline_utc=approval.ttl_deadline_utc,
                strategy_version=self.strategy_version,
                harness_hash=self.order_guard.harness_hash,
                memory_hash=self.memory_hash,
                now_utc=now_utc,
            )
        except Exception:
            self.order_guard.release_reservation(
                approval.approval_token, reason="fsm_create_placing_failed", now_utc=now_utc
            )
            raise
        self._reservation_tokens[rollout_id] = approval.approval_token
        return approval, pos

    def finalize_exit_with_status(
        self,
        *,
        rollout_id: str,
        exit_price: float,
        exit_ts_utc: datetime,
        exit_reason: str,
        fee_usdt: float,
        fallback_funding_rate: float | None = None,
        fallback_funding_source: str | None = None,
        metadata: dict[str, Any] | None = None,
    ) -> tuple[RolloutRecord, bool]:
        """
        Mutex-serialized, crash-idempotent exit settlement (R4 P0 #17 + S5 + S6-3):
          - Returns (record, settled_now):
              * settled_now=True  -> this call settled the position for the first time.
              * settled_now=False -> position was already settled (concurrent race or post-crash
                                     dual-write recovery); returns canonical RolloutRecord without
                                     duplicating DB rows or PnL bookings.
          - Only IN_POSITION, CLOSING, or already-CLOSED (with existing rollout record) are valid;
            ERROR_RETRY / PLACING / RESTING are strictly rejected.
        """
        if exit_reason not in VALID_EXIT_REASONS:
            raise ValueError(f"Invalid exit_reason={exit_reason!r}")

        with self._finalize_lock:
            pos = self.fsm_store.get_fresh(rollout_id)
            if pos is None:
                raise KeyError(f"Unknown rollout_id={rollout_id!r}")

            # Concurrent race loser: position already CLOSED -> recognize already settled!
            if pos.state == PositionState.CLOSED:
                if hasattr(self.rollout_logger, "get_rollout"):
                    existing = self.rollout_logger.get_rollout(rollout_id)
                    if existing is not None:
                        if hasattr(self.rollout_logger, "ensure_rollout_json"):
                            self.rollout_logger.ensure_rollout_json(existing)
                        self.on_order_terminal(rollout_id, reason="already_closed", now_utc=exit_ts_utc)
                        return existing, False
                raise ValueError(
                    f"Cannot finalize_exit for {rollout_id}: already CLOSED with no persisted rollout record"
                )

            if pos.state not in (PositionState.IN_POSITION, PositionState.CLOSING):
                raise ValueError(
                    f"Cannot finalize_exit for {rollout_id} from state={pos.state.value} "
                    "(only IN_POSITION or CLOSING may settle)"
                )

            if pos.state == PositionState.IN_POSITION:
                pos = self.fsm_store.transition(rollout_id, PositionState.CLOSING, exit_ts_utc)

            assert pos.entry_price is not None and pos.qty is not None
            opened = pos.opened_ts_utc or pos.updated_ts_utc
            effective_meta: dict[str, Any] | None = dict(metadata) if metadata is not None else None
            if (
                (
                    effective_meta is None
                    or not isinstance(effective_meta.get("expected_funding_at_entry"), Mapping)
                )
                and pos.expected_funding_json
            ):
                try:
                    parsed_exp = json.loads(pos.expected_funding_json)
                    if isinstance(parsed_exp, dict):
                        effective_meta = dict(effective_meta or {})
                        effective_meta["expected_funding_at_entry"] = parsed_exp
                except Exception:
                    pass
            log_kwargs = dict(
                rollout_id=rollout_id,
                symbol=pos.symbol,
                side=pos.side,
                entry_price=pos.entry_price,
                exit_price=exit_price,
                qty=pos.qty,
                entry_ts_utc=opened,
                exit_ts_utc=exit_ts_utc,
                exit_reason=exit_reason,
                fee_usdt=fee_usdt,
                strategy_version=pos.strategy_version,
                harness_hash=pos.harness_hash,
                memory_hash=pos.memory_hash,
                risk_limits_hash=self.risk_limits_hash,
                execution_mode=self.order_guard.execution_mode.value,
                fallback_funding_rate=fallback_funding_rate,
                fallback_funding_source=fallback_funding_source,
                metadata=effective_meta,
            )
            if hasattr(self.rollout_logger, "log_rollout_idempotent"):
                rec, already_existed = self.rollout_logger.log_rollout_idempotent(**log_kwargs)
            else:
                rec = self.rollout_logger.log_rollout(**log_kwargs)
                already_existed = False

            self.on_order_terminal(rollout_id, reason=f"exit_{exit_reason.lower()}", now_utc=exit_ts_utc)
            self.order_guard.correlation_guard.record_realized_pnl(
                rec.net_pnl_usdt,
                exit_ts_utc,
                source=f"exit_{exit_reason.lower()}",
                reference_id=rollout_id,
            )
            self.fsm_store.transition(rollout_id, PositionState.CLOSED, exit_ts_utc)
            return rec, (not already_existed)

    def finalize_exit(
        self,
        *,
        rollout_id: str,
        exit_price: float,
        exit_ts_utc: datetime,
        exit_reason: str,
        fee_usdt: float,
        fallback_funding_rate: float | None = None,
        fallback_funding_source: str | None = None,
        metadata: dict[str, Any] | None = None,
    ) -> RolloutRecord:
        """Atomic, mutex-serialized, crash-idempotent exit settlement returning canonical RolloutRecord."""
        rec, _ = self.finalize_exit_with_status(
            rollout_id=rollout_id,
            exit_price=exit_price,
            exit_ts_utc=exit_ts_utc,
            exit_reason=exit_reason,
            fee_usdt=fee_usdt,
            fallback_funding_rate=fallback_funding_rate,
            fallback_funding_source=fallback_funding_source,
            metadata=metadata,
        )
        return rec


class NautilusBaseStrategy(Strategy):
    """
    Base Nautilus Trader 1.231.0 Strategy wrapper binding StrategyExecutionCoordinator
    so offline BacktestNode and live StrictSandboxExecutionClient share 100% identical logic.
    """

    def __init__(self, config: Any, coordinator: StrategyExecutionCoordinator | None = None) -> None:
        super().__init__(config=config)
        self.coordinator = coordinator
        self.paused: bool = False

    def pause_new_entries(self) -> None:
        self.paused = True

    def resume_new_entries(self) -> None:
        self.paused = False

    def on_start(self) -> None:
        if self.coordinator is not None:
            report = self.coordinator.fsm_store.recover_open_positions()
            self.log.info(
                f"Recovered {len(report.recovered_positions)} open positions in {report.elapsed_ms:.2f}ms "
                f"(expired_ttl={len(report.immediately_expired_ttl_ids)})"
            )
