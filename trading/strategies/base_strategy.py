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
import sqlite3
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


@dataclass(frozen=True)
class RecoveryReport:
    elapsed_ms: float
    recovered_positions: list[ManagedPosition]
    immediately_expired_ttl_ids: list[str]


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
    """

    def __init__(self, db_path: Path | str) -> None:
        self.db_path = init_state_db(db_path)
        self._positions: dict[str, ManagedPosition] = {}

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path)
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA synchronous=NORMAL;")
        return conn

    def _upsert_position(self, pos: ManagedPosition) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO positions (
                    rollout_id, symbol, state, side, entry_price, qty, notional_usdt,
                    tp_price, sl_price, opened_ts_utc, ttl_deadline_utc,
                    strategy_version, harness_hash, memory_hash, updated_ts_utc
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(rollout_id) DO UPDATE SET
                    state = excluded.state,
                    entry_price = excluded.entry_price,
                    qty = excluded.qty,
                    notional_usdt = excluded.notional_usdt,
                    tp_price = excluded.tp_price,
                    sl_price = excluded.sl_price,
                    opened_ts_utc = excluded.opened_ts_utc,
                    ttl_deadline_utc = excluded.ttl_deadline_utc,
                    updated_ts_utc = excluded.updated_ts_utc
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
                    pos.updated_ts_utc.astimezone(timezone.utc).isoformat(),
                ),
            )
            conn.commit()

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
        if now_utc.tzinfo is None:
            now_utc = now_utc.replace(tzinfo=timezone.utc)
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
        self._positions[rollout_id] = pos
        self._upsert_position(pos)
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
        pos = self._positions[rollout_id]
        if target_state not in ALLOWED_TRANSITIONS[pos.state]:
            raise ValueError(
                f"Illegal FSM transition for {rollout_id}: {pos.state.value} -> {target_state.value}"
            )
        if now_utc.tzinfo is None:
            now_utc = now_utc.replace(tzinfo=timezone.utc)

        pos.state = target_state
        if entry_price is not None:
            pos.entry_price = entry_price
        if qty is not None:
            pos.qty = qty
        if pos.entry_price is not None and pos.qty is not None:
            pos.notional_usdt = pos.entry_price * pos.qty
        if opened_ts_utc is not None:
            pos.opened_ts_utc = opened_ts_utc if opened_ts_utc.tzinfo else opened_ts_utc.replace(tzinfo=timezone.utc)
        if ttl_deadline_utc is not None:
            pos.ttl_deadline_utc = (
                ttl_deadline_utc if ttl_deadline_utc.tzinfo else ttl_deadline_utc.replace(tzinfo=timezone.utc)
            )
        pos.updated_ts_utc = now_utc
        self._upsert_position(pos)
        return pos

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

    def recover_open_positions(self, now_utc: datetime | None = None) -> RecoveryReport:
        """
        Crash / restart recovery (must complete well within 3 seconds):
        Reloads all non-CLOSED/non-IDLE rows from SQLite WAL and flags any positions whose TTL already expired.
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

        recovered: list[ManagedPosition] = []
        expired_ids: list[str] = []
        self._positions.clear()

        for row in rows:
            opened = datetime.fromisoformat(row["opened_ts_utc"]) if row["opened_ts_utc"] else None
            ttl = datetime.fromisoformat(row["ttl_deadline_utc"]) if row["ttl_deadline_utc"] else None
            updated = datetime.fromisoformat(row["updated_ts_utc"])
            pos = ManagedPosition(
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
            )
            self._positions[pos.rollout_id] = pos
            recovered.append(pos)
            if pos.state == PositionState.IN_POSITION and pos.ttl_deadline_utc is not None:
                if OrderGuard.is_ttl_expired(pos.ttl_deadline_utc, ref_now):
                    expired_ids.append(pos.rollout_id)

        elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 3)
        return RecoveryReport(
            elapsed_ms=elapsed_ms,
            recovered_positions=recovered,
            immediately_expired_ttl_ids=expired_ids,
        )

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
    every exit MUST settle through RolloutLogger.
    """

    def __init__(
        self,
        order_guard: OrderGuard,
        fsm_store: PositionStateMachineStore,
        rollout_logger: RolloutLogger,
        strategy_version: str,
        memory_hash: str = "genesis",
    ) -> None:
        self.order_guard = order_guard
        self.fsm_store = fsm_store
        self.rollout_logger = rollout_logger
        self.strategy_version = strategy_version
        self.memory_hash = memory_hash

    def request_entry(
        self,
        rollout_id: str,
        intent: EntryOrderIntent,
        equity_usdt: float,
        now_utc: datetime,
    ) -> tuple[OrderApproval, ManagedPosition | None]:
        active = self.fsm_store.active_positions_notional()
        approval = self.order_guard.validate_entry(
            intent=intent,
            active_positions_notional=active,
            equity_usdt=equity_usdt,
            now_utc=now_utc,
        )
        if not approval.approved:
            return approval, None

        assert approval.hard_stop_price is not None and approval.ttl_deadline_utc is not None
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
        return approval, pos

    def finalize_exit(
        self,
        *,
        rollout_id: str,
        exit_price: float,
        exit_ts_utc: datetime,
        exit_reason: str,
        fee_usdt: float,
        fallback_funding_rate: float | None = None,
        metadata: dict[str, Any] | None = None,
    ) -> RolloutRecord:
        if exit_reason not in VALID_EXIT_REASONS:
            raise ValueError(f"Invalid exit_reason={exit_reason!r}")
        pos = self.fsm_store.get(rollout_id)
        if pos is None:
            raise KeyError(f"Unknown rollout_id={rollout_id!r}")
        if pos.state == PositionState.IN_POSITION:
            self.fsm_store.transition(rollout_id, PositionState.CLOSING, exit_ts_utc)
        self.fsm_store.transition(rollout_id, PositionState.CLOSED, exit_ts_utc)

        assert pos.entry_price is not None and pos.qty is not None
        opened = pos.opened_ts_utc or pos.updated_ts_utc
        return self.rollout_logger.log_rollout(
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
            fallback_funding_rate=fallback_funding_rate,
            metadata=metadata,
        )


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
