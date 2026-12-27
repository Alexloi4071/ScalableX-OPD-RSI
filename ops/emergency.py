"""
統一緊急處置執行器 (ops/emergency.py) — R1 Fail-Closed 核心

確保系統中全部 5 條緊急路徑（/kill、/pause、Watchdog、日虧熔斷、BTC 急跌）
全部接通真實撤單／平倉／狀態持久化與紅燈失敗警報，絕不允許假成功（Fail-Open）。
"""

from __future__ import annotations

import asyncio
import logging
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Protocol, runtime_checkable

from ops.notifier_discord import DiscordWebhookNotifier
from trading.harness.correlation_guard import CorrelationGuard
from trading.strategies.base_strategy import (
    PositionState,
    PositionStateMachineStore,
    StrategyExecutionCoordinator,
)


logger = logging.getLogger(__name__)


@runtime_checkable
class EmergencyBrokerProtocol(Protocol):
    """Minimal broker/exchange contract required by R1/S4 emergency paths."""

    def cancel_all_orders(self, reason: str = "") -> list[str]: ...

    def flatten_all_positions(self, reason: str = "") -> list[str]: ...

    def get_open_order_count(self) -> int: ...

    def get_open_position_count(self) -> int: ...


@dataclass(frozen=True)
class EmergencyActionResult:
    ok: bool
    action: str
    reason: str
    canceled_count: int = 0
    flattened_count: int = 0
    remaining_orders: int = 0
    remaining_positions: int = 0
    errors: tuple[str, ...] = ()
    message: str = ""
    alert_sent: bool | None = None
    alert_error: str | None = None
    realized_pnl_booked_usdt: float = 0.0


class SandboxFsmBrokerAdapter:
    """
    Concrete broker adapter backed ONLY by local SQLite WAL PositionStateMachineStore (+ optional coordinator).
    Does NOT send live exchange REST cancel/flatten orders; `execution_scope` makes this explicit.
    S5-3: Books realistic emergency-flatten realized PnL back into CorrelationGuard's persistent ledger.
    """

    execution_scope: str = "local_sqlite_fsm_only"

    def __init__(
        self,
        db_path: Path | str,
        *,
        fsm_store: PositionStateMachineStore | None = None,
        coordinator: StrategyExecutionCoordinator | None = None,
        correlation_guard: CorrelationGuard | None = None,
        price_provider: Any = None,
        maker_fee_rate: float = 0.0002,
        taker_fee_rate: float = 0.0005,
        slippage_rate: float = 0.0007,
    ) -> None:
        self.db_path = Path(db_path)
        self.fsm_store = fsm_store or PositionStateMachineStore(self.db_path)
        self.coordinator = coordinator
        self.correlation_guard = correlation_guard or (
            coordinator.order_guard.correlation_guard if coordinator is not None else None
        )
        self.price_provider = price_provider
        self.maker_fee_rate = float(maker_fee_rate)
        self.taker_fee_rate = float(taker_fee_rate)
        self.slippage_rate = float(slippage_rate)
        self.last_flatten_records: list[tuple[str, float]] = []
        self.last_flatten_pnl_usdt: float = 0.0

    def set_price_provider(self, price_provider: Any) -> None:
        self.price_provider = price_provider

    def _reload_if_detached(self) -> None:
        # Always synchronize with latest SQLite WAL rows before counting/cancelling
        self.fsm_store.recover_open_positions(datetime.now(timezone.utc))

    def cancel_all_orders(self, reason: str = "") -> list[str]:
        self._reload_if_detached()
        now = datetime.now(timezone.utc)
        canceled: list[str] = []
        for pos in list(self.fsm_store.open_positions()):
            if pos.state in (PositionState.PLACING, PositionState.RESTING, PositionState.ERROR_RETRY):
                if pos.state in (PositionState.PLACING, PositionState.RESTING):
                    self.fsm_store.transition(pos.rollout_id, PositionState.CANCELING, now)
                self.fsm_store.transition(pos.rollout_id, PositionState.IDLE, now)
                if self.coordinator is not None:
                    self.coordinator.on_order_terminal(pos.rollout_id, reason=f"emergency_cancel:{reason}", now_utc=now)
                canceled.append(pos.rollout_id)
            elif pos.state == PositionState.CANCELING:
                self.fsm_store.transition(pos.rollout_id, PositionState.IDLE, now)
                if self.coordinator is not None:
                    self.coordinator.on_order_terminal(pos.rollout_id, reason=f"emergency_cancel:{reason}", now_utc=now)
                canceled.append(pos.rollout_id)
        return canceled

    def flatten_all_positions(self, reason: str = "") -> list[str]:
        import math

        self._reload_if_detached()
        now = datetime.now(timezone.utc)
        flattened: list[str] = []
        self.last_flatten_records = []
        self.last_flatten_pnl_usdt = 0.0
        for pos in list(self.fsm_store.open_positions()):
            if pos.state in (PositionState.IN_POSITION, PositionState.CLOSING):
                ref_px: float | None = None
                if callable(self.price_provider):
                    try:
                        cand = self.price_provider(pos.symbol)
                        if cand is not None and math.isfinite(float(cand)) and float(cand) > 0.0:
                            ref_px = float(cand)
                    except Exception:
                        ref_px = None

                if ref_px is not None:
                    if pos.side.upper() == "BUY":
                        exec_px = ref_px * (1.0 - self.slippage_rate)
                    else:
                        exec_px = ref_px * (1.0 + self.slippage_rate)
                    fee_usdt = (
                        (pos.entry_price * pos.qty * self.maker_fee_rate) + (exec_px * pos.qty * self.taker_fee_rate)
                        if (pos.entry_price is not None and pos.qty is not None)
                        else 0.0
                    )
                else:
                    exec_px = pos.entry_price if pos.entry_price is not None else 0.0
                    fee_usdt = 0.0

                realized_pnl = 0.0
                if self.coordinator is not None and pos.entry_price is not None:
                    rec = self.coordinator.finalize_exit(
                        rollout_id=pos.rollout_id,
                        exit_price=exec_px,
                        exit_ts_utc=now,
                        exit_reason="KILL_SWITCH",
                        fee_usdt=fee_usdt,
                        metadata={"emergency_reason": reason},
                    )
                    realized_pnl = float(rec.net_pnl_usdt)
                else:
                    if pos.entry_price is not None and pos.qty is not None:
                        if pos.side.upper() == "BUY":
                            gross = (exec_px - pos.entry_price) * pos.qty
                        else:
                            gross = (pos.entry_price - exec_px) * pos.qty
                        realized_pnl = round(gross - fee_usdt, 6)
                    if pos.state == PositionState.IN_POSITION:
                        self.fsm_store.transition(pos.rollout_id, PositionState.CLOSING, now)
                    self.fsm_store.transition(pos.rollout_id, PositionState.CLOSED, now)
                    if self.correlation_guard is not None:
                        self.correlation_guard.record_realized_pnl(
                            realized_pnl,
                            now,
                            source="emergency_flatten",
                            reference_id=pos.rollout_id,
                        )
                self.last_flatten_records.append((pos.rollout_id, realized_pnl))
                self.last_flatten_pnl_usdt = round(self.last_flatten_pnl_usdt + realized_pnl, 6)
                flattened.append(pos.symbol)
        return flattened

    def get_open_order_count(self) -> int:
        self._reload_if_detached()
        return sum(
            1
            for pos in self.fsm_store.open_positions()
            if pos.state in (PositionState.PLACING, PositionState.RESTING, PositionState.CANCELING, PositionState.ERROR_RETRY)
        )

    def get_open_position_count(self) -> int:
        self._reload_if_detached()
        return sum(
            1
            for pos in self.fsm_store.open_positions()
            if pos.state in (PositionState.IN_POSITION, PositionState.CLOSING)
        )


def _interpret_notification_result(res: Any) -> tuple[bool, str | None]:
    if res is not None and hasattr(res, "ok"):
        if bool(res.ok):
            return True, None
        reason = getattr(res, "reason", None) or f"http_{getattr(res, 'status_code', None)}"
        return False, str(reason)
    if isinstance(res, bool):
        return (True, None) if res else (False, "webhook_returned_false")
    return True, None


class EmergencyExecutor:
    """
    Fail-closed unified executor for /pause, /kill, Watchdog, daily-loss kill switch, and BTC crash cancel.
    Every failure returns ok=False, dispatches a critical red-light alert to Discord #alerts,
    and honestly reports whether the webhook alert itself succeeded or failed.
    """

    def __init__(
        self,
        *,
        broker: EmergencyBrokerProtocol,
        correlation_guard: CorrelationGuard,
        db_path: Path | str,
        notifier: DiscordWebhookNotifier | None = None,
    ) -> None:
        if broker is None:
            raise ValueError("EmergencyExecutor requires a non-None broker")
        self.broker = broker
        self.correlation_guard = correlation_guard
        self.db_path = Path(db_path)
        self.notifier = notifier

    def _is_local_sqlite_broker(self) -> bool:
        return getattr(self.broker, "execution_scope", "exchange_broker") == "local_sqlite_fsm_only"

    async def _send_red_light(self, title: str, description: str) -> tuple[bool, str | None]:
        if self.notifier is None:
            logger.critical("Red-light alert NOT sent (notifier=None): %s | %s", title, description)
            return False, "notifier_not_configured"
        try:
            res = await self.notifier.send(
                channel="alerts",
                title=title,
                description=description,
                severity="critical",
            )
        except Exception as exc:
            err = f"{type(exc).__name__}: {exc}"
            logger.critical("Red-light alert webhook exception (%s): %s", err, title)
            return False, err
        ok, err = _interpret_notification_result(res)
        if not ok:
            logger.critical("Red-light alert webhook failed (%s): %s", err, title)
        return ok, err

    def _send_red_light_sync(self, title: str, description: str) -> tuple[bool, str | None]:
        if self.notifier is None:
            logger.critical("Red-light alert NOT sent (notifier=None): %s | %s", title, description)
            return False, "notifier_not_configured"
        try:
            res = self.notifier.send_sync(
                channel="alerts",
                title=title,
                description=description,
                severity="critical",
            )
        except Exception as exc:
            err = f"{type(exc).__name__}: {exc}"
            logger.critical("Red-light alert webhook exception (%s): %s", err, title)
            return False, err
        ok, err = _interpret_notification_result(res)
        if not ok:
            logger.critical("Red-light alert webhook failed (%s): %s", err, title)
        return ok, err

    def is_paused(self) -> bool:
        return self.correlation_guard.is_paused()

    async def execute_pause(self, reason: str = "manual_pause") -> EmergencyActionResult:
        now = datetime.now(timezone.utc)
        try:
            self.correlation_guard.set_paused(True, now_utc=now)
            if not self.correlation_guard.is_paused():
                raise RuntimeError("pause_state_verification_failed")
            return EmergencyActionResult(
                ok=True,
                action="pause",
                reason=reason,
                remaining_orders=self.broker.get_open_order_count(),
                remaining_positions=self.broker.get_open_position_count(),
                message=f"已寫入 SQLite WAL 暫停新開倉（reason={reason}），既有持倉出場保護持續運作。",
            )
        except Exception as exc:
            err = f"pause_failed: {type(exc).__name__}: {exc}"
            alert_ok, alert_err = await self._send_red_light("[CRITICAL 失敗] /pause 寫入暫停狀態失敗", err)
            alert_note = "紅燈警報已送出" if alert_ok else f"紅燈警報送出失敗：{alert_err}"
            return EmergencyActionResult(
                ok=False,
                action="pause",
                reason=reason,
                errors=(err,),
                message=f"暫停新開倉失敗（{alert_note}）：{err}",
                alert_sent=alert_ok,
                alert_error=alert_err,
            )

    async def execute_cancel_resting_buys(self, reason: str = "btc_crash") -> EmergencyActionResult:
        errors: list[str] = []
        canceled: list[str] = []
        try:
            res = self.broker.cancel_all_orders(reason)
            if asyncio.iscoroutine(res):
                res = await res
            canceled = list(res or [])
        except Exception as exc:
            errors.append(f"cancel_all_orders_error: {type(exc).__name__}: {exc}")

        try:
            rem_orders = int(self.broker.get_open_order_count())
        except Exception as exc:
            rem_orders = -1
            errors.append(f"verify_open_orders_error: {type(exc).__name__}: {exc}")

        if rem_orders != 0:
            errors.append(f"resting_orders_still_open: remaining={rem_orders}")

        ok = len(errors) == 0
        if not ok:
            detail = "; ".join(errors)
            alert_ok, alert_err = await self._send_red_light(
                f"[CRITICAL 失敗] 緊急撤單失敗 ({reason})",
                f"撤單未完成，必須重試或人工介入：{detail}",
            )
            alert_note = "紅燈警報已送出" if alert_ok else f"紅燈警報送出失敗：{alert_err}"
            return EmergencyActionResult(
                ok=False,
                action="cancel_resting_buys",
                reason=reason,
                canceled_count=len(canceled),
                remaining_orders=max(0, rem_orders),
                errors=tuple(errors),
                message=f"緊急撤單失敗（{alert_note}）：{detail}",
                alert_sent=alert_ok,
                alert_error=alert_err,
            )

        if self._is_local_sqlite_broker():
            msg = (
                f"僅更新本地 SQLite FSM 狀態（標記取消 {len(canceled)} 筆，剩餘 0 筆；"
                f"注意：未向交易所送出撤單 API，reason={reason}）。"
            )
        else:
            msg = f"已向交易所確認撤銷全部掛單（{len(canceled)} 筆，剩餘 0 筆，reason={reason}）。"
        return EmergencyActionResult(
            ok=True,
            action="cancel_resting_buys",
            reason=reason,
            canceled_count=len(canceled),
            remaining_orders=0,
            message=msg,
        )

    async def execute_flatten_and_cancel(
        self,
        reason: str = "emergency_kill",
        *,
        lock_kill_switch: bool = True,
    ) -> EmergencyActionResult:
        now = datetime.now(timezone.utc)
        errors: list[str] = []
        canceled: list[str] = []
        flattened: list[str] = []

        # Step 1: Persist kill-switch lock first so no new entry can race in
        if lock_kill_switch:
            try:
                self.correlation_guard.force_manual_kill_lock(now, reason=reason)
            except Exception as exc:
                errors.append(f"kill_lock_persist_error: {type(exc).__name__}: {exc}")

        # Step 2: Cancel all open orders (always attempt even if lock had an issue)
        try:
            c_res = self.broker.cancel_all_orders(reason)
            if asyncio.iscoroutine(c_res):
                c_res = await c_res
            canceled = list(c_res or [])
        except Exception as exc:
            errors.append(f"cancel_all_orders_error: {type(exc).__name__}: {exc}")

        # Step 3: Flatten all open positions (always attempt even if cancel failed)
        realized_pnl_booked = 0.0
        try:
            f_res = self.broker.flatten_all_positions(reason)
            if asyncio.iscoroutine(f_res):
                f_res = await f_res
            flattened = list(f_res or [])
            flatten_records = getattr(self.broker, "last_flatten_records", None)
            if isinstance(flatten_records, list) and flatten_records:
                for rid, pnl in flatten_records:
                    self.correlation_guard.record_realized_pnl(
                        float(pnl),
                        now,
                        source="emergency_flatten",
                        reference_id=str(rid),
                    )
                    realized_pnl_booked = round(realized_pnl_booked + float(pnl), 6)
            else:
                broker_pnl = getattr(self.broker, "last_flatten_pnl_usdt", None)
                if isinstance(broker_pnl, (int, float)) and abs(float(broker_pnl)) > 1e-12:
                    self.correlation_guard.record_realized_pnl(
                        float(broker_pnl),
                        now,
                        source="emergency_flatten",
                    )
                    realized_pnl_booked = round(float(broker_pnl), 6)
        except Exception as exc:
            errors.append(f"flatten_all_positions_error: {type(exc).__name__}: {exc}")

        # Step 4: Verify post-condition (0 open orders & 0 open positions)
        try:
            rem_orders = int(self.broker.get_open_order_count())
        except Exception as exc:
            rem_orders = -1
            errors.append(f"verify_open_orders_error: {type(exc).__name__}: {exc}")

        try:
            rem_positions = int(self.broker.get_open_position_count())
        except Exception as exc:
            rem_positions = -1
            errors.append(f"verify_open_positions_error: {type(exc).__name__}: {exc}")

        if rem_orders != 0:
            errors.append(f"orders_not_cleared: remaining={rem_orders}")
        if rem_positions != 0:
            errors.append(f"positions_not_flattened: remaining={rem_positions}")

        ok = len(errors) == 0
        if not ok:
            detail = "; ".join(errors)
            alert_ok, alert_err = await self._send_red_light(
                f"[CRITICAL 失敗] 緊急處置失敗 ({reason})",
                f"已處理掛單={len(canceled)}、已處理倉位={len(flattened)}，但存在致命錯誤或殘留倉位：{detail}",
            )
            alert_note = "紅燈警報已送出" if alert_ok else f"紅燈警報送出失敗：{alert_err}"
            return EmergencyActionResult(
                ok=False,
                action="flatten_and_cancel",
                reason=reason,
                canceled_count=len(canceled),
                flattened_count=len(flattened),
                remaining_orders=max(0, rem_orders),
                remaining_positions=max(0, rem_positions),
                errors=tuple(errors),
                message=f"緊急處置失敗（{alert_note}）：{detail}",
                alert_sent=alert_ok,
                alert_error=alert_err,
                realized_pnl_booked_usdt=realized_pnl_booked,
            )

        if self._is_local_sqlite_broker():
            msg = (
                f"僅更新本地 SQLite FSM 狀態（標記取消 {len(canceled)} 筆、標記關閉 {len(flattened)} 隻；"
                f"注意：未向交易所送出撤單／平倉 API）並鎖死 kill switch 至翌日 08:00 CST（reason={reason}）。"
            )
        else:
            msg = (
                f"已向交易所完成全撤單（{len(canceled)} 筆）＋全平倉（{len(flattened)} 隻）"
                f"並鎖死至翌日 08:00 CST（reason={reason}）。"
            )
        return EmergencyActionResult(
            ok=True,
            action="flatten_and_cancel",
            reason=reason,
            canceled_count=len(canceled),
            flattened_count=len(flattened),
            remaining_orders=0,
            remaining_positions=0,
            message=msg,
            realized_pnl_booked_usdt=realized_pnl_booked,
        )

    async def execute_kill(self, reason: str = "discord_kill") -> EmergencyActionResult:
        return await self.execute_flatten_and_cancel(reason=reason, lock_kill_switch=True)

    def get_status(self, *, engine_running: bool | None = None) -> dict[str, Any]:
        now = datetime.now(timezone.utc)
        return {
            "engine_running": engine_running,
            "paused": self.correlation_guard.is_paused(),
            "kill_switch_locked": self.correlation_guard.is_kill_switch_locked(now),
            "lock_until_cst": (
                self.correlation_guard.lock_until_cst.isoformat()
                if self.correlation_guard.lock_until_cst
                else None
            ),
            "btc_cooldown_active": self.correlation_guard.is_btc_cooldown_active(now),
            "open_orders": self.broker.get_open_order_count(),
            "open_positions": self.broker.get_open_position_count(),
        }
