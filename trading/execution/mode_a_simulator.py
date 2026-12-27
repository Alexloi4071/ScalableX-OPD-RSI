"""
統一做法 A 嚴格撮合與執行模擬器 (trading/execution/mode_a_simulator.py)

被 trading/nodes/run_backtest.py（離線重播）與 trading/nodes/run_sandbox.py（$1,000U 影子實盤）
100% 共用，確保 C2 驗收標準（同一段 L2 事件流重播 vs 影子盤零漂移）：
  1. 嚴格排隊與部分成交：買單僅在 trade_px < limit_price 時依序消耗 queue_ahead_qty，
     成交量嚴格受限於當筆剩餘成交量（支援 partial fill，杜絕 100% 樂觀全量成交）。
  2. 全路徑 250ms 單程延遲：
     - 入場單：placed_ts + 250ms 後才上帳本；
     - 撤單（BTC 急跌 / resting 到期 / 緊急撤單）：cancel_ts + 250ms 後才生效，期間逆向成交仍會成交（cancel race）；
     - 出場市價單（HARD_STOP / TTL_FLATTEN / KILL_SWITCH）：trigger_ts + 250ms 後依延遲後市場價成交（加扣 0.07% 懲罰滑點）；
     - Maker 止盈單：入場成交後 + 250ms 上簿，嚴格 trade_px > tp_price 且累積穿價量 >= 持倉量方成交。
  3. 禁止同 tick 出場後零延遲再入場。
  4. 獨立模擬交易所倉位帳本（exchange_positions_qty()）：與本地 SQLite FSM 物理分離，供真實 10 秒對帳偵測漂移。
  5. 支援 mark_price 止損與 on_timer() 跨幣種 resting 到期／TTL 觸發，及回測尾段 Mark-to-Market 強制結算。
"""

from __future__ import annotations

import logging
import math
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any, Callable

from trading.harness.order_guard import OrderGuard
from trading.harness.rollout_logger import RolloutRecord
from trading.strategies.base_strategy import (
    PositionState,
    PositionStateMachineStore,
    StrategyExecutionCoordinator,
)
from trading.strategies.deep_bid_strategy import (
    DeepBidStrategyLogic,
    evaluate_triple_barrier_exit,
)
from trading.strategies.strategy_config import DeepBidStrategyParams


logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class ReplayEvent:
    """Normalized chronological market event fed into ModeAExecutionSimulator."""

    ts_utc: datetime
    event_type: str  # "bar" | "depth" | "force_order" | "agg_trade" | "btc_price" | "mark_price"
    symbol: str
    payload: dict[str, Any]


@dataclass
class _SimRestingOrder:
    rollout_id: str
    symbol: str
    limit_price: float
    ordered_qty: float
    filled_qty: float
    remaining_qty: float
    queue_ahead_qty: float
    arrives_at: datetime
    expires_at: datetime
    cancel_requested_at: datetime | None = None
    cancel_effective_at: datetime | None = None


@dataclass
class _SimPendingExit:
    rollout_id: str
    symbol: str
    exit_reason: str
    trigger_ts: datetime
    exit_arrives_at: datetime
    trigger_price: float
    is_maker: bool = False


def _ensure_utc(dt: datetime) -> datetime:
    return dt if dt.tzinfo is not None else dt.replace(tzinfo=timezone.utc)


class ModeAExecutionSimulator:
    """
    Deterministic Mode A matching & execution simulator shared identically by
    run_backtest.py and run_sandbox.py.
    """

    def __init__(
        self,
        *,
        params: DeepBidStrategyParams,
        logic: DeepBidStrategyLogic,
        coordinator: StrategyExecutionCoordinator,
        fsm_store: PositionStateMachineStore,
        order_guard: OrderGuard,
        simulated_latency_ms: float = 250.0,
        maker_fee_rate: float = 0.0002,
        taker_fee_rate: float = 0.0005,
        initial_equity_usdt: float = 1000.0,
        order_notional_usdt: float | None = None,
        default_funding_rate: float = 0.0,
        on_btc_crash_cb: Callable[[str], None] | None = None,
        on_btc_feed_stall_cb: Callable[[str], None] | None = None,
        on_kill_switch_cb: Callable[[str], None] | None = None,
        on_malformed_event_cb: Callable[[str], None] | None = None,
    ) -> None:
        if not math.isfinite(simulated_latency_ms) or simulated_latency_ms < 0.0:
            raise ValueError(f"simulated_latency_ms must be finite >= 0, got {simulated_latency_ms}")
        self.params = params
        self.logic = logic
        self.coordinator = coordinator
        self.fsm_store = fsm_store
        self.order_guard = order_guard
        self.simulated_latency_ms = float(simulated_latency_ms)
        self.latency_delta = timedelta(milliseconds=self.simulated_latency_ms)
        self.maker_fee_rate = float(maker_fee_rate)
        self.taker_fee_rate = float(taker_fee_rate)
        self.equity_usdt = float(initial_equity_usdt)
        self.order_notional_usdt = order_notional_usdt
        self.default_funding_rate = float(default_funding_rate)
        self._on_btc_crash_cb = on_btc_crash_cb
        self._on_btc_feed_stall_cb = on_btc_feed_stall_cb
        self._on_kill_switch_cb = on_kill_switch_cb
        self._on_malformed_event_cb = on_malformed_event_cb

        # S5-2: Malformed / NaN isolation counters
        self.isolated_btc_nan_count: int = 0
        self.isolated_malformed_events_count: int = 0

        # Independent simulated exchange ledger (NEVER copied from fsm_store!)
        self._exchange_positions_qty: dict[str, float] = {}

        # Internal order/position/market tracking
        self._resting_orders: dict[str, _SimRestingOrder] = {}
        self._open_positions: dict[str, str] = {}           # rollout_id -> symbol
        self._tp_arrives_at: dict[str, datetime] = {}       # rollout_id -> Maker TP arrival ts
        self._tp_trade_vol_acc: dict[str, float] = {}       # rollout_id -> accumulated trade-through qty > tp
        self._pending_exits: dict[str, _SimPendingExit] = {}

        self._last_best_bid: dict[str, float] = {}
        self._last_price: dict[str, float] = {}
        self._last_mark_price: dict[str, float] = {}
        self._last_queue_override: dict[str, float] = {}
        self._last_l2_bids: dict[str, list[tuple[float, float]]] = {}
        self._last_exit_ts_by_sym: dict[str, datetime] = {}
        self._last_event_ts: datetime | None = None

        self.completed_rollouts: list[RolloutRecord] = []

    def exchange_positions_qty(self) -> dict[str, float]:
        """Return independent simulated exchange filled position quantities by symbol."""
        return {sym: qty for sym, qty in self._exchange_positions_qty.items() if abs(qty) > 1e-9}

    def sync_recovered_exchange_positions(self, qty_by_symbol: dict[str, float]) -> None:
        """Seed exchange ledger on boot recovery when resuming already-filled shadow positions."""
        self._exchange_positions_qty = {
            k.upper(): float(v) for k, v in qty_by_symbol.items() if abs(float(v)) > 1e-9
        }
        for pos in self.fsm_store.open_positions():
            if pos.state in (PositionState.IN_POSITION, PositionState.CLOSING):
                self._open_positions[pos.rollout_id] = pos.symbol

    def _effective_order_notional(self) -> float:
        if self.order_notional_usdt is not None:
            return float(self.order_notional_usdt)
        return float(self.order_guard.kelly_guard.current_cap_usdt)

    def _ref_price(self, sym: str) -> float | None:
        return self._last_price.get(sym) or self._last_mark_price.get(sym) or self._last_best_bid.get(sym)

    def compute_unrealized_pnl(self) -> float:
        unreal = 0.0
        for rid, sym in self._open_positions.items():
            pos = self.fsm_store.get(rid)
            if pos is None or pos.entry_price is None or pos.qty is None:
                continue
            mark = self._ref_price(sym)
            if mark is not None:
                if pos.side == "BUY":
                    unreal += (mark - pos.entry_price) * pos.qty
                else:
                    unreal += (pos.entry_price - mark) * pos.qty
        return unreal

    def _estimate_queue_ahead(self, sym: str, limit_price: float) -> float:
        if sym in self._last_queue_override:
            return max(0.0, self._last_queue_override[sym])
        bids = self._last_l2_bids.get(sym)
        if bids:
            # Exact resting bid volume at limit_price (within tiny float tolerance)
            at_level = sum(q for px, q in bids if abs(px - limit_price) <= 1e-12)
            if at_level > 0.0:
                return at_level
            # If limit_price is deeper than deepest snapshot level, use smallest level as tail depth floor
            min_px = min(px for px, _ in bids)
            if limit_price < min_px:
                return min(q for _, q in bids)
        return 0.0

    def _request_cancel_resting(self, rid: str, ts: datetime) -> None:
        order = self._resting_orders.get(rid)
        if order is None or order.cancel_requested_at is not None:
            return
        order.cancel_requested_at = ts
        order.cancel_effective_at = ts + self.latency_delta
        pos = self.fsm_store.get(rid)
        if pos is not None and pos.state == PositionState.RESTING:
            self.fsm_store.transition(rid, PositionState.CANCELING, ts)

    def _process_due_actions(self, ts: datetime) -> None:
        # 1. Finalize any cancel requests whose 250ms latency has elapsed
        for rid, order in list(self._resting_orders.items()):
            if order.cancel_effective_at is not None and ts >= order.cancel_effective_at:
                if order.filled_qty <= 1e-12:
                    pos = self.fsm_store.get(rid)
                    if pos is not None and pos.state == PositionState.CANCELING:
                        self.fsm_store.transition(rid, PositionState.IDLE, ts)
                # Release any remaining resting exposure reservation now that order is terminal
                self.coordinator.on_order_terminal(rid, reason="resting_order_canceled", now_utc=ts)
                # Remove from resting book (if partially filled, position remains IN_POSITION with filled_qty)
                self._resting_orders.pop(rid, None)

        # 1b. S5-4: Active BTC feed stall guard -> cancel all un-canceled resting buys when feed > max age
        if self._resting_orders and self.order_guard.correlation_guard.require_fresh_btc_feed:
            feed_health = self.order_guard.correlation_guard.check_btc_feed_stall(ts)
            if feed_health.stalled:
                newly_requested = False
                for rid, order in list(self._resting_orders.items()):
                    if order.cancel_requested_at is None:
                        self._request_cancel_resting(rid, ts)
                        newly_requested = True
                if newly_requested:
                    cb = self._on_btc_feed_stall_cb or self._on_btc_crash_cb
                    if cb is not None:
                        cb(feed_health.reason)

        # 2. Check resting order timeouts (order_resting_timeout_sec) across ALL symbols
        for rid, order in list(self._resting_orders.items()):
            if order.cancel_requested_at is None and ts >= order.expires_at:
                self._request_cancel_resting(rid, ts)

        # 3. Check TTL_FLATTEN vertical barrier across ALL open positions
        for rid, sym in list(self._open_positions.items()):
            if rid in self._pending_exits:
                continue
            pos = self.fsm_store.get(rid)
            if pos is None or pos.state != PositionState.IN_POSITION:
                continue
            if pos.ttl_deadline_utc is not None and ts >= pos.ttl_deadline_utc:
                ref_px = self._ref_price(sym) or pos.entry_price or 0.0
                self._schedule_market_exit(rid, sym, "TTL_FLATTEN", ts, ref_px)

    def _schedule_market_exit(
        self,
        rid: str,
        sym: str,
        exit_reason: str,
        ts: datetime,
        trigger_price: float,
    ) -> None:
        if rid in self._pending_exits:
            return
        # Stop any unfilled remainder of the entry order from filling further
        if rid in self._resting_orders:
            self._resting_orders.pop(rid, None)
            self.coordinator.on_order_terminal(rid, reason=f"exit_scheduled:{exit_reason}", now_utc=ts)
        pos = self.fsm_store.get(rid)
        if pos is not None and pos.state == PositionState.IN_POSITION:
            self.fsm_store.transition(rid, PositionState.CLOSING, ts)
        self._pending_exits[rid] = _SimPendingExit(
            rollout_id=rid,
            symbol=sym,
            exit_reason=exit_reason,
            trigger_ts=ts,
            exit_arrives_at=ts + self.latency_delta,
            trigger_price=trigger_price,
            is_maker=False,
        )

    def _execute_exit(
        self,
        *,
        rid: str,
        sym: str,
        exit_price: float,
        exit_reason: str,
        is_maker: bool,
        ts: datetime,
        metadata: dict[str, Any] | None = None,
    ) -> RolloutRecord | None:
        pos = self.fsm_store.get(rid)
        if pos is None or pos.entry_price is None or pos.qty is None:
            self._open_positions.pop(rid, None)
            self._pending_exits.pop(rid, None)
            return None

        # Cancel any remaining unfilled portion of the entry order immediately on exit
        self._resting_orders.pop(rid, None)
        self._pending_exits.pop(rid, None)
        self._tp_arrives_at.pop(rid, None)
        self._tp_trade_vol_acc.pop(rid, None)

        entry_fee = pos.entry_price * pos.qty * self.maker_fee_rate
        exit_rate = self.maker_fee_rate if is_maker else self.taker_fee_rate
        exit_fee = exit_price * pos.qty * exit_rate

        rec = self.coordinator.finalize_exit(
            rollout_id=rid,
            exit_price=exit_price,
            exit_ts_utc=ts,
            exit_reason=exit_reason,
            fee_usdt=entry_fee + exit_fee,
            fallback_funding_rate=self.default_funding_rate,
            metadata=metadata,
        )
        # Update independent exchange ledger
        rem_ex = self._exchange_positions_qty.get(sym, 0.0) - pos.qty
        if rem_ex <= 1e-9:
            self._exchange_positions_qty.pop(sym, None)
        else:
            self._exchange_positions_qty[sym] = rem_ex

        self._open_positions.pop(rid, None)
        self._last_exit_ts_by_sym[sym] = ts
        self.completed_rollouts.append(rec)

        self.equity_usdt = round(self.equity_usdt + rec.net_pnl_usdt, 6)
        self.order_guard.kelly_guard.current_equity_usdt = self.equity_usdt
        daily_realized = self.order_guard.correlation_guard.record_realized_pnl(
            rec.net_pnl_usdt,
            ts,
            source=f"exit_{exit_reason.lower()}",
            reference_id=rid,
        )
        ks = self.order_guard.correlation_guard.evaluate_daily_loss(
            daily_realized_pnl_usdt=daily_realized,
            unrealized_pnl_usdt=self.compute_unrealized_pnl(),
            equity_usdt=self.equity_usdt,
            now_utc=ts,
        )
        if ks.flatten_all_and_cancel:
            # Schedule delayed cancels/exits on any remaining positions/orders
            for r_id in list(self._resting_orders):
                self._request_cancel_resting(r_id, ts)
            for open_rid, open_sym in list(self._open_positions.items()):
                ref_px = self._ref_price(open_sym) or 0.0
                self._schedule_market_exit(open_rid, open_sym, "KILL_SWITCH", ts, ref_px)
            if self._on_kill_switch_cb is not None:
                self._on_kill_switch_cb(ks.reason)
        return rec

    def _execute_due_pending_exits_for_symbol(self, sym: str, market_px: float, ts: datetime) -> None:
        for rid, pe in list(self._pending_exits.items()):
            if pe.symbol != sym:
                continue
            if ts >= pe.exit_arrives_at:
                exec_px = market_px * (1.0 - self.params.stop_loss_penalty_slippage)
                self._execute_exit(
                    rid=rid,
                    sym=sym,
                    exit_price=exec_px,
                    exit_reason=pe.exit_reason,
                    is_maker=False,
                    ts=ts,
                )

    def _try_new_entry(self, sym: str, ts: datetime) -> None:
        if sym not in self._last_best_bid:
            return
        if any(o.symbol == sym for o in self._resting_orders.values()):
            return
        if sym in self._open_positions.values():
            return
        # Forbid same-tick exit + zero-latency re-entry
        last_exit = self._last_exit_ts_by_sym.get(sym)
        if last_exit is not None and ts <= last_exit:
            return

        _, approval, pos = self.logic.evaluate_entry(
            symbol=sym,
            best_bid=self._last_best_bid[sym],
            equity_usdt=self.equity_usdt,
            order_notional_usdt=self._effective_order_notional(),
            now_utc=ts,
        )
        if approval and approval.approved and pos is not None and pos.entry_price is not None and pos.qty is not None:
            self.fsm_store.transition(pos.rollout_id, PositionState.RESTING, ts)
            q_ahead = self._estimate_queue_ahead(sym, pos.entry_price)
            self._resting_orders[pos.rollout_id] = _SimRestingOrder(
                rollout_id=pos.rollout_id,
                symbol=sym,
                limit_price=pos.entry_price,
                ordered_qty=pos.qty,
                filled_qty=0.0,
                remaining_qty=pos.qty,
                queue_ahead_qty=q_ahead,
                arrives_at=ts + self.latency_delta,
                expires_at=ts + timedelta(seconds=self.params.order_resting_timeout_sec),
            )

    def on_timer(self, now_utc: datetime) -> None:
        """Advance time-based expiries, landed cancels, and due TTL exits even without symbol trades."""
        ts = _ensure_utc(now_utc)
        self._last_event_ts = ts
        self._process_due_actions(ts)
        for rid, pe in list(self._pending_exits.items()):
            if ts >= pe.exit_arrives_at:
                ref_px = self._ref_price(pe.symbol) or pe.trigger_price
                if ref_px > 0.0:
                    exec_px = ref_px * (1.0 - self.params.stop_loss_penalty_slippage)
                    self._execute_exit(
                        rid=rid,
                        sym=pe.symbol,
                        exit_price=exec_px,
                        exit_reason=pe.exit_reason,
                        is_maker=False,
                        ts=ts,
                    )

    def process_event(self, ev: ReplayEvent) -> None:
        ts = _ensure_utc(ev.ts_utc)
        self._last_event_ts = ts
        sym = ev.symbol.upper()
        p = ev.payload

        # Advance due cancels, resting expiries, BTC stall cancels, and TTL barriers on EVERY event
        self._process_due_actions(ts)

        if ev.event_type == "btc_price":
            raw_px = p.get("price")
            try:
                btc_px = float(raw_px) if not isinstance(raw_px, bool) else float("nan")
            except (TypeError, ValueError):
                btc_px = float("nan")
            if not math.isfinite(btc_px) or btc_px <= 0.0:
                self.isolated_btc_nan_count += 1
                self.isolated_malformed_events_count += 1
                msg = f"Isolated non-finite/non-positive BTC price in simulator: raw={raw_px!r}"
                logger.warning(msg)
                if self._on_malformed_event_cb is not None:
                    self._on_malformed_event_cb(msg)
                return

            event_ts = _ensure_utc(p["event_ts_utc"]) if isinstance(p.get("event_ts_utc"), datetime) else ts
            raw_receipt = p.get("received_at_utc")
            receipt_ts = _ensure_utc(raw_receipt) if isinstance(raw_receipt, datetime) else None

            crash = self.order_guard.correlation_guard.record_btc_price(
                btc_px, event_ts, received_at_utc=receipt_ts
            )
            if crash.cancel_all_resting_buys:
                for rid in list(self._resting_orders):
                    self._request_cancel_resting(rid, ts)
                if self._on_btc_crash_cb is not None:
                    self._on_btc_crash_cb(crash.reason)
            return

        if ev.event_type == "bar":
            self.logic.on_bar(sym, float(p["high"]), float(p["low"]), float(p["close"]))
            return

        if ev.event_type == "depth":
            best_bid = float(p["best_bid"])
            if math.isfinite(best_bid) and best_bid > 0.0:
                self._last_best_bid[sym] = best_bid
                if "queue_ahead_qty_at_limit" in p and p["queue_ahead_qty_at_limit"] is not None:
                    self._last_queue_override[sym] = float(p["queue_ahead_qty_at_limit"])
                if "bids" in p and p["bids"]:
                    self._last_l2_bids[sym] = [(float(px), float(q)) for px, q in p["bids"]]
                top5 = float(p["top5_bid_notional_usdt"])
                if math.isfinite(top5) and top5 >= 0.0:
                    self.logic.on_depth_snapshot(sym, top5, ts)
            return

        if ev.event_type == "mark_price":
            mp = float(p.get("mark_price") or 0.0)
            if mp <= 0.0 or not math.isfinite(mp):
                return
            self._last_mark_price[sym] = mp
            # 1. Execute any due delayed market exits at mark price
            self._execute_due_pending_exits_for_symbol(sym, mp, ts)
            # 2. Check HARD_STOP & TTL_FLATTEN on mark_price (allow_tp=False: Maker TP needs actual trade!)
            for rid, p_sym in list(self._open_positions.items()):
                if p_sym != sym or rid in self._pending_exits:
                    continue
                pos = self.fsm_store.get(rid)
                if pos is None or pos.state != PositionState.IN_POSITION:
                    continue
                dec = evaluate_triple_barrier_exit(
                    pos,
                    last_trade_price=mp,
                    now_utc=ts,
                    params=self.params,
                    strict_mode_a_tp=True,
                    allow_tp=False,
                )
                if dec.should_exit and dec.exit_reason:
                    self._schedule_market_exit(rid, sym, dec.exit_reason, ts, mp)
            return

        if ev.event_type == "force_order":
            notional = float(p["notional_usdt"])
            if not math.isfinite(notional) or notional <= 0.0:
                return
            self.logic.on_force_order(sym, str(p["side"]), notional, ts)
            self._try_new_entry(sym, ts)
            return

        if ev.event_type == "agg_trade":
            trade_px = float(p["price"])
            trade_qty = float(p["qty"])
            is_buyer_maker = bool(p["is_buyer_maker"])
            if trade_px <= 0.0 or trade_qty <= 0.0 or not (math.isfinite(trade_px) and math.isfinite(trade_qty)):
                return
            self._last_price[sym] = trade_px
            self.logic.on_agg_trade(sym, is_buyer_maker, trade_px * trade_qty, ts)

            # 1. Execute any due delayed market exits (250ms exit latency elapsed)
            self._execute_due_pending_exits_for_symbol(sym, trade_px, ts)

            # 2. Match resting BUY limit orders (strict Mode A: trade_px < limit_price, queue + partial fill,
            #    and cancel-in-flight orders can still fill before cancel_effective_at!)
            entered_this_tick: set[str] = set()
            for rid, order in list(self._resting_orders.items()):
                if order.symbol != sym:
                    continue
                if ts < order.arrives_at:
                    continue
                if order.cancel_effective_at is not None and ts >= order.cancel_effective_at:
                    continue
                if trade_px < order.limit_price:
                    avail = trade_qty
                    if order.queue_ahead_qty > 0.0:
                        consumed_q = min(order.queue_ahead_qty, avail)
                        order.queue_ahead_qty -= consumed_q
                        avail -= consumed_q
                    fill_qty = min(order.remaining_qty, avail)
                    if fill_qty > 1e-12:
                        order.filled_qty = round(order.filled_qty + fill_qty, 8)
                        order.remaining_qty = max(0.0, round(order.remaining_qty - fill_qty, 8))
                        self._exchange_positions_qty[sym] = round(
                            self._exchange_positions_qty.get(sym, 0.0) + fill_qty, 8
                        )
                        if rid not in self._open_positions:
                            self.fsm_store.transition(
                                rid,
                                PositionState.IN_POSITION,
                                ts,
                                entry_price=order.limit_price,
                                qty=order.filled_qty,
                                opened_ts_utc=ts,
                            )
                            self._open_positions[rid] = sym
                            self._tp_arrives_at[rid] = ts + self.latency_delta
                            self._tp_trade_vol_acc[rid] = 0.0
                            entered_this_tick.add(rid)
                        else:
                            self.fsm_store.update_filled_qty(rid, order.filled_qty, ts)
                        # S5-1: Shrink exposure reservation by filled notional, keeping resting remainder active
                        self.coordinator.on_order_fill(rid, fill_qty * order.limit_price, ts)
                        if order.remaining_qty <= 1e-12:
                            self.coordinator.on_order_terminal(rid, reason="fully_filled", now_utc=ts)
                            self._resting_orders.pop(rid, None)

            # 3. Evaluate Triple-Barrier exits for open positions (skip same-tick entries!)
            for rid, p_sym in list(self._open_positions.items()):
                if p_sym != sym or rid in entered_this_tick or rid in self._pending_exits:
                    continue
                pos = self.fsm_store.get(rid)
                if pos is None or pos.state != PositionState.IN_POSITION or pos.qty is None:
                    continue
                tp_ready = ts >= self._tp_arrives_at.get(rid, ts)
                exit_dec = evaluate_triple_barrier_exit(
                    pos,
                    last_trade_price=trade_px,
                    now_utc=ts,
                    params=self.params,
                    strict_mode_a_tp=True,
                    allow_tp=tp_ready,
                )
                if not exit_dec.should_exit or not exit_dec.exit_reason:
                    continue

                if exit_dec.is_maker and exit_dec.exit_price is not None:
                    # Maker TP requires cumulative trade-through volume >= position qty
                    self._tp_trade_vol_acc[rid] = self._tp_trade_vol_acc.get(rid, 0.0) + trade_qty
                    if self._tp_trade_vol_acc[rid] + 1e-9 >= pos.qty:
                        self._execute_exit(
                            rid=rid,
                            sym=sym,
                            exit_price=exit_dec.exit_price,
                            exit_reason=exit_dec.exit_reason,
                            is_maker=True,
                            ts=ts,
                        )
                else:
                    # HARD_STOP / TTL_FLATTEN market exit obeys 250ms exit latency!
                    self._schedule_market_exit(rid, sym, exit_dec.exit_reason, ts, trade_px)

            # 4. Evaluate aggTrade+depth proxy entry if flat on this symbol
            self._try_new_entry(sym, ts)

    def settle_end_of_replay(self, final_ts: datetime | None = None) -> list[RolloutRecord]:
        """
        Mark-to-market settle all open/closing positions at the end of a backtest replay
        so open losing positions are NEVER silently dropped to flatter PnL.
        """
        ts = _ensure_utc(final_ts or self._last_event_ts or datetime.now(timezone.utc))
        settled: list[RolloutRecord] = []

        # 1. Cancel any remaining unfilled resting orders cleanly
        for rid, order in list(self._resting_orders.items()):
            if order.filled_qty <= 1e-12:
                pos = self.fsm_store.get(rid)
                if pos is not None and pos.state == PositionState.RESTING:
                    self.fsm_store.transition(rid, PositionState.CANCELING, ts)
                pos = self.fsm_store.get(rid)
                if pos is not None and pos.state == PositionState.CANCELING:
                    self.fsm_store.transition(rid, PositionState.IDLE, ts)
            self.coordinator.on_order_terminal(rid, reason="end_of_replay_cancel", now_utc=ts)
            self._resting_orders.pop(rid, None)

        # 2. Settle any already-triggered pending market exits first (preserve their true exit_reason)
        for rid, pe in list(self._pending_exits.items()):
            ref_px = self._ref_price(pe.symbol) or pe.trigger_price
            exec_px = ref_px * (1.0 - self.params.stop_loss_penalty_slippage)
            rec = self._execute_exit(
                rid=rid,
                sym=pe.symbol,
                exit_price=exec_px,
                exit_reason=pe.exit_reason,
                is_maker=False,
                ts=ts,
                metadata={"settled_at_end_of_replay": True},
            )
            if rec is not None:
                settled.append(rec)

        # 3. Mark-to-market any still-open IN_POSITION / CLOSING positions (never drop!)
        for rid, sym in list(self._open_positions.items()):
            pos = self.fsm_store.get(rid)
            if pos is None or pos.state not in (PositionState.IN_POSITION, PositionState.CLOSING):
                self._open_positions.pop(rid, None)
                continue
            ref_px = self._ref_price(sym) or pos.entry_price or 0.0
            exec_px = ref_px * (1.0 - self.params.stop_loss_penalty_slippage)
            rec = self._execute_exit(
                rid=rid,
                sym=sym,
                exit_price=exec_px,
                exit_reason="TTL_FLATTEN",
                is_maker=False,
                ts=ts,
                metadata={"mtm_end_of_replay": True},
            )
            if rec is not None:
                settled.append(rec)

        return settled
