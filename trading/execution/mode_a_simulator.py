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
from typing import Any, Callable, Mapping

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


# S6-2: Hard Mode A lower bounds (fail-closed; never silently accept 0 latency/fees/slippage)
MIN_MODE_A_LATENCY_MS = 250.0
MIN_MODE_A_MAKER_FEE_RATE = 0.0002
MIN_MODE_A_TAKER_FEE_RATE = 0.0005
MIN_MODE_A_SLIPPAGE_RATE = 0.0007
DECISION_LATENCY_DISCLOSURE = (
    "Decision/signal compute latency is not separately modeled beyond order-path latency "
    "when decision_latency_ms=0.0 (未建模額外決策計算延遲，屬樂觀偏差方向 / optimistic bias direction)."
)


class ModeAExecutionSimulator:
    """
    Deterministic Mode A matching & execution simulator shared identically by
    run_backtest.py and run_sandbox.py.
    S6 Hardening:
      - Enforces hard Mode A floors on latency (>=250ms), maker fee (>=0.02%), taker fee (>=0.05%),
        and stop-loss penalty slippage (>=0.07%).
      - Non-zero conservative default queue ahead (1.0x order qty) when L2 depth is omitted, with
        explicit audit records in `queue_fallback_records`.
      - Maker SELL TP models queue ahead + directional volume (only buyer-initiated lifts resting SELL TP).
      - Single agg_trade volume is consumed at most once across resting BUY orders and TP exits.
    """

    def __init__(
        self,
        *,
        params: DeepBidStrategyParams,
        logic: DeepBidStrategyLogic,
        coordinator: StrategyExecutionCoordinator,
        fsm_store: PositionStateMachineStore,
        order_guard: OrderGuard,
        funding_tracker: Any = None,
        simulated_latency_ms: float = 250.0,
        decision_latency_ms: float = 0.0,
        maker_fee_rate: float = 0.0002,
        taker_fee_rate: float = 0.0005,
        initial_equity_usdt: float = 1000.0,
        order_notional_usdt: float | None = None,
        default_funding_rate: float | None = None,
        default_queue_ahead_multiplier: float = 1.0,
        require_adl_rating: bool = True,
        adl_risk_max_age_sec: float = 3600.0,
        on_btc_crash_cb: Callable[[str], None] | None = None,
        on_btc_feed_stall_cb: Callable[[str], None] | None = None,
        on_kill_switch_cb: Callable[[str], None] | None = None,
        on_malformed_event_cb: Callable[[str], None] | None = None,
    ) -> None:
        if not math.isfinite(simulated_latency_ms) or simulated_latency_ms < MIN_MODE_A_LATENCY_MS:
            raise ValueError(
                f"Mode A requires simulated_latency_ms >= {MIN_MODE_A_LATENCY_MS}ms, got {simulated_latency_ms}"
            )
        if not math.isfinite(decision_latency_ms) or decision_latency_ms < 0.0:
            raise ValueError(f"decision_latency_ms must be finite >= 0.0, got {decision_latency_ms}")
        if not math.isfinite(maker_fee_rate) or maker_fee_rate < MIN_MODE_A_MAKER_FEE_RATE:
            raise ValueError(
                f"Mode A requires maker_fee_rate >= {MIN_MODE_A_MAKER_FEE_RATE}, got {maker_fee_rate}"
            )
        if not math.isfinite(taker_fee_rate) or taker_fee_rate < MIN_MODE_A_TAKER_FEE_RATE:
            raise ValueError(
                f"Mode A requires taker_fee_rate >= {MIN_MODE_A_TAKER_FEE_RATE}, got {taker_fee_rate}"
            )
        if (
            not math.isfinite(params.stop_loss_penalty_slippage)
            or params.stop_loss_penalty_slippage < MIN_MODE_A_SLIPPAGE_RATE
        ):
            raise ValueError(
                f"Mode A requires stop_loss_penalty_slippage >= {MIN_MODE_A_SLIPPAGE_RATE}, "
                f"got {params.stop_loss_penalty_slippage}"
            )
        if not math.isfinite(default_queue_ahead_multiplier) or default_queue_ahead_multiplier <= 0.0:
            raise ValueError(
                f"default_queue_ahead_multiplier must be finite > 0.0 (non-zero default required), "
                f"got {default_queue_ahead_multiplier}"
            )
        if default_funding_rate is not None and (
            isinstance(default_funding_rate, bool) or not math.isfinite(float(default_funding_rate))
        ):
            raise ValueError(f"default_funding_rate must be finite or None, got {default_funding_rate!r}")
        from trading.data.funding_tracker import validate_adl_risk_max_age_sec

        self._adl_risk_max_age_sec = validate_adl_risk_max_age_sec(adl_risk_max_age_sec)
        self.params = params
        self.logic = logic
        self.coordinator = coordinator
        self.fsm_store = fsm_store
        self.order_guard = order_guard
        self.funding_tracker = funding_tracker or getattr(
            getattr(coordinator, "rollout_logger", None), "funding_tracker", None
        )
        self.simulated_latency_ms = float(simulated_latency_ms)
        self.decision_latency_ms = float(decision_latency_ms)
        self.decision_latency_disclosure: str = (
            f"Decision latency explicitly modeled at {self.decision_latency_ms:.1f}ms."
            if self.decision_latency_ms > 0.0
            else DECISION_LATENCY_DISCLOSURE
        )
        self.latency_delta = timedelta(milliseconds=self.simulated_latency_ms + self.decision_latency_ms)
        self.maker_fee_rate = float(maker_fee_rate)
        self.taker_fee_rate = float(taker_fee_rate)
        self.equity_usdt = float(initial_equity_usdt)
        self.order_notional_usdt = order_notional_usdt
        # None by default so tracked @markPrice funding rates are used and missing rates fail closed (no 0.0 fallback!)
        self.default_funding_rate: float | None = (
            float(default_funding_rate) if default_funding_rate is not None else None
        )
        self.default_queue_ahead_multiplier = float(default_queue_ahead_multiplier)
        self.require_adl_rating = bool(require_adl_rating)
        self._on_btc_crash_cb = on_btc_crash_cb
        self._on_btc_feed_stall_cb = on_btc_feed_stall_cb
        self._on_kill_switch_cb = on_kill_switch_cb
        self._on_malformed_event_cb = on_malformed_event_cb

        # S5-2: Malformed / NaN isolation counters
        self.isolated_btc_nan_count: int = 0
        self.isolated_malformed_events_count: int = 0
        # S6-1: Audit log whenever conservative non-zero default queue ahead is used
        self.queue_fallback_records: list[dict[str, Any]] = []
        # Batch 1 (#17): Audit counter when perpetual tail-risk blocks an entry
        self.blocked_tail_risk_entries: list[dict[str, Any]] = []

        # Independent simulated exchange ledger (NEVER copied from fsm_store!)
        self._exchange_positions_qty: dict[str, float] = {}

        # Internal order/position/market tracking
        self._resting_orders: dict[str, _SimRestingOrder] = {}
        self._open_positions: dict[str, str] = {}           # rollout_id -> symbol
        self._tp_arrives_at: dict[str, datetime] = {}       # rollout_id -> Maker TP arrival ts
        self._tp_queue_ahead: dict[str, float] = {}         # rollout_id -> resting SELL TP queue ahead qty
        self._tp_trade_vol_acc: dict[str, float] = {}       # rollout_id -> buyer-initiated fill vol > tp
        self._tp_trade_vol_by_dir: dict[str, dict[str, float]] = {}
        self._pending_exits: dict[str, _SimPendingExit] = {}

        self._last_best_bid: dict[str, float] = {}
        self._last_price: dict[str, float] = {}
        self._last_mark_price: dict[str, float] = {}
        self._last_liquidation_price: dict[str, float] = {}
        self._adl_risk_by_symbol: dict[str, str] = {}
        self._adl_risk_ts_by_symbol: dict[str, datetime] = {}
        self._seen_adl_generation: int = (
            int(getattr(self.funding_tracker, "adl_snapshot_generation", 0))
            if self.funding_tracker is not None
            else 0
        )
        self._expected_funding_by_rollout: dict[str, dict[str, Any]] = {}
        self._last_queue_override: dict[str, float] = {}
        self._last_tp_queue_override: dict[str, float] = {}
        self._last_l2_bids: dict[str, list[tuple[float, float]]] = {}
        self._last_l2_asks: dict[str, list[tuple[float, float]]] = {}
        self._last_exit_ts_by_sym: dict[str, datetime] = {}
        self._last_event_ts: datetime | None = None

        self.completed_rollouts: list[RolloutRecord] = []

    @property
    def adl_risk_max_age_sec(self) -> float:
        return self._adl_risk_max_age_sec

    @adl_risk_max_age_sec.setter
    def adl_risk_max_age_sec(self, value: float) -> None:
        from trading.data.funding_tracker import validate_adl_risk_max_age_sec

        self._adl_risk_max_age_sec = validate_adl_risk_max_age_sec(value)

    def _sync_adl_cache_generation(self) -> None:
        """Clear local ADL cache whenever funding_tracker underwent ANY refresh/update/eviction (#17)."""
        if self.funding_tracker is not None and hasattr(self.funding_tracker, "adl_snapshot_generation"):
            cur_gen = int(self.funding_tracker.adl_snapshot_generation)
            if cur_gen != self._seen_adl_generation:
                self._adl_risk_by_symbol.clear()
                self._adl_risk_ts_by_symbol.clear()
                self._seen_adl_generation = cur_gen

    def _resolve_adl_risk_rating(self, sym: str, now_utc: datetime | None = None) -> str | None:
        from trading.data.funding_tracker import validate_adl_risk_max_age_sec

        # #17(4): Re-validate hard 3600s cap at runtime (blocks direct setter AND object.__setattr__ bypass!)
        eff_max_age = validate_adl_risk_max_age_sec(self._adl_risk_max_age_sec)
        key = sym.upper().strip()
        ref_now = _ensure_utc(now_utc) if now_utc is not None else datetime.now(timezone.utc)
        self._sync_adl_cache_generation()
        if key in self._adl_risk_by_symbol:
            ts_obs = self._adl_risk_ts_by_symbol.get(key)
            if ts_obs is not None:
                age_sec = (ref_now - _ensure_utc(ts_obs)).total_seconds()
                if -300.0 <= age_sec <= eff_max_age:
                    return self._adl_risk_by_symbol[key]
        if self.funding_tracker is not None and hasattr(self.funding_tracker, "get_adl_risk_rating"):
            return self.funding_tracker.get_adl_risk_rating(
                key, now_utc=ref_now, max_age_sec=eff_max_age
            )
        return None

    def exchange_positions_qty(self) -> dict[str, float]:
        """Return independent simulated exchange filled position quantities by symbol."""
        return {sym: qty for sym, qty in self._exchange_positions_qty.items() if abs(qty) > 1e-9}

    def sync_recovered_exchange_positions(self, qty_by_symbol: dict[str, float]) -> None:
        """Seed exchange ledger ONLY from an explicitly independent remote snapshot (never local FSM self-copy)."""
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

    def _estimate_queue_ahead(self, sym: str, limit_price: float, ordered_qty: float = 0.0) -> float:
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
                return max(1e-6, min(q for _, q in bids))
        # S6-1: NEVER default to 0.0 when L2 depth is absent; use conservative non-zero default & record
        fallback_q = max(1e-6, round(max(ordered_qty, 1.0) * self.default_queue_ahead_multiplier, 8))
        rec = {
            "symbol": sym,
            "side": "BUY",
            "limit_price": float(limit_price),
            "fallback_queue_ahead_qty": fallback_q,
            "reason": "missing_l2_bids_conservative_default_1x_order_qty",
        }
        self.queue_fallback_records.append(rec)
        logger.warning("ModeA entry queue fallback used for %s @ %s: queue_ahead=%.4f", sym, limit_price, fallback_q)
        return fallback_q

    def _estimate_tp_queue_ahead(self, sym: str, tp_price: float, pos_qty: float) -> float:
        if sym in self._last_tp_queue_override:
            return max(0.0, self._last_tp_queue_override[sym])
        asks = self._last_l2_asks.get(sym)
        if asks:
            at_level = sum(q for px, q in asks if abs(px - tp_price) <= 1e-12)
            if at_level > 0.0:
                return at_level
            max_px = max(px for px, _ in asks)
            if tp_price > max_px:
                return max(1e-6, min(q for _, q in asks))
        fallback_q = max(1e-6, round(max(pos_qty, 1.0) * self.default_queue_ahead_multiplier, 8))
        rec = {
            "symbol": sym,
            "side": "SELL_TP",
            "limit_price": float(tp_price),
            "fallback_queue_ahead_qty": fallback_q,
            "reason": "missing_l2_asks_conservative_default_1x_pos_qty",
        }
        self.queue_fallback_records.append(rec)
        return fallback_q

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
        pos = self.fsm_store.get_fresh(rid) if hasattr(self.fsm_store, "get_fresh") else self.fsm_store.get(rid)
        if pos is None or pos.entry_price is None or pos.qty is None or pos.state == PositionState.CLOSED:
            self._open_positions.pop(rid, None)
            self._pending_exits.pop(rid, None)
            self._tp_arrives_at.pop(rid, None)
            self._tp_queue_ahead.pop(rid, None)
            self._tp_trade_vol_acc.pop(rid, None)
            self._tp_trade_vol_by_dir.pop(rid, None)
            return None

        # Cancel any remaining unfilled portion of the entry order immediately on exit
        self._resting_orders.pop(rid, None)
        self._pending_exits.pop(rid, None)
        self._tp_arrives_at.pop(rid, None)
        self._tp_queue_ahead.pop(rid, None)
        self._tp_trade_vol_acc.pop(rid, None)
        self._tp_trade_vol_by_dir.pop(rid, None)

        entry_fee = pos.entry_price * pos.qty * self.maker_fee_rate
        exit_rate = self.maker_fee_rate if is_maker else self.taker_fee_rate
        exit_fee = exit_price * pos.qty * exit_rate

        exit_meta = dict(metadata or {})
        exp_funding = self._expected_funding_by_rollout.pop(rid, None)
        if exp_funding is not None:
            exit_meta["expected_funding_at_entry"] = exp_funding

        rec, settled_now = self.coordinator.finalize_exit_with_status(
            rollout_id=rid,
            exit_price=exit_price,
            exit_ts_utc=ts,
            exit_reason=exit_reason,
            fee_usdt=entry_fee + exit_fee,
            fallback_funding_rate=self.default_funding_rate,
            fallback_funding_source="simulator_explicit_funding_rate" if self.default_funding_rate is not None else None,
            metadata=exit_meta or None,
        )
        if not settled_now:
            self._open_positions.pop(rid, None)
            return None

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
        from dataclasses import asdict

        from trading.harness.order_guard import BENCHMARK_ONLY_SYMBOLS

        if sym.upper().strip() in BENCHMARK_ONLY_SYMBOLS:
            return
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

        # Batch 1 / 1b (#17): Production caller genuinely forwards Mark/Last, fresh ADL risk, and liquidation distance!
        from trading.data.funding_tracker import estimate_isolated_1x_liquidation_price

        adl_rating = self._resolve_adl_risk_rating(sym, now_utc=ts)
        modeled_liq = estimate_isolated_1x_liquidation_price(self._last_best_bid[sym], side="BUY")
        observed_liq = self._last_liquidation_price.get(sym)
        eff_liq_price = max(observed_liq, modeled_liq) if observed_liq is not None else modeled_liq
        _, approval, pos = self.logic.evaluate_entry(
            symbol=sym,
            best_bid=self._last_best_bid[sym],
            equity_usdt=self.equity_usdt,
            order_notional_usdt=self._effective_order_notional(),
            now_utc=ts,
            mark_price=self._last_mark_price.get(sym),
            last_price=self._last_price.get(sym),
            adl_risk_rating=adl_rating,
            liquidation_price=eff_liq_price,
            require_adl_rating=self.require_adl_rating,
        )
        if approval is not None and not approval.approved and "perpetual_tail_risk_blocked" in approval.reason:
            self.blocked_tail_risk_entries.append(
                {
                    "symbol": sym,
                    "ts_utc": ts.isoformat(),
                    "reason": approval.reason,
                    "adl_risk_rating": adl_rating,
                    "liquidation_price": eff_liq_price,
                }
            )
            return
        if approval and approval.approved and pos is not None and pos.entry_price is not None and pos.qty is not None:
            # Batch 1 (#16a): Snapshot deterministic expected funding cost into accounting (no 0.0 fabrication!)
            if self.funding_tracker is not None and hasattr(self.funding_tracker, "estimate_expected_funding"):
                est = self.funding_tracker.estimate_expected_funding(
                    symbol=sym,
                    notional_usdt=pos.entry_price * pos.qty,
                    side=pos.side,
                    entry_ts_ms=int(ts.timestamp() * 1000),
                    expected_hold_minutes=self.params.ttl_minutes,
                    explicit_rate=self.default_funding_rate,
                    explicit_rate_source="simulator_explicit_funding_rate" if self.default_funding_rate is not None else None,
                )
                est_dict = asdict(est)
                self._expected_funding_by_rollout[pos.rollout_id] = est_dict
                if hasattr(self.fsm_store, "set_expected_funding"):
                    self.fsm_store.set_expected_funding(pos.rollout_id, est_dict, ts)
            self.fsm_store.transition(pos.rollout_id, PositionState.RESTING, ts)
            q_ahead = self._estimate_queue_ahead(sym, pos.entry_price, ordered_qty=pos.qty)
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

    def sync_liquidation_prices(self, liq_by_symbol: Mapping[str, float]) -> None:
        """Update observed exchange liquidation prices from /fapi/v2/positionRisk (#17)."""
        for raw_sym, raw_px in liq_by_symbol.items():
            sym = str(raw_sym).upper().strip()
            try:
                px = float(raw_px)
            except (TypeError, ValueError):
                continue
            if sym and math.isfinite(px) and px > 0.0:
                self._last_liquidation_price[sym] = px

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

        if ev.event_type == "adl_risk":
            from trading.data.funding_tracker import ALLOWED_ADL_RISK_RATINGS

            self._sync_adl_cache_generation()
            is_full = bool(p.get("full_snapshot", False))
            has_ratings_key = "ratings" in p
            ratings_map = p.get("ratings")
            if has_ratings_key:
                if not isinstance(ratings_map, dict):
                    # #17(3): Malformed non-dict `ratings` payload MUST clear stale 'low' cache fail-closed!
                    self._adl_risk_by_symbol.clear()
                    self._adl_risk_ts_by_symbol.clear()
                    if self.funding_tracker is not None and hasattr(self.funding_tracker, "update_adl_risk_ratings"):
                        self.funding_tracker.update_adl_risk_ratings({}, updated_at_utc=ts, full_snapshot=True)
                        self._seen_adl_generation = int(getattr(self.funding_tracker, "adl_snapshot_generation", 0))
                    raise ValueError(
                        f"Malformed adl_risk 'ratings' payload type {type(ratings_map).__name__} "
                        "(stale ADL cache cleared fail-closed, #17)"
                    )
                if is_full:
                    self._adl_risk_by_symbol.clear()
                    self._adl_risk_ts_by_symbol.clear()
                validated_batch: dict[str, str] = {}
                invalid_items: list[tuple[str, Any]] = []
                for k_sym, k_val in ratings_map.items():
                    k_norm = str(k_sym).upper().strip()
                    if not k_norm:
                        invalid_items.append(("<blank_symbol>", k_val))
                        continue
                    norm_r = str(k_val).strip().lower()
                    if norm_r in ALLOWED_ADL_RISK_RATINGS:
                        validated_batch[k_norm] = norm_r
                    else:
                        invalid_items.append((k_norm, k_val))
                if invalid_items:
                    if is_full or any(bs == "<blank_symbol>" for bs, _ in invalid_items):
                        self._adl_risk_by_symbol.clear()
                        self._adl_risk_ts_by_symbol.clear()
                        if self.funding_tracker is not None and hasattr(
                            self.funding_tracker, "update_adl_risk_ratings"
                        ):
                            self.funding_tracker.update_adl_risk_ratings({}, updated_at_utc=ts, full_snapshot=True)
                    else:
                        # #17(2): Apply ALL valid ratings in mixed batch (e.g. 'high' MUST not be discarded!)
                        # AND evict every invalid symbol so stale 'low' cannot survive on any symbol!
                        for k_norm, norm_r in validated_batch.items():
                            self._adl_risk_by_symbol[k_norm] = norm_r
                            self._adl_risk_ts_by_symbol[k_norm] = ts
                        if (
                            validated_batch
                            and self.funding_tracker is not None
                            and hasattr(self.funding_tracker, "update_adl_risk_ratings")
                        ):
                            self.funding_tracker.update_adl_risk_ratings(
                                validated_batch, updated_at_utc=ts, full_snapshot=False
                            )
                        for bad_sym, _ in invalid_items:
                            self._adl_risk_by_symbol.pop(bad_sym, None)
                            self._adl_risk_ts_by_symbol.pop(bad_sym, None)
                            if self.funding_tracker is not None and hasattr(
                                self.funding_tracker, "evict_adl_risk_rating"
                            ):
                                self.funding_tracker.evict_adl_risk_rating(bad_sym)
                    if self.funding_tracker is not None and hasattr(self.funding_tracker, "adl_snapshot_generation"):
                        self._seen_adl_generation = int(self.funding_tracker.adl_snapshot_generation)
                    bad_sym, bad_val = invalid_items[0]
                    raise ValueError(
                        f"Invalid adl_risk batch value {bad_val!r} for {bad_sym} (stale rating evicted fail-closed, #17)"
                    )
                if not is_full and not validated_batch:
                    # #17: Empty non-full ratings={} payload MUST clear stale 'low' cache fail-closed!
                    self._adl_risk_by_symbol.clear()
                    self._adl_risk_ts_by_symbol.clear()
                    if self.funding_tracker is not None and hasattr(self.funding_tracker, "update_adl_risk_ratings"):
                        self.funding_tracker.update_adl_risk_ratings({}, updated_at_utc=ts, full_snapshot=True)
                        self._seen_adl_generation = int(getattr(self.funding_tracker, "adl_snapshot_generation", 0))
                    raise ValueError(
                        "Empty non-full adl_risk 'ratings' payload is malformed "
                        "(stale ADL cache cleared fail-closed, #17)"
                    )
                for k_norm, norm_r in validated_batch.items():
                    self._adl_risk_by_symbol[k_norm] = norm_r
                    self._adl_risk_ts_by_symbol[k_norm] = ts
                if self.funding_tracker is not None and hasattr(self.funding_tracker, "update_adl_risk_ratings"):
                    self.funding_tracker.update_adl_risk_ratings(
                        validated_batch, updated_at_utc=ts, full_snapshot=is_full
                    )
                    self._seen_adl_generation = int(getattr(self.funding_tracker, "adl_snapshot_generation", 0))
            else:
                if is_full:
                    self._adl_risk_by_symbol.clear()
                    self._adl_risk_ts_by_symbol.clear()
                    if self.funding_tracker is not None and hasattr(self.funding_tracker, "update_adl_risk_ratings"):
                        self.funding_tracker.update_adl_risk_ratings({}, updated_at_utc=ts, full_snapshot=True)
                        self._seen_adl_generation = int(getattr(self.funding_tracker, "adl_snapshot_generation", 0))
                raw_r = p.get("adl_risk", p.get("adl_risk_rating"))
                if raw_r is None:
                    if not is_full:
                        # #17(3): Malformed/missing rating payload MUST evict stale 'low' fail-closed!
                        if sym:
                            self._adl_risk_by_symbol.pop(sym, None)
                            self._adl_risk_ts_by_symbol.pop(sym, None)
                            if self.funding_tracker is not None and hasattr(
                                self.funding_tracker, "evict_adl_risk_rating"
                            ):
                                self.funding_tracker.evict_adl_risk_rating(sym)
                                self._seen_adl_generation = int(
                                    getattr(self.funding_tracker, "adl_snapshot_generation", 0)
                                )
                        else:
                            self._adl_risk_by_symbol.clear()
                            self._adl_risk_ts_by_symbol.clear()
                            if self.funding_tracker is not None and hasattr(
                                self.funding_tracker, "update_adl_risk_ratings"
                            ):
                                self.funding_tracker.update_adl_risk_ratings({}, updated_at_utc=ts, full_snapshot=True)
                                self._seen_adl_generation = int(
                                    getattr(self.funding_tracker, "adl_snapshot_generation", 0)
                                )
                        raise ValueError(
                            f"Malformed adl_risk event missing rating for {sym or '<all>'} "
                            "(stale rating evicted fail-closed, #17)"
                        )
                else:
                    norm_r = str(raw_r).strip().lower()
                    if norm_r not in ALLOWED_ADL_RISK_RATINGS:
                        self._adl_risk_by_symbol.pop(sym, None)
                        self._adl_risk_ts_by_symbol.pop(sym, None)
                        if self.funding_tracker is not None and hasattr(
                            self.funding_tracker, "evict_adl_risk_rating"
                        ):
                            self.funding_tracker.evict_adl_risk_rating(sym)
                            self._seen_adl_generation = int(
                                getattr(self.funding_tracker, "adl_snapshot_generation", 0)
                            )
                        raise ValueError(
                            f"Invalid adl_risk event value {raw_r!r} for {sym} (stale rating evicted fail-closed, #17)"
                        )
                    self._adl_risk_by_symbol[sym] = norm_r
                    self._adl_risk_ts_by_symbol[sym] = ts
                    if self.funding_tracker is not None and hasattr(self.funding_tracker, "update_adl_risk_ratings"):
                        self.funding_tracker.update_adl_risk_ratings({sym: norm_r}, updated_at_utc=ts)
                        self._seen_adl_generation = int(getattr(self.funding_tracker, "adl_snapshot_generation", 0))
            return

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
                if "tp_queue_ahead_qty_at_limit" in p and p["tp_queue_ahead_qty_at_limit"] is not None:
                    self._last_tp_queue_override[sym] = float(p["tp_queue_ahead_qty_at_limit"])
                if "bids" in p and p["bids"]:
                    self._last_l2_bids[sym] = [(float(px), float(q)) for px, q in p["bids"]]
                if "asks" in p and p["asks"]:
                    self._last_l2_asks[sym] = [(float(px), float(q)) for px, q in p["asks"]]
                top5 = float(p["top5_bid_notional_usdt"])
                if math.isfinite(top5) and top5 >= 0.0:
                    self.logic.on_depth_snapshot(sym, top5, ts)
            return

        if ev.event_type == "mark_price":
            mp = float(p.get("mark_price") or 0.0)
            if mp <= 0.0 or not math.isfinite(mp):
                return
            self._last_mark_price[sym] = mp
            # Forward live/replayed funding_rate into FundingTracker so actual settlement uses observed rates
            raw_fr = p.get("funding_rate")
            if raw_fr is not None and not isinstance(raw_fr, bool):
                try:
                    fr_val = float(raw_fr)
                except (TypeError, ValueError):
                    fr_val = float("nan")
                if math.isfinite(fr_val) and self.funding_tracker is not None and hasattr(
                    self.funding_tracker, "apply_mark_price_event"
                ):
                    self.funding_tracker.apply_mark_price_event(
                        {
                            "symbol": sym,
                            "mark_price": mp,
                            "funding_rate": fr_val,
                            "event_time_ms": int(p.get("event_time_ms") or int(ts.timestamp() * 1000)),
                            "next_funding_time_ms": p.get("next_funding_time_ms"),
                        },
                        now_utc=ts,
                    )
            raw_liq = p.get("liquidation_price")
            if raw_liq is not None and not isinstance(raw_liq, bool):
                try:
                    liq_val = float(raw_liq)
                except (TypeError, ValueError):
                    liq_val = float("nan")
                if math.isfinite(liq_val) and liq_val >= 0.0:
                    self._last_liquidation_price[sym] = liq_val
            raw_adl = p.get("adl_risk", p.get("adl_risk_rating"))
            if raw_adl is not None:
                from trading.data.funding_tracker import ALLOWED_ADL_RISK_RATINGS

                norm_r = str(raw_adl).strip().lower()
                if norm_r in ALLOWED_ADL_RISK_RATINGS:
                    self._adl_risk_by_symbol[sym] = norm_r
                    self._adl_risk_ts_by_symbol[sym] = ts
                    if self.funding_tracker is not None and hasattr(self.funding_tracker, "update_adl_risk_ratings"):
                        self.funding_tracker.update_adl_risk_ratings({sym: norm_r}, updated_at_utc=ts)
                        self._seen_adl_generation = int(getattr(self.funding_tracker, "adl_snapshot_generation", 0))
                else:
                    # #17: Invalid rating in mark_price event MUST evict any stale cached 'low' rating fail-closed!
                    self._adl_risk_by_symbol.pop(sym, None)
                    self._adl_risk_ts_by_symbol.pop(sym, None)
                    if self.funding_tracker is not None and hasattr(self.funding_tracker, "evict_adl_risk_rating"):
                        self.funding_tracker.evict_adl_risk_rating(sym)
                        self._seen_adl_generation = int(
                            getattr(self.funding_tracker, "adl_snapshot_generation", 0)
                        )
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
            from trading.harness.order_guard import BENCHMARK_ONLY_SYMBOLS

            if sym in BENCHMARK_ONLY_SYMBOLS:
                return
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
            #    and S6-1(c) single trade_qty pool NEVER double-consumed across orders!)
            entered_this_tick: set[str] = set()
            remaining_bid_trade_qty = trade_qty
            candidate_bids = [
                (rid, order)
                for rid, order in self._resting_orders.items()
                if order.symbol == sym
                and ts >= order.arrives_at
                and (order.cancel_effective_at is None or ts < order.cancel_effective_at)
                and trade_px < order.limit_price
            ]
            # Price-time priority for resting BUY bids: highest limit_price first, then earliest arrives_at
            candidate_bids.sort(key=lambda item: (-item[1].limit_price, item[1].arrives_at, item[0]))

            for rid, order in candidate_bids:
                if remaining_bid_trade_qty <= 1e-12:
                    break
                if order.queue_ahead_qty > 0.0:
                    consumed_q = min(order.queue_ahead_qty, remaining_bid_trade_qty)
                    order.queue_ahead_qty = max(0.0, round(order.queue_ahead_qty - consumed_q, 8))
                    remaining_bid_trade_qty = max(0.0, round(remaining_bid_trade_qty - consumed_q, 8))
                fill_qty = min(order.remaining_qty, remaining_bid_trade_qty)
                if fill_qty > 1e-12:
                    remaining_bid_trade_qty = max(0.0, round(remaining_bid_trade_qty - fill_qty, 8))
                    order.filled_qty = round(order.filled_qty + fill_qty, 8)
                    order.remaining_qty = max(0.0, round(order.remaining_qty - fill_qty, 8))
                    self._exchange_positions_qty[sym] = round(
                        self._exchange_positions_qty.get(sym, 0.0) + fill_qty, 8
                    )
                    if rid not in self._open_positions:
                        pos_entered = self.fsm_store.transition(
                            rid,
                            PositionState.IN_POSITION,
                            ts,
                            entry_price=order.limit_price,
                            qty=order.filled_qty,
                            opened_ts_utc=ts,
                        )
                        self._open_positions[rid] = sym
                        self._tp_arrives_at[rid] = ts + self.latency_delta
                        tp_px_est = pos_entered.tp_price if pos_entered.tp_price is not None else order.limit_price
                        self._tp_queue_ahead[rid] = self._estimate_tp_queue_ahead(sym, tp_px_est, order.ordered_qty)
                        self._tp_trade_vol_acc[rid] = 0.0
                        self._tp_trade_vol_by_dir[rid] = {"buyer_initiated": 0.0, "seller_initiated": 0.0}
                        entered_this_tick.add(rid)
                    else:
                        self.fsm_store.update_filled_qty(rid, order.filled_qty, ts)
                    # S5-1: Shrink exposure reservation by filled notional, keeping resting remainder active
                    self.coordinator.on_order_fill(rid, fill_qty * order.limit_price, ts)
                    if order.remaining_qty <= 1e-12:
                        self.coordinator.on_order_terminal(rid, reason="fully_filled", now_utc=ts)
                        self._resting_orders.pop(rid, None)

            # 3. Evaluate Triple-Barrier exits for open positions (skip same-tick entries!)
            # S6-1(b)/(c): TP uses directional volume (only buyer-initiated lifts resting SELL TP),
            # consumes tp_queue_ahead first, and shares a single trade_qty pool across TP orders!
            remaining_tp_trade_qty = trade_qty
            open_for_sym = [
                (rid, self.fsm_store.get(rid))
                for rid, p_sym in list(self._open_positions.items())
                if p_sym == sym and rid not in entered_this_tick and rid not in self._pending_exits
            ]
            open_for_sym.sort(
                key=lambda item: (
                    item[1].tp_price if (item[1] is not None and item[1].tp_price is not None) else float("inf"),
                    item[0],
                )
            )
            for rid, pos in open_for_sym:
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
                    dir_bucket = self._tp_trade_vol_by_dir.setdefault(
                        rid, {"buyer_initiated": 0.0, "seller_initiated": 0.0}
                    )
                    if is_buyer_maker:
                        # Seller-initiated print (aggressor sold into bids) does NOT fill resting SELL TP!
                        dir_bucket["seller_initiated"] = round(dir_bucket["seller_initiated"] + trade_qty, 8)
                        continue
                    if remaining_tp_trade_qty <= 1e-12:
                        continue
                    # Buyer-initiated aggressive lift strictly above tp_price consumes TP queue first
                    tp_q = self._tp_queue_ahead.get(rid, 0.0)
                    if tp_q > 0.0:
                        consumed_tp_q = min(tp_q, remaining_tp_trade_qty)
                        self._tp_queue_ahead[rid] = max(0.0, round(tp_q - consumed_tp_q, 8))
                        remaining_tp_trade_qty = max(0.0, round(remaining_tp_trade_qty - consumed_tp_q, 8))
                    if self._tp_queue_ahead.get(rid, 0.0) > 1e-12 or remaining_tp_trade_qty <= 1e-12:
                        continue
                    cur_acc = self._tp_trade_vol_acc.get(rid, 0.0)
                    need_qty = max(0.0, pos.qty - cur_acc)
                    fill_tp = min(need_qty, remaining_tp_trade_qty)
                    self._tp_trade_vol_acc[rid] = round(cur_acc + fill_tp, 8)
                    dir_bucket["buyer_initiated"] = round(dir_bucket["buyer_initiated"] + fill_tp, 8)
                    remaining_tp_trade_qty = max(0.0, round(remaining_tp_trade_qty - fill_tp, 8))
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
