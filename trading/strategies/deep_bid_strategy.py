"""
V1 基準策略：強平脈衝＋aggTrade/深度突降補強＋動態 ATR 深掛 Post-Only 買單＋三重屏障出場
(trading/strategies/deep_bid_strategy.py)

關鍵設計（對齊 GEMINI.md & PROGRESS.md §2.1）：
  1. 雙訊號強平脈衝補強（解決 Binance !forceOrder@arr 每幣每 1000ms 只推最大一筆之取樣不足）：
     - 路徑 A：rolling window 內 SELL 強平（多單連環爆倉）名義金額 >= min_liq_notional_usdt；
     - 路徑 B：rolling window 內 @aggTrade 主動賣盤名義金額 >= min_agg_sell_notional_usdt
       且 L2 買五檔深度突降比例 >= min_bid_depth_drop_pct。
  2. 動態 ATR 深掛買單：
     - 嚴格只用已收盤的歷史 K 線計算 ATR（零未來函數）；
     - 掛單價 = best_bid - k * ATR，強制嚴格低於 best_bid 確保 Post-Only (GTX) 掛 Maker。
  3. 三重屏障出場（Triple-Barrier）：
     - 上屏障（TAKE_PROFIT）：嚴格穿過止盈價掛 Maker 止盈；
     - 下屏障（HARD_STOP）：跌破硬止損價市價平倉（模擬扣 0.07% 懲罰滑點）；
     - 垂直屏障（TTL_FLATTEN）：到達 TTL 強制市價平倉（模擬扣 0.07% 懲罰滑點）。
  4. 100% 透過 StrategyExecutionCoordinator (OrderGuard + KellyGuard + CorrelationGuard + WAL FSM + RolloutLogger)
     執行，回測 (run_backtest.py) 與影子實盤 (run_sandbox.py) 共用同一份邏輯。
"""

from __future__ import annotations

import logging
import math
from collections import deque
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any, Callable

from trading.harness.order_guard import EntryOrderIntent, OrderApproval
from trading.strategies.base_strategy import (
    ManagedPosition,
    NautilusBaseStrategy,
    PositionState,
    StrategyExecutionCoordinator,
)
from trading.strategies.strategy_config import DeepBidStrategyParams


logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class PulseSnapshot:
    triggered: bool
    trigger_source: str | None  # "force_order" | "agg_sell_depth_drop" | None
    liq_sell_notional_usdt: float
    agg_sell_notional_usdt: float
    bid_depth_drop_pct: float


@dataclass(frozen=True)
class ExitDecision:
    should_exit: bool
    exit_reason: str | None = None
    exit_price: float | None = None
    is_maker: bool = False


class RollingATR:
    """
    Strictly causal (past-only) True Range / ATR estimator.
    S5-2: Rejects any bar with NaN, Inf, non-positive values, or high < low without polluting
    ATR state or substituting 0; increments rejected_bars_count and triggers warning/alert callback.
    """

    def __init__(
        self,
        lookback: int = 14,
        *,
        on_invalid_bar: Callable[[str], None] | None = None,
        symbol: str = "",
    ) -> None:
        self.lookback = max(2, lookback)
        self._trs: deque[float] = deque(maxlen=self.lookback)
        self._prev_close: float | None = None
        self._on_invalid_bar = on_invalid_bar
        self.symbol = symbol
        self.rejected_bars_count: int = 0
        self.last_rejection_reason: str | None = None
        self.last_bar_accepted: bool = True

    def _reject_bar(self, reason: str) -> float:
        self.rejected_bars_count += 1
        self.last_rejection_reason = reason
        self.last_bar_accepted = False
        prefix = f"[{self.symbol}] " if self.symbol else ""
        msg = f"{prefix}RollingATR rejected invalid bar: {reason}"
        logger.warning(msg)
        if self._on_invalid_bar is not None:
            try:
                self._on_invalid_bar(msg)
            except Exception as exc:
                logger.warning("RollingATR on_invalid_bar callback failed: %s", exc)
        return self.value

    def update(self, high: float, low: float, close: float) -> float:
        if (
            isinstance(high, bool)
            or isinstance(low, bool)
            or isinstance(close, bool)
            or not (math.isfinite(high) and math.isfinite(low) and math.isfinite(close))
        ):
            return self._reject_bar(f"non_finite_ohlc (high={high!r}, low={low!r}, close={close!r})")
        if high <= 0.0 or low <= 0.0 or close <= 0.0:
            return self._reject_bar(f"non_positive_ohlc (high={high}, low={low}, close={close})")
        if high < low:
            return self._reject_bar(f"inverted_high_low (high={high} < low={low})")

        if self._prev_close is None:
            tr = max(0.0, high - low)
        else:
            tr = max(
                high - low,
                abs(high - self._prev_close),
                abs(low - self._prev_close),
            )
        if not math.isfinite(tr):
            return self._reject_bar(f"non_finite_true_range (tr={tr!r})")
        self._trs.append(tr)
        self._prev_close = float(close)
        self.last_bar_accepted = True
        return self.value

    @property
    def value(self) -> float:
        if not self._trs:
            return 0.0
        return sum(self._trs) / len(self._trs)

    @property
    def ready(self) -> bool:
        return len(self._trs) >= self.lookback


class LiquidationPulseDetector:
    """
    Combines !forceOrder@arr 1s snapshots with @aggTrade aggressive sell volume
    and L2 top-5 bid depth sudden drop to reliably catch liquidation cascades.
    """

    def __init__(self, params: DeepBidStrategyParams) -> None:
        self.params = params
        self._liq_events: deque[tuple[datetime, float]] = deque()
        self._agg_sell_events: deque[tuple[datetime, float]] = deque()
        self._bid_depth_history: deque[tuple[datetime, float]] = deque()

    def _prune(self, now_utc: datetime) -> None:
        cutoff = now_utc - timedelta(seconds=self.params.liq_pulse_window_sec)
        while self._liq_events and self._liq_events[0][0] < cutoff:
            self._liq_events.popleft()
        while self._agg_sell_events and self._agg_sell_events[0][0] < cutoff:
            self._agg_sell_events.popleft()
        while self._bid_depth_history and self._bid_depth_history[0][0] < cutoff:
            self._bid_depth_history.popleft()

    def on_force_order(self, side: str, notional_usdt: float, ts_utc: datetime) -> None:
        # Multi-long liquidation cascade emits SELL force orders
        if side.upper() == "SELL" and notional_usdt > 0.0:
            self._liq_events.append((ts_utc, notional_usdt))

    def on_agg_trade(self, is_buyer_maker: bool, notional_usdt: float, ts_utc: datetime) -> None:
        # is_buyer_maker=True means taker aggressively SOLD into resting bids
        if is_buyer_maker and notional_usdt > 0.0:
            self._agg_sell_events.append((ts_utc, notional_usdt))

    def on_depth_snapshot(self, top5_bid_notional_usdt: float, ts_utc: datetime) -> None:
        if top5_bid_notional_usdt >= 0.0:
            self._bid_depth_history.append((ts_utc, top5_bid_notional_usdt))

    def evaluate(self, now_utc: datetime) -> PulseSnapshot:
        self._prune(now_utc)
        liq_sum = sum(v for _, v in self._liq_events)
        agg_sum = sum(v for _, v in self._agg_sell_events)

        depth_drop = 0.0
        if len(self._bid_depth_history) >= 2:
            peak_depth = max(v for _, v in self._bid_depth_history)
            curr_depth = self._bid_depth_history[-1][1]
            if peak_depth > 0.0:
                depth_drop = max(0.0, (peak_depth - curr_depth) / peak_depth)

        if liq_sum >= self.params.min_liq_notional_usdt:
            return PulseSnapshot(
                triggered=True,
                trigger_source="force_order",
                liq_sell_notional_usdt=liq_sum,
                agg_sell_notional_usdt=agg_sum,
                bid_depth_drop_pct=depth_drop,
            )

        if (
            agg_sum >= self.params.min_agg_sell_notional_usdt
            and depth_drop >= self.params.min_bid_depth_drop_pct
        ):
            return PulseSnapshot(
                triggered=True,
                trigger_source="agg_sell_depth_drop",
                liq_sell_notional_usdt=liq_sum,
                agg_sell_notional_usdt=agg_sum,
                bid_depth_drop_pct=depth_drop,
            )

        return PulseSnapshot(
            triggered=False,
            trigger_source=None,
            liq_sell_notional_usdt=liq_sum,
            agg_sell_notional_usdt=agg_sum,
            bid_depth_drop_pct=depth_drop,
        )


from decimal import ROUND_CEILING, ROUND_FLOOR, Decimal
from typing import Mapping


@dataclass(frozen=True)
class SymbolPrecision:
    """Exchange tickSize / stepSize filter for a trading symbol."""

    tick_size: Decimal = Decimal("0.0001")
    step_size: Decimal = Decimal("0.0001")
    min_notional_usdt: float = 5.0


def align_price_down(price: float, tick_size: Decimal) -> float:
    if tick_size <= 0:
        raise ValueError(f"tick_size must be positive, got {tick_size}")
    steps = (Decimal(str(price)) / tick_size).to_integral_value(rounding=ROUND_FLOOR)
    return float(max(Decimal("1"), steps) * tick_size)


def align_price_up(price: float, tick_size: Decimal) -> float:
    if tick_size <= 0:
        raise ValueError(f"tick_size must be positive, got {tick_size}")
    steps = (Decimal(str(price)) / tick_size).to_integral_value(rounding=ROUND_CEILING)
    return float(max(Decimal("1"), steps) * tick_size)


def align_qty_down(qty: float, step_size: Decimal) -> float:
    if step_size <= 0:
        raise ValueError(f"step_size must be positive, got {step_size}")
    steps = (Decimal(str(qty)) / step_size).to_integral_value(rounding=ROUND_FLOOR)
    return float(max(Decimal("0"), steps) * step_size)


def compute_deep_bid_limit_price(
    best_bid: float,
    atr: float,
    params: DeepBidStrategyParams,
    price_precision: int = 4,
    tick_size: Decimal | None = None,
) -> float:
    """Compute a Post-Only BUY limit price strictly below best_bid by k * ATR, aligned to tick_size."""
    if best_bid <= 0.0 or atr <= 0.0:
        raise ValueError(f"best_bid ({best_bid}) and atr ({atr}) must be positive")
    tick_d = tick_size if tick_size is not None else Decimal("10") ** (-price_precision)
    raw = best_bid - params.bid_depth_atr_multiplier * atr
    aligned = align_price_down(raw, tick_d)
    best_bid_d = Decimal(str(best_bid))
    if Decimal(str(aligned)) >= best_bid_d:
        aligned = align_price_down(float(best_bid_d - tick_d), tick_d)
    return max(float(tick_d), aligned)


def evaluate_triple_barrier_exit(
    pos: ManagedPosition,
    *,
    last_trade_price: float,
    now_utc: datetime,
    params: DeepBidStrategyParams,
    strict_mode_a_tp: bool = True,
    allow_tp: bool = True,
) -> ExitDecision:
    """
    Evaluate Triple-Barrier exit conditions for an open LONG position:
      1. Lower barrier (HARD_STOP): last_trade_price <= sl_price -> Market IOC with penalty slippage.
      2. Upper barrier (TAKE_PROFIT): under Mode A strict fill, trade_px > tp_price fills Maker at tp_price
         (disabled on mark_price ticks via allow_tp=False so Maker TP never fills without a trade).
      3. Vertical barrier (TTL_FLATTEN): now_utc >= ttl_deadline_utc -> Market IOC with penalty slippage.
    """
    if pos.state != PositionState.IN_POSITION:
        return ExitDecision(should_exit=False)

    if now_utc.tzinfo is None:
        now_utc = now_utc.replace(tzinfo=timezone.utc)

    # 1. Lower barrier (Hard Stop takes priority on gap-down)
    if pos.sl_price is not None and last_trade_price <= pos.sl_price:
        exec_px = last_trade_price * (1.0 - params.stop_loss_penalty_slippage)
        return ExitDecision(
            should_exit=True,
            exit_reason="HARD_STOP",
            exit_price=exec_px,
            is_maker=False,
        )

    # 2. Upper barrier (Maker Take-Profit)
    if allow_tp and pos.tp_price is not None:
        tp_hit = (last_trade_price > pos.tp_price) if strict_mode_a_tp else (last_trade_price >= pos.tp_price)
        if tp_hit:
            return ExitDecision(
                should_exit=True,
                exit_reason="TAKE_PROFIT",
                exit_price=pos.tp_price,
                is_maker=True,
            )

    # 3. Vertical barrier (Time Settlement Clock / TTL)
    if pos.ttl_deadline_utc is not None and now_utc >= pos.ttl_deadline_utc:
        exec_px = last_trade_price * (1.0 - params.stop_loss_penalty_slippage)
        return ExitDecision(
            should_exit=True,
            exit_reason="TTL_FLATTEN",
            exit_price=exec_px,
            is_maker=False,
        )

    return ExitDecision(should_exit=False)


class DeepBidStrategyLogic:
    """
    Pure, engine-agnostic V1 Deep-Bid strategy logic shared 100% identically
    by run_backtest.py (BacktestEngine) and run_sandbox.py (StrictSandboxExecutionClient).
    """

    def __init__(
        self,
        params: DeepBidStrategyParams,
        coordinator: StrategyExecutionCoordinator,
        price_precision_by_symbol: dict[str, int] | None = None,
        symbol_precision_map: Mapping[str, SymbolPrecision] | None = None,
        *,
        on_invalid_bar: Callable[[str], None] | None = None,
    ) -> None:
        self.params = params
        self.coordinator = coordinator
        self.price_precision_by_symbol = {
            k.upper(): int(v) for k, v in (price_precision_by_symbol or {}).items()
        }
        self.symbol_precision_map: dict[str, SymbolPrecision] = {
            k.upper(): v for k, v in (symbol_precision_map or {}).items()
        }
        self._on_invalid_bar = on_invalid_bar
        self._detectors: dict[str, LiquidationPulseDetector] = {}
        self._atrs: dict[str, RollingATR] = {}
        self._seq = 0

    def _precision_for(self, symbol: str) -> SymbolPrecision:
        sym = symbol.upper()
        if sym in self.symbol_precision_map:
            return self.symbol_precision_map[sym]
        p_prec = self.price_precision_by_symbol.get(sym, 4)
        return SymbolPrecision(
            tick_size=Decimal("10") ** (-p_prec),
            step_size=Decimal("0.0001"),
        )

    def _detector(self, symbol: str) -> LiquidationPulseDetector:
        sym = symbol.upper()
        if sym not in self._detectors:
            self._detectors[sym] = LiquidationPulseDetector(self.params)
        return self._detectors[sym]

    def _atr(self, symbol: str) -> RollingATR:
        sym = symbol.upper()
        if sym not in self._atrs:
            self._atrs[sym] = RollingATR(
                self.params.atr_lookback_bars,
                on_invalid_bar=self._on_invalid_bar,
                symbol=sym,
            )
        return self._atrs[sym]

    def on_bar(self, symbol: str, high: float, low: float, close: float) -> float:
        return self._atr(symbol).update(high, low, close)

    def on_force_order(self, symbol: str, side: str, notional_usdt: float, ts_utc: datetime) -> None:
        self._detector(symbol).on_force_order(side, notional_usdt, ts_utc)

    def on_agg_trade(self, symbol: str, is_buyer_maker: bool, notional_usdt: float, ts_utc: datetime) -> None:
        self._detector(symbol).on_agg_trade(is_buyer_maker, notional_usdt, ts_utc)

    def on_depth_snapshot(self, symbol: str, top5_bid_notional_usdt: float, ts_utc: datetime) -> None:
        self._detector(symbol).on_depth_snapshot(top5_bid_notional_usdt, ts_utc)

    def evaluate_entry(
        self,
        *,
        symbol: str,
        best_bid: float,
        equity_usdt: float,
        order_notional_usdt: float,
        now_utc: datetime,
        mark_price: float | None = None,
        last_price: float | None = None,
        adl_risk_rating: str | None = None,
        liquidation_price: float | None = None,
        require_adl_rating: bool = False,
    ) -> tuple[PulseSnapshot, OrderApproval | None, ManagedPosition | None]:
        import uuid

        from trading.data.funding_tracker import assess_perpetual_tail_risk
        from trading.harness.order_guard import BENCHMARK_ONLY_SYMBOLS

        sym = symbol.upper().strip()
        if sym in BENCHMARK_ONLY_SYMBOLS:
            empty_pulse = PulseSnapshot(False, None, 0.0, 0.0, 0.0)
            return empty_pulse, OrderApproval(approved=False, reason=f"benchmark_only_symbol_entry_forbidden ({sym})"), None

        pulse = self._detector(sym).evaluate(now_utc)
        if not pulse.triggered:
            return pulse, None, None

        # Perpetual tail-risk gate (Mark/Last divergence + Binance ADL risk + liquidation distance)
        if (
            mark_price is not None
            or adl_risk_rating is not None
            or liquidation_price is not None
            or require_adl_rating
        ):
            eff_mark = best_bid if mark_price is None else mark_price
            # Only compare Mark vs Last divergence when a real mark_price observation exists
            eff_last = (best_bid if last_price is None else last_price) if mark_price is not None else eff_mark
            tail_report = assess_perpetual_tail_risk(
                symbol=sym,
                mark_price=eff_mark,
                last_price=eff_last,
                adl_risk_rating=adl_risk_rating,
                require_adl_rating=require_adl_rating,
                liquidation_price=liquidation_price,
            )
            if tail_report.block_new_entry:
                return (
                    pulse,
                    OrderApproval(
                        approved=False,
                        reason=f"perpetual_tail_risk_blocked:{','.join(tail_report.alerts)}",
                    ),
                    None,
                )

        atr_est = self._atr(sym)
        if not atr_est.ready or atr_est.value <= 0.0:
            return pulse, None, None

        spec = self._precision_for(sym)
        limit_px = compute_deep_bid_limit_price(
            best_bid,
            atr_est.value,
            self.params,
            tick_size=spec.tick_size,
        )
        # Floor qty strictly to symbol step_size so rounding never breaches KellyGuard cap
        qty = align_qty_down(order_notional_usdt / limit_px, spec.step_size)
        if qty <= 0.0:
            return pulse, OrderApproval(approved=False, reason="qty_rounded_to_zero_by_step_size"), None

        actual_notional = limit_px * qty
        if actual_notional < spec.min_notional_usdt - 1e-9:
            return (
                pulse,
                OrderApproval(
                    approved=False,
                    reason=f"order_below_min_notional ({actual_notional:.4f} < {spec.min_notional_usdt:.4f})",
                ),
                None,
            )

        tp_px = align_price_up(limit_px * (1.0 + self.params.take_profit_pct), spec.tick_size)
        if tp_px <= limit_px:
            tp_px = float(Decimal(str(limit_px)) + spec.tick_size)

        self._seq += 1
        db_seq = (
            self.coordinator.fsm_store.next_rollout_sequence()
            if hasattr(self.coordinator.fsm_store, "next_rollout_sequence")
            else self._seq
        )
        uniq = uuid.uuid4().hex[:8]
        rollout_id = f"{self.params.strategy_version}-{sym}-{int(now_utc.timestamp())}-{db_seq:06d}-{uniq}"
        intent = EntryOrderIntent(
            symbol=sym,
            side="BUY",
            limit_price=limit_px,
            qty=qty,
            post_only=True,
            leverage=1,
            margin_type="ISOLATED",
            ttl_minutes=self.params.ttl_minutes,
            hard_stop_pct=self.params.hard_stop_pct,
            take_profit_price=tp_px,
            price_tick_size=float(spec.tick_size),
            execution_mode=self.coordinator.order_guard.execution_mode,
        )
        approval, pos = self.coordinator.request_entry(
            rollout_id=rollout_id,
            intent=intent,
            equity_usdt=equity_usdt,
            now_utc=now_utc,
        )
        return pulse, approval, pos


class DeepBidStrategy(NautilusBaseStrategy):
    """Nautilus Trader 1.231.0 Strategy class delegating all trading logic to DeepBidStrategyLogic."""

    def __init__(
        self,
        config: Any,
        params: DeepBidStrategyParams,
        coordinator: StrategyExecutionCoordinator,
        price_precision_by_symbol: dict[str, int] | None = None,
        symbol_precision_map: Mapping[str, SymbolPrecision] | None = None,
    ) -> None:
        super().__init__(config=config, coordinator=coordinator)
        self.logic = DeepBidStrategyLogic(
            params=params,
            coordinator=coordinator,
            price_precision_by_symbol=price_precision_by_symbol,
            symbol_precision_map=symbol_precision_map,
        )
