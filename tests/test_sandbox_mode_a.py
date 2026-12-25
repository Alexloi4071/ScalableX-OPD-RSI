"""
Unit tests for Mode A StrictSandboxExecutionClient (Acceptance Criteria C1)
and BaseStrategy FSM crash-recovery + 10s reconciliation (Acceptance Criteria C3).

Explicitly verifies against REAL Nautilus Trader 1.231.0 SimulatedExchange:
  1. StrictSandboxExecutionClient overrides default SandboxExecutionClient to:
       prob_fill_on_limit=0.0, book_type=L2_MBP, queue_position=True, liquidity_consumption=True.
  2. Touching the limit price (trade_px == limit_px) does NOT fill a resting BUY limit order.
  3. Strictly trading through (trade_px < limit_px) DOES fill at the limit price P.
  4. Real-time async latency injection layer delays submit_order by >= 250ms (even with use_message_queue=False).
  5. SQLite WAL FSM restores open positions (SL/TP/TTL) within < 3 seconds after crash and detects reconciliation drift.
"""

from __future__ import annotations

import asyncio
import time
from datetime import datetime, timedelta, timezone
from decimal import Decimal
from pathlib import Path

import pytest
from nautilus_trader.adapters.sandbox.config import SandboxExecutionClientConfig
from nautilus_trader.cache.cache import Cache
from nautilus_trader.common.component import LiveClock, MessageBus
from nautilus_trader.common.factories import OrderFactory
from nautilus_trader.core.uuid import UUID4
from nautilus_trader.execution.messages import SubmitOrder
from nautilus_trader.model.data import BookOrder, OrderBookDelta, TradeTick
from nautilus_trader.model.enums import AggressorSide, BookAction, BookType, OrderSide, RecordFlag, TimeInForce
from nautilus_trader.model.identifiers import StrategyId, TradeId, TraderId
from nautilus_trader.model.objects import Price, Quantity
from nautilus_trader.portfolio.portfolio import Portfolio

from trading.data.hist_downloader import make_binance_perpetual_instrument
from trading.harness.order_guard import EntryOrderIntent, OrderGuard
from trading.harness.rollout_logger import RolloutLogger
from trading.nodes.run_sandbox import StrictSandboxExecutionClient
from trading.strategies.base_strategy import (
    PositionState,
    PositionStateMachineStore,
    StrategyExecutionCoordinator,
)


async def test_strict_sandbox_mode_a_touch_no_fill_trade_through_fills_and_250ms_delay() -> None:
    loop = asyncio.get_running_loop()
    clock = LiveClock()
    trader_id = TraderId("TESTER-001")
    msgbus = MessageBus(trader_id=trader_id, clock=clock)
    cache = Cache()
    portfolio = Portfolio(msgbus=msgbus, cache=cache, clock=clock)

    instrument = make_binance_perpetual_instrument("WIFUSDT", price_precision=4, size_precision=1, ts_ns=1_000)
    cache.add_instrument(instrument)

    cfg = SandboxExecutionClientConfig(
        venue="BINANCE",
        starting_balances=["1000 USDT"],
        oms_type="NETTING",
        account_type="MARGIN",
        default_leverage=Decimal("1"),
        book_type="L2_MBP",
        trade_execution=True,
    )
    client = StrictSandboxExecutionClient(
        loop=loop,
        portfolio=portfolio,
        msgbus=msgbus,
        cache=cache,
        clock=clock,
        config=cfg,
        simulated_latency_ms=250.0,
    )
    client.connect()

    # 1. Verify Mode A overrides on real Nautilus 1.231.0 SimulatedExchange
    assert client.exchange.fill_model.prob_fill_on_limit == 0.0
    assert client.exchange.book_type == BookType.L2_MBP
    assert client.exchange.queue_position is True
    assert client.exchange.use_message_queue is False

    # Seed initial L2 book: Best Bid 0.2000, Best Ask 0.2010
    ts0 = 1_700_000_000_000_000_000
    client.on_data(OrderBookDelta.clear(instrument.id, 1, ts0, ts0))
    client.on_data(
        OrderBookDelta(
            instrument.id,
            BookAction.ADD,
            BookOrder(OrderSide.BUY, Price.from_str("0.2000"), Quantity.from_str("500.0"), 1),
            int(RecordFlag.F_SNAPSHOT),
            1,
            ts0,
            ts0,
        )
    )
    client.on_data(
        OrderBookDelta(
            instrument.id,
            BookAction.ADD,
            BookOrder(OrderSide.SELL, Price.from_str("0.2010"), Quantity.from_str("500.0"), 2),
            int(RecordFlag.F_SNAPSHOT | RecordFlag.F_LAST),
            1,
            ts0,
            ts0,
        )
    )

    # Track order events sent to ExecEngine.process from BacktestExecClient
    exec_events: list[object] = []
    fills: list[object] = []

    def _on_exec_event(event: object) -> None:
        exec_events.append(event)
        if event.__class__.__name__ == "OrderFilled":
            fills.append(event)

    msgbus.register(endpoint="ExecEngine.process", handler=_on_exec_event)

    # 2. Submit a Post-Only BUY limit order at 0.1990 (below best bid) and measure async 250ms latency
    factory = OrderFactory(trader_id=trader_id, strategy_id=StrategyId("S-001"), clock=clock)
    order = factory.limit(
        instrument_id=instrument.id,
        order_side=OrderSide.BUY,
        quantity=Quantity.from_str("100.0"),
        price=Price.from_str("0.1990"),
        time_in_force=TimeInForce.GTC,
        post_only=True,
    )
    cache.add_order(order, None)
    cmd = SubmitOrder(
        trader_id=trader_id,
        strategy_id=StrategyId("S-001"),
        order=order,
        command_id=UUID4(),
        ts_init=ts0 + 1_000_000,
    )

    t_start = time.monotonic()
    submit_fut = client.submit_order(cmd)
    # Must NOT have dispatched immediately (before 250ms delay)
    assert not submit_fut.done()
    await submit_fut
    elapsed_ms = (time.monotonic() - t_start) * 1000.0
    assert elapsed_ms >= 235.0  # Real-time async 250ms delay actually enforced
    assert client.recorded_dispatch_latencies_ms[-1] >= 235.0

    # 3. Market trade TOUCHES limit price 0.1990 -> Mode A (prob_fill_on_limit=0.0) MUST NOT FILL!
    ts1 = ts0 + 500_000_000
    client.on_data(
        TradeTick(
            instrument_id=instrument.id,
            price=Price.from_str("0.1990"),
            size=Quantity.from_str("50.0"),
            aggressor_side=AggressorSide.SELLER,
            trade_id=TradeId("T-TOUCH"),
            ts_event=ts1,
            ts_init=ts1,
        )
    )
    assert len(fills) == 0, "Mode A violated: BUY limit filled on touch (trade_px == limit_px)!"

    # 4. Market trade STRICTLY TRADES THROUGH 0.1985 (< 0.1990) -> MUST FILL at limit price 0.1990!
    ts2 = ts0 + 900_000_000
    client.on_data(
        TradeTick(
            instrument_id=instrument.id,
            price=Price.from_str("0.1985"),
            size=Quantity.from_str("200.0"),
            aggressor_side=AggressorSide.SELLER,
            trade_id=TradeId("T-THROUGH"),
            ts_event=ts2,
            ts_init=ts2,
        )
    )
    assert len(fills) == 1, "Mode A failed: BUY limit did not fill on strict trade-through!"
    assert str(fills[0].last_px) == "0.1990"

    client.disconnect()


def test_fsm_crash_recovery_under_3s_and_10s_reconciliation(tmp_path: Path) -> None:
    db_path = tmp_path / "state.db"
    rollouts_dir = tmp_path / "rollouts"
    now = datetime(2026, 12, 24, 10, 0, tzinfo=timezone.utc)

    store = PositionStateMachineStore(db_path)
    og = OrderGuard.from_config("config/risk_limits.yaml", db_path=db_path)
    og.correlation_guard.record_btc_price(95_000.0, now)
    rl = RolloutLogger(db_path=db_path, rollouts_dir=rollouts_dir)
    coord = StrategyExecutionCoordinator(og, store, rl, strategy_version="v1.0.0", memory_hash="mem1")

    approval, pos = coord.request_entry(
        rollout_id="RO-FSM-1",
        intent=EntryOrderIntent(
            symbol="WIFUSDT",
            side="BUY",
            limit_price=0.20,
            qty=100.0,
            post_only=True,
            ttl_minutes=30,
            take_profit_price=0.203,
        ),
        equity_usdt=1000.0,
        now_utc=now,
    )
    assert approval.approved is True and pos is not None
    store.transition("RO-FSM-1", PositionState.RESTING, now + timedelta(seconds=1))
    store.transition("RO-FSM-1", PositionState.IN_POSITION, now + timedelta(seconds=5), opened_ts_utc=now + timedelta(seconds=5))

    # Also test CANCELING & ERROR_RETRY states survive crash recovery
    _, pos2 = coord.request_entry(
        rollout_id="RO-FSM-2",
        intent=EntryOrderIntent(symbol="SOLUSDT", side="BUY", limit_price=100.0, qty=0.2, post_only=True, ttl_minutes=30),
        equity_usdt=1000.0,
        now_utc=now + timedelta(seconds=6),
    )
    assert pos2 is not None
    store.transition("RO-FSM-2", PositionState.RESTING, now + timedelta(seconds=7))
    store.transition("RO-FSM-2", PositionState.CANCELING, now + timedelta(seconds=8))

    # Simulate abrupt crash -> brand new store recovers from SQLite WAL
    restarted_store = PositionStateMachineStore(db_path)
    rec = restarted_store.recover_open_positions(now_utc=now + timedelta(minutes=35))
    assert rec.elapsed_ms < 3000.0  # Acceptance C3: < 3 seconds
    assert len(rec.recovered_positions) == 2
    assert "RO-FSM-1" in rec.immediately_expired_ttl_ids
    restored_1 = restarted_store.get("RO-FSM-1")
    assert restored_1 is not None
    assert restored_1.sl_price == pytest.approx(0.195)
    assert restored_1.tp_price == pytest.approx(0.203)
    assert restarted_store.get("RO-FSM-2").state == PositionState.CANCELING  # type: ignore[union-attr]

    # 10s reconciliation detects phantom remote position & matching local position
    rec_ok = restarted_store.reconcile_positions({"WIFUSDT": 100.0}, now_utc=now + timedelta(minutes=35))
    assert rec_ok.drift_detected is False

    rec_drift = restarted_store.reconcile_positions({"WIFUSDT": 100.0, "DOGEUSDT": 500.0}, now_utc=now + timedelta(minutes=36))
    assert rec_drift.drift_detected is True
    assert rec_drift.phantom_remote_symbols == ["DOGEUSDT"]
