"""
主網真實 L2 + StrictSandboxExecutionClient ($1,000U 做法 A 影子盤主入口) (trading/nodes/run_sandbox.py)

關鍵避坑落地（經 Phase 1 實機 inspect.getsource(SandboxExecutionClient.__init__) 確認）：
  - Nautilus 1.231.0 原生 SandboxExecutionClient 硬寫死：
      FillModel() [prob_fill_on_limit=1.0]、LatencyModel(0)、queue_position=False、use_message_queue=False
    若直接使用會徹底破壞「做法 A（零樂觀偏差）」。
  - 本模組實作 StrictSandboxExecutionClient(SandboxExecutionClient)：
      1. 直接以 FillModel(prob_fill_on_limit=0.0, prob_slippage=0.0)、MakerTakerFeeModel()、
         BookType.L2_MBP、trade_execution=True、liquidity_consumption=True、queue_position=True
         重建內部 SimulatedExchange（位於 nautilus_trader.backtest.engine）。
      2. 由於即時模式 use_message_queue=False 不會自動觸發 SimulatedExchange 內部 LatencyModel，
         本類別外包一層「實時非同步延遲注入層」（預設 simulated_latency_ms = 250ms），
         於 submit_order / submit_order_list / modify_order / cancel_order / cancel_all_orders
         透過 event loop 延遲投遞，並記錄實際量測延遲供單元測試與監控驗證。
"""

from __future__ import annotations

import asyncio
import json
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from decimal import Decimal
from pathlib import Path
from typing import Any, Callable

import yaml
from nautilus_trader.adapters.sandbox.config import SandboxExecutionClientConfig
from nautilus_trader.adapters.sandbox.execution import SandboxExecutionClient
from nautilus_trader.backtest.engine import SimulatedExchange
from nautilus_trader.backtest.execution_client import BacktestExecClient
from nautilus_trader.backtest.models import FillModel, LatencyModel, MakerTakerFeeModel
from nautilus_trader.cache.cache import Cache
from nautilus_trader.common.component import LiveClock, MessageBus, TestClock
from nautilus_trader.common.providers import InstrumentProvider
from nautilus_trader.model.enums import (
    BookType,
    account_type_from_str,
    book_type_from_str,
    oms_type_from_str,
)
from nautilus_trader.model.identifiers import AccountId, ClientId, Venue
from nautilus_trader.model.objects import Currency, Money
from nautilus_trader.portfolio.base import PortfolioFacade


@dataclass(frozen=True)
class StrictSandboxSettings:
    venue: str = "BINANCE"
    starting_balance_usdt: float = 1000.0
    default_leverage: Decimal = Decimal("1")
    prob_fill_on_limit: float = 0.0
    prob_slippage: float = 0.0
    simulated_latency_ms: float = 250.0
    book_type: str = "L2_MBP"
    queue_position: bool = True
    liquidity_consumption: bool = True
    trade_execution: bool = True
    reconcile_interval_sec: float = 10.0

    @classmethod
    def from_yaml(
        cls,
        settings_path: Path | str = "config/settings.yaml",
        risk_limits_path: Path | str = "config/risk_limits.yaml",
    ) -> "StrictSandboxSettings":
        s = yaml.safe_load(Path(settings_path).read_text(encoding="utf-8"))
        r = yaml.safe_load(Path(risk_limits_path).read_text(encoding="utf-8"))
        sim = s["execution_sim"]
        return cls(
            starting_balance_usdt=float(r["account"]["initial_equity_usdt"]),
            default_leverage=Decimal(str(r["account"]["leverage"])),
            prob_fill_on_limit=float(sim["prob_fill_on_limit"]),
            simulated_latency_ms=float(sim["simulated_latency_ms"]),
            reconcile_interval_sec=float(s["binance"]["reconcile_interval_sec"]),
        )


def build_strict_fill_model(
    prob_fill_on_limit: float = 0.0,
    prob_slippage: float = 0.0,
) -> FillModel:
    """Build Mode A FillModel enforcing zero optimistic limit fills on touch."""
    if prob_fill_on_limit != 0.0:
        raise ValueError(f"Mode A requires prob_fill_on_limit == 0.0, got {prob_fill_on_limit}")
    return FillModel(prob_fill_on_limit=prob_fill_on_limit, prob_slippage=prob_slippage)


def build_strict_simulated_exchange(
    *,
    venue: Venue,
    portfolio: PortfolioFacade,
    msgbus: MessageBus,
    cache: Cache,
    clock: TestClock,
    starting_balances: list[Money],
    oms_type: Any,
    account_type: Any,
    base_currency: Currency | None = None,
    default_leverage: Decimal = Decimal("1"),
    leverages: dict[Any, Decimal] | None = None,
    simulated_latency_ms: float = 250.0,
    book_type: BookType = BookType.L2_MBP,
    frozen_account: bool = False,
    bar_execution: bool = False,
    trade_execution: bool = True,
    reject_stop_orders: bool = True,
    support_gtd_orders: bool = True,
    support_contingent_orders: bool = True,
    use_position_ids: bool = True,
    use_random_ids: bool = False,
    use_reduce_only: bool = True,
    use_message_queue: bool = False,
) -> SimulatedExchange:
    """Construct a Nautilus 1.231.0 SimulatedExchange configured strictly for Mode A matching."""
    latency_ns = int(max(0.0, simulated_latency_ms) * 1_000_000)
    return SimulatedExchange(
        venue=venue,
        oms_type=oms_type,
        account_type=account_type,
        starting_balances=starting_balances,
        base_currency=base_currency,
        default_leverage=default_leverage,
        leverages=leverages or {},
        modules=[],
        portfolio=portfolio,
        msgbus=msgbus,
        cache=cache,
        clock=clock,
        fill_model=build_strict_fill_model(prob_fill_on_limit=0.0, prob_slippage=0.0),
        fee_model=MakerTakerFeeModel(),
        latency_model=LatencyModel(latency_ns),
        book_type=book_type,
        frozen_account=frozen_account,
        bar_execution=bar_execution,
        trade_execution=trade_execution,
        liquidity_consumption=True,
        queue_position=True,
        reject_stop_orders=reject_stop_orders,
        support_gtd_orders=support_gtd_orders,
        support_contingent_orders=support_contingent_orders,
        use_position_ids=use_position_ids,
        use_random_ids=use_random_ids,
        use_reduce_only=use_reduce_only,
        use_message_queue=use_message_queue,
    )


class StrictSandboxExecutionClient(SandboxExecutionClient):
    """
    Mode A override of Nautilus 1.231.0 SandboxExecutionClient:
      - Forces FillModel(prob_fill_on_limit=0.0), BookType.L2_MBP, queue_position=True,
        liquidity_consumption=True, trade_execution=True.
      - Injects real-time async network/matching latency (default 250ms) on every order command
        via loop.call_later because use_message_queue=False disables SimulatedExchange queue delay.
    """

    def __init__(
        self,
        loop: asyncio.AbstractEventLoop,
        portfolio: PortfolioFacade,
        msgbus: MessageBus,
        cache: Cache,
        clock: LiveClock,
        config: SandboxExecutionClientConfig,
        simulated_latency_ms: float = 250.0,
    ) -> None:
        self.simulated_latency_ms = float(simulated_latency_ms)
        self._pending_handles: set[asyncio.TimerHandle] = set()
        self.recorded_dispatch_latencies_ms: list[float] = []

        sandbox_venue = Venue(config.venue)
        oms_type = oms_type_from_str(config.oms_type)
        account_type = account_type_from_str(config.account_type)
        base_currency = Currency.from_str(config.base_currency) if config.base_currency else None

        self.test_clock = TestClock()

        # Skip SandboxExecutionClient.__init__ (which hardcodes optimistic FillModel(1.0) & LatencyModel(0))
        # and invoke LiveExecutionClient.__init__ directly.
        super(SandboxExecutionClient, self).__init__(
            loop=loop,
            client_id=ClientId(config.venue),
            venue=sandbox_venue,
            oms_type=oms_type,
            account_type=account_type,
            base_currency=base_currency,
            instrument_provider=InstrumentProvider(),
            msgbus=msgbus,
            cache=cache,
            clock=clock,
            config=None,
        )

        self._set_account_id(AccountId(f"{config.venue}-001"))

        # Force L2_MBP if config left default L1_MBP
        effective_book_type = (
            BookType.L2_MBP if str(config.book_type).upper() == "L1_MBP" else book_type_from_str(config.book_type)
        )

        self.exchange = build_strict_simulated_exchange(
            venue=sandbox_venue,
            portfolio=portfolio,
            msgbus=self._msgbus,
            cache=cache,
            clock=self.test_clock,
            starting_balances=[Money.from_str(b) for b in config.starting_balances],
            oms_type=oms_type,
            account_type=account_type,
            base_currency=base_currency,
            default_leverage=config.default_leverage,
            leverages=config.leverages or {},
            simulated_latency_ms=self.simulated_latency_ms,
            book_type=effective_book_type,
            frozen_account=config.frozen_account,
            bar_execution=config.bar_execution,
            trade_execution=True,
            reject_stop_orders=config.reject_stop_orders,
            support_gtd_orders=config.support_gtd_orders,
            support_contingent_orders=config.support_contingent_orders,
            use_position_ids=config.use_position_ids,
            use_random_ids=config.use_random_ids,
            use_reduce_only=config.use_reduce_only,
            use_message_queue=False,
        )

        self._client = BacktestExecClient(
            exchange=self.exchange,
            msgbus=msgbus,
            cache=cache,
            clock=self.test_clock,
        )
        self.exchange.register_client(self._client)
        self.exchange.initialize_account()

    def _schedule_delayed(self, fn: Callable[[Any], Any], command: Any) -> asyncio.Future[Any]:
        """Inject real-time async one-way latency before forwarding command to BacktestExecClient."""
        delay_sec = max(0.0, self.simulated_latency_ms / 1000.0)
        fut: asyncio.Future[Any] = self._loop.create_future()
        submitted_mono = time.monotonic()

        def _execute() -> None:
            elapsed_ms = (time.monotonic() - submitted_mono) * 1000.0
            self.recorded_dispatch_latencies_ms.append(elapsed_ms)
            try:
                res = fn(command)
                if not fut.done():
                    fut.set_result(res)
            except Exception as exc:
                if not fut.done():
                    fut.set_exception(exc)

        if delay_sec <= 0.0:
            _execute()
            return fut

        handle: asyncio.TimerHandle | None = None

        def _wrapped() -> None:
            if handle is not None:
                self._pending_handles.discard(handle)
            _execute()

        handle = self._loop.call_later(delay_sec, _wrapped)
        self._pending_handles.add(handle)
        return fut

    def submit_order(self, command: Any) -> asyncio.Future[Any]:
        return self._schedule_delayed(self._client.submit_order, command)

    def submit_order_list(self, command: Any) -> asyncio.Future[Any]:
        return self._schedule_delayed(self._client.submit_order_list, command)

    def modify_order(self, command: Any) -> asyncio.Future[Any]:
        return self._schedule_delayed(self._client.modify_order, command)

    def cancel_order(self, command: Any) -> asyncio.Future[Any]:
        return self._schedule_delayed(self._client.cancel_order, command)

    def cancel_all_orders(self, command: Any) -> asyncio.Future[Any]:
        return self._schedule_delayed(self._client.cancel_all_orders, command)

    def disconnect(self) -> None:
        for h in list(self._pending_handles):
            h.cancel()
        self._pending_handles.clear()
        super().disconnect()


def write_heartbeat(heartbeat_path: Path | str, extra: dict[str, Any] | None = None) -> Path:
    """Atomically write engine heartbeat JSON for ops/watchdog.py."""
    path = Path(heartbeat_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = {
        "ts_utc": datetime.now(timezone.utc).isoformat(),
        "monotonic": time.monotonic(),
        "unix_ts": time.time(),
        **(extra or {}),
    }
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")
    tmp.replace(path)
    return path
