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
import logging
import math
import time
from dataclasses import dataclass, field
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

from trading.data.live_recorder import DEFAULT_WS_MARKET_URL, DEFAULT_WS_PUBLIC_URL, validate_mainnet_ws_url
from trading.execution.mode_a_simulator import (
    DECISION_LATENCY_DISCLOSURE,
    MIN_MODE_A_LATENCY_MS,
    MIN_MODE_A_MAKER_FEE_RATE,
    MIN_MODE_A_SLIPPAGE_RATE,
    MIN_MODE_A_TAKER_FEE_RATE,
)
from trading.harness.kelly_guard import require_finite_float, validate_finite_yaml_tree


logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class StrictSandboxSettings:
    venue: str = "BINANCE"
    starting_balance_usdt: float = 1000.0
    default_leverage: Decimal = Decimal("1")
    prob_fill_on_limit: float = 0.0
    prob_slippage: float = 0.0
    simulated_latency_ms: float = 250.0
    decision_latency_ms: float = 0.0
    maker_fee_rate: float = 0.0002
    taker_fee_rate: float = 0.0005
    stop_loss_penalty_slippage: float = 0.0007
    book_type: str = "L2_MBP"
    queue_position: bool = True
    liquidity_consumption: bool = True
    trade_execution: bool = True
    reconcile_interval_sec: float = 10.0
    ws_public_url: str = DEFAULT_WS_PUBLIC_URL
    ws_market_url: str = DEFAULT_WS_MARKET_URL

    def __post_init__(self) -> None:
        require_finite_float("starting_balance_usdt", self.starting_balance_usdt, min_value=0.0, strict_min=True)
        require_finite_float("prob_fill_on_limit", self.prob_fill_on_limit, min_value=0.0, max_value=0.0)
        require_finite_float("prob_slippage", self.prob_slippage, min_value=0.0, max_value=1.0)
        require_finite_float("simulated_latency_ms", self.simulated_latency_ms, min_value=MIN_MODE_A_LATENCY_MS)
        require_finite_float("decision_latency_ms", self.decision_latency_ms, min_value=0.0)
        require_finite_float("maker_fee_rate", self.maker_fee_rate, min_value=MIN_MODE_A_MAKER_FEE_RATE)
        require_finite_float("taker_fee_rate", self.taker_fee_rate, min_value=MIN_MODE_A_TAKER_FEE_RATE)
        require_finite_float(
            "stop_loss_penalty_slippage", self.stop_loss_penalty_slippage, min_value=MIN_MODE_A_SLIPPAGE_RATE
        )
        require_finite_float("reconcile_interval_sec", self.reconcile_interval_sec, min_value=0.0, strict_min=True)
        validate_mainnet_ws_url(self.ws_public_url)
        validate_mainnet_ws_url(self.ws_market_url)

    @property
    def decision_latency_disclosure(self) -> str:
        if self.decision_latency_ms > 0.0:
            return f"Decision latency explicitly modeled at {self.decision_latency_ms:.1f}ms."
        return DECISION_LATENCY_DISCLOSURE

    @classmethod
    def from_yaml(
        cls,
        settings_path: Path | str = "config/settings.yaml",
        risk_limits_path: Path | str = "config/risk_limits.yaml",
    ) -> "StrictSandboxSettings":
        s = yaml.safe_load(Path(settings_path).read_text(encoding="utf-8"))
        r = yaml.safe_load(Path(risk_limits_path).read_text(encoding="utf-8"))
        validate_finite_yaml_tree(s, source=str(settings_path))
        validate_finite_yaml_tree(r, source=str(risk_limits_path))
        sim = s["execution_sim"]
        b_cfg = s["binance"]
        prob_fill = require_finite_float("execution_sim.prob_fill_on_limit", sim["prob_fill_on_limit"])
        latency_ms = require_finite_float("execution_sim.simulated_latency_ms", sim["simulated_latency_ms"])
        maker_fee = require_finite_float("execution_sim.maker_fee_rate", sim["maker_fee_rate"])
        taker_fee = require_finite_float("execution_sim.taker_fee_rate", sim["taker_fee_rate"])
        slip = require_finite_float("execution_sim.stop_loss_penalty_slippage", sim["stop_loss_penalty_slippage"])
        if prob_fill != 0.0:
            raise ValueError(f"Mode A forbids prob_fill_on_limit != 0.0 (got {prob_fill})")
        if latency_ms < MIN_MODE_A_LATENCY_MS:
            raise ValueError(f"Mode A requires simulated_latency_ms >= {MIN_MODE_A_LATENCY_MS} (got {latency_ms})")
        if maker_fee < MIN_MODE_A_MAKER_FEE_RATE:
            raise ValueError(f"Mode A requires maker_fee_rate >= {MIN_MODE_A_MAKER_FEE_RATE} (got {maker_fee})")
        if taker_fee < MIN_MODE_A_TAKER_FEE_RATE:
            raise ValueError(f"Mode A requires taker_fee_rate >= {MIN_MODE_A_TAKER_FEE_RATE} (got {taker_fee})")
        if slip < MIN_MODE_A_SLIPPAGE_RATE:
            raise ValueError(f"Mode A requires stop_loss_penalty_slippage >= {MIN_MODE_A_SLIPPAGE_RATE} (got {slip})")
        return cls(
            starting_balance_usdt=require_finite_float(
                "account.initial_equity_usdt", r["account"]["initial_equity_usdt"], min_value=0.0, strict_min=True
            ),
            default_leverage=Decimal(str(r["account"]["leverage"])),
            prob_fill_on_limit=prob_fill,
            simulated_latency_ms=latency_ms,
            decision_latency_ms=require_finite_float(
                "execution_sim.decision_latency_ms", sim.get("decision_latency_ms", 0.0), min_value=0.0
            ),
            maker_fee_rate=maker_fee,
            taker_fee_rate=taker_fee,
            stop_loss_penalty_slippage=slip,
            reconcile_interval_sec=require_finite_float(
                "binance.reconcile_interval_sec", b_cfg["reconcile_interval_sec"], min_value=0.0, strict_min=True
            ),
            ws_public_url=validate_mainnet_ws_url(str(b_cfg.get("ws_public_url", DEFAULT_WS_PUBLIC_URL))),
            ws_market_url=validate_mainnet_ws_url(str(b_cfg.get("ws_market_url", DEFAULT_WS_MARKET_URL))),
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


def _safe_finite_float(val: Any) -> float | None:
    if val is None or val == "" or isinstance(val, bool):
        return None
    try:
        num = float(val)
    except (TypeError, ValueError):
        return None
    return num if math.isfinite(num) else None


@dataclass(frozen=True)
class RemotePositionsSnapshot:
    """Independent remote/exchange position snapshot (never sourced from local SQLite FSM)."""

    positions_by_symbol: dict[str, float]
    source: str
    verified: bool
    note: str = ""
    liquidation_prices_by_symbol: dict[str, float] = field(default_factory=dict)


class BinanceRestPositionProvider:
    """
    S6-4: Authoritative read-only Binance USDS-M REST position provider (/fapi/v2/positionRisk).
    When API credentials are absent, explicitly returns verified=False ('未驗證') rather than
    fabricating a self-reconciliation snapshot from local SQLite FSM.
    """

    def __init__(
        self,
        api_key: str = "",
        api_secret: str = "",
        *,
        base_url: str = "https://fapi.binance.com",
        timeout_sec: float = 5.0,
        transport: Any = None,
    ) -> None:
        self.api_key = str(api_key or "").strip()
        self.api_secret = str(api_secret or "").strip()
        self.base_url = base_url.rstrip("/")
        self.timeout_sec = float(timeout_sec)
        self._transport = transport

    def fetch_remote_positions(self) -> RemotePositionsSnapshot:
        if not self.api_key or not self.api_secret:
            return RemotePositionsSnapshot(
                positions_by_symbol={},
                source="unverified_binance_rest_no_credentials",
                verified=False,
                note="未驗證：未提供 Binance 唯讀 API 金鑰，實機 REST 對帳留待實盤環境驗證。",
                liquidation_prices_by_symbol={},
            )
        import hashlib
        import hmac
        import urllib.parse

        from trading.harness.order_guard import _default_readonly_http_get

        params = [("timestamp", str(int(time.time() * 1000))), ("recvWindow", "5000")]
        qs = urllib.parse.urlencode(params)
        sig = hmac.new(self.api_secret.encode("utf-8"), qs.encode("utf-8"), hashlib.sha256).hexdigest()
        url = f"{self.base_url}/fapi/v2/positionRisk?{qs}&signature={sig}"
        http_get = self._transport or _default_readonly_http_get
        resp = http_get("GET", url, {"X-MBX-APIKEY": self.api_key}, self.timeout_sec)
        status_code = int(getattr(resp, "status_code", 0))
        body = getattr(resp, "body", None)
        if status_code != 200 or not isinstance(body, list):
            raise RuntimeError(f"Binance REST positionRisk failed: status={status_code}, body={body!r}")
        qty_map: dict[str, float] = {}
        liq_map: dict[str, float] = {}
        for row in body:
            if not isinstance(row, dict):
                continue
            sym = str(row.get("symbol", "")).upper().strip()
            amt = _safe_finite_float(row.get("positionAmt"))
            liq_px = _safe_finite_float(row.get("liquidationPrice"))
            if sym and amt is not None and abs(amt) > 1e-9:
                qty_map[sym] = abs(amt)
            if sym and liq_px is not None and liq_px > 0.0:
                liq_map[sym] = liq_px
        return RemotePositionsSnapshot(
            positions_by_symbol=qty_map,
            source="binance_rest_fapi_v2_positionRisk",
            verified=True,
            note="verified_via_binance_rest",
            liquidation_prices_by_symbol=liq_map,
        )


def check_reconcile_and_halt(
    *,
    fsm_store: Any,
    correlation_guard: Any,
    remote_qty_by_symbol: dict[str, float],
    now_utc: datetime,
    stop_event: asyncio.Event,
    on_alert: Callable[[str, str], None] | None = None,
    qty_tol: float = 1e-6,
) -> Any:
    """
    S6-4: Reconcile local FSM against an independent remote position map.
    When drift exceeds qty_tol -> IMMEDIATELY halt engine (lock kill switch + set stop_event)
    AND emit critical red-light alert (never log-and-keep-trading).
    """
    rep = fsm_store.reconcile_positions(
        remote_qty_by_symbol=remote_qty_by_symbol,
        now_utc=now_utc,
        qty_tol=qty_tol,
    )
    if rep.drift_detected:
        detail = (
            f"phantom={rep.phantom_remote_symbols}, "
            f"missing={rep.missing_remote_symbols}, "
            f"mismatch={rep.qty_mismatch_symbols}"
        )
        correlation_guard.force_manual_kill_lock(now_utc, reason=f"reconcile_drift_halt: {detail}")
        stop_event.set()
        title = "🛑 [HALT] 10s 對帳偵測到倉位漂移，已停機並鎖死開倉"
        logger.critical("%s | %s", title, detail)
        if on_alert is not None:
            on_alert(title, detail)
    return rep


def configure_rotating_file_logger(
    log_dir: Path | str,
    *,
    name: str = "scalablex.sandbox",
    filename: str = "sandbox.log",
    max_bytes: int = 10 * 1024 * 1024,
    backup_count: int = 5,
) -> logging.Logger:
    """S6-6: Configure bounded RotatingFileHandler so 24/7 daemon logs never exhaust disk."""
    from logging.handlers import RotatingFileHandler

    ldir = Path(log_dir)
    ldir.mkdir(parents=True, exist_ok=True)
    log_path = ldir / filename

    lg = logging.getLogger(name)
    lg.setLevel(logging.INFO)
    # Remove stale file handlers pointing to the same logger name to keep setup idempotent
    for existing in list(lg.handlers):
        if isinstance(existing, RotatingFileHandler):
            lg.removeHandler(existing)
            existing.close()
    handler = RotatingFileHandler(
        log_path,
        maxBytes=max(128, int(max_bytes)),
        backupCount=max(1, int(backup_count)),
        encoding="utf-8",
    )
    handler.setFormatter(logging.Formatter("%(asctime)s [%(levelname)s] %(name)s: %(message)s"))
    lg.addHandler(handler)
    return lg


async def supervise_daemon_tasks(
    tasks: dict[str, asyncio.Task[Any]],
    *,
    stop_event: asyncio.Event,
    on_failure: Callable[[str, BaseException], None] | None = None,
) -> None:
    """
    S6-6: Fail-closed task supervisor replacing bare `asyncio.gather()`.
    If ANY child task crashes (or exits unexpectedly while stop_event is not set), immediately
    fires on_failure alert, sets stop_event, cancels all sibling tasks cleanly, and re-raises.
    """
    if not tasks:
        return
    name_by_task = {t: name for name, t in tasks.items()}
    pending: set[asyncio.Task[Any]] = set(tasks.values())
    try:
        while pending:
            done, pending = await asyncio.wait(pending, return_when=asyncio.FIRST_COMPLETED)
            for finished in done:
                tname = name_by_task[finished]
                exc = finished.exception() if not finished.cancelled() else None
                if exc is not None:
                    stop_event.set()
                    logger.critical("Supervised daemon task '%s' crashed: %s: %s", tname, type(exc).__name__, exc)
                    if on_failure is not None:
                        on_failure(tname, exc)
                    for sib in pending:
                        sib.cancel()
                    if pending:
                        await asyncio.gather(*pending, return_exceptions=True)
                    raise exc
                if not stop_event.is_set():
                    err = RuntimeError(f"Supervised daemon task '{tname}' exited unexpectedly before stop_event")
                    stop_event.set()
                    logger.critical("%s", err)
                    if on_failure is not None:
                        on_failure(tname, err)
                    for sib in pending:
                        sib.cancel()
                    if pending:
                        await asyncio.gather(*pending, return_exceptions=True)
                    raise err
    except asyncio.CancelledError:
        stop_event.set()
        for t in tasks.values():
            if not t.done():
                t.cancel()
        await asyncio.gather(*tasks.values(), return_exceptions=True)
        raise


class SandboxNautilusRuntime:
    """
    S6-5 Option (ii): Live Nautilus Trader 1.231.0 StrictSandboxExecutionClient runtime bridge.
    Genuinely instantiates, connects, feeds incoming WS OrderBookDelta / TradeTick events into
    StrictSandboxExecutionClient (with Mode A prob_fill_on_limit=0.0, L2_MBP, queue_position=True,
    and async 250ms latency), and disconnects cleanly on shutdown.
    """

    def __init__(
        self,
        *,
        loop: asyncio.AbstractEventLoop,
        symbols: list[str],
        starting_balance_usdt: float = 1000.0,
        simulated_latency_ms: float = 250.0,
        venue: str = "BINANCE",
    ) -> None:
        from nautilus_trader.model.identifiers import TraderId
        from nautilus_trader.portfolio.portfolio import Portfolio

        from trading.data.hist_downloader import make_binance_perpetual_instrument

        self.clock = LiveClock()
        self.trader_id = TraderId("SANDBOX-MODE-A-001")
        self.msgbus = MessageBus(trader_id=self.trader_id, clock=self.clock)
        self.cache = Cache()
        self.portfolio = Portfolio(msgbus=self.msgbus, cache=self.cache, clock=self.clock)
        self.instruments: dict[str, Any] = {}
        for raw_sym in symbols:
            sym = raw_sym.upper().strip()
            if sym and sym not in self.instruments:
                inst = make_binance_perpetual_instrument(sym, price_precision=4, size_precision=3, ts_ns=1_000)
                self.cache.add_instrument(inst)
                self.instruments[sym] = inst

        cfg = SandboxExecutionClientConfig(
            venue=venue,
            starting_balances=[f"{starting_balance_usdt:.2f} USDT"],
            oms_type="NETTING",
            account_type="MARGIN",
            default_leverage=Decimal("1"),
            book_type="L2_MBP",
            trade_execution=True,
        )
        self.client = StrictSandboxExecutionClient(
            loop=loop,
            portfolio=self.portfolio,
            msgbus=self.msgbus,
            cache=self.cache,
            clock=self.clock,
            config=cfg,
            simulated_latency_ms=simulated_latency_ms,
        )
        self.connected: bool = False
        self.deltas_forwarded: int = 0
        self.trades_forwarded: int = 0
        self._seq: int = 0

    def connect(self) -> None:
        if not self.connected:
            self.client.connect()
            self.connected = True

    def disconnect(self) -> None:
        if self.connected:
            self.client.disconnect()
            self.connected = False

    def _ensure_instrument(self, sym: str) -> Any:
        from trading.data.hist_downloader import make_binance_perpetual_instrument

        key = sym.upper().strip()
        inst = self.instruments.get(key)
        if inst is None:
            inst = make_binance_perpetual_instrument(key, price_precision=4, size_precision=3, ts_ns=1_000)
            self.cache.add_instrument(inst)
            self.instruments[key] = inst
        return inst

    def on_depth20(
        self,
        symbol: str,
        bids: list[Any],
        asks: list[Any],
        ts_ns: int,
    ) -> None:
        if not self.connected:
            return
        from nautilus_trader.model.data import BookOrder, OrderBookDelta
        from nautilus_trader.model.enums import BookAction, OrderSide, RecordFlag
        from nautilus_trader.model.objects import Price, Quantity

        inst = self._ensure_instrument(symbol)
        self._seq += 1
        self.client.on_data(OrderBookDelta.clear(inst.id, self._seq, ts_ns, ts_ns))
        levels: list[tuple[OrderSide, float, float]] = []
        for entry in bids or []:
            if len(entry) >= 2:
                px = _safe_finite_float(entry[0])
                q = _safe_finite_float(entry[1])
                if px is not None and px > 0.0 and q is not None and q > 0.0:
                    levels.append((OrderSide.BUY, px, q))
        for entry in asks or []:
            if len(entry) >= 2:
                px = _safe_finite_float(entry[0])
                q = _safe_finite_float(entry[1])
                if px is not None and px > 0.0 and q is not None and q > 0.0:
                    levels.append((OrderSide.SELL, px, q))
        if not levels:
            return
        for idx, (side, px, q) in enumerate(levels):
            flags = int(RecordFlag.F_SNAPSHOT | (RecordFlag.F_LAST if idx == len(levels) - 1 else 0))
            delta = OrderBookDelta(
                inst.id,
                BookAction.ADD,
                BookOrder(side, Price(px, inst.price_precision), Quantity(q, inst.size_precision), idx + 1),
                flags,
                self._seq,
                ts_ns,
                ts_ns,
            )
            self.client.on_data(delta)
            self.deltas_forwarded += 1

    def on_agg_trade(
        self,
        symbol: str,
        price: float,
        qty: float,
        is_buyer_maker: bool,
        ts_ns: int,
        trade_id: str,
    ) -> None:
        if not self.connected:
            return
        from nautilus_trader.model.data import TradeTick
        from nautilus_trader.model.enums import AggressorSide
        from nautilus_trader.model.identifiers import TradeId
        from nautilus_trader.model.objects import Price, Quantity

        inst = self._ensure_instrument(symbol)
        tick = TradeTick(
            instrument_id=inst.id,
            price=Price(price, inst.price_precision),
            size=Quantity(qty, inst.size_precision),
            aggressor_side=AggressorSide.SELLER if is_buyer_maker else AggressorSide.BUYER,
            trade_id=TradeId(str(trade_id)[:36]),
            ts_event=ts_ns,
            ts_init=ts_ns,
        )
        self.client.on_data(tick)
        self.trades_forwarded += 1


class SandboxWsEventHandler:
    """
    Fail-closed WebSocket event dispatcher for Mode A Shadow Paper engine:
      - S5-2: Isolates non-finite (NaN / Inf) or malformed BTC/altcoin WS messages without crashing
        the WS loop, never substitutes 0.0 for NaN, increments explicit isolation counters, and alerts.
      - S5-4: Always uses wall-clock receipt time (`clock()`) as 'now' (NEVER `ev.event_time_ms`),
        forwarding both `event_ts_utc` and `received_at_utc` for BTC freshness & skew tracking.
      - S6-5(ii): Optionally forwards live depth20 / agg_trade directly to SandboxNautilusRuntime
        (StrictSandboxExecutionClient).
      - S6-6: Strictly blocks benchmark-only symbols (BTCUSDT) from force_order entry pathways.
    """

    def __init__(
        self,
        *,
        simulator: Any,
        funding_tracker: Any,
        nautilus_runtime: SandboxNautilusRuntime | None = None,
        clock: Callable[[], datetime] | None = None,
        on_alert: Callable[[str, str], None] | None = None,
    ) -> None:
        self.simulator = simulator
        self.funding_tracker = funding_tracker
        self.nautilus_runtime = nautilus_runtime
        self._clock = clock or (lambda: datetime.now(timezone.utc))
        self._on_alert = on_alert
        self.candle_state: dict[str, dict[str, Any]] = {}
        self.events_processed: int = 0
        self.last_ws_event_mono: float = 0.0
        self.isolated_btc_nan_count: int = 0
        self.isolated_malformed_events_count: int = 0
        self.blocked_benchmark_events_count: int = 0
        self.last_isolation_reason: str | None = None

    def _emit_alert(self, title: str, description: str) -> None:
        logger.warning("%s | %s", title, description)
        if self._on_alert is not None:
            try:
                self._on_alert(title, description)
            except Exception as exc:
                logger.warning("SandboxWsEventHandler on_alert callback failed: %s", exc)

    def _isolate(self, reason: str, *, is_btc: bool = False) -> None:
        self.isolated_malformed_events_count += 1
        if is_btc:
            self.isolated_btc_nan_count += 1
        self.last_isolation_reason = reason
        title = "⚠️ WS 隔離異常 BTC 價格訊息" if is_btc else "⚠️ WS 隔離異常行情訊息"
        self._emit_alert(title, reason)

    def handle_event(self, ev: Any) -> None:
        from trading.execution.mode_a_simulator import ReplayEvent
        from trading.harness.order_guard import BENCHMARK_ONLY_SYMBOLS

        self.events_processed += 1
        self.last_ws_event_mono = time.monotonic()

        received_dt = self._clock()
        if received_dt.tzinfo is None:
            received_dt = received_dt.replace(tzinfo=timezone.utc)
        ts_ns = int(received_dt.timestamp() * 1_000_000_000)

        try:
            event_dt = datetime.fromtimestamp(float(ev.event_time_ms) / 1000.0, tz=timezone.utc)
        except Exception as exc:
            self._isolate(f"invalid_event_time_ms ({ev.event_time_ms!r}): {exc}", is_btc=(str(ev.symbol).upper() == "BTCUSDT"))
            return

        sym = str(ev.symbol).upper()
        rec = ev.record if isinstance(ev.record, dict) else {}

        try:
            if ev.stream_type == "mark_price":
                mp = _safe_finite_float(rec.get("mark_price"))
                if mp is None or mp <= 0.0:
                    self._isolate(f"invalid_mark_price ({sym}): raw={rec.get('mark_price')!r}")
                    return
                self.funding_tracker.apply_mark_price_event(rec, now_utc=received_dt)
                mp_payload: dict[str, Any] = {"mark_price": mp, "event_time_ms": int(ev.event_time_ms)}
                fr = _safe_finite_float(rec.get("funding_rate"))
                if fr is not None:
                    mp_payload["funding_rate"] = fr
                if rec.get("next_funding_time_ms") is not None:
                    mp_payload["next_funding_time_ms"] = rec.get("next_funding_time_ms")
                liq_px = _safe_finite_float(rec.get("liquidation_price"))
                if liq_px is not None and liq_px > 0.0:
                    mp_payload["liquidation_price"] = liq_px
                self.simulator.process_event(ReplayEvent(received_dt, "mark_price", sym, mp_payload))
                return

            if ev.stream_type == "force_order":
                # S6-6: Benchmark-only symbols (BTCUSDT) MUST NEVER trigger trading entries!
                if sym in BENCHMARK_ONLY_SYMBOLS:
                    self.blocked_benchmark_events_count += 1
                    return
                notional = _safe_finite_float(rec.get("notional_usdt"))
                side = str(rec.get("side", "")).upper()
                if notional is None or notional <= 0.0:
                    self._isolate(f"invalid_force_order_notional ({sym}): raw={rec.get('notional_usdt')!r}")
                    return
                self.simulator.process_event(
                    ReplayEvent(received_dt, "force_order", sym, {"side": side, "notional_usdt": notional})
                )
                return

            if ev.stream_type == "depth20":
                best_bid = _safe_finite_float(rec.get("best_bid_price"))
                top5_notional = _safe_finite_float(rec.get("top5_bid_notional_usdt"))
                if best_bid is None or best_bid <= 0.0 or top5_notional is None or top5_notional < 0.0:
                    self._isolate(
                        f"invalid_depth20 ({sym}): best_bid={rec.get('best_bid_price')!r}, "
                        f"top5={rec.get('top5_bid_notional_usdt')!r}"
                    )
                    return
                payload: dict[str, Any] = {
                    "best_bid": best_bid,
                    "top5_bid_notional_usdt": top5_notional,
                }
                if rec.get("bids"):
                    payload["bids"] = rec["bids"]
                if rec.get("asks"):
                    payload["asks"] = rec["asks"]
                if self.nautilus_runtime is not None and (rec.get("bids") or rec.get("asks")):
                    self.nautilus_runtime.on_depth20(sym, rec.get("bids") or [], rec.get("asks") or [], ts_ns)
                self.simulator.process_event(ReplayEvent(received_dt, "depth", sym, payload))
                return

            if ev.stream_type == "agg_trade":
                px = _safe_finite_float(rec.get("price"))
                if sym == "BTCUSDT":
                    if px is None or px <= 0.0:
                        self._isolate(
                            f"non_finite_or_non_positive_btc_price: raw={rec.get('price')!r} "
                            f"(count={self.isolated_btc_nan_count + 1})",
                            is_btc=True,
                        )
                        return
                    self.simulator.process_event(
                        ReplayEvent(
                            received_dt,
                            "btc_price",
                            "BTCUSDT",
                            {
                                "price": px,
                                "event_ts_utc": event_dt,
                                "received_at_utc": received_dt,
                            },
                        )
                    )
                    return

                if px is None or px <= 0.0:
                    self._isolate(f"invalid_agg_trade_price ({sym}): raw={rec.get('price')!r}")
                    return

                qty = _safe_finite_float(rec.get("qty"))
                if qty is None or qty <= 0.0:
                    notional = _safe_finite_float(rec.get("notional_usdt"))
                    qty = (notional / px) if (notional is not None and notional > 0.0) else None
                is_bm = bool(rec.get("is_buyer_maker", False))

                if self.nautilus_runtime is not None and qty is not None and math.isfinite(qty) and qty > 0.0:
                    self.nautilus_runtime.on_agg_trade(
                        sym, px, qty, is_bm, ts_ns, getattr(ev, "dedup_key", f"{sym}-{ts_ns}")
                    )

                # Build causal 1-minute bar for RollingATR using validated finite prices only
                minute_bucket = int(ev.event_time_ms) // 60_000
                bar = self.candle_state.get(sym)
                if bar is None:
                    self.candle_state[sym] = {"m": minute_bucket, "h": px, "l": px, "c": px}
                elif bar["m"] == minute_bucket:
                    bar["h"] = max(bar["h"], px)
                    bar["l"] = min(bar["l"], px)
                    bar["c"] = px
                else:
                    self.simulator.process_event(
                        ReplayEvent(received_dt, "bar", sym, {"high": bar["h"], "low": bar["l"], "close": bar["c"]})
                    )
                    self.candle_state[sym] = {"m": minute_bucket, "h": px, "l": px, "c": px}

                if qty is not None and math.isfinite(qty) and qty > 0.0:
                    self.simulator.process_event(
                        ReplayEvent(
                            received_dt,
                            "agg_trade",
                            sym,
                            {"price": px, "qty": qty, "is_buyer_maker": is_bm},
                        )
                    )
        except Exception as exc:
            self._isolate(
                f"ws_event_handler_exception ({ev.stream_type}/{sym}): {type(exc).__name__}: {exc}",
                is_btc=(sym == "BTCUSDT"),
            )


async def run_shadow_paper_daemon(
    *,
    settings_path: Path | str = "config/settings.yaml",
    risk_limits_path: Path | str = "config/risk_limits.yaml",
    symbols: list[str] | None = None,
    duration_sec: float | None = None,
    remote_position_provider: Any = None,
    adl_risk_fetcher: Any = None,
    require_adl_rating: bool = True,
) -> dict[str, Any]:
    """
    Boot the $1,000U Mode A Shadow Paper engine:
      1. Validate all YAML numeric fields are finite & meet Mode A floors + mainnet WS host allowlist.
      2. Configure RotatingFileHandler log rotation under storage/logs.
      3. Recover unfinished WAL FSM positions against an INDEPENDENT remote snapshot (NEVER local self-reconcile!).
      4. Wire real Nautilus 1.231.0 StrictSandboxExecutionClient via SandboxNautilusRuntime (S6-5(ii)).
      5. Refresh official Binance `GET /fapi/v1/symbolAdlRisk` ratings on boot & every 30m (fail-closed when missing).
      6. Supervise WS recorder + heartbeat/reconcile tasks with fail-closed drift halt & BTC stall cancel.
    """
    import os

    from ops.emergency import EmergencyExecutor, SandboxFsmBrokerAdapter
    from ops.notifier_discord import DiscordWebhookNotifier
    from ops.supervisor import acquire_single_engine_pid_lock, release_single_engine_pid_lock
    from rsi_core.chain import ReleaseChain
    from trading.data.funding_tracker import FundingTracker, fetch_symbol_adl_risk
    from trading.data.live_recorder import (
        LiveMarketRecorder,
        RecorderConfig,
        _load_symbols_for_cli,
    )
    from trading.execution.mode_a_simulator import ModeAExecutionSimulator
    from trading.harness.order_guard import ExecutionMode, OrderGuard
    from trading.harness.rollout_logger import RolloutLogger, init_state_db
    from trading.strategies.base_strategy import (
        PositionStateMachineStore,
        StrategyExecutionCoordinator,
    )
    from trading.strategies.deep_bid_strategy import DeepBidStrategyLogic
    from trading.strategies.strategy_config import DeepBidStrategyParams

    s_raw = yaml.safe_load(Path(settings_path).read_text(encoding="utf-8"))
    r_raw = yaml.safe_load(Path(risk_limits_path).read_text(encoding="utf-8"))
    validate_finite_yaml_tree(s_raw, source=str(settings_path))
    validate_finite_yaml_tree(r_raw, source=str(risk_limits_path))
    strict_cfg = StrictSandboxSettings.from_yaml(settings_path, risk_limits_path)

    paths = s_raw["paths"]
    sim = s_raw["execution_sim"]
    b_cfg = s_raw["binance"]
    rest_base_url = str(b_cfg.get("rest_base_url", "https://fapi.binance.com"))

    configure_rotating_file_logger(paths["logs_dir"])

    db_path = init_state_db(paths["state_db"])
    tracker = FundingTracker(db_path)

    order_guard = OrderGuard.from_config(
        risk_limits_path=risk_limits_path,
        db_path=db_path,
        execution_mode=ExecutionMode.SANDBOX,
        registry_path=paths.get("registry_file", "rsi_core/registry.json"),
    )
    kelly = order_guard.kelly_guard
    corr = order_guard.correlation_guard
    rollout_logger = RolloutLogger(
        db_path=db_path,
        rollouts_dir=paths["rollouts_dir"],
        funding_tracker=tracker,
        loss_unit_r_usdt=float(r_raw["rollout_and_loss_budget"]["loss_unit_r_usdt"]),
        bad_rollout_threshold_r=float(r_raw["rollout_and_loss_budget"]["bad_rollout_threshold_r"]),
        bucket_hours=int(s_raw["pairing"]["bucket_hours"]),
    )
    fsm_store = PositionStateMachineStore(db_path)
    boot_now = datetime.now(timezone.utc)
    recovery = fsm_store.recover_open_positions(boot_now, resting_timeout_sec=60.0)

    params = DeepBidStrategyParams(
        stop_loss_penalty_slippage=strict_cfg.stop_loss_penalty_slippage,
    )
    release_chain = ReleaseChain(
        record_path=paths.get("commits_file", "rsi_core/commits.jsonl"),
        harness_dir="trading/harness",
        risk_limits_path=risk_limits_path,
        memory_dir=paths["memory_dir"],
    )
    disk_hashes = release_chain.compute_current_disk_hashes()
    mem_hash = disk_hashes["memory_hash"]
    coordinator = StrategyExecutionCoordinator(
        order_guard=order_guard,
        fsm_store=fsm_store,
        rollout_logger=rollout_logger,
        strategy_version=params.strategy_version,
        memory_hash=mem_hash,
        risk_limits_hash=disk_hashes["risk_limits_hash"],
    )

    notifier = DiscordWebhookNotifier.from_env()

    def _send_alert_sync(title: str, desc: str) -> None:
        notifier.send_sync("alerts", title=title, description=desc, color=0xE74C3C)

    # Batch 1 (#17): Production ADL risk refresh calling official GET /fapi/v1/symbolAdlRisk (fail-closed if missing)
    eff_adl_fetcher = adl_risk_fetcher or fetch_symbol_adl_risk
    last_adl_refresh_mono = 0.0
    adl_refresh_interval_sec = 1800.0
    try:
        await tracker.refresh_adl_risk_from_rest(rest_base_url=rest_base_url, fetcher=eff_adl_fetcher)
        last_adl_refresh_mono = time.monotonic()
    except Exception as exc:
        _send_alert_sync(
            "⚠️ 啟動拉取 /fapi/v1/symbolAdlRisk 失敗（Fail-Closed 阻擋開倉）",
            f"{type(exc).__name__}: {exc}",
        )

    logic = DeepBidStrategyLogic(
        params=params,
        coordinator=coordinator,
        on_invalid_bar=lambda msg: _send_alert_sync("⚠️ RollingATR 拒絕異常 K 線", msg),
    )

    broker_adapter = SandboxFsmBrokerAdapter(
        db_path=db_path,
        fsm_store=fsm_store,
        coordinator=coordinator,
        correlation_guard=corr,
        maker_fee_rate=strict_cfg.maker_fee_rate,
        taker_fee_rate=strict_cfg.taker_fee_rate,
        slippage_rate=strict_cfg.stop_loss_penalty_slippage,
    )
    emergency_executor = EmergencyExecutor(
        broker=broker_adapter,
        correlation_guard=corr,
        db_path=db_path,
        notifier=notifier,
    )

    # S6-4: Independent remote position snapshot on boot (NEVER self-reconcile local FSM vs local FSM!)
    provider = remote_position_provider or BinanceRestPositionProvider(
        api_key=os.environ.get("BINANCE_API_KEY", ""),
        api_secret=os.environ.get("BINANCE_API_SECRET", ""),
        base_url=rest_base_url,
    )
    remote_boot_snap = provider.fetch_remote_positions()
    fsm_store.resolve_recovered_stuck_states(
        remote_qty_by_symbol=remote_boot_snap.positions_by_symbol,
        now_utc=boot_now,
        closing_timeout_sec=300.0,
        resting_timeout_sec=float(params.order_resting_timeout_sec),
    )

    # R1 post-restart locked flatten confirmation: if kill switch is already locked on boot, flatten & cancel!
    if corr.is_kill_switch_locked(boot_now):
        await emergency_executor.execute_flatten_and_cancel(
            reason="startup_already_locked_reconfirm",
            lock_kill_switch=True,
        )

    if symbols:
        target_syms, bench_syms = [s.upper() for s in symbols], ["BTCUSDT"]
    else:
        target_syms, bench_syms = _load_symbols_for_cli(
            None,
            settings_path,
            allow_degraded_recorder=False,
            on_alert=lambda msg: _send_alert_sync("🔴 選幣快取失效/過期：拒絕啟動交易", msg),
        )

    def _schedule_emergency(coro: Any) -> None:
        try:
            loop = asyncio.get_running_loop()
            loop.create_task(coro)
        except RuntimeError:
            asyncio.run(coro)

    def _on_sim_btc_crash(reason: str) -> None:
        if broker_adapter.get_open_order_count() > 0:
            _schedule_emergency(emergency_executor.execute_cancel_resting_buys(reason))

    def _on_sim_btc_feed_stall(reason: str) -> None:
        _send_alert_sync("⚠️ BTC 行情斷流：已觸發撤銷所有掛單", reason)
        if broker_adapter.get_open_order_count() > 0:
            _schedule_emergency(emergency_executor.execute_cancel_resting_buys(reason))

    def _on_sim_kill_switch(reason: str) -> None:
        _schedule_emergency(
            emergency_executor.execute_flatten_and_cancel(reason=reason, lock_kill_switch=True)
        )

    simulator = ModeAExecutionSimulator(
        params=params,
        logic=logic,
        coordinator=coordinator,
        fsm_store=fsm_store,
        order_guard=order_guard,
        funding_tracker=tracker,
        simulated_latency_ms=strict_cfg.simulated_latency_ms,
        decision_latency_ms=strict_cfg.decision_latency_ms,
        maker_fee_rate=strict_cfg.maker_fee_rate,
        taker_fee_rate=strict_cfg.taker_fee_rate,
        initial_equity_usdt=kelly.current_equity_usdt,
        order_notional_usdt=None,  # dynamically tracks KellyGuard.current_cap_usdt
        default_funding_rate=None,  # Batch 1 (#16a): never silently fallback to 0.0
        require_adl_rating=require_adl_rating,  # Batch 1 (#17): fail-closed on missing/high ADL
        on_btc_crash_cb=_on_sim_btc_crash,
        on_btc_feed_stall_cb=_on_sim_btc_feed_stall,
        on_kill_switch_cb=_on_sim_kill_switch,
        on_malformed_event_cb=lambda msg: _send_alert_sync("⚠️ 模擬器隔離異常行情事件", msg),
    )
    broker_adapter.set_price_provider(simulator._ref_price)
    # Only seed independent simulator exchange ledger if remote snapshot itself was independently verified!
    if remote_boot_snap.verified:
        simulator.sync_recovered_exchange_positions(remote_boot_snap.positions_by_symbol)
        if remote_boot_snap.liquidation_prices_by_symbol:
            simulator.sync_liquidation_prices(remote_boot_snap.liquidation_prices_by_symbol)

    # S6-5(ii): Instantiate and connect REAL Nautilus StrictSandboxExecutionClient runtime
    loop = asyncio.get_running_loop()
    nautilus_runtime = SandboxNautilusRuntime(
        loop=loop,
        symbols=list(target_syms) + list(bench_syms),
        starting_balance_usdt=strict_cfg.starting_balance_usdt,
        simulated_latency_ms=strict_cfg.simulated_latency_ms,
        venue=strict_cfg.venue,
    )
    nautilus_runtime.connect()

    reconcile_count = 0
    heartbeat_path = Path(paths["logs_dir"]) / "engine_heartbeat.json"
    ws_handler = SandboxWsEventHandler(
        simulator=simulator,
        funding_tracker=tracker,
        nautilus_runtime=nautilus_runtime,
        clock=lambda: datetime.now(timezone.utc),
        on_alert=_send_alert_sync,
    )

    rec_cfg = RecorderConfig(
        ws_public_url=strict_cfg.ws_public_url,
        ws_market_url=strict_cfg.ws_market_url,
        ws_reconnect_hours=float(b_cfg["ws_reconnect_hours"]),
        parquet_flush_interval_sec=float(b_cfg["parquet_flush_interval_sec"]),
        data_retention_days=int(b_cfg["data_retention_days"]),
    )
    gap_log = Path(paths["logs_dir"]) / "ws_gaps.jsonl"
    recorder = LiveMarketRecorder(
        symbols=target_syms,
        catalog_dir=Path(paths["catalog_dir"]) / "sandbox_ws",
        config=rec_cfg,
        benchmark_symbols=bench_syms,
        on_event_hook=ws_handler.handle_event,
        on_gap=lambda g: _send_alert_sync(
            f"⚠️ WS 錄盤缺口/異常（{g.get('endpoint', '?')}）",
            str(g.get("reason", "")),
        ),
        gap_log_path=gap_log,
    )

    stop_event = asyncio.Event()
    reconcile_sec = max(1.0, float(b_cfg["reconcile_interval_sec"]))

    async def _heartbeat_and_reconcile_loop() -> None:
        nonlocal reconcile_count, last_adl_refresh_mono
        while not stop_event.is_set():
            now_dt = datetime.now(timezone.utc)
            if (time.monotonic() - last_adl_refresh_mono) >= adl_refresh_interval_sec:
                try:
                    await tracker.refresh_adl_risk_from_rest(rest_base_url=rest_base_url, fetcher=eff_adl_fetcher)
                    last_adl_refresh_mono = time.monotonic()
                except Exception as exc:
                    _send_alert_sync("⚠️ 定時刷新 /fapi/v1/symbolAdlRisk 失敗", f"{type(exc).__name__}: {exc}")
            # Advance time-based resting expiries, BTC stall cancels, cancel completions, and TTL exits
            simulator.on_timer(now_dt)

            # S5-4: Explicitly enforce BTC feed stall cancel on broker adapter if any resting buy remains open
            feed_health = corr.check_btc_feed_stall(now_dt)
            if feed_health.stalled and broker_adapter.get_open_order_count() > 0:
                await emergency_executor.execute_cancel_resting_buys(reason=feed_health.reason)

            # Periodically evaluate realized + unrealized daily loss kill switch (even while positions stay open)
            ks_live = corr.evaluate_daily_loss(
                daily_realized_pnl_usdt=corr.current_daily_realized_pnl(now_dt),
                unrealized_pnl_usdt=simulator.compute_unrealized_pnl(),
                equity_usdt=kelly.current_equity_usdt,
                now_utc=now_dt,
            )
            if ks_live.flatten_all_and_cancel and (
                broker_adapter.get_open_order_count() > 0 or broker_adapter.get_open_position_count() > 0
            ):
                await emergency_executor.execute_flatten_and_cancel(
                    reason=ks_live.reason,
                    lock_kill_switch=True,
                )
            elif corr.is_kill_switch_locked(now_dt) and (
                broker_adapter.get_open_order_count() > 0 or broker_adapter.get_open_position_count() > 0
            ):
                await emergency_executor.execute_flatten_and_cancel(
                    reason="external_kill_switch_enforced",
                    lock_kill_switch=True,
                )

            # S6-4: Real reconciliation against independent simulated exchange ledger; drift HALTS + ALERTS!
            reconcile_rep = check_reconcile_and_halt(
                fsm_store=fsm_store,
                correlation_guard=corr,
                remote_qty_by_symbol=simulator.exchange_positions_qty(),
                now_utc=now_dt,
                stop_event=stop_event,
                on_alert=_send_alert_sync,
            )
            reconcile_count += 1
            if reconcile_rep.drift_detected:
                recorder.stop()
                break

            ws_live = ws_handler.last_ws_event_mono > 0.0 and (time.monotonic() - ws_handler.last_ws_event_mono) <= 30.0
            write_heartbeat(
                heartbeat_path,
                extra={
                    "mode": "sandbox_mode_a",
                    "nautilus_client_connected": nautilus_runtime.connected,
                    "nautilus_deltas_forwarded": nautilus_runtime.deltas_forwarded,
                    "nautilus_trades_forwarded": nautilus_runtime.trades_forwarded,
                    "boot_remote_reconcile_source": remote_boot_snap.source,
                    "boot_remote_reconcile_verified": remote_boot_snap.verified,
                    "ws_connected": ws_live,
                    "btc_feed_fresh": feed_health.fresh,
                    "isolated_btc_nan_count": ws_handler.isolated_btc_nan_count,
                    "isolated_malformed_events_count": ws_handler.isolated_malformed_events_count,
                    "blocked_benchmark_events_count": ws_handler.blocked_benchmark_events_count,
                    "paused": corr.is_paused(),
                    "kill_switch_locked": corr.is_kill_switch_locked(now_dt),
                    "reconcile_drift": reconcile_rep.drift_detected,
                    "equity_usdt": kelly.current_equity_usdt,
                    "allowed_cap_usdt": kelly.current_cap_usdt,
                    "open_positions": len(fsm_store.open_positions()),
                    "events_processed": ws_handler.events_processed,
                    "reconcile_count": reconcile_count,
                },
            )
            try:
                await asyncio.wait_for(stop_event.wait(), timeout=reconcile_sec)
            except asyncio.TimeoutError:
                continue

    pid_lock_path = Path(paths["logs_dir"]) / "engine.pid.lock"
    pid_lock_handle = acquire_single_engine_pid_lock(pid_lock_path, os.getpid())

    rec_task = asyncio.create_task(recorder.run())
    hb_task = asyncio.create_task(_heartbeat_and_reconcile_loop())
    timer_task: asyncio.Task[Any] | None = None
    if duration_sec is not None and duration_sec > 0:

        async def _stop_after_duration() -> None:
            await asyncio.sleep(duration_sec)
            stop_event.set()
            recorder.stop()

        timer_task = asyncio.create_task(_stop_after_duration())

    try:
        supervised = {"recorder": rec_task, "heartbeat": hb_task}
        await supervise_daemon_tasks(
            supervised,
            stop_event=stop_event,
            on_failure=lambda name, exc: _send_alert_sync(
                f"🛑 [CRITICAL] 引擎子任務異常終止 ({name})",
                f"{type(exc).__name__}: {exc}",
            ),
        )
    finally:
        if timer_task is not None and not timer_task.done():
            timer_task.cancel()
            await asyncio.gather(timer_task, return_exceptions=True)
        nautilus_runtime.disconnect()
        release_single_engine_pid_lock(pid_lock_path, expected_pid=os.getpid(), lock_handle=pid_lock_handle)

    return {
        "symbols": target_syms,
        "recovered_positions": len(recovery.recovered_positions),
        "recovery_elapsed_ms": recovery.elapsed_ms,
        "boot_remote_reconcile_source": remote_boot_snap.source,
        "boot_remote_reconcile_verified": remote_boot_snap.verified,
        "nautilus_deltas_forwarded": nautilus_runtime.deltas_forwarded,
        "nautilus_trades_forwarded": nautilus_runtime.trades_forwarded,
        "events_processed": ws_handler.events_processed,
        "isolated_btc_nan_count": ws_handler.isolated_btc_nan_count,
        "reconcile_count": reconcile_count,
        "heartbeat_path": str(heartbeat_path),
    }


def main() -> None:
    import argparse

    from dotenv import load_dotenv

    load_dotenv()
    parser = argparse.ArgumentParser(description="nautilus-binance-rsi Mode A Shadow Paper Engine ($1,000U)")
    parser.add_argument("--settings", default="config/settings.yaml")
    parser.add_argument("--risk-limits", default="config/risk_limits.yaml")
    parser.add_argument("--symbols", default=None, help="Optional comma-separated symbols override")
    parser.add_argument("--duration-sec", type=float, default=None, help="Optional duration for smoke testing")
    args = parser.parse_args()

    syms = [s.strip().upper() for s in args.symbols.split(",") if s.strip()] if args.symbols else None
    print(f"[run_sandbox] Booting Mode A Shadow Paper engine (symbols={syms or 'universe'})")
    try:
        stats = asyncio.run(
            run_shadow_paper_daemon(
                settings_path=args.settings,
                risk_limits_path=args.risk_limits,
                symbols=syms,
                duration_sec=args.duration_sec,
            )
        )
        print("[run_sandbox] Stopped cleanly:", json.dumps(stats, ensure_ascii=False))
    except KeyboardInterrupt:
        print("[run_sandbox] Interrupted by user.")


if __name__ == "__main__":
    main()

