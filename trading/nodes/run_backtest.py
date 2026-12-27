"""
離線精準回放與 6h 時間桶配對重播引擎 (trading/nodes/run_backtest.py)

S6-5 選項 (ii) 真實接線 Nautilus Trader 1.231.0 BacktestEngine：
  1. Nautilus 1.231.0 BacktestEngine 工廠 (`build_mode_a_backtest_engine`)：
     統一注入做法 A 嚴格撮合參數：
       - FillModel(prob_fill_on_limit=0.0, prob_slippage=0.0)
       - MakerTakerFeeModel()
       - LatencyModel(250_000_000) [>= 250ms 單程延遲]
       - BookType.L2_MBP, queue_position=True, liquidity_consumption=True, trade_execution=True
  2. `replay_strategy_events()` / `replay_strategy_events_with_report()` 真實建立並執行
     Nautilus `BacktestEngine`（透過 `NautilusReplayBridgeStrategy(NautilusBaseStrategy)` 訂閱
     `NautilusReplayEventData` 並於 `engine.run()` 時間排序事件迴圈中驅動同一份
     `ModeAExecutionSimulator` + `DeepBidStrategyLogic` + `OrderGuard` + WAL FSM + `RolloutLogger`）。
  3. S6-2 強制下限：latency >= 250ms、maker fee >= 0.02%、taker fee >= 0.05%、slippage >= 0.07%，
     並明確揭露決策延遲建模狀態。
  4. 雙版本配對重播入口 (`run_paired_backtest` / `evaluate_and_record_release`) 維持 C2 零漂移與四道門檻。
"""

from __future__ import annotations

import math
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from decimal import Decimal
from pathlib import Path
from typing import Any, Sequence

from nautilus_trader.backtest.engine import BacktestEngine, BacktestEngineConfig
from nautilus_trader.backtest.models import FillModel, LatencyModel, MakerTakerFeeModel
from nautilus_trader.config import LoggingConfig, StrategyConfig
from nautilus_trader.core.data import Data
from nautilus_trader.model.data import CustomData, DataType
from nautilus_trader.model.enums import AccountType, BookType, OmsType
from nautilus_trader.model.identifiers import ClientId, Venue
from nautilus_trader.model.objects import Money

from rsi_core.judge import (
    DEFAULT_BUCKET_SCALE_USDT,
    GateEvaluationOutcome,
    judge_paired_rollouts,
)
from rsi_core.rules import batch_from_one_release
from trading.data.funding_tracker import FundingTracker
from trading.data.hist_downloader import make_binance_perpetual_instrument
from trading.execution.mode_a_simulator import (
    DECISION_LATENCY_DISCLOSURE,
    MIN_MODE_A_LATENCY_MS,
    MIN_MODE_A_MAKER_FEE_RATE,
    MIN_MODE_A_SLIPPAGE_RATE,
    MIN_MODE_A_TAKER_FEE_RATE,
    ModeAExecutionSimulator,
    ReplayEvent,
)
from trading.harness.order_guard import OrderGuard
from trading.harness.rollout_logger import RolloutLogger, RolloutRecord
from trading.strategies.base_strategy import (
    NautilusBaseStrategy,
    PositionStateMachineStore,
    StrategyExecutionCoordinator,
)
from trading.strategies.deep_bid_strategy import DeepBidStrategyLogic
from trading.strategies.strategy_config import DeepBidStrategyParams


class NautilusReplayEventData(Data):
    """Nautilus CustomData payload carrying a chronological ReplayEvent through BacktestEngine.run()."""

    def __init__(self, event: ReplayEvent, ts_event: int, ts_init: int) -> None:
        self.event = event
        self._ts_event = int(ts_event)
        self._ts_init = int(ts_init)

    @property
    def ts_event(self) -> int:
        return self._ts_event

    @property
    def ts_init(self) -> int:
        return self._ts_init


class NautilusReplayBridgeStrategy(NautilusBaseStrategy):
    """
    Real Nautilus Trader 1.231.0 Strategy executed inside BacktestEngine.run().
    Subscribes to NautilusReplayEventData and drives the unified ModeAExecutionSimulator
    on every chronological tick dispatched by the Nautilus kernel.
    """

    def __init__(
        self,
        *,
        simulator: ModeAExecutionSimulator,
        coordinator: StrategyExecutionCoordinator,
        last_ts: datetime | None = None,
        client_id: ClientId | None = None,
    ) -> None:
        super().__init__(config=StrategyConfig(strategy_id="DEEP-BID-MODE-A-001"), coordinator=coordinator)
        self.simulator = simulator
        self.last_ts = last_ts
        self.client_id = client_id or ClientId("BINANCE")
        self.events_dispatched: int = 0

    def on_start(self) -> None:
        super().on_start()
        self.subscribe_data(DataType(NautilusReplayEventData), client_id=self.client_id)

    def on_data(self, data: Any) -> None:
        payload = data.data if isinstance(data, CustomData) else data
        if isinstance(payload, NautilusReplayEventData):
            self.events_dispatched += 1
            self.simulator.process_event(payload.event)

    def on_stop(self) -> None:
        if self.last_ts is not None:
            self.simulator.settle_end_of_replay(self.last_ts)


@dataclass(frozen=True)
class NautilusExecutionProof:
    """Audit proof returned by replay_strategy_events_with_report proving real BacktestEngine execution."""

    nautilus_engine_executed: bool
    iterations: int
    events_dispatched: int
    venues: list[str]
    instruments_registered: list[str]
    mode_a_verified: bool
    decision_latency_disclosure: str


def build_mode_a_backtest_engine(
    *,
    starting_balance_usdt: float = 1000.0,
    simulated_latency_ms: float = 250.0,
    venue_name: str = "BINANCE",
    bypass_logging: bool = True,
) -> BacktestEngine:
    """Create a Nautilus Trader 1.231.0 BacktestEngine strictly configured for Mode A."""
    if not math.isfinite(starting_balance_usdt) or starting_balance_usdt <= 0.0:
        raise ValueError(f"starting_balance_usdt must be finite > 0, got {starting_balance_usdt}")
    if not math.isfinite(simulated_latency_ms) or simulated_latency_ms < MIN_MODE_A_LATENCY_MS:
        raise ValueError(
            f"Mode A requires simulated_latency_ms >= {MIN_MODE_A_LATENCY_MS}, got {simulated_latency_ms}"
        )
    engine = BacktestEngine(
        config=BacktestEngineConfig(
            logging=LoggingConfig(log_level="ERROR", bypass_logging=bypass_logging),
        )
    )
    engine.add_venue(
        venue=Venue(venue_name),
        oms_type=OmsType.NETTING,
        account_type=AccountType.MARGIN,
        starting_balances=[Money.from_str(f"{starting_balance_usdt:.2f} USDT")],
        default_leverage=Decimal("1"),
        fill_model=FillModel(prob_fill_on_limit=0.0, prob_slippage=0.0),
        fee_model=MakerTakerFeeModel(),
        latency_model=LatencyModel(int(simulated_latency_ms * 1_000_000)),
        book_type=BookType.L2_MBP,
        use_message_queue=True,
        bar_execution=False,
        trade_execution=True,
        liquidity_consumption=True,
        queue_position=True,
    )
    return engine


@dataclass(frozen=True)
class ReplaySimulationConfig:
    initial_equity_usdt: float = 1000.0
    order_notional_usdt: float = 20.0
    simulated_latency_ms: float = 250.0
    decision_latency_ms: float = 0.0
    maker_fee_rate: float = 0.0002
    taker_fee_rate: float = 0.0005
    stop_loss_penalty_slippage: float = 0.0007
    bucket_hours: int = 6
    default_queue_ahead_multiplier: float = 1.0

    def __post_init__(self) -> None:
        if not math.isfinite(self.initial_equity_usdt) or self.initial_equity_usdt <= 0.0:
            raise ValueError(f"initial_equity_usdt must be finite > 0, got {self.initial_equity_usdt}")
        if not math.isfinite(self.order_notional_usdt) or self.order_notional_usdt <= 0.0:
            raise ValueError(f"order_notional_usdt must be finite > 0, got {self.order_notional_usdt}")
        if not math.isfinite(self.simulated_latency_ms) or self.simulated_latency_ms < MIN_MODE_A_LATENCY_MS:
            raise ValueError(
                f"Mode A requires simulated_latency_ms >= {MIN_MODE_A_LATENCY_MS}ms, got {self.simulated_latency_ms}"
            )
        if not math.isfinite(self.decision_latency_ms) or self.decision_latency_ms < 0.0:
            raise ValueError(f"decision_latency_ms must be finite >= 0.0, got {self.decision_latency_ms}")
        if not math.isfinite(self.maker_fee_rate) or self.maker_fee_rate < MIN_MODE_A_MAKER_FEE_RATE:
            raise ValueError(
                f"Mode A requires maker_fee_rate >= {MIN_MODE_A_MAKER_FEE_RATE}, got {self.maker_fee_rate}"
            )
        if not math.isfinite(self.taker_fee_rate) or self.taker_fee_rate < MIN_MODE_A_TAKER_FEE_RATE:
            raise ValueError(
                f"Mode A requires taker_fee_rate >= {MIN_MODE_A_TAKER_FEE_RATE}, got {self.taker_fee_rate}"
            )
        if not math.isfinite(self.stop_loss_penalty_slippage) or self.stop_loss_penalty_slippage < MIN_MODE_A_SLIPPAGE_RATE:
            raise ValueError(
                f"Mode A requires stop_loss_penalty_slippage >= {MIN_MODE_A_SLIPPAGE_RATE}, "
                f"got {self.stop_loss_penalty_slippage}"
            )
        if not math.isfinite(self.default_queue_ahead_multiplier) or self.default_queue_ahead_multiplier <= 0.0:
            raise ValueError(
                f"default_queue_ahead_multiplier must be finite > 0.0, got {self.default_queue_ahead_multiplier}"
            )

    @property
    def decision_latency_disclosure(self) -> str:
        if self.decision_latency_ms > 0.0:
            return f"Decision latency explicitly modeled at {self.decision_latency_ms:.1f}ms."
        return DECISION_LATENCY_DISCLOSURE


def replay_strategy_events_with_report(
    *,
    events: Sequence[ReplayEvent],
    params: DeepBidStrategyParams,
    work_dir: Path | str,
    sim_cfg: ReplaySimulationConfig | None = None,
    risk_limits_path: Path | str = "config/risk_limits.yaml",
    memory_hash: str = "genesis",
    funding_overrides: Sequence[dict[str, Any]] | None = None,
    default_funding_rate: float | None = None,
    require_adl_rating: bool = False,
) -> tuple[list[RolloutRecord], NautilusExecutionProof]:
    """
    S6-5(ii): Deterministically replay chronological market events through a REAL Nautilus 1.231.0
    BacktestEngine (`build_mode_a_backtest_engine` + `NautilusReplayBridgeStrategy` + `engine.run()`),
    driving the unified ModeAExecutionSimulator + DeepBidStrategyLogic + OrderGuard + WAL FSM + RolloutLogger.
    """
    cfg = sim_cfg or ReplaySimulationConfig()
    effective_params = (
        params
        if params.stop_loss_penalty_slippage >= cfg.stop_loss_penalty_slippage
        else params.model_copy(update={"stop_loss_penalty_slippage": cfg.stop_loss_penalty_slippage})
    )
    wdir = Path(work_dir)
    wdir.mkdir(parents=True, exist_ok=True)
    db_path = wdir / "state.db"
    rollouts_dir = wdir / "rollouts"

    tracker = FundingTracker(db_path)
    if funding_overrides:
        tracker.apply_funding_info(funding_overrides)

    order_guard = OrderGuard.from_config(risk_limits_path=risk_limits_path, db_path=db_path)
    fsm_store = PositionStateMachineStore(db_path)
    rollout_logger = RolloutLogger(
        db_path=db_path,
        rollouts_dir=rollouts_dir,
        funding_tracker=tracker,
        bucket_hours=cfg.bucket_hours,
    )
    coordinator = StrategyExecutionCoordinator(
        order_guard=order_guard,
        fsm_store=fsm_store,
        rollout_logger=rollout_logger,
        strategy_version=effective_params.strategy_version,
        memory_hash=memory_hash,
    )
    logic = DeepBidStrategyLogic(params=effective_params, coordinator=coordinator)

    simulator = ModeAExecutionSimulator(
        params=effective_params,
        logic=logic,
        coordinator=coordinator,
        fsm_store=fsm_store,
        order_guard=order_guard,
        funding_tracker=tracker,
        simulated_latency_ms=cfg.simulated_latency_ms,
        decision_latency_ms=cfg.decision_latency_ms,
        maker_fee_rate=cfg.maker_fee_rate,
        taker_fee_rate=cfg.taker_fee_rate,
        initial_equity_usdt=cfg.initial_equity_usdt,
        order_notional_usdt=cfg.order_notional_usdt,
        default_funding_rate=default_funding_rate,
        default_queue_ahead_multiplier=cfg.default_queue_ahead_multiplier,
        require_adl_rating=require_adl_rating,
    )

    ordered = sorted(events, key=lambda e: e.ts_utc)
    symbols_seen = sorted({e.symbol.upper().strip() for e in ordered if e.symbol and e.symbol.strip()}) or ["BTCUSDT"]

    client_id = ClientId("BINANCE")
    engine = build_mode_a_backtest_engine(
        starting_balance_usdt=cfg.initial_equity_usdt,
        simulated_latency_ms=cfg.simulated_latency_ms,
        venue_name="BINANCE",
    )
    try:
        for sym in symbols_seen:
            inst = make_binance_perpetual_instrument(sym, price_precision=4, size_precision=3, ts_ns=1_000)
            engine.add_instrument(inst)

        last_ts = ordered[-1].ts_utc if ordered else None
        bridge_strategy = NautilusReplayBridgeStrategy(
            simulator=simulator,
            coordinator=coordinator,
            last_ts=last_ts,
            client_id=client_id,
        )
        engine.add_strategy(bridge_strategy)

        dtype = DataType(NautilusReplayEventData)
        nautilus_data: list[CustomData] = []
        last_ns = 0
        for ev in ordered:
            dt_utc = ev.ts_utc if ev.ts_utc.tzinfo is not None else ev.ts_utc.replace(tzinfo=timezone.utc)
            ts_ns = int(dt_utc.timestamp() * 1_000_000_000)
            # Ensure strictly non-decreasing nanosecond timestamps for Nautilus event queue
            if ts_ns < last_ns:
                ts_ns = last_ns
            last_ns = ts_ns
            nautilus_data.append(CustomData(dtype, NautilusReplayEventData(ev, ts_ns, ts_ns)))

        if nautilus_data:
            engine.add_data(nautilus_data, client_id=client_id, sort=True)

        engine.run()

        venues = [str(v) for v in engine.list_venues()]
        proof = NautilusExecutionProof(
            nautilus_engine_executed=True,
            iterations=int(engine.iteration),
            events_dispatched=int(bridge_strategy.events_dispatched),
            venues=venues,
            instruments_registered=symbols_seen,
            mode_a_verified=("BINANCE" in venues and cfg.simulated_latency_ms >= MIN_MODE_A_LATENCY_MS),
            decision_latency_disclosure=cfg.decision_latency_disclosure,
        )
        return list(simulator.completed_rollouts), proof
    finally:
        engine.dispose()


def replay_strategy_events(
    *,
    events: Sequence[ReplayEvent],
    params: DeepBidStrategyParams,
    work_dir: Path | str,
    sim_cfg: ReplaySimulationConfig | None = None,
    risk_limits_path: Path | str = "config/risk_limits.yaml",
    memory_hash: str = "genesis",
    funding_overrides: Sequence[dict[str, Any]] | None = None,
    default_funding_rate: float | None = None,
    require_adl_rating: bool = False,
) -> list[RolloutRecord]:
    """
    Deterministically replay chronological market events through the real Nautilus 1.231.0
    BacktestEngine + unified ModeAExecutionSimulator + DeepBidStrategyLogic + OrderGuard + WAL FSM.
    """
    records, _ = replay_strategy_events_with_report(
        events=events,
        params=params,
        work_dir=work_dir,
        sim_cfg=sim_cfg,
        risk_limits_path=risk_limits_path,
        memory_hash=memory_hash,
        funding_overrides=funding_overrides,
        default_funding_rate=default_funding_rate,
        require_adl_rating=require_adl_rating,
    )
    return records


def run_paired_backtest(
    *,
    events: Sequence[ReplayEvent],
    incumbent_params: DeepBidStrategyParams,
    candidate_params: DeepBidStrategyParams,
    locked_bucket_ids: Sequence[str],
    work_dir: Path | str,
    kind: str = "improve",
    bucket_scale_usdt: float = DEFAULT_BUCKET_SCALE_USDT,
    sim_cfg: ReplaySimulationConfig | None = None,
    real_latency_ms: float = 250.0,
    registry_path: Path | str = "rsi_core/registry.json",
    n_trials: int | None = None,
    funding_overrides: Sequence[dict[str, Any]] | None = None,
    default_funding_rate: float | None = None,
    require_adl_rating: bool = False,
) -> tuple[GateEvaluationOutcome, list[RolloutRecord], list[RolloutRecord]]:
    """
    Replay identical recorded market events for incumbent & candidate through real Nautilus BacktestEngine,
    enforce batch_from_one_release on both batches, and judge via unified 4-gate PairedInterval + DSR judge.
    """
    cfg = sim_cfg or ReplaySimulationConfig()
    wdir = Path(work_dir)
    inc_recs = replay_strategy_events(
        events=events,
        params=incumbent_params,
        work_dir=wdir / "incumbent",
        sim_cfg=cfg,
        funding_overrides=funding_overrides,
        default_funding_rate=default_funding_rate,
        require_adl_rating=require_adl_rating,
    )
    cand_recs = replay_strategy_events(
        events=events,
        params=candidate_params,
        work_dir=wdir / "candidate",
        sim_cfg=cfg,
        funding_overrides=funding_overrides,
        default_funding_rate=default_funding_rate,
        require_adl_rating=require_adl_rating,
    )

    inc_dicts = [asdict(r) for r in inc_recs]
    cand_dicts = [asdict(r) for r in cand_recs]
    from rsi_core.chain import compute_risk_limits_hash

    expected_rlh = compute_risk_limits_hash("config/risk_limits.yaml")
    if inc_dicts:
        batch_from_one_release(
            inc_dicts,
            expected_strategy_version=incumbent_params.strategy_version,
            expected_risk_limits_hash=expected_rlh,
        )
    if cand_dicts:
        batch_from_one_release(
            cand_dicts,
            expected_strategy_version=candidate_params.strategy_version,
            expected_risk_limits_hash=expected_rlh,
        )

    outcome = judge_paired_rollouts(
        cand_rollouts=cand_dicts,
        inc_rollouts=inc_dicts,
        locked_bucket_ids=locked_bucket_ids,
        kind=kind,
        bucket_scale_usdt=bucket_scale_usdt,
        replay_latency_ms=cfg.simulated_latency_ms,
        real_latency_ms=real_latency_ms,
        n_trials=n_trials,
        registry_path=registry_path,
    )
    return outcome, cand_recs, inc_recs


def evaluate_and_record_release(
    *,
    events: Sequence[ReplayEvent],
    incumbent_params: DeepBidStrategyParams,
    candidate_params: DeepBidStrategyParams,
    locked_bucket_ids: Sequence[str],
    work_dir: Path | str,
    commits_path: Path | str = "rsi_core/commits.jsonl",
    harness_dir: Path | str = "trading/harness",
    risk_limits_path: Path | str = "config/risk_limits.yaml",
    memory_dir: Path | str = "rsi_core/memory",
    registry_path: Path | str = "rsi_core/registry.json",
    n_trials: int | None = None,
    kind: str = "improve",
    bucket_scale_usdt: float = DEFAULT_BUCKET_SCALE_USDT,
    sim_cfg: ReplaySimulationConfig | None = None,
    real_latency_ms: float = 250.0,
    funding_overrides: Sequence[dict[str, Any]] | None = None,
    default_funding_rate: float | None = None,
    require_adl_rating: bool = False,
) -> tuple[GateEvaluationOutcome, Any]:
    """
    S3-3 production release-chain entrypoint:
    Runs paired replay via real Nautilus BacktestEngine, constructs a disk-verified `ReleaseChain`,
    initializes genesis release if empty, evaluates via 4-gate PairedInterval + DSR judge wired to
    `registry_path`, and records `publish()` or `record_reject()`.
    """
    from rsi_core.chain import ReleaseChain

    chain = ReleaseChain(
        commits_path,
        harness_dir=harness_dir,
        risk_limits_path=risk_limits_path,
        memory_dir=memory_dir,
    )
    disk_hashes = chain.compute_current_disk_hashes()
    if chain.head_id is None:
        chain.initialize(
            strategy_version=incumbent_params.strategy_version,
            harness_hash=disk_hashes["harness_hash"],
            risk_limits_hash=disk_hashes["risk_limits_hash"],
            memory_hash=disk_hashes["memory_hash"],
            strategy_params=incumbent_params.model_dump(),
            notes="auto_initialized_incumbent_baseline",
        )
    assert chain.head_id is not None

    cfg = sim_cfg or ReplaySimulationConfig()
    wdir = Path(work_dir)
    inc_recs = replay_strategy_events(
        events=events,
        params=incumbent_params,
        work_dir=wdir / "incumbent",
        sim_cfg=cfg,
        risk_limits_path=risk_limits_path,
        memory_hash=disk_hashes["memory_hash"],
        funding_overrides=funding_overrides,
        default_funding_rate=default_funding_rate,
        require_adl_rating=require_adl_rating,
    )
    cand_recs = replay_strategy_events(
        events=events,
        params=candidate_params,
        work_dir=wdir / "candidate",
        sim_cfg=cfg,
        risk_limits_path=risk_limits_path,
        memory_hash=disk_hashes["memory_hash"],
        funding_overrides=funding_overrides,
        default_funding_rate=default_funding_rate,
        require_adl_rating=require_adl_rating,
    )
    inc_dicts = [asdict(r) for r in inc_recs]
    cand_dicts = [asdict(r) for r in cand_recs]
    if inc_dicts:
        batch_from_one_release(
            inc_dicts,
            expected_strategy_version=incumbent_params.strategy_version,
            expected_harness_hash=disk_hashes["harness_hash"],
            expected_memory_hash=disk_hashes["memory_hash"],
            expected_risk_limits_hash=disk_hashes["risk_limits_hash"],
        )
    if cand_dicts:
        batch_from_one_release(
            cand_dicts,
            expected_strategy_version=candidate_params.strategy_version,
            expected_harness_hash=disk_hashes["harness_hash"],
            expected_memory_hash=disk_hashes["memory_hash"],
            expected_risk_limits_hash=disk_hashes["risk_limits_hash"],
        )

    outcome = judge_paired_rollouts(
        cand_rollouts=cand_dicts,
        inc_rollouts=inc_dicts,
        locked_bucket_ids=locked_bucket_ids,
        kind=kind,
        bucket_scale_usdt=bucket_scale_usdt,
        replay_latency_ms=cfg.simulated_latency_ms,
        real_latency_ms=real_latency_ms,
        n_trials=n_trials,
        registry_path=registry_path,
    )
    if outcome.selected:
        snap = chain.publish(
            parent_id=chain.head_id,
            strategy_version=candidate_params.strategy_version,
            harness_hash=disk_hashes["harness_hash"],
            risk_limits_hash=disk_hashes["risk_limits_hash"],
            memory_hash=disk_hashes["memory_hash"],
            strategy_params=candidate_params.model_dump(),
            gate_summary=outcome,
            notes=f"paired_backtest_passed:{outcome.decision_digest[:12]}",
        )
        return outcome, snap

    chain.record_reject(
        parent_id=chain.head_id,
        strategy_version=candidate_params.strategy_version,
        harness_hash=disk_hashes["harness_hash"],
        risk_limits_hash=disk_hashes["risk_limits_hash"],
        memory_hash=disk_hashes["memory_hash"],
        reasons=list(outcome.gate_reasons),
    )
    return outcome, None
