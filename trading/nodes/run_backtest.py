"""
離線精準回放與 6h 時間桶配對重播引擎 (trading/nodes/run_backtest.py)

核心職責（對齊 GEMINI.md §2 & §4、PROGRESS.md §2.2 & §3.2）：
  1. Nautilus 1.231.0 BacktestEngine 工廠 (`build_mode_a_backtest_engine`)：
     統一注入做法 A 嚴格撮合參數：
       - FillModel(prob_fill_on_limit=0.0, prob_slippage=0.0)
       - MakerTakerFeeModel()
       - LatencyModel(250_000_000) [250ms 單程延遲]
       - BookType.L2_MBP, queue_position=True, liquidity_consumption=True, trade_execution=True
  2. 同一份 DeepBidStrategyLogic 離線事件重播器 (`replay_strategy_events`)：
     - 嚴格執行做法 A 成交規則（買單需 trade_px < limit_px 才以限價成交；止盈賣單需 trade_px > tp_px；
       250ms 進場到達延遲；Maker 0.02% / Taker 0.05% ＋ 止損/TTL 0.07% 懲罰滑點；動態 Funding 補扣）。
     - 回傳標準 Rollout 紀錄清單，與 run_sandbox.py 共用完全相同的 StrategyExecutionCoordinator 與 RolloutLogger。
  3. 雙版本配對重播入口 (`run_paired_backtest`)：
     - 用同一段真實錄製事件流分別重播 incumbent 與 candidate；
     - 強制經過 batch_from_one_release 檢驗防跨版本污染；
     - 依事前鎖定的 6h 全組合時間桶與 judge_bucket_scale_usdt = $3.00 交由 rsi_core.judge.judge_paired_rollouts 判定。
"""

from __future__ import annotations

from dataclasses import asdict, dataclass
from datetime import datetime, timedelta, timezone
from decimal import Decimal
from pathlib import Path
from typing import Any, Sequence

from nautilus_trader.backtest.engine import BacktestEngine, BacktestEngineConfig
from nautilus_trader.backtest.models import FillModel, LatencyModel, MakerTakerFeeModel
from nautilus_trader.model.enums import AccountType, BookType, OmsType
from nautilus_trader.model.identifiers import Venue
from nautilus_trader.model.objects import Money

from rsi_core.judge import (
    DEFAULT_BUCKET_SCALE_USDT,
    GateEvaluationOutcome,
    judge_paired_rollouts,
)
from rsi_core.rules import batch_from_one_release
from trading.data.funding_tracker import FundingTracker
from trading.execution.mode_a_simulator import ModeAExecutionSimulator, ReplayEvent
from trading.harness.order_guard import OrderGuard
from trading.harness.rollout_logger import RolloutLogger, RolloutRecord
from trading.strategies.base_strategy import (
    PositionStateMachineStore,
    StrategyExecutionCoordinator,
)
from trading.strategies.deep_bid_strategy import DeepBidStrategyLogic
from trading.strategies.strategy_config import DeepBidStrategyParams


def build_mode_a_backtest_engine(
    *,
    starting_balance_usdt: float = 1000.0,
    simulated_latency_ms: float = 250.0,
    venue_name: str = "BINANCE",
) -> BacktestEngine:
    """Create a Nautilus Trader 1.231.0 BacktestEngine strictly configured for Mode A."""
    if simulated_latency_ms < 250.0:
        raise ValueError(f"Mode A requires simulated_latency_ms >= 250.0, got {simulated_latency_ms}")
    engine = BacktestEngine(config=BacktestEngineConfig())
    engine.add_venue(
        venue=Venue(venue_name),
        oms_type=OmsType.NETTING,
        account_type=AccountType.MARGIN,
        starting_balances=[Money.from_str(f"{starting_balance_usdt:.2f} USDT")],
        default_leverage=Decimal("1"),
        fill_model=FillModel(prob_fill_on_limit=0.0, prob_slippage=0.0),
        fee_model=MakerTakerFeeModel(),
        latency_model=LatencyModel(int(max(0.0, simulated_latency_ms) * 1_000_000)),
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
    maker_fee_rate: float = 0.0002
    taker_fee_rate: float = 0.0005
    bucket_hours: int = 6


def replay_strategy_events(
    *,
    events: Sequence[ReplayEvent],
    params: DeepBidStrategyParams,
    work_dir: Path | str,
    sim_cfg: ReplaySimulationConfig | None = None,
    risk_limits_path: Path | str = "config/risk_limits.yaml",
    memory_hash: str = "genesis",
    funding_overrides: Sequence[dict[str, Any]] | None = None,
    default_funding_rate: float = 0.0,
) -> list[RolloutRecord]:
    """
    Deterministically replay chronological market events through the exact same
    ModeAExecutionSimulator + DeepBidStrategyLogic + OrderGuard + WAL FSM + RolloutLogger
    used by run_sandbox.py (C2 zero-drift parity):
      - Queue position + partial fills bounded by trade volume;
      - 250ms latency on entry, cancel (with cancel race), and market exits;
      - Resting order expiry & TTL checks across all events;
      - End-of-replay Mark-to-Market settlement so open tail positions are never dropped.
    """
    cfg = sim_cfg or ReplaySimulationConfig()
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
        strategy_version=params.strategy_version,
        memory_hash=memory_hash,
    )
    logic = DeepBidStrategyLogic(params=params, coordinator=coordinator)

    simulator = ModeAExecutionSimulator(
        params=params,
        logic=logic,
        coordinator=coordinator,
        fsm_store=fsm_store,
        order_guard=order_guard,
        simulated_latency_ms=cfg.simulated_latency_ms,
        maker_fee_rate=cfg.maker_fee_rate,
        taker_fee_rate=cfg.taker_fee_rate,
        initial_equity_usdt=cfg.initial_equity_usdt,
        order_notional_usdt=cfg.order_notional_usdt,
        default_funding_rate=default_funding_rate,
    )

    ordered = sorted(events, key=lambda e: e.ts_utc)
    for ev in ordered:
        simulator.process_event(ev)

    if ordered:
        last_ts = ordered[-1].ts_utc
        simulator.settle_end_of_replay(last_ts)

    return list(simulator.completed_rollouts)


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
) -> tuple[GateEvaluationOutcome, list[RolloutRecord], list[RolloutRecord]]:
    """
    Replay identical recorded market events for incumbent & candidate, enforce
    batch_from_one_release on both batches, and judge via unified 4-gate PairedInterval judge.
    """
    cfg = sim_cfg or ReplaySimulationConfig()
    wdir = Path(work_dir)
    inc_recs = replay_strategy_events(
        events=events,
        params=incumbent_params,
        work_dir=wdir / "incumbent",
        sim_cfg=cfg,
    )
    cand_recs = replay_strategy_events(
        events=events,
        params=candidate_params,
        work_dir=wdir / "candidate",
        sim_cfg=cfg,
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
    kind: str = "improve",
    bucket_scale_usdt: float = DEFAULT_BUCKET_SCALE_USDT,
    sim_cfg: ReplaySimulationConfig | None = None,
    real_latency_ms: float = 250.0,
) -> tuple[GateEvaluationOutcome, Any]:
    """
    S3-3 production release-chain entrypoint:
    Runs paired replay, constructs a real disk-verified `ReleaseChain`, initializes genesis
    release if empty, and records `publish()` (when authentic 4-gate outcome selected) or
    `record_reject()` with all four recomputed artifact hashes.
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
    )
    cand_recs = replay_strategy_events(
        events=events,
        params=candidate_params,
        work_dir=wdir / "candidate",
        sim_cfg=cfg,
        risk_limits_path=risk_limits_path,
        memory_hash=disk_hashes["memory_hash"],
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
