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
from trading.harness.order_guard import OrderGuard
from trading.harness.rollout_logger import RolloutLogger, RolloutRecord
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


def build_mode_a_backtest_engine(
    *,
    starting_balance_usdt: float = 1000.0,
    simulated_latency_ms: float = 250.0,
    venue_name: str = "BINANCE",
) -> BacktestEngine:
    """Create a Nautilus Trader 1.231.0 BacktestEngine strictly configured for Mode A."""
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
class ReplayEvent:
    """Normalized chronological market event fed into offline Mode A replay."""

    ts_utc: datetime
    event_type: str  # "bar" | "depth" | "force_order" | "agg_trade" | "btc_price"
    symbol: str
    payload: dict[str, Any]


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
    DeepBidStrategyLogic + OrderGuard + WAL FSM + RolloutLogger under strict Mode A rules:
      - Entry Post-Only BUY limit arrives at `placed_ts + simulated_latency_ms`;
      - BUY limit fills ONLY when a subsequent trade has `price < limit_price` (fills at `limit_price`);
      - Resting order expires after `order_resting_timeout_sec`;
      - Exits obey Triple-Barrier (TP Maker strict `price > tp_price`, Hard Stop Market + 0.07% slip, TTL + 0.07% slip).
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

    equity = cfg.initial_equity_usdt
    daily_realized_pnl = 0.0
    last_best_bid: dict[str, float] = {}
    resting_orders: dict[str, tuple[str, datetime, datetime]] = {}  # rollout_id -> (symbol, arrives_at, expires_at)
    open_positions: dict[str, str] = {}  # rollout_id -> symbol
    completed: list[RolloutRecord] = []

    ordered = sorted(events, key=lambda e: e.ts_utc)
    latency_delta = timedelta(milliseconds=cfg.simulated_latency_ms)

    for ev in ordered:
        ts = ev.ts_utc if ev.ts_utc.tzinfo else ev.ts_utc.replace(tzinfo=timezone.utc)
        sym = ev.symbol.upper()
        p = ev.payload

        if ev.event_type == "btc_price":
            crash = order_guard.correlation_guard.record_btc_price(float(p["price"]), ts)
            if crash.cancel_all_resting_buys:
                for rid in list(resting_orders):
                    fsm_store.transition(rid, PositionState.CANCELING, ts)
                    fsm_store.transition(rid, PositionState.IDLE, ts)
                    resting_orders.pop(rid, None)
            continue

        if ev.event_type == "bar":
            logic.on_bar(sym, float(p["high"]), float(p["low"]), float(p["close"]))
            continue

        if ev.event_type == "depth":
            best_bid = float(p["best_bid"])
            last_best_bid[sym] = best_bid
            logic.on_depth_snapshot(sym, float(p["top5_bid_notional_usdt"]), ts)
            continue

        if ev.event_type == "force_order":
            logic.on_force_order(sym, str(p["side"]), float(p["notional_usdt"]), ts)
            if sym in last_best_bid and not any(s == sym for s, _, _ in resting_orders.values()) and sym not in open_positions.values():
                _, approval, pos = logic.evaluate_entry(
                    symbol=sym,
                    best_bid=last_best_bid[sym],
                    equity_usdt=equity,
                    order_notional_usdt=cfg.order_notional_usdt,
                    now_utc=ts,
                )
                if approval and approval.approved and pos is not None:
                    fsm_store.transition(pos.rollout_id, PositionState.RESTING, ts)
                    resting_orders[pos.rollout_id] = (
                        sym,
                        ts + latency_delta,
                        ts + timedelta(seconds=params.order_resting_timeout_sec),
                    )
            continue

        if ev.event_type == "agg_trade":
            trade_px = float(p["price"])
            qty = float(p["qty"])
            is_buyer_maker = bool(p["is_buyer_maker"])
            logic.on_agg_trade(sym, is_buyer_maker, trade_px * qty, ts)

            # 1. Check resting BUY limit orders (Mode A: strict trade-through trade_px < limit_px AFTER latency!)
            for rid, (r_sym, arrives_at, expires_at) in list(resting_orders.items()):
                if ts >= expires_at:
                    fsm_store.transition(rid, PositionState.CANCELING, ts)
                    fsm_store.transition(rid, PositionState.IDLE, ts)
                    resting_orders.pop(rid, None)
                    continue
                if r_sym != sym or ts < arrives_at:
                    continue
                pos = fsm_store.get(rid)
                if pos is not None and pos.entry_price is not None and trade_px < pos.entry_price:
                    # Strictly traded through -> filled at limit price pos.entry_price (Maker)
                    fsm_store.transition(rid, PositionState.IN_POSITION, ts, opened_ts_utc=ts)
                    resting_orders.pop(rid, None)
                    open_positions[rid] = sym

            # 2. Check open positions against Triple-Barrier exit
            for rid, p_sym in list(open_positions.items()):
                if p_sym != sym:
                    continue
                pos = fsm_store.get(rid)
                if pos is None:
                    open_positions.pop(rid, None)
                    continue
                exit_dec = evaluate_triple_barrier_exit(
                    pos,
                    last_trade_price=trade_px,
                    now_utc=ts,
                    params=params,
                    strict_mode_a_tp=True,
                )
                if exit_dec.should_exit and exit_dec.exit_reason and exit_dec.exit_price is not None:
                    assert pos.entry_price is not None and pos.qty is not None
                    entry_fee = pos.entry_price * pos.qty * cfg.maker_fee_rate
                    exit_rate = cfg.maker_fee_rate if exit_dec.is_maker else cfg.taker_fee_rate
                    exit_fee = exit_dec.exit_price * pos.qty * exit_rate
                    rec = coordinator.finalize_exit(
                        rollout_id=rid,
                        exit_price=exit_dec.exit_price,
                        exit_ts_utc=ts,
                        exit_reason=exit_dec.exit_reason,
                        fee_usdt=entry_fee + exit_fee,
                        fallback_funding_rate=default_funding_rate,
                    )
                    completed.append(rec)
                    open_positions.pop(rid, None)
                    equity += rec.net_pnl_usdt
                    daily_realized_pnl += rec.net_pnl_usdt
                    order_guard.correlation_guard.evaluate_daily_loss(
                        daily_realized_pnl_usdt=daily_realized_pnl,
                        unrealized_pnl_usdt=0.0,
                        equity_usdt=equity,
                        now_utc=ts,
                    )

            # 3. Also evaluate aggTrade+depth proxy entry if no order/position active for sym
            if sym in last_best_bid and not any(s == sym for s, _, _ in resting_orders.values()) and sym not in open_positions.values():
                _, approval, pos = logic.evaluate_entry(
                    symbol=sym,
                    best_bid=last_best_bid[sym],
                    equity_usdt=equity,
                    order_notional_usdt=cfg.order_notional_usdt,
                    now_utc=ts,
                )
                if approval and approval.approved and pos is not None:
                    fsm_store.transition(pos.rollout_id, PositionState.RESTING, ts)
                    resting_orders[pos.rollout_id] = (
                        sym,
                        ts + latency_delta,
                        ts + timedelta(seconds=params.order_resting_timeout_sec),
                    )

    return completed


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
    if inc_dicts:
        batch_from_one_release(inc_dicts, expected_strategy_version=incumbent_params.strategy_version)
    if cand_dicts:
        batch_from_one_release(cand_dicts, expected_strategy_version=candidate_params.strategy_version)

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
