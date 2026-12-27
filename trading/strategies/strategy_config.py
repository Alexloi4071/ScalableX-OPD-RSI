"""
策略可調參數配置 (trading/strategies/strategy_config.py)
與不可繞過硬風控 (config/risk_limits.yaml) 物理隔離。

註：V1 策略進出場確切閾值（掛單深度 k * ATR、三重屏障止盈/止損/TTL）維持 [暫定]，
須待 Phase 3 完成 Tardis + data.binance.vision 插針統計後正式寫入第一份 rsi_core/PLAN.md 鎖定。
"""

from __future__ import annotations

import math

from pydantic import BaseModel, Field, field_validator


class DeepBidStrategyParams(BaseModel):
    """V1 深掛單接插針策略可調參數（依 EXP-20261224-01 前 70% 探索集 43,200 根 1m K 線實測統計鎖定基準）。"""

    strategy_version: str = Field(default="v1.0.0", min_length=1)
    # 進場訊號補強：!forceOrder@arr 強平快照 + @aggTrade 主動賣盤量能 + L2 買盤深度突降
    liq_pulse_window_sec: int = Field(default=10, ge=1, le=120)
    min_liq_notional_usdt: float = Field(default=50_000.0, gt=0.0)
    min_agg_sell_notional_usdt: float = Field(default=100_000.0, gt=0.0)
    min_bid_depth_drop_pct: float = Field(default=0.25, gt=0.0, lt=1.0)
    # 掛單深度 k * ATR（70% 探索集實測插針中位數 3.00–3.16 ATR）
    atr_lookback_bars: int = Field(default=14, ge=2, le=200)
    bid_depth_atr_multiplier: float = Field(default=3.0, gt=0.1, le=20.0)
    order_resting_timeout_sec: int = Field(default=60, ge=5, le=600)
    # 三重屏障出場（70% 探索集 30m 反彈 p60-p75 與逆向 p10 推導；硬止損仍受 risk_limits.yaml <= 2.5% 約束）
    take_profit_pct: float = Field(default=0.0065, gt=0.001, le=0.20)
    hard_stop_pct: float = Field(default=0.015, gt=0.001, le=0.025)
    ttl_minutes: int = Field(default=30, ge=1, le=60)
    # 止損懲罰滑點 (做法 A 模擬用)
    stop_loss_penalty_slippage: float = Field(default=0.0007, ge=0.0, le=0.05)

    @field_validator("*", mode="after")
    @classmethod
    def _reject_non_finite_floats(cls, v: object) -> object:
        if isinstance(v, float) and not math.isfinite(v):
            raise ValueError(f"Strategy parameter must be finite, got {v!r}")
        return v


class BaseStrategyRuntimeConfig(BaseModel):
    """通用策略執行與對帳參數（回測與影子實盤 100% 共用）。"""

    strategy_version: str = Field(default="v1.0.0-draft", min_length=1)
    memory_hash: str = Field(default="genesis", min_length=1)
    reconcile_interval_sec: float = Field(default=10.0, gt=0.0)
    recovery_timeout_sec: float = Field(default=3.0, gt=0.0)

    @field_validator("*", mode="after")
    @classmethod
    def _reject_non_finite_floats(cls, v: object) -> object:
        if isinstance(v, float) and not math.isfinite(v):
            raise ValueError(f"Runtime config parameter must be finite, got {v!r}")
        return v
