"""
不可繞過硬風控：下單與持倉硬閘門 (trading/harness/order_guard.py)
Codex CLI 唯讀區域（Immutable Harness）。

職責：
  1. 強制 1x 槓桿 + ISOLATED（逐倉）。
  2. 進場買單強制 Post-Only (GTX / post_only=True)。
  3. 統一串聯 KellyGuard（單筆封頂）與 CorrelationGuard（3 幣 / $250U / BTC 冷卻 / 日虧熔斷）。
  4. 計算並強制附加不可取消之硬止損價 (sl_price) 與時間結算鐘 (ttl_deadline_utc)。
  5. 計算確定性 harness_hash（對 trading/harness/*.py 與 config/risk_limits.yaml 取 SHA-256），
     供 rollout_logger.py 與 batch_from_one_release 檢驗防跨版本污染。
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Mapping

import yaml

from trading.harness.correlation_guard import CorrelationGuard, CorrelationLimits
from trading.harness.kelly_guard import KellyGuard, KellyLimits


@dataclass(frozen=True)
class OrderGuardLimits:
    required_leverage: int = 1
    required_margin_type: str = "ISOLATED"
    default_hard_stop_pct: float = 0.025
    max_ttl_minutes: int = 60

    @classmethod
    def from_yaml(cls, path: Path | str = "config/risk_limits.yaml") -> "OrderGuardLimits":
        raw = yaml.safe_load(Path(path).read_text(encoding="utf-8"))
        acct = raw["account"]
        rlb = raw["rollout_and_loss_budget"]
        return cls(
            required_leverage=int(acct["leverage"]),
            required_margin_type=str(acct["margin_type"]).upper(),
            default_hard_stop_pct=float(rlb["default_hard_stop_pct"]),
        )


@dataclass(frozen=True)
class EntryOrderIntent:
    symbol: str
    side: str                  # "BUY"
    limit_price: float
    qty: float
    post_only: bool
    leverage: int = 1
    margin_type: str = "ISOLATED"
    ttl_minutes: int = 30
    hard_stop_pct: float | None = None
    take_profit_price: float | None = None

    @property
    def notional_usdt(self) -> float:
        return self.limit_price * self.qty


@dataclass(frozen=True)
class OrderApproval:
    approved: bool
    reason: str
    hard_stop_price: float | None = None
    ttl_deadline_utc: datetime | None = None


def compute_harness_hash(
    harness_dir: Path | str = "trading/harness",
    risk_limits_path: Path | str = "config/risk_limits.yaml",
) -> str:
    """Compute a deterministic SHA-256 fingerprint of the immutable harness code + risk_limits.yaml."""
    h = hashlib.sha256()
    h_dir = Path(harness_dir)
    if h_dir.exists():
        for py_file in sorted(h_dir.glob("*.py")):
            h.update(py_file.name.encode("utf-8"))
            h.update(b"\x00")
            h.update(py_file.read_bytes())
            h.update(b"\x00")
    rl_path = Path(risk_limits_path)
    if rl_path.exists():
        h.update(b"risk_limits.yaml\x00")
        h.update(rl_path.read_bytes())
    return h.hexdigest()[:16]


class OrderGuard:
    """Central immutable pre-trade harness gate that every strategy order MUST pass through."""

    def __init__(
        self,
        kelly_guard: KellyGuard,
        correlation_guard: CorrelationGuard,
        limits: OrderGuardLimits | None = None,
        harness_hash: str | None = None,
    ) -> None:
        self.kelly_guard = kelly_guard
        self.correlation_guard = correlation_guard
        self.limits = limits or OrderGuardLimits()
        self.harness_hash = harness_hash or compute_harness_hash()

    @classmethod
    def from_config(
        cls,
        risk_limits_path: Path | str = "config/risk_limits.yaml",
        db_path: Path | str | None = None,
    ) -> "OrderGuard":
        k_limits = KellyLimits.from_yaml(risk_limits_path)
        c_limits = CorrelationLimits.from_yaml(risk_limits_path)
        o_limits = OrderGuardLimits.from_yaml(risk_limits_path)
        return cls(
            kelly_guard=KellyGuard(k_limits, db_path=db_path),
            correlation_guard=CorrelationGuard(c_limits, db_path=db_path),
            limits=o_limits,
            harness_hash=compute_harness_hash(risk_limits_path=risk_limits_path),
        )

    def validate_entry(
        self,
        intent: EntryOrderIntent,
        active_positions_notional: Mapping[str, float],
        equity_usdt: float,
        now_utc: datetime,
    ) -> OrderApproval:
        if now_utc.tzinfo is None:
            now_utc = now_utc.replace(tzinfo=timezone.utc)

        # 1. Enforce 1x isolated margin
        if intent.leverage != self.limits.required_leverage:
            return OrderApproval(
                approved=False,
                reason=f"leverage_violation (got {intent.leverage}x, required {self.limits.required_leverage}x)",
            )
        if intent.margin_type.upper() != self.limits.required_margin_type:
            return OrderApproval(
                approved=False,
                reason=f"margin_type_violation (got {intent.margin_type}, required {self.limits.required_margin_type})",
            )

        # 2. Enforce BUY side + Post-Only (GTX) + positive price/qty
        if intent.side.upper() != "BUY":
            return OrderApproval(approved=False, reason=f"v1_only_allows_buy_entries (got {intent.side})")
        if not intent.post_only:
            return OrderApproval(approved=False, reason="post_only_required_for_entry_orders")
        if intent.limit_price <= 0.0 or intent.qty <= 0.0:
            return OrderApproval(approved=False, reason="price_and_qty_must_be_positive")

        # 3. Enforce non-cancellable TTL bounds
        if intent.ttl_minutes <= 0 or intent.ttl_minutes > self.limits.max_ttl_minutes:
            return OrderApproval(
                approved=False,
                reason=f"invalid_ttl_minutes ({intent.ttl_minutes}, allowed 1..{self.limits.max_ttl_minutes})",
            )

        # 4. Enforce single-order notional cap via KellyGuard
        k_ok, k_reason = self.kelly_guard.check_order_notional(intent.notional_usdt)
        if not k_ok:
            return OrderApproval(approved=False, reason=k_reason)

        # 5. Enforce concurrency, total exposure, BTC cooldown & daily kill switch
        c_res = self.correlation_guard.check_new_entry(
            symbol=intent.symbol,
            new_notional_usdt=intent.notional_usdt,
            active_positions_notional=active_positions_notional,
            equity_usdt=equity_usdt,
            now_utc=now_utc,
        )
        if not c_res.allowed:
            return OrderApproval(approved=False, reason=c_res.reason)

        # 6. Compute mandatory hard stop price & TTL deadline
        stop_pct = intent.hard_stop_pct if intent.hard_stop_pct is not None else self.limits.default_hard_stop_pct
        if stop_pct <= 0.0 or stop_pct > self.limits.default_hard_stop_pct:
            return OrderApproval(
                approved=False,
                reason=f"hard_stop_pct_exceeds_limit ({stop_pct:.4f} > {self.limits.default_hard_stop_pct:.4f})",
            )

        hard_stop_price = round(intent.limit_price * (1.0 - stop_pct), 8)
        ttl_deadline = now_utc + timedelta(minutes=intent.ttl_minutes)
        return OrderApproval(
            approved=True,
            reason="approved",
            hard_stop_price=hard_stop_price,
            ttl_deadline_utc=ttl_deadline,
        )

    @staticmethod
    def is_ttl_expired(ttl_deadline_utc: datetime, now_utc: datetime) -> bool:
        if ttl_deadline_utc.tzinfo is None:
            ttl_deadline_utc = ttl_deadline_utc.replace(tzinfo=timezone.utc)
        if now_utc.tzinfo is None:
            now_utc = now_utc.replace(tzinfo=timezone.utc)
        return now_utc >= ttl_deadline_utc
