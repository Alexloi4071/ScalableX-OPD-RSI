"""
不可繞過硬風控：下單守衛、強制 1x 逐倉、Post-Only 檢核與一次性意圖綁定批准 (trading/harness/order_guard.py)
Codex CLI 唯讀區域（Immutable Harness）— R3 Fail-Closed 強化版。

R3 防線：
  1. 嚴格 math.isfinite() 校驗所有數值欄位（limit_price / qty / equity / hard_stop_pct / take_profit_price），
     徹底杜絕 NaN / Inf 穿過風控產生 NaN 止損價。
  2. 批准綁定確定性 intent_hash + 隨機一次性 approval_token + 短期 TTL，並於 CorrelationGuard 原子預留曝險。
  3. 落單前呼叫 consume_approval(token, intent, now_utc, exchange_leverage=..., exchange_margin_type=...)：
     竄改任一欄位、重放 token、過期、或交易所真實槓桿/保證金模式非 1x ISOLATED 一律拒絕。
  4. from_config() 預設強制要求 db_path（防止漏傳導致熔斷不持久）。
"""

from __future__ import annotations

import hashlib
import json
import math
import secrets
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Mapping

import yaml

from trading.harness.correlation_guard import CorrelationGuard, CorrelationLimits
from trading.harness.kelly_guard import KellyGuard, KellyLimits


HARDCODED_REQUIRED_LEVERAGE = 1
HARDCODED_REQUIRED_MARGIN_TYPE = "ISOLATED"
REQUIRED_PERPETUAL_RISK_ACKS = frozenset(
    {
        "dynamic_funding_rate_1h_to_8h",
        "mark_price_basis_and_liquidation_mechanism",
        "not_equivalent_to_spot",
    }
)


@dataclass(frozen=True)
class OrderGuardLimits:
    required_leverage: int = HARDCODED_REQUIRED_LEVERAGE
    required_margin_type: str = HARDCODED_REQUIRED_MARGIN_TYPE
    default_hard_stop_pct: float = 0.025
    max_ttl_minutes: int = 240
    approval_ttl_sec: float = 15.0
    product_type: str = "BINANCE_USDS_M_PERPETUAL"
    live_capital_unlocked: bool = False

    def __post_init__(self) -> None:
        # Hardcoded invariant: NEVER allow leverage != 1 or margin_type != ISOLATED even via YAML/caller
        if int(self.required_leverage) != HARDCODED_REQUIRED_LEVERAGE:
            raise ValueError(
                f"Immutable harness violation: required_leverage must be strictly 1 (got {self.required_leverage!r})"
            )
        if str(self.required_margin_type).upper().strip() != HARDCODED_REQUIRED_MARGIN_TYPE:
            raise ValueError(
                f"Immutable harness violation: required_margin_type must be strictly ISOLATED "
                f"(got {self.required_margin_type!r})"
            )

    @classmethod
    def from_yaml(cls, path: Path | str = "config/risk_limits.yaml") -> "OrderGuardLimits":
        raw = yaml.safe_load(Path(path).read_text(encoding="utf-8"))
        acct = raw["account"]
        rlb = raw["rollout_and_loss_budget"]

        lev = int(acct["leverage"])
        margin = str(acct["margin_type"]).upper().strip()
        if lev != HARDCODED_REQUIRED_LEVERAGE:
            raise ValueError(f"risk_limits.yaml leverage must be strictly 1 (got {lev})")
        if margin != HARDCODED_REQUIRED_MARGIN_TYPE:
            raise ValueError(f"risk_limits.yaml margin_type must be strictly ISOLATED (got {margin!r})")

        # R9 Decision Gate: fail-closed unless user explicitly authorized the product type and risks
        auth = raw.get("product_authorization")
        if not isinstance(auth, dict) or auth.get("approved_by_user") is not True:
            raise ValueError(
                "R9 product_authorization gate not approved (approved_by_user must be explicitly true)"
            )
        product_type = str(auth.get("product_type", "")).upper().strip()
        if product_type != "BINANCE_USDS_M_PERPETUAL":
            raise ValueError(f"Unsupported product_authorization.product_type={product_type!r}")
        acked = {str(r).strip() for r in (auth.get("acknowledged_risks") or [])}
        missing_acks = REQUIRED_PERPETUAL_RISK_ACKS - acked
        if missing_acks:
            raise ValueError(
                f"product_authorization missing required perpetual risk acknowledgements: {sorted(missing_acks)}"
            )

        return cls(
            required_leverage=lev,
            required_margin_type=margin,
            default_hard_stop_pct=float(rlb["default_hard_stop_pct"]),
            product_type=product_type,
            live_capital_unlocked=bool(auth.get("live_capital_unlocked", False)),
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
    price_tick_size: float | None = None

    @property
    def notional_usdt(self) -> float:
        return self.limit_price * self.qty


def compute_intent_hash(intent: EntryOrderIntent) -> str:
    """Compute canonical SHA-256 fingerprint binding every order field to its approval token."""
    payload = {
        "symbol": intent.symbol.upper().strip(),
        "side": intent.side.upper().strip(),
        "limit_price": intent.limit_price,
        "qty": intent.qty,
        "post_only": bool(intent.post_only),
        "leverage": int(intent.leverage),
        "margin_type": intent.margin_type.upper().strip(),
        "ttl_minutes": int(intent.ttl_minutes),
        "hard_stop_pct": intent.hard_stop_pct,
        "take_profit_price": intent.take_profit_price,
        "price_tick_size": intent.price_tick_size,
    }
    raw = json.dumps(payload, sort_keys=True, separators=(",", ":"), allow_nan=False)
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


@dataclass
class _PendingApproval:
    token: str
    intent_hash: str
    symbol: str
    notional_usdt: float
    expires_at_utc: datetime
    consumed: bool = False


@dataclass(frozen=True)
class OrderApproval:
    approved: bool
    reason: str
    hard_stop_price: float | None = None
    ttl_deadline_utc: datetime | None = None
    approval_token: str | None = None
    intent_hash: str | None = None
    approval_expires_at_utc: datetime | None = None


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
    """Central fail-closed immutable pre-trade harness gate with intent-bound single-use tokens."""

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
        self._pending_approvals: dict[str, _PendingApproval] = {}

    @classmethod
    def from_config(
        cls,
        risk_limits_path: Path | str = "config/risk_limits.yaml",
        db_path: Path | str | None = None,
        *,
        require_fresh_btc_feed: bool = True,
        allow_ephemeral_memory: bool = False,
    ) -> "OrderGuard":
        if db_path is None and not allow_ephemeral_memory:
            raise ValueError(
                "OrderGuard.from_config requires a persistent db_path (SQLite WAL); "
                "pass allow_ephemeral_memory=True only for isolated tests."
            )
        k_limits = KellyLimits.from_yaml(risk_limits_path)
        c_limits = CorrelationLimits.from_yaml(risk_limits_path)
        o_limits = OrderGuardLimits.from_yaml(risk_limits_path)
        return cls(
            kelly_guard=KellyGuard(k_limits, db_path=db_path),
            correlation_guard=CorrelationGuard(
                c_limits,
                db_path=db_path,
                require_fresh_btc_feed=require_fresh_btc_feed,
                allow_ephemeral_memory=allow_ephemeral_memory,
            ),
            limits=o_limits,
            harness_hash=compute_harness_hash(risk_limits_path=risk_limits_path),
        )

    def release_reservation(self, approval_token: str) -> None:
        """Release an unused approval reservation (e.g., if order submission was cancelled)."""
        rec = self._pending_approvals.get(approval_token)
        if rec is not None:
            rec.consumed = True
        self.correlation_guard.release_reservation(approval_token)

    def validate_entry(
        self,
        intent: EntryOrderIntent,
        active_positions_notional: Mapping[str, float],
        equity_usdt: float,
        now_utc: datetime,
        *,
        resting_orders_notional: Mapping[str, float] | None = None,
    ) -> OrderApproval:
        if now_utc.tzinfo is None:
            now_utc = now_utc.replace(tzinfo=timezone.utc)

        # 0. Strict NaN/Inf fail-closed validation on ALL numeric fields
        if not (
            math.isfinite(intent.limit_price)
            and math.isfinite(intent.qty)
            and math.isfinite(equity_usdt)
            and math.isfinite(intent.notional_usdt)
        ):
            return OrderApproval(approved=False, reason="non_finite_price_qty_or_equity_fail_closed")
        if intent.take_profit_price is not None:
            if not math.isfinite(intent.take_profit_price) or intent.take_profit_price <= intent.limit_price:
                return OrderApproval(approved=False, reason="invalid_or_non_finite_take_profit_price")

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
        if not isinstance(intent.ttl_minutes, int) or intent.ttl_minutes <= 0 or intent.ttl_minutes > self.limits.max_ttl_minutes:
            return OrderApproval(
                approved=False,
                reason=f"invalid_ttl_minutes ({intent.ttl_minutes}, allowed 1..{self.limits.max_ttl_minutes})",
            )

        # 4. Compute & validate hard_stop_pct BEFORE reserving exposure
        stop_pct = intent.hard_stop_pct if intent.hard_stop_pct is not None else self.limits.default_hard_stop_pct
        if not math.isfinite(stop_pct) or stop_pct <= 0.0 or stop_pct > self.limits.default_hard_stop_pct:
            return OrderApproval(
                approved=False,
                reason=f"invalid_or_non_finite_hard_stop_pct ({stop_pct}, max={self.limits.default_hard_stop_pct:.4f})",
            )

        # 5. Enforce single-order notional cap via KellyGuard
        k_ok, k_reason = self.kelly_guard.check_order_notional(intent.notional_usdt)
        if not k_ok:
            return OrderApproval(approved=False, reason=k_reason)

        # 6. Enforce concurrency, total exposure (+ resting + reservations), BTC freshness/cooldown, pause & kill switch
        c_res = self.correlation_guard.check_new_entry(
            symbol=intent.symbol,
            new_notional_usdt=intent.notional_usdt,
            active_positions_notional=active_positions_notional,
            resting_orders_notional=resting_orders_notional,
            equity_usdt=equity_usdt,
            now_utc=now_utc,
        )
        if not c_res.allowed:
            return OrderApproval(approved=False, reason=c_res.reason)

        raw_stop = intent.limit_price * (1.0 - stop_pct)
        if intent.price_tick_size is not None:
            if not math.isfinite(intent.price_tick_size) or intent.price_tick_size <= 0.0:
                return OrderApproval(approved=False, reason="invalid_price_tick_size")
            from decimal import ROUND_FLOOR, Decimal

            tick_d = Decimal(str(intent.price_tick_size))
            stop_d = (Decimal(str(raw_stop)) / tick_d).to_integral_value(rounding=ROUND_FLOOR) * tick_d
            hard_stop_price = float(stop_d)
        else:
            hard_stop_price = round(raw_stop, 8)
        if not math.isfinite(hard_stop_price) or hard_stop_price <= 0.0:
            return OrderApproval(approved=False, reason="non_positive_or_non_finite_hard_stop_price")

        ttl_deadline = now_utc + timedelta(minutes=intent.ttl_minutes)
        intent_hash = compute_intent_hash(intent)
        token = secrets.token_urlsafe(16)
        expires_at = now_utc + timedelta(seconds=self.limits.approval_ttl_sec)

        # Atomically bind token + reserve exposure so concurrent stale snapshots cannot over-allocate
        self._pending_approvals[token] = _PendingApproval(
            token=token,
            intent_hash=intent_hash,
            symbol=intent.symbol.upper().strip(),
            notional_usdt=intent.notional_usdt,
            expires_at_utc=expires_at,
            consumed=False,
        )
        self.correlation_guard.reserve_exposure(
            reservation_id=token,
            symbol=intent.symbol,
            notional_usdt=intent.notional_usdt,
            now_utc=now_utc,
            ttl_sec=self.limits.approval_ttl_sec,
        )

        return OrderApproval(
            approved=True,
            reason="approved",
            hard_stop_price=hard_stop_price,
            ttl_deadline_utc=ttl_deadline,
            approval_token=token,
            intent_hash=intent_hash,
            approval_expires_at_utc=expires_at,
        )

    def consume_approval(
        self,
        approval_token: str,
        intent: EntryOrderIntent,
        now_utc: datetime,
        *,
        exchange_leverage: int | None = None,
        exchange_margin_type: str | None = None,
    ) -> tuple[bool, str]:
        """
        Single-use consumption verifying:
          - token exists and has not been consumed before
          - token has not expired
          - intent matches exact SHA-256 intent_hash approved by validate_entry()
          - exchange-reported leverage/margin_type (when provided) strictly match 1x ISOLATED
        """
        if now_utc.tzinfo is None:
            now_utc = now_utc.replace(tzinfo=timezone.utc)

        rec = self._pending_approvals.get(approval_token)
        if rec is None:
            return False, "unknown_approval_token"
        if rec.consumed:
            return False, "approval_token_already_consumed"
        if now_utc > rec.expires_at_utc:
            rec.consumed = True
            self.correlation_guard.release_reservation(approval_token)
            return False, "approval_token_expired"

        try:
            actual_hash = compute_intent_hash(intent)
        except (ValueError, TypeError):
            return False, "non_finite_intent_on_consume"
        if actual_hash != rec.intent_hash:
            return False, "intent_hash_mismatch_after_approval"

        if exchange_leverage is not None and int(exchange_leverage) != self.limits.required_leverage:
            return False, f"exchange_leverage_mismatch (got {exchange_leverage}x, required {self.limits.required_leverage}x)"
        if exchange_margin_type is not None and exchange_margin_type.upper().strip() != self.limits.required_margin_type:
            return False, f"exchange_margin_type_mismatch (got {exchange_margin_type}, required {self.limits.required_margin_type})"

        rec.consumed = True
        self.correlation_guard.release_reservation(approval_token)
        return True, "ok"

    @staticmethod
    def is_ttl_expired(ttl_deadline_utc: datetime, now_utc: datetime) -> bool:
        if ttl_deadline_utc.tzinfo is None:
            ttl_deadline_utc = ttl_deadline_utc.replace(tzinfo=timezone.utc)
        if now_utc.tzinfo is None:
            now_utc = now_utc.replace(tzinfo=timezone.utc)
        return now_utc >= ttl_deadline_utc
