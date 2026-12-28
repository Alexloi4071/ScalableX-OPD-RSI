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
import hmac
import json
import math
import secrets
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from enum import Enum
from pathlib import Path
from typing import Any, Callable, Mapping, Protocol

import yaml

from trading.harness.correlation_guard import CorrelationGuard, CorrelationLimits
from trading.harness.kelly_guard import (
    KellyGuard,
    KellyLimits,
    require_finite_float,
    require_int_in_range,
    validate_finite_yaml_tree,
)


HARDCODED_REQUIRED_LEVERAGE = 1
HARDCODED_REQUIRED_MARGIN_TYPE = "ISOLATED"
REQUIRED_PERPETUAL_RISK_ACKS = frozenset(
    {
        "dynamic_funding_rate_1h_to_8h",
        "mark_price_basis_and_liquidation_mechanism",
        "not_equivalent_to_spot",
    }
)


class ExecutionMode(Enum):
    """Typed execution mode separating paper/sandbox from real-capital live paths (no string spoofing)."""

    SANDBOX = "sandbox"
    LIVE_CANARY = "live_canary"
    LIVE_PRODUCTION = "live_production"

    @property
    def is_live(self) -> bool:
        return self in (ExecutionMode.LIVE_CANARY, ExecutionMode.LIVE_PRODUCTION)


@dataclass(frozen=True)
class ExchangeAccountMode:
    symbol: str
    leverage: int
    margin_type: str  # normalized uppercase: "ISOLATED" | "CROSSED" | ...


class ExchangeModeVerifier(Protocol):
    """Read-only verifier querying authoritative exchange leverage & marginType for a symbol."""

    def verify_symbol_mode(self, symbol: str) -> ExchangeAccountMode:
        ...


class SandboxModeVerifier:
    """Explicit verifier permitted ONLY in ExecutionMode.SANDBOX (rejected in LIVE_* modes)."""

    def verify_symbol_mode(self, symbol: str) -> ExchangeAccountMode:
        return ExchangeAccountMode(
            symbol=symbol.upper().strip(),
            leverage=HARDCODED_REQUIRED_LEVERAGE,
            margin_type=HARDCODED_REQUIRED_MARGIN_TYPE,
        )


def _default_readonly_http_get(
    method: str,
    url: str,
    headers: Mapping[str, str],
    timeout_sec: float,
) -> Any:
    req = urllib.request.Request(url=url, method=method.upper(), headers=dict(headers))
    try:
        with urllib.request.urlopen(req, timeout=timeout_sec) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
            return type("_Resp", (), {"status_code": int(resp.status), "body": json.loads(raw) if raw else {}})()
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode("utf-8", errors="replace")
        try:
            body = json.loads(raw) if raw else {"msg": str(exc)}
        except json.JSONDecodeError:
            body = {"msg": raw or str(exc)}
        return type("_Resp", (), {"status_code": int(exc.code), "body": body})()


ALLOWED_LIVE_BINANCE_FUTURES_REST_URLS = frozenset(
    {
        "https://fapi.binance.com",
    }
)
ALLOWED_TESTNET_BINANCE_FUTURES_REST_URLS = frozenset(
    {
        "https://testnet.binancefuture.com",
    }
)
ALLOWED_BINANCE_FUTURES_REST_URLS = (
    ALLOWED_LIVE_BINANCE_FUTURES_REST_URLS | ALLOWED_TESTNET_BINANCE_FUTURES_REST_URLS
)


class BinanceFuturesModeVerifier:
    """
    Authoritative read-only Binance USDS-M verifier querying GET /fapi/v2/positionRisk
    to confirm live account leverage == 1 and marginType == ISOLATED before order consumption.
    Fail-closed on HTTP error, timeout, missing symbol, or missing/malformed leverage/marginType.
    Immutable & final (#18): subclassing and post-init attribute mutation (`_transport`, etc.) are forbidden.
    """

    def __init_subclass__(cls, **kwargs: Any) -> None:
        raise TypeError(
            f"Subclassing BinanceFuturesModeVerifier is forbidden (immutable harness security; attempted {cls.__name__!r})"
        )

    def __init__(
        self,
        api_key: str,
        api_secret: str,
        *,
        base_url: str = "https://fapi.binance.com",
        timeout_sec: float = 5.0,
        transport: Callable[[str, str, Mapping[str, str], float], Any] = _default_readonly_http_get,
        clock_ms: Callable[[], int] | None = None,
    ) -> None:
        if not api_key.strip() or not api_secret.strip():
            raise ValueError("BinanceFuturesModeVerifier requires non-empty api_key and api_secret")
        norm_url = str(base_url).rstrip("/")
        if norm_url not in ALLOWED_BINANCE_FUTURES_REST_URLS:
            raise ValueError(
                f"Disallowed BinanceFuturesModeVerifier base_url={base_url!r}; "
                f"allowed={sorted(ALLOWED_BINANCE_FUTURES_REST_URLS)}"
            )
        object.__setattr__(self, "api_key", api_key.strip())
        object.__setattr__(self, "api_secret", api_secret.strip())
        object.__setattr__(self, "base_url", norm_url)
        object.__setattr__(self, "timeout_sec", float(timeout_sec))
        object.__setattr__(self, "_transport", transport)
        object.__setattr__(self, "_clock_ms", clock_ms or (lambda: int(time.time() * 1000)))
        object.__setattr__(self, "_frozen", True)

    def __setattr__(self, name: str, value: Any) -> None:
        raise AttributeError(
            f"BinanceFuturesModeVerifier is immutable; cannot mutate attribute {name!r} (#18)"
        )

    def __delattr__(self, name: str) -> None:
        raise AttributeError(
            f"BinanceFuturesModeVerifier is immutable; cannot delete attribute {name!r} (#18)"
        )

    @property
    def uses_authoritative_transport(self) -> bool:
        return (
            object.__getattribute__(self, "_transport") is _default_readonly_http_get
            and object.__getattribute__(self, "base_url") in ALLOWED_LIVE_BINANCE_FUTURES_REST_URLS
        )

    def verify_symbol_mode(self, symbol: str) -> ExchangeAccountMode:
        sym = symbol.upper().strip()
        params = [
            ("symbol", sym),
            ("timestamp", str(self._clock_ms())),
            ("recvWindow", "5000"),
        ]
        qs = urllib.parse.urlencode(params)
        sig = hmac.new(self.api_secret.encode("utf-8"), qs.encode("utf-8"), hashlib.sha256).hexdigest()
        url = f"{self.base_url}/fapi/v2/positionRisk?{qs}&signature={sig}"
        resp = self._transport("GET", url, {"X-MBX-APIKEY": self.api_key}, self.timeout_sec)
        status_code = int(getattr(resp, "status_code", 0))
        body = getattr(resp, "body", None)
        if status_code != 200 or not isinstance(body, list):
            raise RuntimeError(f"positionRisk query failed (status={status_code}, body={body!r})")
        matched = None
        for row in body:
            if isinstance(row, dict) and str(row.get("symbol", "")).upper().strip() == sym:
                matched = row
                break
        if matched is None:
            raise RuntimeError(f"positionRisk response missing symbol={sym!r}")
        raw_lev = matched.get("leverage")
        raw_margin = matched.get("marginType")
        if raw_lev is None or raw_lev == "" or raw_margin is None or str(raw_margin).strip() == "":
            raise RuntimeError(f"positionRisk response missing leverage/marginType for {sym!r}: {matched!r}")
        lev = int(raw_lev)
        margin_norm = str(raw_margin).upper().strip()
        if margin_norm == "CROSS":
            margin_norm = "CROSSED"
        return ExchangeAccountMode(symbol=sym, leverage=lev, margin_type=margin_norm)

    @classmethod
    def from_env(
        cls,
        *,
        base_url: str = "https://fapi.binance.com",
        timeout_sec: float = 5.0,
    ) -> "BinanceFuturesModeVerifier":
        """Production factory building a live Binance USDS-M read-only mode verifier from environment keys."""
        import os

        api_key = os.environ.get("BINANCE_API_KEY", "").strip()
        api_secret = os.environ.get("BINANCE_API_SECRET", "").strip()
        if not api_key or not api_secret:
            raise ValueError(
                "Live ExchangeModeVerifier unavailable: BinanceFuturesModeVerifier.from_env requires "
                "BINANCE_API_KEY and BINANCE_API_SECRET"
            )
        return cls(api_key=api_key, api_secret=api_secret, base_url=base_url, timeout_sec=timeout_sec)


def _validate_live_exchange_verifier(exchange_verifier: Any) -> None:
    """
    Fail-closed live verifier authenticity gate (#18):
      - Exact class `BinanceFuturesModeVerifier` (no subclasses, duck stubs, None, or SandboxModeVerifier).
      - Exact authoritative `_default_readonly_http_get` transport (no fake `transport=` or `_transport` mutation).
      - Official Binance Futures MAINNET HTTPS `base_url` ONLY (`https://fapi.binance.com`; testnet URL forbidden!).
      - No instance-level shadowing of `verify_symbol_mode`.
    """
    if type(exchange_verifier) is not BinanceFuturesModeVerifier:
        raise ValueError(
            "Live/production OrderGuard requires an exact BinanceFuturesModeVerifier instance "
            f"(got {type(exchange_verifier).__name__}); subclasses, None, SandboxModeVerifier, "
            "and duck-typed stubs are forbidden."
        )
    inst_dict = object.__getattribute__(exchange_verifier, "__dict__")
    if "verify_symbol_mode" in inst_dict:
        raise ValueError(
            "Live/production OrderGuard rejected BinanceFuturesModeVerifier with shadowed verify_symbol_mode"
        )
    if inst_dict.get("_transport") is not _default_readonly_http_get:
        raise ValueError(
            "Live/production OrderGuard requires BinanceFuturesModeVerifier using the authoritative "
            "read-only HTTP transport (custom/fake transport is forbidden in live mode)."
        )
    if inst_dict.get("base_url") not in ALLOWED_LIVE_BINANCE_FUTURES_REST_URLS:
        raise ValueError(
            f"Live/production OrderGuard rejected non-mainnet verifier base_url={inst_dict.get('base_url')!r} "
            f"(allowed mainnet only: {sorted(ALLOWED_LIVE_BINANCE_FUTURES_REST_URLS)}; #18)"
        )


BENCHMARK_ONLY_SYMBOLS = frozenset({"BTCUSDT"})


HARD_MAX_HARD_STOP_PCT: float = 0.025
HARD_MAX_TTL_MINUTES: int = 240
HARD_MAX_APPROVAL_TTL_SEC: float = 15.0


@dataclass(frozen=True)
class OrderGuardLimits:
    required_leverage: int = HARDCODED_REQUIRED_LEVERAGE
    required_margin_type: str = HARDCODED_REQUIRED_MARGIN_TYPE
    default_hard_stop_pct: float = 0.025
    max_ttl_minutes: int = 240
    approval_ttl_sec: float = 15.0
    min_notional_usdt: float = 5.0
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
        if type(self.live_capital_unlocked) is not bool:
            raise ValueError(
                f"Immutable harness violation: live_capital_unlocked must be strictly bool "
                f"(got {type(self.live_capital_unlocked).__name__})"
            )
        require_finite_float(
            "default_hard_stop_pct",
            self.default_hard_stop_pct,
            min_value=0.0,
            max_value=HARD_MAX_HARD_STOP_PCT,
            strict_min=True,
        )
        require_int_in_range("max_ttl_minutes", self.max_ttl_minutes, min_value=1, max_value=HARD_MAX_TTL_MINUTES)
        require_finite_float(
            "approval_ttl_sec",
            self.approval_ttl_sec,
            min_value=0.0,
            max_value=HARD_MAX_APPROVAL_TTL_SEC,
            strict_min=True,
        )
        require_finite_float("min_notional_usdt", self.min_notional_usdt, min_value=0.0, strict_min=True)

    @classmethod
    def from_yaml(cls, path: Path | str = "config/risk_limits.yaml") -> "OrderGuardLimits":
        raw = yaml.safe_load(Path(path).read_text(encoding="utf-8"))
        validate_finite_yaml_tree(raw, source=str(path))
        acct = raw["account"]
        rlb = raw["rollout_and_loss_budget"]

        lev = require_int_in_range("account.leverage", acct["leverage"], min_value=1)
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

        # S1-1: Missing field or any non-bool value (e.g. string "true", int 1, None) MUST be treated as False!
        raw_live = auth.get("live_capital_unlocked", False)
        live_unlocked = raw_live if type(raw_live) is bool else False

        return cls(
            required_leverage=lev,
            required_margin_type=margin,
            default_hard_stop_pct=require_finite_float(
                "rollout_and_loss_budget.default_hard_stop_pct",
                rlb["default_hard_stop_pct"],
                min_value=0.0,
                max_value=HARD_MAX_HARD_STOP_PCT,
                strict_min=True,
            ),
            max_ttl_minutes=require_int_in_range(
                "rollout_and_loss_budget.max_ttl_minutes",
                rlb.get("max_ttl_minutes", HARD_MAX_TTL_MINUTES),
                min_value=1,
                max_value=HARD_MAX_TTL_MINUTES,
            ),
            approval_ttl_sec=require_finite_float(
                "rollout_and_loss_budget.approval_ttl_sec",
                rlb.get("approval_ttl_sec", HARD_MAX_APPROVAL_TTL_SEC),
                min_value=0.0,
                max_value=HARD_MAX_APPROVAL_TTL_SEC,
                strict_min=True,
            ),
            product_type=product_type,
            live_capital_unlocked=live_unlocked,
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
    execution_mode: ExecutionMode | None = None

    @property
    def notional_usdt(self) -> float:
        return self.limit_price * self.qty


def compute_intent_hash(intent: EntryOrderIntent) -> str:
    """Compute canonical SHA-256 fingerprint binding every order field (including execution_mode) to its approval token."""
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
        "execution_mode": intent.execution_mode.value if isinstance(intent.execution_mode, ExecutionMode) else None,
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
    execution_mode: ExecutionMode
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
    """
    Central fail-closed immutable pre-trade harness gate:
      - Typed ExecutionMode enforcing live_capital_unlocked in BOTH validate_entry() and consume_approval().
      - Mandatory real ExchangeModeVerifier in live/production paths (no silent None skip).
      - Intent-bound single-use approval tokens with exposure reservation.
    """

    def __init__(
        self,
        kelly_guard: KellyGuard,
        correlation_guard: CorrelationGuard,
        limits: OrderGuardLimits | None = None,
        harness_hash: str | None = None,
        *,
        execution_mode: ExecutionMode = ExecutionMode.SANDBOX,
        exchange_verifier: ExchangeModeVerifier | None = None,
    ) -> None:
        if not isinstance(execution_mode, ExecutionMode):
            raise TypeError(
                f"execution_mode must be an ExecutionMode enum member (got {execution_mode!r}); "
                "caller-supplied strings are forbidden."
            )
        if execution_mode.is_live:
            _validate_live_exchange_verifier(exchange_verifier)
        self.kelly_guard = kelly_guard
        self.correlation_guard = correlation_guard
        self.limits = limits or OrderGuardLimits()
        self.harness_hash = harness_hash or compute_harness_hash()
        self.execution_mode = execution_mode
        self.exchange_verifier: ExchangeModeVerifier = (
            exchange_verifier if exchange_verifier is not None else SandboxModeVerifier()
        )
        self._pending_approvals: dict[str, _PendingApproval] = {}

    @classmethod
    def from_config(
        cls,
        risk_limits_path: Path | str = "config/risk_limits.yaml",
        db_path: Path | str | None = None,
        *,
        require_fresh_btc_feed: bool = True,
        execution_mode: ExecutionMode = ExecutionMode.SANDBOX,
        exchange_verifier: ExchangeModeVerifier | None = None,
        registry_path: Path | str | None = None,
    ) -> "OrderGuard":
        if db_path is None:
            raise ValueError(
                "OrderGuard.from_config requires a persistent db_path (SQLite WAL); "
                "ephemeral in-memory mode is forbidden."
            )
        k_limits = KellyLimits.from_yaml(risk_limits_path)
        c_limits = CorrelationLimits.from_yaml(risk_limits_path)
        o_limits = OrderGuardLimits.from_yaml(risk_limits_path)
        eff_verifier = exchange_verifier
        if execution_mode.is_live and eff_verifier is None:
            eff_verifier = BinanceFuturesModeVerifier.from_env()
        return cls(
            kelly_guard=KellyGuard(
                k_limits,
                db_path=db_path,
                registry_path=registry_path,
                require_live_execution_mode=execution_mode.is_live,
                execution_mode=execution_mode.value,
            ),
            correlation_guard=CorrelationGuard(
                c_limits,
                db_path=db_path,
                require_fresh_btc_feed=require_fresh_btc_feed,
            ),
            limits=o_limits,
            harness_hash=compute_harness_hash(risk_limits_path=risk_limits_path),
            execution_mode=execution_mode,
            exchange_verifier=eff_verifier,
        )

    def _check_live_capital_gate(self, intent: EntryOrderIntent) -> tuple[bool, str]:
        if intent.execution_mode is not None:
            if not isinstance(intent.execution_mode, ExecutionMode):
                return False, "invalid_execution_mode_type_fail_closed"
            if intent.execution_mode != self.execution_mode:
                return (
                    False,
                    f"execution_mode_mismatch (intent={intent.execution_mode.value}, guard={self.execution_mode.value})",
                )
        if self.execution_mode.is_live or (
            isinstance(intent.execution_mode, ExecutionMode) and intent.execution_mode.is_live
        ):
            if self.limits.live_capital_unlocked is not True:
                return (
                    False,
                    "live_capital_locked: product_authorization.live_capital_unlocked is not strictly True",
                )
        return True, "ok"

    def record_partial_fill(
        self,
        approval_token: str,
        filled_notional_usdt: float,
        now_utc: datetime,
    ) -> float:
        """
        Reduce resting exposure reservation by filled_notional_usdt after a partial/full fill.
        Resting remainder stays reserved until order reaches terminal state (fully filled or canceled).
        """
        return self.correlation_guard.record_partial_fill(
            reservation_id=approval_token,
            filled_notional_usdt=filled_notional_usdt,
            now_utc=now_utc,
        )

    def release_reservation(
        self,
        approval_token: str,
        *,
        reason: str = "order_canceled",
        now_utc: datetime | None = None,
    ) -> None:
        """Release an unused or canceled approval reservation and persist audit record."""
        rec = self._pending_approvals.get(approval_token)
        if rec is not None:
            rec.consumed = True
        self.correlation_guard.release_reservation(
            approval_token,
            reason=reason,
            now_utc=now_utc,
        )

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

        # -1. S1-1: Real-capital hard lock check (fail-closed)
        live_ok, live_reason = self._check_live_capital_gate(intent)
        if not live_ok:
            return OrderApproval(approved=False, reason=live_reason)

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

        # 0b. S6-6: Forbid entries on benchmark-only symbols (e.g. BTCUSDT)
        sym_norm = intent.symbol.upper().strip()
        if sym_norm in BENCHMARK_ONLY_SYMBOLS:
            return OrderApproval(
                approved=False,
                reason=f"benchmark_only_symbol_entry_forbidden ({sym_norm})",
            )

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

        # 2. Enforce BUY side + Post-Only (GTX) + positive price/qty + min_notional_usdt
        if intent.side.upper() != "BUY":
            return OrderApproval(approved=False, reason=f"v1_only_allows_buy_entries (got {intent.side})")
        if not intent.post_only:
            return OrderApproval(approved=False, reason="post_only_required_for_entry_orders")
        if intent.limit_price <= 0.0 or intent.qty <= 0.0:
            return OrderApproval(approved=False, reason="price_and_qty_must_be_positive")
        if intent.notional_usdt < self.limits.min_notional_usdt - 1e-9:
            return OrderApproval(
                approved=False,
                reason=f"order_below_min_notional ({intent.notional_usdt:.4f} < {self.limits.min_notional_usdt:.4f})",
            )

        # 3. Enforce non-cancellable TTL bounds
        if not isinstance(intent.ttl_minutes, int) or intent.ttl_minutes <= 0 or intent.ttl_minutes > self.limits.max_ttl_minutes:
            return OrderApproval(
                approved=False,
                reason=f"invalid_ttl_minutes ({intent.ttl_minutes}, allowed 1..{self.limits.max_ttl_minutes})",
            )

        # 4. Compute & validate hard_stop_pct & hard_stop_price BEFORE reserving exposure
        stop_pct = intent.hard_stop_pct if intent.hard_stop_pct is not None else self.limits.default_hard_stop_pct
        if not math.isfinite(stop_pct) or stop_pct <= 0.0 or stop_pct > self.limits.default_hard_stop_pct:
            return OrderApproval(
                approved=False,
                reason=f"invalid_or_non_finite_hard_stop_pct ({stop_pct}, max={self.limits.default_hard_stop_pct:.4f})",
            )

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

        # 5. Enforce single-order notional cap via KellyGuard (and Stage 2 LIVE_CANARY hard cap $20)
        k_ok, k_reason = self.kelly_guard.check_order_notional(intent.notional_usdt)
        if not k_ok:
            return OrderApproval(approved=False, reason=k_reason)
        if self.execution_mode == ExecutionMode.LIVE_CANARY and intent.notional_usdt > self.kelly_guard.limits.canary_order_usdt + 1e-9:
            return OrderApproval(
                approved=False,
                reason=f"live_canary_order_exceeds_stage2_cap ({intent.notional_usdt:.2f} > {self.kelly_guard.limits.canary_order_usdt:.2f})",
            )

        ttl_deadline = now_utc + timedelta(minutes=intent.ttl_minutes)
        intent_hash = compute_intent_hash(intent)
        token = secrets.token_urlsafe(16)
        expires_at = now_utc + timedelta(seconds=self.limits.approval_ttl_sec)

        # 6. S5-1: Atomically check concurrency + total exposure (+ resting + DB reservations)
        #    AND reserve exposure under cross-process OS lock + SQLite BEGIN IMMEDIATE.
        c_res = self.correlation_guard.check_and_reserve_entry(
            reservation_id=token,
            symbol=intent.symbol,
            new_notional_usdt=intent.notional_usdt,
            active_positions_notional=active_positions_notional,
            resting_orders_notional=resting_orders_notional,
            equity_usdt=equity_usdt,
            now_utc=now_utc,
            ttl_sec=self.limits.approval_ttl_sec,
        )
        if not c_res.allowed:
            return OrderApproval(approved=False, reason=c_res.reason)

        self._pending_approvals[token] = _PendingApproval(
            token=token,
            intent_hash=intent_hash,
            symbol=intent.symbol.upper().strip(),
            notional_usdt=intent.notional_usdt,
            expires_at_utc=expires_at,
            execution_mode=self.execution_mode,
            consumed=False,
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
          - live_capital_unlocked gate (defense-in-depth in consume path)
          - token exists, unconsumed, unexpired, and matches exact SHA-256 intent_hash
          - authoritative ExchangeModeVerifier confirms live exchange leverage == 1 and marginType == ISOLATED
            (fail-closed on timeout, exception, missing fields, or mismatch)
        S5-1: On success, transitions exposure reservation to CONSUMED_RESTING (does NOT release it)
        so resting/partial-fill remainder stays counted until order reaches terminal state.
        """
        if now_utc.tzinfo is None:
            now_utc = now_utc.replace(tzinfo=timezone.utc)

        # S1-1 defense-in-depth: re-verify live capital lock on consume
        if self.execution_mode.is_live or (
            isinstance(intent.execution_mode, ExecutionMode) and intent.execution_mode.is_live
        ):
            if self.limits.live_capital_unlocked is not True:
                self.release_reservation(approval_token, reason="live_capital_locked", now_utc=now_utc)
                return (
                    False,
                    "live_capital_locked: product_authorization.live_capital_unlocked is not strictly True",
                )

        rec = self._pending_approvals.get(approval_token)
        if rec is None:
            return False, "unknown_approval_token"
        if rec.consumed:
            return False, "approval_token_already_consumed"
        if now_utc > rec.expires_at_utc:
            rec.consumed = True
            self.correlation_guard.expire_stale_reservations(now_utc)
            self.correlation_guard.release_reservation(
                approval_token, reason="approval_token_expired", now_utc=now_utc
            )
            return False, "approval_token_expired"
        if rec.execution_mode != self.execution_mode:
            self.release_reservation(approval_token, reason="execution_mode_changed", now_utc=now_utc)
            return False, "execution_mode_changed_after_approval"

        try:
            actual_hash = compute_intent_hash(intent)
        except (ValueError, TypeError):
            return False, "non_finite_intent_on_consume"
        if actual_hash != rec.intent_hash:
            return False, "intent_hash_mismatch_after_approval"

        # S1-3 / #18: Mandatory authoritative BinanceFuturesModeVerifier in live mode (fail-closed against stubs/fake transport)
        if self.execution_mode.is_live:
            try:
                _validate_live_exchange_verifier(self.exchange_verifier)
            except ValueError as exc:
                self.release_reservation(approval_token, reason="untrusted_verifier_forbidden", now_utc=now_utc)
                return False, f"exchange_mode_verification_failed: {exc}"
        try:
            if self.execution_mode.is_live:
                verified = BinanceFuturesModeVerifier.verify_symbol_mode(self.exchange_verifier, intent.symbol)
            else:
                verified = self.exchange_verifier.verify_symbol_mode(intent.symbol)
        except Exception as exc:
            self.release_reservation(approval_token, reason="exchange_verifier_error", now_utc=now_utc)
            return False, f"exchange_mode_verification_failed: {type(exc).__name__}: {exc}"

        if str(verified.symbol).upper().strip() != intent.symbol.upper().strip():
            self.release_reservation(approval_token, reason="exchange_symbol_mismatch", now_utc=now_utc)
            return (
                False,
                f"exchange_symbol_mismatch (verified={verified.symbol!r}, expected={intent.symbol!r})",
            )
        if int(verified.leverage) != self.limits.required_leverage or int(verified.leverage) != int(intent.leverage):
            self.release_reservation(approval_token, reason="exchange_leverage_mismatch", now_utc=now_utc)
            return (
                False,
                f"exchange_leverage_mismatch (verified={verified.leverage}x, required={self.limits.required_leverage}x)",
            )
        if (
            str(verified.margin_type).upper().strip() != self.limits.required_margin_type
            or str(verified.margin_type).upper().strip() != intent.margin_type.upper().strip()
        ):
            self.release_reservation(approval_token, reason="exchange_margin_type_mismatch", now_utc=now_utc)
            return (
                False,
                f"exchange_margin_type_mismatch (verified={verified.margin_type}, required={self.limits.required_margin_type})",
            )

        # Also enforce any explicitly supplied override checks (never relax)
        if exchange_leverage is not None and int(exchange_leverage) != self.limits.required_leverage:
            return False, f"exchange_leverage_mismatch (got {exchange_leverage}x, required {self.limits.required_leverage}x)"
        if exchange_margin_type is not None and exchange_margin_type.upper().strip() != self.limits.required_margin_type:
            return False, f"exchange_margin_type_mismatch (got {exchange_margin_type}, required {self.limits.required_margin_type})"

        rec.consumed = True
        order_exp = now_utc + timedelta(minutes=int(intent.ttl_minutes))
        self.correlation_guard.mark_reservation_consumed(
            approval_token,
            now_utc=now_utc,
            order_expires_at_utc=order_exp,
        )
        return True, "ok"

    @staticmethod
    def is_ttl_expired(ttl_deadline_utc: datetime, now_utc: datetime) -> bool:
        if ttl_deadline_utc.tzinfo is None:
            ttl_deadline_utc = ttl_deadline_utc.replace(tzinfo=timezone.utc)
        if now_utc.tzinfo is None:
            now_utc = now_utc.replace(tzinfo=timezone.utc)
        return now_utc >= ttl_deadline_utc
