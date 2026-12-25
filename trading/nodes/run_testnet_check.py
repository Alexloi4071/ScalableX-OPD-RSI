"""
Stage 2 臨轉真錢前 1 日驗收腳本：Binance Futures Testnet API 行為核對 (trading/nodes/run_testnet_check.py)

鐵律（GEMINI.md §7.1 & PROGRESS.md §2.4）：
  - 嚴禁使用 Testnet 行情跑策略研究、回測或復盤（Testnet 盤口與強平流為假數據）。
  - 本腳本僅限臨轉微額真錢前 1 日，用於驗證 5 項真實交易所 API 行為：
      1. 強制設定 1x 槓桿 ＋ ISOLATED 逐倉（妥善處理 -4046 已是逐倉錯誤碼）。
      2. Post-Only (timeInForce=GTX) 掛單與觸價拒單（-5022 / EXPIRED）安全退檔重試，絕不轉成 Taker。
      3. 撤單（DELETE /fapi/v1/order）。
      4. 10 秒對帳端點（GET /fapi/v2/positionRisk 與 GET /fapi/v1/openOrders）。
      5. /kill 緊急全撤單＋reduceOnly 市價平倉流程驗證。
  - 硬鎖定 TESTNET_BASE_URL，拒絕指向主網 fapi.binance.com。
"""

from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import os
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from typing import Any, Callable, Mapping


TESTNET_BASE_URL = "https://testnet.binancefuture.com"


class TestnetSafetyError(ValueError):
    """Raised if caller tries to point the testnet checker at a non-testnet endpoint."""

    __test__ = False


@dataclass(frozen=True)
class HttpResponse:
    status_code: int
    body: dict[str, Any] | list[Any]


@dataclass(frozen=True)
class CheckStepResult:
    name: str
    passed: bool
    detail: str


@dataclass(frozen=True)
class TestnetCheckReport:
    __test__ = False

    symbol: str
    base_url: str
    passed: bool
    steps: tuple[CheckStepResult, ...] = field(default_factory=tuple)

    def to_dict(self) -> dict[str, Any]:
        return {
            "symbol": self.symbol,
            "base_url": self.base_url,
            "passed": self.passed,
            "steps": [{"name": s.name, "passed": s.passed, "detail": s.detail} for s in self.steps],
        }


def sign_query(params: Mapping[str, Any], api_secret: str) -> str:
    query = urllib.parse.urlencode([(k, str(v)) for k, v in params.items()])
    sig = hmac.new(api_secret.encode("utf-8"), query.encode("utf-8"), hashlib.sha256).hexdigest()
    return f"{query}&signature={sig}"


def _default_transport(
    method: str,
    url: str,
    headers: Mapping[str, str],
    timeout_sec: float = 15.0,
) -> HttpResponse:
    req = urllib.request.Request(url=url, method=method.upper(), headers=dict(headers))
    try:
        with urllib.request.urlopen(req, timeout=timeout_sec) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
            return HttpResponse(status_code=int(resp.status), body=json.loads(raw) if raw else {})
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode("utf-8", errors="replace")
        try:
            body = json.loads(raw) if raw else {"msg": str(exc)}
        except json.JSONDecodeError:
            body = {"msg": raw or str(exc)}
        return HttpResponse(status_code=int(exc.code), body=body)


class BinanceTestnetClient:
    """Minimal HMAC-SHA256 client hard-pinned to Binance USDS-M Futures Testnet."""

    def __init__(
        self,
        api_key: str,
        api_secret: str,
        *,
        base_url: str = TESTNET_BASE_URL,
        transport: Callable[[str, str, Mapping[str, str], float], HttpResponse] = _default_transport,
        clock_ms: Callable[[], int] | None = None,
    ) -> None:
        cleaned = base_url.rstrip("/")
        if "testnet.binancefuture.com" not in cleaned:
            raise TestnetSafetyError(
                f"Refusing non-testnet URL {base_url!r}; run_testnet_check.py is strictly Testnet-only."
            )
        if not api_key.strip() or not api_secret.strip():
            raise ValueError("Testnet api_key and api_secret must be non-empty")
        self.api_key = api_key.strip()
        self.api_secret = api_secret.strip()
        self.base_url = cleaned
        self._transport = transport
        self._clock_ms = clock_ms or (lambda: int(time.time() * 1000))

    def request(
        self,
        method: str,
        path: str,
        params: Mapping[str, Any] | None = None,
        *,
        signed: bool = True,
    ) -> HttpResponse:
        q: dict[str, Any] = dict(params or {})
        headers = {"X-MBX-APIKEY": self.api_key}
        if signed:
            q.setdefault("timestamp", self._clock_ms())
            q.setdefault("recvWindow", 5000)
            qs = sign_query(q, self.api_secret)
        else:
            qs = urllib.parse.urlencode([(k, str(v)) for k, v in q.items()])
        url = f"{self.base_url}{path}" + (f"?{qs}" if qs else "")
        return self._transport(method.upper(), url, headers, 15.0)


def run_testnet_acceptance_check(
    client: BinanceTestnetClient,
    *,
    symbol: str = "BTCUSDT",
    test_qty: float = 0.002,
    tick_step_pct: float = 0.02,
) -> TestnetCheckReport:
    """
    Execute the 5-step Stage 2 Binance Testnet API verification:
      1. 1x leverage + ISOLATED margin
      2. GTX Post-Only rejection (-5022 / EXPIRED) & safe step-back retry
      3. Cancel resting order
      4. Position & open-order reconciliation
      5. /kill emergency cancel-all + reduceOnly flatten check
    """
    sym = symbol.upper().strip()
    steps: list[CheckStepResult] = []

    # Step 1: Enforce 1x + ISOLATED
    r_margin = client.request("POST", "/fapi/v1/marginType", {"symbol": sym, "marginType": "ISOLATED"})
    margin_ok = r_margin.status_code == 200 or (
        isinstance(r_margin.body, dict) and r_margin.body.get("code") == -4046
    )
    r_lev = client.request("POST", "/fapi/v1/leverage", {"symbol": sym, "leverage": 1})
    lev_ok = (
        r_lev.status_code == 200
        and isinstance(r_lev.body, dict)
        and int(r_lev.body.get("leverage", 0)) == 1
    )
    steps.append(
        CheckStepResult(
            name="1x_isolated_margin",
            passed=margin_ok and lev_ok,
            detail=f"margin_rc={r_margin.status_code}, lev_rc={r_lev.status_code}, body={r_lev.body}",
        )
    )

    # Fetch current best bid/ask to construct crossing vs passive GTX prices
    r_book = client.request("GET", "/fapi/v1/ticker/bookTicker", {"symbol": sym}, signed=False)
    if r_book.status_code != 200 or not isinstance(r_book.body, dict):
        steps.append(CheckStepResult("book_ticker", False, f"Failed bookTicker: {r_book.body}"))
        return TestnetCheckReport(symbol=sym, base_url=client.base_url, passed=False, steps=tuple(steps))

    bid_px = float(r_book.body["bidPrice"])
    ask_px = float(r_book.body["askPrice"])

    # Step 2: Intentionally test GTX rejection at ask_px, then step back safely below bid_px
    r_gtx_cross = client.request(
        "POST",
        "/fapi/v1/order",
        {
            "symbol": sym,
            "side": "BUY",
            "type": "LIMIT",
            "timeInForce": "GTX",
            "quantity": f"{test_qty:.4f}",
            "price": f"{ask_px:.2f}",
        },
    )
    cross_rejected = (
        isinstance(r_gtx_cross.body, dict)
        and (
            r_gtx_cross.body.get("code") == -5022
            or str(r_gtx_cross.body.get("status", "")).upper() == "EXPIRED"
            or r_gtx_cross.status_code >= 400
        )
    )

    passive_px = round(bid_px * (1.0 - tick_step_pct), 2)
    r_gtx_passive = client.request(
        "POST",
        "/fapi/v1/order",
        {
            "symbol": sym,
            "side": "BUY",
            "type": "LIMIT",
            "timeInForce": "GTX",
            "quantity": f"{test_qty:.4f}",
            "price": f"{passive_px:.2f}",
        },
    )
    order_id = r_gtx_passive.body.get("orderId") if isinstance(r_gtx_passive.body, dict) else None
    passive_ok = r_gtx_passive.status_code == 200 and order_id is not None
    steps.append(
        CheckStepResult(
            name="gtx_reject_and_stepback_retry",
            passed=cross_rejected and passive_ok,
            detail=f"cross_rejected={cross_rejected}, passive_order_id={order_id}, passive_px={passive_px}",
        )
    )

    # Step 3: Cancel resting GTX order
    cancel_ok = False
    if order_id is not None:
        r_cancel = client.request("DELETE", "/fapi/v1/order", {"symbol": sym, "orderId": order_id})
        cancel_ok = r_cancel.status_code == 200
        cancel_detail = f"cancel_rc={r_cancel.status_code}, order_id={order_id}"
    else:
        cancel_detail = "skipped: no resting order_id"
    steps.append(CheckStepResult(name="cancel_resting_order", passed=cancel_ok, detail=cancel_detail))

    # Step 4: Reconcile positionRisk & openOrders
    r_pos = client.request("GET", "/fapi/v2/positionRisk", {"symbol": sym})
    r_open = client.request("GET", "/fapi/v1/openOrders", {"symbol": sym})
    reconcile_ok = r_pos.status_code == 200 and r_open.status_code == 200
    steps.append(
        CheckStepResult(
            name="reconcile_positions_and_open_orders",
            passed=reconcile_ok,
            detail=f"pos_rc={r_pos.status_code}, open_rc={r_open.status_code}",
        )
    )

    # Step 5: /kill flow (cancel all open orders + flatten any non-zero position with reduceOnly MARKET)
    r_kill_cancel = client.request("DELETE", "/fapi/v1/allOpenOrders", {"symbol": sym})
    flatten_ok = True
    flattened_qty = 0.0
    if isinstance(r_pos.body, list):
        for p in r_pos.body:
            amt = float(p.get("positionAmt", 0.0))
            if abs(amt) > 1e-12:
                close_side = "SELL" if amt > 0 else "BUY"
                flattened_qty = abs(amt)
                r_flat = client.request(
                    "POST",
                    "/fapi/v1/order",
                    {
                        "symbol": sym,
                        "side": close_side,
                        "type": "MARKET",
                        "reduceOnly": "true",
                        "quantity": f"{flattened_qty:.4f}",
                    },
                )
                flatten_ok = flatten_ok and (r_flat.status_code == 200)
    kill_ok = r_kill_cancel.status_code == 200 and flatten_ok
    steps.append(
        CheckStepResult(
            name="kill_switch_cancel_and_flatten",
            passed=kill_ok,
            detail=f"all_open_cancel_rc={r_kill_cancel.status_code}, flattened_qty={flattened_qty}",
        )
    )

    all_passed = all(s.passed for s in steps)
    return TestnetCheckReport(symbol=sym, base_url=client.base_url, passed=all_passed, steps=tuple(steps))


def main() -> None:
    parser = argparse.ArgumentParser(description="Stage 2 Binance Futures Testnet pre-live API check.")
    parser.add_argument("--symbol", default="BTCUSDT", help="Testnet symbol (default: BTCUSDT)")
    parser.add_argument("--qty", type=float, default=0.002, help="Small test quantity (default: 0.002)")
    args = parser.parse_args()

    api_key = os.environ.get("BINANCE_TESTNET_API_KEY") or os.environ.get("BINANCE_API_KEY", "")
    api_secret = os.environ.get("BINANCE_TESTNET_API_SECRET") or os.environ.get("BINANCE_API_SECRET", "")
    client = BinanceTestnetClient(api_key=api_key, api_secret=api_secret, base_url=TESTNET_BASE_URL)
    report = run_testnet_acceptance_check(client, symbol=args.symbol, test_qty=args.qty)
    print(json.dumps(report.to_dict(), indent=2, ensure_ascii=False))
    raise SystemExit(0 if report.passed else 1)


if __name__ == "__main__":
    main()
