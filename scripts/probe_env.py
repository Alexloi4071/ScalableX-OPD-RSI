"""
Phase 1 實機環境與介面探測腳本 (scripts/probe_env.py)
用途：零猜測驗證以下 5 項關鍵前置條件，並輸出 storage/phase1_probe_report.json：
  1. Python 3.13 / 64-bit / 核心依賴庫狀態（含 psutil）
  2. Nautilus Trader 1.231.0 確切版本、精度模式、Sandbox / Backtest / FillModel / Funding / Liquidation API 內省
  3. Binance USDS-M 主網 REST 連通性 (RTT、動態 Funding 週期、選幣精度；支援地區封鎖容錯)
  4. Binance USDS-M 公開 WebSocket 實時流 (L2 depth20、aggTrade、markPrice、forceOrder)
  5. Codex CLI 可達性與 `codex exec --help` 旗標探測 (預設不消耗額度；加 --test-codex-exec 可實測一次極小呼叫)
"""

from __future__ import annotations

import argparse
import asyncio
import importlib
import inspect
import json
import os
import platform
import shutil
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import aiohttp
import websockets
import yaml
from dotenv import load_dotenv


ROOT_DIR = Path(__file__).resolve().parent.parent
STORAGE_DIR = ROOT_DIR / "storage"
REPORT_PATH = STORAGE_DIR / "phase1_probe_report.json"


def section(title: str) -> None:
    print(f"\n{'=' * 72}\n  {title}\n{'=' * 72}")


def check_system_and_deps() -> dict[str, Any]:
    section("1. 系統與核心套件檢查")
    info: dict[str, Any] = {
        "os": platform.platform(),
        "machine": platform.machine(),
        "python_version": platform.python_version(),
        "python_bits": 64 if sys.maxsize > 2**32 else 32,
        "uv_path": shutil.which("uv"),
        "git_path": shutil.which("git"),
        "packages": {},
    }

    pkgs = [
        "nautilus_trader",
        "aiohttp",
        "websockets",
        "httpx",
        "duckdb",
        "pyarrow",
        "polars",
        "numpy",
        "discord",
        "pydantic",
        "yaml",
        "psutil",
    ]
    for pkg in pkgs:
        try:
            mod = importlib.import_module(pkg)
            ver = getattr(mod, "__version__", "installed")
            info["packages"][pkg] = {"ok": True, "version": str(ver)}
        except Exception as exc:
            info["packages"][pkg] = {"ok": False, "error": str(exc)}

    print(f"OS / Arch      : {info['os']} ({info['machine']}, {info['python_bits']}-bit)")
    print(f"Python         : {info['python_version']}")
    print(f"uv / git       : uv={bool(info['uv_path'])}, git={bool(info['git_path'])}")
    for k, v in info["packages"].items():
        status = f"OK ({v['version']})" if v["ok"] else f"FAIL ({v['error']})"
        print(f"  - {k:<16}: {status}")
    return info


def _safe_signature(obj: Any) -> str:
    try:
        return str(inspect.signature(obj))
    except Exception as exc:
        return f"<unavailable: {exc}>"


def inspect_nautilus_trader() -> dict[str, Any]:
    section("2. Nautilus Trader 1.231.0 確切 API 與撮合/資金費率能力探測")
    result: dict[str, Any] = {"ok": False}
    try:
        import nautilus_trader
        from nautilus_trader.model.objects import Price

        result["version"] = getattr(nautilus_trader, "__version__", "unknown")
        try:
            p = Price.from_str("0.123456789")
            result["price_precision_9_ok"] = True
            result["price_sample"] = str(p)
        except Exception as e:
            result["price_precision_9_ok"] = False
            result["price_precision_error"] = str(e)

        try:
            from nautilus_trader.core import nautilus_pyo3
            result["pyo3_available"] = True
            result["high_precision_mode"] = getattr(nautilus_pyo3, "HIGH_PRECISION", "unknown")
        except Exception:
            result["pyo3_available"] = False
            result["high_precision_mode"] = "unknown"

        sandbox_info: dict[str, Any] = {}
        for mod_path, cls_name in [
            ("nautilus_trader.adapters.sandbox.config", "SandboxExecutionClientConfig"),
            ("nautilus_trader.adapters.sandbox.execution", "SandboxExecutionClient"),
            ("nautilus_trader.backtest.models", "FillModel"),
            ("nautilus_trader.backtest.models", "LatencyModel"),
            ("nautilus_trader.backtest.models", "MakerTakerFeeModel"),
            ("nautilus_trader.backtest.node", "BacktestNode"),
            ("nautilus_trader.backtest.engine", "BacktestEngine"),
            ("nautilus_trader.backtest.config", "BacktestVenueConfig"),
            ("nautilus_trader.backtest.config", "BacktestDataConfig"),
            ("nautilus_trader.persistence.catalog", "ParquetDataCatalog"),
        ]:
            try:
                mod = importlib.import_module(mod_path)
                cls = getattr(mod, cls_name)
                entry: dict[str, Any] = {
                    "ok": True,
                    "module": mod_path,
                    "signature": _safe_signature(cls),
                }
                if cls_name == "FillModel":
                    entry["methods"] = [m for m in dir(cls) if not m.startswith("_")]
                sandbox_info[cls_name] = entry
            except Exception as e:
                sandbox_info[cls_name] = {"ok": False, "module": mod_path, "error": str(e)}
        result["sandbox_and_models"] = sandbox_info

        funding_info: dict[str, Any] = {}
        for mod_path, attr in [
            ("nautilus_trader.model.data", "FundingRateUpdate"),
            ("nautilus_trader.model.events", "PositionAdjusted"),
            ("nautilus_trader.backtest.engine", "SimulatedExchange"),
            ("nautilus_trader.backtest.engine", "OrderMatchingEngine"),
            ("nautilus_trader.adapters.binance.futures.types", "BinanceFuturesMarkPriceUpdate"),
            ("nautilus_trader.adapters.binance.common.enums", "BinanceAccountType"),
            ("nautilus_trader.adapters.binance.config", "BinanceDataClientConfig"),
        ]:
            try:
                mod = importlib.import_module(mod_path)
                obj = getattr(mod, attr)
                details: dict[str, Any] = {
                    "ok": True,
                    "module": mod_path,
                    "signature": _safe_signature(obj),
                }
                if attr == "SimulatedExchange":
                    details["funding_or_fill_methods"] = [
                        m for m in dir(obj)
                        if any(k in m.lower() for k in ("fund", "fill", "queue", "book", "fee", "latency"))
                    ]
                    details["native_funding_settlement_supported"] = any(
                        "fund" in m.lower() for m in dir(obj)
                    )
                elif attr == "OrderMatchingEngine":
                    details["fill_or_queue_methods"] = [
                        m for m in dir(obj)
                        if any(k in m.lower() for k in ("fill", "queue", "limit", "prob", "match"))
                    ]
                elif attr == "FundingRateUpdate":
                    details["public_attrs"] = [m for m in dir(obj) if not m.startswith("_")]
                funding_info[attr] = details
            except Exception as e:
                funding_info[attr] = {"ok": False, "module": mod_path, "error": str(e)}
        result["funding_and_binance_types"] = funding_info

        liq_hits: list[str] = []
        for submod in [
            "nautilus_trader.adapters.binance.futures.data",
            "nautilus_trader.adapters.binance.futures.types",
            "nautilus_trader.adapters.binance.websocket.client",
            "nautilus_trader.adapters.binance.futures.schemas.market",
        ]:
            try:
                m = importlib.import_module(submod)
                for name in dir(m):
                    low = name.lower()
                    if ("liq" in low or "forceorder" in low or "force_order" in low) and "timeinforce" not in low:
                        liq_hits.append(f"{submod}.{name}")
            except Exception:
                pass
        result["binance_liquidation_native_symbols"] = liq_hits
        result["ok"] = True

        print(f"Nautilus 版本  : {result['version']} (HIGH_PRECISION={result['high_precision_mode']})")
        for k, v in sandbox_info.items():
            sig_preview = f" sig={v['signature'][:90]}" if v["ok"] else f" err={v.get('error')}"
            print(f"  - {k:<30}: {'OK' if v['ok'] else 'MISSING'}{sig_preview}")
        for k, v in funding_info.items():
            extra = ""
            if k == "SimulatedExchange" and v["ok"]:
                extra = f" methods={v.get('funding_or_fill_methods', [])}"
            elif not v["ok"]:
                extra = f" err={v.get('error')}"
            print(f"  - {k:<30}: {'OK' if v['ok'] else 'MISSING'}{extra}")
        print(f"  - 原生 Liquidation 符號        : {liq_hits if liq_hits else '無 (由獨立 WS 錄製器直接接入 !forceOrder@arr)'}")

    except Exception as exc:
        result["error"] = str(exc)
        print(f"Nautilus Trader 探測失敗: {exc}")

    return result


async def _fetch_json_safe(
    session: aiohttp.ClientSession,
    url: str,
    proxy_url: str | None,
) -> tuple[int, Any, str | None, float]:
    t0 = time.perf_counter()
    async with session.get(url, proxy=proxy_url) as resp:
        rtt_ms = round((time.perf_counter() - t0) * 1000, 2)
        text = await resp.text()
        try:
            body = json.loads(text)
        except Exception:
            body = None
        snippet = text[:240] if body is None or resp.status != 200 else None
        return resp.status, body, snippet, rtt_ms


async def probe_binance_rest(proxy_url: str | None) -> dict[str, Any]:
    section("3. Binance USDS-M 主網 REST 探測 (延遲 / 動態 Funding 週期 / 選幣精度)")
    base = "https://fapi.binance.com"
    out: dict[str, Any] = {"ok": False, "proxy": bool(proxy_url), "geo_blocked_suspected": False}

    timeout = aiohttp.ClientTimeout(total=15)
    try:
        async with aiohttp.ClientSession(timeout=timeout) as session:
            ping_status, ping_body, ping_snip, rtt_ms = await _fetch_json_safe(
                session, f"{base}/fapi/v1/ping", proxy_url
            )
            out["ping"] = {
                "status": ping_status,
                "body": ping_body,
                "snippet": ping_snip,
                "rtt_ms": rtt_ms,
            }
            print(f"REST Ping      : status={ping_status}, body={ping_body}, RTT={rtt_ms} ms")

            if ping_status in (403, 451):
                out["geo_blocked_suspected"] = True
                out["error"] = f"HTTP {ping_status} (likely region/IP geo-block): {ping_snip}"
                print(f"  ! 偵測到地區 IP 封鎖或限制 (HTTP {ping_status})；開發期改以離線 Tardis 樣本 + Mock 測試")
                return out

            if ping_status != 200:
                out["error"] = f"Unexpected ping status {ping_status}: {ping_snip}"
                print(f"  ! REST Ping 非 200: {out['error']}")
                return out

            f_status, finfo, f_snip, _ = await _fetch_json_safe(
                session, f"{base}/fapi/v1/fundingInfo", proxy_url
            )
            interval_dist: dict[str, int] = {}
            sample_non_8h: list[dict[str, Any]] = []
            if f_status == 200 and isinstance(finfo, list):
                for item in finfo:
                    hrs = str(item.get("fundingIntervalHours", "unknown"))
                    interval_dist[hrs] = interval_dist.get(hrs, 0) + 1
                    if hrs != "8" and len(sample_non_8h) < 5:
                        sample_non_8h.append({
                            "symbol": item.get("symbol"),
                            "fundingIntervalHours": item.get("fundingIntervalHours"),
                        })
            out["funding_info"] = {
                "status": f_status,
                "total_overrides": len(finfo) if isinstance(finfo, list) else 0,
                "interval_distribution_hours": interval_dist,
                "sample_non_8h": sample_non_8h,
                "snippet": f_snip,
            }
            print(f"動態 Funding   : 共 {out['funding_info']['total_overrides']} 筆異動覆蓋（其餘預設 8h），分佈(小時)={interval_dist}")
            if sample_non_8h:
                print(f"  非 8h 範例   : {sample_non_8h}")

            ex_status, exinfo, ex_snip, _ = await _fetch_json_safe(
                session, f"{base}/fapi/v1/exchangeInfo", proxy_url
            )
            tk_status, tickers, tk_snip, _ = await _fetch_json_safe(
                session, f"{base}/fapi/v1/ticker/24hr", proxy_url
            )
            if ex_status != 200 or tk_status != 200 or not isinstance(exinfo, dict) or not isinstance(tickers, list):
                out["error"] = f"exchangeInfo={ex_status}({ex_snip}), ticker24hr={tk_status}({tk_snip})"
                print(f"  ! 選幣資料拉取失敗: {out['error']}")
                return out

            uni_cfg = yaml.safe_load((ROOT_DIR / "config/universe.yaml").read_text(encoding="utf-8"))["universe"]
            vol_map = {t["symbol"]: float(t.get("quoteVolume", 0.0)) for t in tickers if isinstance(t, dict)}
            excludes = set(uni_cfg["exclude_symbols"])

            perp_trading = 0
            precision_exceeded = 0
            volume_candidates: list[str] = []

            for s in exinfo.get("symbols", []):
                if (
                    s.get("quoteAsset") == uni_cfg["quote_asset"]
                    and s.get("contractType") == uni_cfg["contract_type"]
                    and s.get("status") == uni_cfg["status"]
                ):
                    perp_trading += 1
                    p_prec = int(s.get("pricePrecision", 0))
                    q_prec = int(s.get("quantityPrecision", 0))
                    if p_prec > uni_cfg["max_price_decimals"] or q_prec > uni_cfg["max_qty_decimals"]:
                        precision_exceeded += 1
                        continue
                    sym = s["symbol"]
                    if sym in excludes:
                        continue
                    qv = vol_map.get(sym, 0.0)
                    if uni_cfg["min_24h_quote_volume_usdt"] <= qv <= uni_cfg["max_24h_quote_volume_usdt"]:
                        volume_candidates.append(sym)

            out["universe_preview"] = {
                "total_usdt_perpetual_trading": perp_trading,
                "filtered_out_by_precision_gt_8": precision_exceeded,
                "volume_window_candidates_count": len(volume_candidates),
                "sample_candidates": volume_candidates[:10],
            }
            out["ok"] = True
            print(f"永續合約總數   : {perp_trading} (剔除精度>8位: {precision_exceeded})")
            print(f"成交額區間候選 : {len(volume_candidates)} 隻 (範例: {volume_candidates[:8]})")
    except Exception as exc:
        out["error"] = f"{type(exc).__name__}: {exc}"
        print(f"Binance REST 探測失敗: {out['error']}")

    return out


async def probe_binance_ws(duration_sec: float = 5.0) -> dict[str, Any]:
    section(f"4. Binance USDS-M 公開 WebSocket 實時流探測 ({duration_sec:.0f} 秒，2026 /public + /market 分流)")
    public_url = "wss://fstream.binance.com/public/stream"
    market_url = "wss://fstream.binance.com/market/stream"
    counts = {"depth20": 0, "aggTrade": 0, "markPrice": 0, "forceOrder": 0, "other": 0}
    sample_mark: dict[str, Any] | None = None
    sample_force: dict[str, Any] | None = None
    errors: list[str] = []
    out: dict[str, Any] = {"ok": False, "public_url": public_url, "market_url": market_url}

    async def _listen(url: str, streams: list[str], req_id: int) -> None:
        nonlocal sample_mark, sample_force
        try:
            async with websockets.connect(url, open_timeout=10, close_timeout=5) as ws:
                await ws.send(json.dumps({"method": "SUBSCRIBE", "params": streams, "id": req_id}))
                deadline = time.monotonic() + duration_sec
                while time.monotonic() < deadline:
                    remain = max(0.1, deadline - time.monotonic())
                    try:
                        raw = await asyncio.wait_for(ws.recv(), timeout=remain)
                    except asyncio.TimeoutError:
                        break
                    msg = json.loads(raw)
                    if "result" in msg and "id" in msg and "data" not in msg:
                        continue
                    stream = msg.get("stream", "")
                    data = msg.get("data", msg)
                    ev = data.get("e", "") if isinstance(data, dict) else ""
                    if "depth20" in stream or ev == "depthUpdate":
                        counts["depth20"] += 1
                    elif "aggTrade" in stream or ev == "aggTrade":
                        counts["aggTrade"] += 1
                    elif "markPrice" in stream or ev == "markPriceUpdate":
                        counts["markPrice"] += 1
                        if sample_mark is None:
                            sample_mark = {
                                "symbol": data.get("s"),
                                "markPrice": data.get("p"),
                                "fundingRate": data.get("r"),
                                "nextFundingTime": data.get("T"),
                            }
                    elif "forceOrder" in stream or ev == "forceOrder":
                        counts["forceOrder"] += 1
                        if sample_force is None:
                            o = data.get("o", {})
                            sample_force = {
                                "symbol": o.get("s"),
                                "side": o.get("S"),
                                "price": o.get("p"),
                                "qty": o.get("q"),
                            }
                    else:
                        counts["other"] += 1
        except Exception as exc:
            errors.append(f"{url}: {type(exc).__name__}: {exc}")

    await asyncio.gather(
        _listen(public_url, ["btcusdt@depth20@100ms"], req_id=1),
        _listen(market_url, ["btcusdt@aggTrade", "btcusdt@markPrice@1s", "!forceOrder@arr"], req_id=2),
    )

    out["counts"] = counts
    out["sample_markPrice"] = sample_mark
    out["sample_forceOrder"] = sample_force
    if errors:
        out["errors"] = errors
    out["ok"] = counts["depth20"] > 0 and counts["aggTrade"] > 0 and counts["markPrice"] > 0
    print(f"5 秒接收筆數   : {counts}")
    print(f"markPrice 範例 : {sample_mark}")
    print(f"forceOrder範例 : {sample_force or '5 秒內暫無全市場強平 (正常現象，行情平靜時較少)'}")
    if errors:
        print(f"WebSocket 錯誤 : {errors}")

    return out


def probe_codex_cli(run_live_exec: bool) -> dict[str, Any]:
    section("5. Codex CLI 可達性與 exec --help 旗標探測")
    codex_path = shutil.which("codex")
    out: dict[str, Any] = {
        "codex_path": codex_path,
        "env_flags": {
            "OPENAI_BASE_URL_set": bool(os.environ.get("OPENAI_BASE_URL")),
            "OPENAI_API_KEY_set": bool(os.environ.get("OPENAI_API_KEY")),
            "CODEX_API_KEY_set": bool(os.environ.get("CODEX_API_KEY")),
            "CODEX_HOME_set": bool(os.environ.get("CODEX_HOME")),
        },
        "version_ok": False,
        "live_exec_tested": run_live_exec,
    }

    if not codex_path:
        print("未在 PATH 中找到 codex（Remote Devbox 預期狀態；開發期以 Mock 單元測試驗證，拉回本地 Windows 後再實測）。")
        return out

    try:
        ver_proc = subprocess.run(
            [codex_path, "--version"],
            capture_output=True,
            text=True,
            timeout=15,
            shell=False,
        )
        out["version_ok"] = ver_proc.returncode == 0
        out["version_stdout"] = ver_proc.stdout.strip()
        out["version_stderr"] = ver_proc.stderr.strip()
        print(f"Codex 路徑     : {codex_path}")
        print(f"Codex 版本     : {out['version_stdout'] or out['version_stderr']}")
        print(f"環境變數狀態   : {out['env_flags']} (僅檢查有無設定，不顯示金鑰)")

        help_proc = subprocess.run(
            [codex_path, "exec", "--help"],
            capture_output=True,
            text=True,
            timeout=15,
            shell=False,
        )
        out["exec_help_ok"] = help_proc.returncode == 0
        out["exec_help_stdout"] = help_proc.stdout.strip()
    except Exception as exc:
        out["version_error"] = str(exc)
        print(f"讀取 Codex 版本失敗: {exc}")
        return out

    if run_live_exec:
        print("正在執行一次極簡 codex exec 實測 (read-only sandbox，驗證中轉 API 連通性)...")
        try:
            cmd = [
                codex_path,
                "exec",
                "--sandbox",
                "read-only",
                "Reply with exactly two letters: OK",
            ]
            t0 = time.perf_counter()
            exec_proc = subprocess.run(
                cmd,
                cwd=str(ROOT_DIR),
                capture_output=True,
                text=True,
                timeout=60,
                encoding="utf-8",
                errors="replace",
            )
            elapsed = round(time.perf_counter() - t0, 2)
            out["live_exec"] = {
                "returncode": exec_proc.returncode,
                "elapsed_sec": elapsed,
                "stdout_preview": exec_proc.stdout.strip()[:400],
                "stderr_preview": exec_proc.stderr.strip()[:400],
            }
            print(f"codex exec 結果: rc={exec_proc.returncode}, 耗時={elapsed}s")
            print(f"stdout 預覽    : {out['live_exec']['stdout_preview']}")
            if exec_proc.returncode != 0:
                print(f"stderr 預覽    : {out['live_exec']['stderr_preview']}")
        except Exception as exc:
            out["live_exec"] = {"error": str(exc)}
            print(f"codex exec 實測異常: {exc}")
    else:
        print("提示：預設不消耗中轉額度；若要實測無頭呼叫，請執行：")
        print("      uv run python scripts/probe_env.py --test-codex-exec")

    return out


async def main() -> None:
    load_dotenv(ROOT_DIR / ".env")
    parser = argparse.ArgumentParser(description="Phase 1 實機環境探測腳本")
    parser.add_argument(
        "--test-codex-exec",
        action="store_true",
        help="實際呼叫一次極簡 codex exec 以驗證中轉 API 無頭執行能力",
    )
    parser.add_argument(
        "--ws-seconds",
        type=float,
        default=5.0,
        help="WebSocket 實時流測試秒數 (預設 5 秒)",
    )
    args = parser.parse_args()

    STORAGE_DIR.mkdir(parents=True, exist_ok=True)
    proxy_url = os.environ.get("BINANCE_PROXY_URL") or None

    report: dict[str, Any] = {
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "system": check_system_and_deps(),
        "nautilus": inspect_nautilus_trader(),
        "binance_rest": await probe_binance_rest(proxy_url),
        "binance_ws": await probe_binance_ws(duration_sec=args.ws_seconds),
        "codex": probe_codex_cli(run_live_exec=args.test_codex_exec),
    }

    REPORT_PATH.write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
    section("總結")
    checks = {
        "Nautilus Trader 載入": report["nautilus"].get("ok", False),
        "Binance 主網 REST": report["binance_rest"].get("ok", False),
        "Binance 主網 WS (L2/Trade/Mark)": report["binance_ws"].get("ok", False),
        "Codex CLI 可執行": report["codex"].get("version_ok", False),
    }
    for name, ok in checks.items():
        print(f"  [{'PASS' if ok else 'FAIL'}] {name}")
    print(f"\n完整報告已存檔至: {REPORT_PATH}")


if __name__ == "__main__":
    asyncio.run(main())
