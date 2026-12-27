"""
Binance USDS-M 主網 24/7 L2 與事件錄製器 (trading/data/live_recorder.py)

關鍵工程設計（全部對齊 2026 Binance 官方規範與 GEMINI.md）：
  1. 路由分流（2026 Binance USDS-M 強制分流，未分流舊入口會靜默丟棄 /market 串流）：
     - Public 端點 (wss://fstream.binance.com/public/stream): {sym}@depth20@100ms
     - Market 端點 (wss://fstream.binance.com/market/stream): {sym}@aggTrade, {sym}@markPrice@1s, !forceOrder@arr
  2. 標準 JSON SUBSCRIBE 訂閱：
     - 單連線 <= 1024 streams，上行節流 <= 8 msg/s（低於官方 10 msg/s 封鎖線）。
  3. 23 小時無縫雙連線滾動重連（避開官方 24h 強制斷線）：
     - 滿 ws_reconnect_hours (預設 23h) 時建立 standby 連線並送出 SUBSCRIBE；
     - 確認 standby 收到首筆有效行情後才切換 active 並優雅關閉舊連線；
     - 交接重疊期由 DedupWindow 依事件唯一鍵去重，確保零漏包且零重複落盤。
  4. 心跳與斷線防護：
     - 依官方 3 分鐘 ping / 10 分鐘 pong 規範設定 ping_interval=180s、ping_timeout=600s。
  5. 落盤與保留策略：
     - 每 300 秒以 Zstd 壓縮原子寫入 Parquet（storage/catalog/live/{stream}/date=YYYY-MM-DD/），
       自動清理超過 data_retention_days (45 天) 之分區。
"""

from __future__ import annotations

import asyncio
import json
import math
import os
import shutil
import time
from collections import OrderedDict, defaultdict
from dataclasses import dataclass, field
from datetime import date, datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable, Coroutine, Iterable, Sequence

import pyarrow as pa
import pyarrow.parquet as pq
import websockets


DEFAULT_WS_PUBLIC_URL = "wss://fstream.binance.com/public/stream"
DEFAULT_WS_MARKET_URL = "wss://fstream.binance.com/market/stream"

MAX_STREAMS_PER_CONNECTION = 1024
MAX_SUBSCRIBE_BATCH_SIZE = 100
DEFAULT_PING_INTERVAL_SEC = 180.0   # Binance sends ping every 3 minutes
DEFAULT_PING_TIMEOUT_SEC = 600.0    # Binance disconnects if no pong within 10 minutes
DEFAULT_MAX_MSG_PER_SEC = 8.0       # Safely below Binance 10 incoming msg/s limit


def _parse_finite_float(val: Any) -> float | None:
    if val is None or val == "" or isinstance(val, bool):
        return None
    try:
        num = float(val)
    except (TypeError, ValueError):
        return None
    return num if math.isfinite(num) else None


def _parse_positive_float(val: Any) -> float | None:
    num = _parse_finite_float(val)
    if num is None or num <= 0.0:
        return None
    return num


def _parse_positive_int(val: Any) -> int | None:
    if val is None or val == "" or isinstance(val, (bool, float)):
        return None
    if isinstance(val, int):
        return val if val > 0 else None
    if isinstance(val, str):
        s = val.strip()
        if not s.isdigit():
            return None
        num = int(s)
        return num if num > 0 else None
    return None


@dataclass(frozen=True)
class ParsedStreamEvent:
    stream_type: str     # "depth20" | "agg_trade" | "mark_price" | "force_order"
    symbol: str
    event_time_ms: int
    dedup_key: str
    record: dict[str, Any]


def build_stream_lists(
    symbols: Sequence[str],
    benchmark_symbols: Sequence[str] = ("BTCUSDT",),
    include_force_order: bool = True,
) -> tuple[list[str], list[str]]:
    """
    Split subscribed streams into Binance USDS-M routed groups:
      - public_streams (/public/stream): {sym}@depth20@100ms
      - market_streams (/market/stream): {sym}@aggTrade, {sym}@markPrice@1s, !forceOrder@arr
    """
    unique_syms: list[str] = []
    seen: set[str] = set()
    for raw in list(symbols) + list(benchmark_symbols):
        s = raw.strip().lower()
        if s and s not in seen:
            seen.add(s)
            unique_syms.append(s)

    public_streams = [f"{s}@depth20@100ms" for s in unique_syms]
    market_streams: list[str] = []
    for s in unique_syms:
        market_streams.append(f"{s}@aggTrade")
        market_streams.append(f"{s}@markPrice@1s")
    if include_force_order:
        market_streams.append("!forceOrder@arr")

    if len(public_streams) > MAX_STREAMS_PER_CONNECTION:
        raise ValueError(f"public_streams exceeds Binance 1024 limit: {len(public_streams)}")
    if len(market_streams) > MAX_STREAMS_PER_CONNECTION:
        raise ValueError(f"market_streams exceeds Binance 1024 limit: {len(market_streams)}")

    return public_streams, market_streams


def build_subscribe_messages(
    streams: Sequence[str],
    batch_size: int = MAX_SUBSCRIBE_BATCH_SIZE,
    start_id: int = 1,
) -> list[dict[str, Any]]:
    """Chunk streams into standard Binance JSON SUBSCRIBE request payloads."""
    if not streams:
        return []
    if len(streams) > MAX_STREAMS_PER_CONNECTION:
        raise ValueError(f"Stream count {len(streams)} exceeds max {MAX_STREAMS_PER_CONNECTION}")
    size = max(1, min(batch_size, MAX_SUBSCRIBE_BATCH_SIZE))
    messages: list[dict[str, Any]] = []
    req_id = start_id
    for i in range(0, len(streams), size):
        messages.append(
            {
                "method": "SUBSCRIBE",
                "params": list(streams[i : i + size]),
                "id": req_id,
            }
        )
        req_id += 1
    return messages


def parse_ws_message(
    raw: str | bytes | dict[str, Any],
    *,
    require_um_st_field: bool = True,
) -> ParsedStreamEvent | None:
    """
    Parse either combined-stream envelope ({"stream": ..., "data": ...})
    or raw event JSON from Binance USDS-M WebSocket into a normalized ParsedStreamEvent.
    Returns None for subscribe ACK / control frames or malformed events (never fabricates 0.0).
    """
    if isinstance(raw, (str, bytes)):
        try:
            msg = json.loads(raw)
        except json.JSONDecodeError:
            return None
    else:
        msg = raw
    if not isinstance(msg, dict):
        return None

    # Ignore SUBSCRIBE / UNSUBSCRIBE ACKs & control errors (errors handled by DualConnectionEndpoint)
    if ("result" in msg and "id" in msg and "data" not in msg and "e" not in msg) or (
        "code" in msg and "data" not in msg and "e" not in msg
    ):
        return None

    stream_name = str(msg.get("stream", ""))
    data = msg.get("data", msg)
    if not isinstance(data, dict):
        return None

    event_type = str(data.get("e", ""))

    # 1. Partial Book Depth (@depth20@100ms) -> e="depthUpdate"
    if "depth20" in stream_name or event_type == "depthUpdate":
        sym = str(data.get("s", "")).upper().strip()
        if not sym and stream_name:
            sym = stream_name.split("@", 1)[0].upper().strip()
        event_ts = _parse_positive_int(data.get("E"))
        if not sym or event_ts is None:
            return None
        tx_ts = _parse_positive_int(data.get("T")) or event_ts
        update_id = int(data.get("u", 0) or 0)
        raw_bids = data.get("b", [])
        raw_asks = data.get("a", [])
        if not isinstance(raw_bids, list) or not isinstance(raw_asks, list):
            return None

        parsed_bids: list[tuple[float, float]] = []
        for level in raw_bids:
            if not isinstance(level, (list, tuple)) or len(level) < 2:
                return None
            px = _parse_positive_float(level[0])
            qty = _parse_finite_float(level[1])
            if px is None or qty is None or qty < 0.0:
                return None
            parsed_bids.append((px, qty))

        parsed_asks: list[tuple[float, float]] = []
        for level in raw_asks:
            if not isinstance(level, (list, tuple)) or len(level) < 2:
                return None
            px = _parse_positive_float(level[0])
            qty = _parse_finite_float(level[1])
            if px is None or qty is None or qty < 0.0:
                return None
            parsed_asks.append((px, qty))

        if not parsed_bids and not parsed_asks:
            return None

        best_bid_px = parsed_bids[0][0] if parsed_bids else None
        best_bid_qty = parsed_bids[0][1] if parsed_bids else None
        best_ask_px = parsed_asks[0][0] if parsed_asks else None
        best_ask_qty = parsed_asks[0][1] if parsed_asks else None
        top5_bid_notional = sum(p * q for p, q in parsed_bids[:5])
        top5_ask_notional = sum(p * q for p, q in parsed_asks[:5])
        return ParsedStreamEvent(
            stream_type="depth20",
            symbol=sym,
            event_time_ms=event_ts,
            dedup_key=f"depth20:{sym}:{update_id}:{event_ts}",
            record={
                "symbol": sym,
                "event_time_ms": event_ts,
                "tx_time_ms": tx_ts,
                "update_id": update_id,
                "best_bid_price": best_bid_px,
                "best_bid_qty": best_bid_qty,
                "best_ask_price": best_ask_px,
                "best_ask_qty": best_ask_qty,
                "top5_bid_notional_usdt": top5_bid_notional,
                "top5_ask_notional_usdt": top5_ask_notional,
                "bids_json": json.dumps(raw_bids, separators=(",", ":")),
                "asks_json": json.dumps(raw_asks, separators=(",", ":")),
            },
        )

    # 2. Aggregate Trade (@aggTrade) -> e="aggTrade"
    if "aggTrade" in stream_name or event_type == "aggTrade":
        sym = str(data.get("s", "")).upper().strip()
        event_ts = _parse_positive_int(data.get("E"))
        price = _parse_positive_float(data.get("p"))
        qty = _parse_positive_float(data.get("q"))
        if not sym or event_ts is None or price is None or qty is None:
            return None
        agg_id = int(data.get("a", 0) or 0)
        trade_ts = _parse_positive_int(data.get("T")) or event_ts
        is_buyer_maker = bool(data.get("m", False))
        return ParsedStreamEvent(
            stream_type="agg_trade",
            symbol=sym,
            event_time_ms=event_ts,
            dedup_key=f"agg_trade:{sym}:{agg_id}",
            record={
                "symbol": sym,
                "agg_trade_id": agg_id,
                "event_time_ms": event_ts,
                "trade_time_ms": trade_ts,
                "price": price,
                "qty": qty,
                "notional_usdt": price * qty,
                "is_buyer_maker": is_buyer_maker,  # True => aggressive SELL taker
            },
        )

    # 3. Mark Price & Funding Rate (@markPrice@1s) -> e="markPriceUpdate"
    if "markPrice" in stream_name or event_type == "markPriceUpdate":
        sym = str(data.get("s", "")).upper().strip()
        event_ts = _parse_positive_int(data.get("E"))
        mark_price = _parse_positive_float(data.get("p"))
        if not sym or event_ts is None or mark_price is None:
            return None
        raw_index = data.get("i")
        if raw_index in (None, ""):
            index_price: float | None = None
        else:
            index_price = _parse_positive_float(raw_index)
            if index_price is None:
                return None
        raw_rate = data.get("r")
        if raw_rate in (None, ""):
            # Missing funding rate MUST remain None (never fabricate 0.0!)
            funding_rate: float | None = None
        else:
            funding_rate = _parse_finite_float(raw_rate)
            if funding_rate is None:
                return None
        next_funding_ms = int(data.get("T", 0) or 0)
        return ParsedStreamEvent(
            stream_type="mark_price",
            symbol=sym,
            event_time_ms=event_ts,
            dedup_key=f"mark_price:{sym}:{event_ts}",
            record={
                "symbol": sym,
                "event_time_ms": event_ts,
                "mark_price": mark_price,
                "index_price": index_price,
                "funding_rate": funding_rate,
                "next_funding_time_ms": next_funding_ms,
            },
        )

    # 4. Liquidation Snapshot (!forceOrder@arr) -> e="forceOrder"
    # Binance merged UM (st=1) and CM (st=2) into !forceOrder@arr; strictly keep UM only.
    if "forceOrder" in stream_name or event_type == "forceOrder":
        order = data.get("o", {}) if isinstance(data.get("o"), dict) else {}
        raw_st = data.get("st") if data.get("st") not in (None, "") else order.get("st")
        if raw_st not in (None, ""):
            st_code = _parse_positive_int(raw_st)
            if st_code != 1:
                return None
        elif require_um_st_field:
            return None
        sym = str(order.get("s", "")).upper().strip()
        if "_" in sym or not (sym.endswith("USDT") or sym.endswith("USDC")):
            # Reject Coin-M contracts (e.g. BTCUSD_PERP, ETHUSD_250328) and non-USDS-M pairs
            return None
        event_ts = _parse_positive_int(data.get("E"))
        side = str(order.get("S", "")).upper().strip()
        price = _parse_positive_float(order.get("p"))
        qty = _parse_positive_float(order.get("q"))
        if not sym or event_ts is None or side not in ("BUY", "SELL") or price is None or qty is None:
            return None
        trade_ts = _parse_positive_int(order.get("T")) or event_ts
        raw_avg = order.get("ap")
        avg_price = price if raw_avg in (None, "") else _parse_positive_float(raw_avg)
        if avg_price is None:
            return None
        raw_filled = order.get("z", order.get("l"))
        filled_qty = 0.0 if raw_filled in (None, "") else _parse_finite_float(raw_filled)
        if filled_qty is None or filled_qty < 0.0:
            return None
        status = str(order.get("X", ""))
        return ParsedStreamEvent(
            stream_type="force_order",
            symbol=sym,
            event_time_ms=event_ts,
            dedup_key=f"force_order:{sym}:{trade_ts}:{side}:{price}:{qty}",
            record={
                "symbol": sym,
                "event_time_ms": event_ts,
                "order_trade_time_ms": trade_ts,
                "side": side,
                "price": price,
                "avg_price": avg_price,
                "qty": qty,
                "filled_qty": filled_qty,
                "notional_usdt": avg_price * filled_qty,
                "status": status,
            },
        )

    return None


class DedupWindow:
    """Bounded FIFO deduplication cache used during 23h dual-connection handoff."""

    def __init__(self, max_size: int = 50_000) -> None:
        self.max_size = max(1, max_size)
        self._seen: OrderedDict[str, None] = OrderedDict()

    def mark_if_new(self, key: str) -> bool:
        """Return True if key has not been seen yet (and record it); False if duplicate."""
        if key in self._seen:
            return False
        self._seen[key] = None
        if len(self._seen) > self.max_size:
            self._seen.popitem(last=False)
        return True

    def __len__(self) -> int:
        return len(self._seen)


class ParquetBufferWriter:
    """
    Buffers parsed WS records and atomically flushes Zstd-compressed Parquet partitions.
    S7-2 Crash-Safety & Loss-Window Disclosure:
      - When `enable_wal=True` (default in LiveMarketRecorder), every appended event is mirrored to
        `<catalog_dir>/live/.buffer.wal.jsonl` and replayed on restart if the process crashed before
        the periodic 300s Parquet flush. Worst-case loss window is bounded by OS page flush rather
        than the full 300s flush interval; if `enable_wal=False`, worst-case loss window equals
        `parquet_flush_interval_sec`.
    """

    def __init__(
        self,
        catalog_dir: Path | str,
        retention_days: int = 45,
        *,
        enable_wal: bool = False,
    ) -> None:
        self.live_root = Path(catalog_dir) / "live"
        self.live_root.mkdir(parents=True, exist_ok=True)
        self.retention_days = retention_days
        self.enable_wal = bool(enable_wal)
        self.wal_path: Path | None = (self.live_root / ".buffer.wal.jsonl") if self.enable_wal else None
        self._buffers: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)
        self._seq = 0
        if self.enable_wal:
            self._replay_wal()

    @staticmethod
    def _utc_date_from_ms(ts_ms: int) -> str:
        if ts_ms <= 0:
            return datetime.now(timezone.utc).strftime("%Y-%m-%d")
        return datetime.fromtimestamp(ts_ms / 1000.0, tz=timezone.utc).strftime("%Y-%m-%d")

    def _replay_wal(self) -> int:
        """Replay un-flushed buffered events persisted in `.buffer.wal.jsonl` after a crash."""
        if self.wal_path is None or not self.wal_path.exists():
            return 0
        replayed = 0
        try:
            for line in self.wal_path.read_text(encoding="utf-8").splitlines():
                line = line.strip()
                if not line:
                    continue
                try:
                    entry = json.loads(line)
                    if not isinstance(entry, dict):
                        continue
                    stream_type = str(entry.get("stream_type") or "")
                    date_str = str(entry.get("date_str") or "")
                    rec = entry.get("record")
                    if stream_type and date_str and isinstance(rec, dict):
                        self._buffers[(stream_type, date_str)].append(rec)
                        replayed += 1
                except json.JSONDecodeError:
                    # Ignore truncated trailing WAL line from abrupt crash
                    continue
        except OSError:
            return replayed
        return replayed

    def _rewrite_wal_from_buffers(self) -> None:
        if self.wal_path is None:
            return
        if not self._buffers:
            self.wal_path.unlink(missing_ok=True)
            return
        tmp = self.wal_path.with_name(f".{self.wal_path.name}.tmp")
        with tmp.open("w", encoding="utf-8") as fh:
            for (stream_type, date_str), rows in self._buffers.items():
                for rec in rows:
                    fh.write(
                        json.dumps(
                            {"stream_type": stream_type, "date_str": date_str, "record": rec},
                            separators=(",", ":"),
                            ensure_ascii=False,
                        )
                        + "\n"
                    )
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, self.wal_path)

    def append(self, event: ParsedStreamEvent) -> None:
        date_str = self._utc_date_from_ms(event.event_time_ms)
        self._buffers[(event.stream_type, date_str)].append(event.record)
        if self.wal_path is not None:
            with self.wal_path.open("a", encoding="utf-8") as fh:
                fh.write(
                    json.dumps(
                        {"stream_type": event.stream_type, "date_str": date_str, "record": event.record},
                        separators=(",", ":"),
                        ensure_ascii=False,
                    )
                    + "\n"
                )
                fh.flush()

    def pending_count(self) -> int:
        return sum(len(rows) for rows in self._buffers.values())

    def flush(self) -> list[Path]:
        """Atomically write all buffered rows to Zstd Parquet files; preserve buffer & WAL on write failure."""
        written: list[Path] = []
        now_ms = int(time.time() * 1000)
        keys = list(self._buffers.keys())
        for stream_type, date_str in keys:
            buf = self._buffers.get((stream_type, date_str))
            if not buf:
                continue
            rows = list(buf)
            flushed_count = len(rows)
            self._seq += 1
            part_dir = self.live_root / stream_type / f"date={date_str}"
            part_dir.mkdir(parents=True, exist_ok=True)
            final_path = part_dir / f"part-{now_ms}-{self._seq:06d}.parquet"
            tmp_path = part_dir / f".part-{now_ms}-{self._seq:06d}.parquet.tmp"
            table = pa.Table.from_pylist(rows)
            try:
                pq.write_table(table, tmp_path, compression="zstd")
                os.replace(tmp_path, final_path)
            except Exception:
                if tmp_path.exists():
                    try:
                        tmp_path.unlink()
                    except OSError:
                        pass
                raise
            # Only remove flushed rows AFTER atomic replace succeeds!
            del buf[:flushed_count]
            if not buf:
                self._buffers.pop((stream_type, date_str), None)
            written.append(final_path)
        if self.wal_path is not None:
            self._rewrite_wal_from_buffers()
        return written

    def cleanup_old_partitions(self, today_utc: date | None = None) -> list[Path]:
        """Delete date=YYYY-MM-DD partition folders strictly older than retention_days."""
        ref_day = today_utc or datetime.now(timezone.utc).date()
        cutoff = ref_day - timedelta(days=self.retention_days)
        removed: list[Path] = []
        if not self.live_root.exists():
            return removed

        for stream_dir in self.live_root.iterdir():
            if not stream_dir.is_dir():
                continue
            for part_dir in stream_dir.iterdir():
                if not part_dir.is_dir() or not part_dir.name.startswith("date="):
                    continue
                date_part = part_dir.name.split("=", 1)[1]
                try:
                    part_date = date.fromisoformat(date_part)
                except ValueError:
                    continue
                if part_date < cutoff:
                    shutil.rmtree(part_dir)
                    removed.append(part_dir)
        return removed


ALLOWED_MAINNET_WS_HOSTS = frozenset({"fstream.binance.com"})


def validate_mainnet_ws_url(url: str) -> str:
    """
    S6-6: Fail-closed verification that a WebSocket URL strictly uses wss:// and an
    authorized Binance USDS-M mainnet host (fstream.binance.com), with no userinfo spoofing.
    """
    from urllib.parse import urlparse

    raw = str(url or "").strip()
    parsed = urlparse(raw)
    if parsed.scheme.lower() != "wss":
        raise ValueError(f"Mainnet WS URL must use wss:// scheme (got {raw!r})")
    if parsed.username or parsed.password:
        raise ValueError(f"Mainnet WS URL must not embed credentials (got {raw!r})")
    host = (parsed.hostname or "").lower().strip()
    if host not in ALLOWED_MAINNET_WS_HOSTS:
        raise ValueError(
            f"Mainnet WS URL host {host!r} is not in authorized mainnet allowlist {sorted(ALLOWED_MAINNET_WS_HOSTS)}"
        )
    if not parsed.path or parsed.path == "/":
        raise ValueError(f"Mainnet WS URL must include an explicit stream path (got {raw!r})")
    return raw


@dataclass
class RecorderConfig:
    ws_public_url: str = DEFAULT_WS_PUBLIC_URL
    ws_market_url: str = DEFAULT_WS_MARKET_URL
    ws_reconnect_hours: float = 23.0
    parquet_flush_interval_sec: float = 300.0
    data_retention_days: int = 45
    ping_interval_sec: float = DEFAULT_PING_INTERVAL_SEC
    ping_timeout_sec: float = DEFAULT_PING_TIMEOUT_SEC
    max_msg_per_sec: float = DEFAULT_MAX_MSG_PER_SEC
    handoff_confirm_timeout_sec: float = 15.0
    handoff_drain_sec: float = 0.25
    subscribe_ack_timeout_sec: float = 10.0
    reconnect_backoff_sec: float = 2.0

    def __post_init__(self) -> None:
        validate_mainnet_ws_url(self.ws_public_url)
        validate_mainnet_ws_url(self.ws_market_url)


ConnectFn = Callable[[str], Coroutine[Any, Any, Any]]
EventCallback = Callable[[ParsedStreamEvent], None]
GapCallback = Callable[[dict[str, Any]], None]


class DualConnectionEndpoint:
    """
    Manages a single Binance routed WS endpoint (/public/stream or /market/stream)
    with JSON SUBSCRIBE rate-limiting, full multi-batch ACK verification, 3m ping/10m pong keepalive,
    disconnect gap marker persistence, standby failure isolation, and 23h seamless dual-connection
    rolling handoff with old-connection drain before close.
    """

    def __init__(
        self,
        name: str,
        url: str,
        streams: Sequence[str],
        on_event: EventCallback,
        config: RecorderConfig,
        dedup: DedupWindow | None = None,
        connect_fn: ConnectFn | None = None,
        on_gap: GapCallback | None = None,
        gap_log_path: Path | str | None = None,
    ) -> None:
        self.name = name
        self.url = url
        self.streams = list(streams)
        self.on_event = on_event
        self.config = config
        self.dedup = dedup or DedupWindow()
        self._connect_fn = connect_fn or self._default_connect
        self._on_gap = on_gap
        self._gap_log_path = Path(gap_log_path) if gap_log_path is not None else None

        self.handoff_count = 0
        self.standby_failure_count = 0
        self.messages_received = 0
        self.duplicates_dropped = 0
        self.confirmed_subscribe_ids: set[int] = set()
        self.expected_subscribe_ids: set[int] = set()
        self.subscribe_fully_confirmed: bool = False
        self.gap_events: list[dict[str, Any]] = []
        self._stop_event = asyncio.Event()

    async def _default_connect(self, url: str) -> Any:
        return await websockets.connect(
            url,
            ping_interval=self.config.ping_interval_sec,
            ping_timeout=self.config.ping_timeout_sec,
            open_timeout=15.0,
            close_timeout=5.0,
            max_size=2**23,
        )

    async def _subscribe(self, ws: Any, start_id: int = 1) -> set[int]:
        batches = build_subscribe_messages(self.streams, start_id=start_id)
        min_gap = 1.0 / max(1.0, self.config.max_msg_per_sec)
        expected_ids: set[int] = set()
        for idx, msg in enumerate(batches):
            if idx > 0:
                await asyncio.sleep(min_gap)
            await ws.send(json.dumps(msg))
            expected_ids.add(int(msg["id"]))
        return expected_ids

    def _record_gap(self, reason: str, connected_duration_sec: float | None = None) -> dict[str, Any]:
        gap = {
            "endpoint": self.name,
            "url": self.url,
            "ts_utc": datetime.now(timezone.utc).isoformat(),
            "reason": reason,
            "connected_duration_sec": connected_duration_sec,
        }
        self.gap_events.append(gap)
        if self._on_gap is not None:
            self._on_gap(gap)
        if self._gap_log_path is not None:
            self._gap_log_path.parent.mkdir(parents=True, exist_ok=True)
            with self._gap_log_path.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(gap, ensure_ascii=False) + "\n")
                fh.flush()
                os.fsync(fh.fileno())
        return gap

    def _inspect_control_frame(self, raw: str | bytes, pending_ack_ids: set[int] | None = None) -> bool:
        """Inspect control/ACK frames; raise RuntimeError on Binance SUBSCRIBE errors."""
        try:
            msg = json.loads(raw) if isinstance(raw, (str, bytes)) else raw
        except json.JSONDecodeError:
            return False
        if not isinstance(msg, dict):
            return False
        if "data" in msg or "e" in msg:
            return False
        if "code" in msg:
            raise RuntimeError(f"[{self.name}] WS SUBSCRIBE/control error: {msg}")
        if "id" in msg and "result" in msg:
            if msg["result"] is not None:
                raise RuntimeError(f"[{self.name}] WS SUBSCRIBE non-null error result: {msg}")
            try:
                ack_id = int(msg["id"])
                self.confirmed_subscribe_ids.add(ack_id)
                if pending_ack_ids is not None:
                    pending_ack_ids.discard(ack_id)
            except (TypeError, ValueError):
                pass
            return True
        return False

    def _dispatch_raw(self, raw: str | bytes, pending_ack_ids: set[int] | None = None) -> ParsedStreamEvent | None:
        if self._inspect_control_frame(raw, pending_ack_ids=pending_ack_ids):
            if pending_ack_ids is not None and not pending_ack_ids:
                self.subscribe_fully_confirmed = True
            return None
        ev = parse_ws_message(raw, require_um_st_field=True)
        if ev is None:
            return None
        if not self.dedup.mark_if_new(ev.dedup_key):
            self.duplicates_dropped += 1
            return None
        self.messages_received += 1
        self.on_event(ev)
        return ev

    async def _drain_old_connection(self, old_ws: Any) -> int:
        """
        S7-2: Drain remaining in-flight frames from old_ws BEFORE closing during 23h handoff
        so no message between standby confirmation and old_ws shutdown is silently lost.
        Deduplication via DedupWindow ensures overlap frames are never duplicated.
        """
        drained = 0
        drain_deadline = time.monotonic() + max(0.02, self.config.handoff_drain_sec)
        while time.monotonic() < drain_deadline:
            remain = max(0.01, min(0.05, drain_deadline - time.monotonic()))
            try:
                raw = await asyncio.wait_for(old_ws.recv(), timeout=remain)
            except (asyncio.TimeoutError, StopAsyncIteration):
                break
            except Exception as exc:
                self._record_gap(f"handoff_drain_error: {type(exc).__name__}: {exc}")
                break
            ev = self._dispatch_raw(raw)
            if ev is not None:
                drained += 1
        return drained

    async def _open_and_confirm_standby(self, start_id: int) -> tuple[Any, ParsedStreamEvent | None, set[int]]:
        """Open standby WS, send SUBSCRIBE, verify ACKs, and wait until first valid market event arrives."""
        standby = await self._connect_fn(self.url)
        try:
            expected_ids = await self._subscribe(standby, start_id=start_id)
            pending_acks = set(expected_ids)
            deadline = time.monotonic() + self.config.handoff_confirm_timeout_sec
            first_ev: ParsedStreamEvent | None = None
            while time.monotonic() < deadline and not self._stop_event.is_set():
                remain = max(0.05, deadline - time.monotonic())
                raw = await asyncio.wait_for(standby.recv(), timeout=remain)
                if self._inspect_control_frame(raw, pending_ack_ids=pending_acks):
                    if first_ev is not None and not pending_acks:
                        return standby, first_ev, pending_acks
                    continue
                ev = parse_ws_message(raw, require_um_st_field=True)
                if ev is not None:
                    if first_ev is None:
                        first_ev = ev
                    if not pending_acks:
                        return standby, first_ev, pending_acks
                    # Wait briefly for any remaining batch ACKs if multiple batches were sent
                    if len(expected_ids) <= 1:
                        return standby, first_ev, pending_acks
            if first_ev is not None:
                return standby, first_ev, pending_acks
            raise TimeoutError(f"[{self.name}] standby WS did not receive confirmed data within timeout")
        except Exception:
            await standby.close()
            raise

    def stop(self) -> None:
        self._stop_event.set()

    async def run(self, max_handoffs: int | None = None) -> None:
        """Run the endpoint loop with seamless 23h dual-connection rolling reconnect & standby isolation."""
        if not self.streams:
            return

        reconnect_sec = self.config.ws_reconnect_hours * 3600.0
        req_seq = 1
        active_ws: Any | None = None
        connected_at: float | None = None
        pending_ack_ids: set[int] = set()
        ack_deadline: float | None = None
        ack_timeout_reported = False
        next_handoff_retry_at: float = 0.0

        try:
            while not self._stop_event.is_set():
                try:
                    if active_ws is None:
                        active_ws = await self._connect_fn(self.url)
                        expected_ids = await self._subscribe(active_ws, start_id=req_seq)
                        self.expected_subscribe_ids = set(expected_ids)
                        pending_ack_ids = set(expected_ids)
                        self.subscribe_fully_confirmed = len(pending_ack_ids) == 0
                        ack_deadline = time.monotonic() + self.config.subscribe_ack_timeout_sec
                        ack_timeout_reported = False
                        req_seq += 10
                        connected_at = time.monotonic()
                        next_handoff_retry_at = 0.0

                    while not self._stop_event.is_set():
                        now_mono = time.monotonic()
                        # S7-2: Check SUBSCRIBE ACK completeness deadline
                        if (
                            pending_ack_ids
                            and not ack_timeout_reported
                            and ack_deadline is not None
                            and now_mono >= ack_deadline
                        ):
                            ack_timeout_reported = True
                            self.subscribe_fully_confirmed = False
                            self._record_gap(
                                f"subscribe_ack_incomplete: missing_ids={sorted(pending_ack_ids)}",
                                connected_duration_sec=(now_mono - connected_at) if connected_at else None,
                            )

                        # Check 23h rolling reconnect trigger (standby failure MUST NOT kill active_ws!)
                        if (
                            connected_at is not None
                            and now_mono - connected_at >= reconnect_sec
                            and now_mono >= next_handoff_retry_at
                        ):
                            try:
                                standby_ws, first_ev, standby_pending = await self._open_and_confirm_standby(start_id=1)
                            except asyncio.CancelledError:
                                raise
                            except Exception as exc:
                                self.standby_failure_count += 1
                                self._record_gap(
                                    f"standby_handoff_failed: {type(exc).__name__}: {exc}",
                                    connected_duration_sec=now_mono - connected_at,
                                )
                                next_handoff_retry_at = time.monotonic() + max(0.05, self.config.reconnect_backoff_sec)
                            else:
                                # S7-2: Drain old_ws BEFORE switching & closing so in-flight messages aren't dropped!
                                old_ws = active_ws
                                await self._drain_old_connection(old_ws)
                                if first_ev is not None:
                                    if self.dedup.mark_if_new(first_ev.dedup_key):
                                        self.messages_received += 1
                                        self.on_event(first_ev)
                                    else:
                                        self.duplicates_dropped += 1
                                active_ws = standby_ws
                                connected_at = time.monotonic()
                                pending_ack_ids = set(standby_pending)
                                self.subscribe_fully_confirmed = len(pending_ack_ids) == 0
                                ack_deadline = time.monotonic() + self.config.subscribe_ack_timeout_sec
                                ack_timeout_reported = False
                                next_handoff_retry_at = 0.0
                                self.handoff_count += 1
                                await old_ws.close()
                                if max_handoffs is not None and self.handoff_count >= max_handoffs:
                                    self._stop_event.set()
                                    break
                                continue

                        try:
                            raw = await asyncio.wait_for(active_ws.recv(), timeout=0.05)
                        except asyncio.TimeoutError:
                            continue
                        except StopAsyncIteration:
                            dur = (time.monotonic() - connected_at) if connected_at is not None else None
                            self._record_gap("ws_stream_eof", connected_duration_sec=dur)
                            try:
                                await active_ws.close()
                            except Exception:
                                pass
                            active_ws = None
                            connected_at = None
                            break
                        self._dispatch_raw(raw, pending_ack_ids=pending_ack_ids)

                except asyncio.CancelledError:
                    raise
                except Exception as exc:
                    dur = (time.monotonic() - connected_at) if connected_at is not None else None
                    self._record_gap(f"{type(exc).__name__}: {exc}", connected_duration_sec=dur)
                    if active_ws is not None:
                        try:
                            await active_ws.close()
                        except Exception:
                            pass
                        active_ws = None
                    connected_at = None
                    if self._stop_event.is_set():
                        break
                    await asyncio.sleep(self.config.reconnect_backoff_sec)
        finally:
            if active_ws is not None:
                try:
                    await active_ws.close()
                except Exception:
                    pass


class LiveMarketRecorder:
    """
    Coordinates both Binance USDS-M routed endpoints (/public/stream + /market/stream),
    feeds parsed events into ParquetBufferWriter (WAL + 300s Zstd flush + 45d cleanup),
    persists gap markers on disk by default, isolates flush failures without killing gather,
    and optionally notifies an external hook (e.g., FundingTracker.apply_mark_price_event).
    """

    def __init__(
        self,
        symbols: Sequence[str],
        catalog_dir: Path | str,
        config: RecorderConfig | None = None,
        benchmark_symbols: Sequence[str] = ("BTCUSDT",),
        on_event_hook: EventCallback | None = None,
        connect_fn: ConnectFn | None = None,
        on_gap: GapCallback | None = None,
        gap_log_path: Path | str | None = None,
        *,
        enable_wal: bool = True,
    ) -> None:
        self.config = config or RecorderConfig()
        self.writer = ParquetBufferWriter(
            catalog_dir,
            retention_days=self.config.data_retention_days,
            enable_wal=enable_wal,
        )
        self.on_event_hook = on_event_hook
        self._on_gap = on_gap
        # S7-2: Production gap_log_path ALWAYS defaults to an on-disk JSONL file
        self.gap_log_path = Path(gap_log_path) if gap_log_path is not None else (Path(catalog_dir) / "live" / "ws_gaps.jsonl")
        self.flush_error_count = 0

        public_streams, market_streams = build_stream_lists(
            symbols=symbols,
            benchmark_symbols=benchmark_symbols,
            include_force_order=True,
        )
        self.dedup = DedupWindow()
        self.public_endpoint = DualConnectionEndpoint(
            name="public",
            url=self.config.ws_public_url,
            streams=public_streams,
            on_event=self._handle_event,
            config=self.config,
            dedup=self.dedup,
            connect_fn=connect_fn,
            on_gap=on_gap,
            gap_log_path=self.gap_log_path,
        )
        self.market_endpoint = DualConnectionEndpoint(
            name="market",
            url=self.config.ws_market_url,
            streams=market_streams,
            on_event=self._handle_event,
            config=self.config,
            dedup=self.dedup,
            connect_fn=connect_fn,
            on_gap=on_gap,
            gap_log_path=self.gap_log_path,
        )
        self._stop_event = asyncio.Event()

    def _record_recorder_alert(self, reason: str) -> dict[str, Any]:
        entry = {
            "endpoint": "recorder",
            "url": "",
            "ts_utc": datetime.now(timezone.utc).isoformat(),
            "reason": reason,
            "connected_duration_sec": None,
        }
        if self._on_gap is not None:
            self._on_gap(entry)
        self.gap_log_path.parent.mkdir(parents=True, exist_ok=True)
        with self.gap_log_path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(entry, ensure_ascii=False) + "\n")
            fh.flush()
            os.fsync(fh.fileno())
        return entry

    def _handle_event(self, event: ParsedStreamEvent) -> None:
        self.writer.append(event)
        if self.on_event_hook is not None:
            self.on_event_hook(event)

    def stop(self) -> None:
        self._stop_event.set()
        self.public_endpoint.stop()
        self.market_endpoint.stop()

    def _safe_flush_once(self, *, cleanup: bool = True) -> None:
        try:
            self.writer.flush()
            if cleanup:
                self.writer.cleanup_old_partitions()
        except Exception as exc:
            self.flush_error_count += 1
            self._record_recorder_alert(f"parquet_flush_failed: {type(exc).__name__}: {exc}")

    async def _flush_loop(self) -> None:
        while not self._stop_event.is_set():
            try:
                await asyncio.wait_for(
                    self._stop_event.wait(),
                    timeout=self.config.parquet_flush_interval_sec,
                )
            except asyncio.TimeoutError:
                self._safe_flush_once(cleanup=True)
        # Final flush on graceful shutdown (isolated so shutdown completes cleanly)
        self._safe_flush_once(cleanup=False)

    async def run(self) -> None:
        await asyncio.gather(
            self.public_endpoint.run(),
            self.market_endpoint.run(),
            self._flush_loop(),
        )


def _load_symbols_for_cli(
    explicit_symbols: str | None,
    settings_path: Path | str,
    universe_path: Path | str = "config/universe.yaml",
    cache_file: Path | str = "storage/universe.json",
    *,
    max_age_hours: float = 26.0,
    allow_degraded_recorder: bool = True,
    on_alert: Callable[[str], None] | None = None,
) -> tuple[list[str], list[str]]:
    """
    S7-4 Fail-Closed Universe Symbol Loader (NO hardcoded 3-coin fallback!):
      - If `explicit_symbols` is supplied, uses it directly.
      - Checks `cache_file` freshness via `load_universe_for_consumer(max_age_hours=...)`.
      - If cache is missing or stale, attempts live REST universe refresh.
      - If REST refresh fails:
          * Trading consumers (`allow_degraded_recorder=False`) raise `StaleUniverseError` + alert!
          * Recorder consumers (`allow_degraded_recorder=True`) enter explicit `degraded_benchmark_only`
            mode (`symbols=[]`, `benchmark_symbols=["BTCUSDT"]`) + alert, NEVER fabricating 3 altcoins.
    """
    import yaml

    from trading.data.universe_selector import (
        StaleUniverseError,
        UniverseConfig,
        load_universe_for_consumer,
        refresh_universe_file,
    )

    if explicit_symbols:
        syms = [s.strip().upper() for s in explicit_symbols.split(",") if s.strip()]
        return syms, ["BTCUSDT"]

    cache = Path(cache_file)
    if cache.exists():
        try:
            fresh = load_universe_for_consumer(
                cache_file=cache,
                max_age_hours=max_age_hours,
                allow_degraded_recorder=False,
            )
            return list(fresh.symbols), list(fresh.benchmark_symbols)
        except StaleUniverseError as stale_exc:
            # Stale cache -> attempt live REST refresh before failing closed
            try:
                u_cfg = UniverseConfig.from_yaml(universe_path)
                s_raw = yaml.safe_load(Path(settings_path).read_text(encoding="utf-8"))
                rest_url = str(s_raw["binance"]["rest_base_url"])
                res = asyncio.run(refresh_universe_file(u_cfg, cache, base_url=rest_url))
                if res.selected_symbols:
                    return list(res.selected_symbols), list(res.benchmark_symbols)
            except Exception as rest_exc:
                msg = f"{stale_exc}; REST refresh also failed ({rest_exc})"
                if on_alert is not None:
                    on_alert(msg)
                raise StaleUniverseError(msg) from rest_exc
            if on_alert is not None:
                on_alert(str(stale_exc))
            raise

    # Cache missing -> attempt live REST universe refresh
    try:
        u_cfg = UniverseConfig.from_yaml(universe_path)
        s_raw = yaml.safe_load(Path(settings_path).read_text(encoding="utf-8"))
        rest_url = str(s_raw["binance"]["rest_base_url"])
        res = asyncio.run(refresh_universe_file(u_cfg, cache, base_url=rest_url))
        if res.selected_symbols:
            return list(res.selected_symbols), list(res.benchmark_symbols)
    except Exception as exc:
        msg = f"[live_recorder] Universe REST refresh failed ({exc}); cache {cache} missing."
        if on_alert is not None:
            on_alert(msg)
        print(msg)

    # No fresh universe available -> NEVER substitute hardcoded 3-coin altcoin list!
    outcome = load_universe_for_consumer(
        cache_file=cache,
        max_age_hours=max_age_hours,
        allow_degraded_recorder=allow_degraded_recorder,
        on_alert=on_alert,
    )
    print(f"[live_recorder] DEGRADED MODE ({outcome.status}): benchmark_only={outcome.benchmark_symbols}")
    return list(outcome.symbols), list(outcome.benchmark_symbols)


async def _run_cli_async(
    *,
    symbols: Sequence[str],
    benchmark_symbols: Sequence[str],
    settings_path: Path | str,
    duration_sec: float | None = None,
) -> dict[str, Any]:
    import yaml

    from trading.data.funding_tracker import FundingTracker

    raw = yaml.safe_load(Path(settings_path).read_text(encoding="utf-8"))
    b = raw["binance"]
    paths = raw["paths"]
    cfg = RecorderConfig(
        ws_public_url=str(b["ws_public_url"]),
        ws_market_url=str(b["ws_market_url"]),
        ws_reconnect_hours=float(b["ws_reconnect_hours"]),
        parquet_flush_interval_sec=float(b["parquet_flush_interval_sec"]),
        data_retention_days=int(b["data_retention_days"]),
    )
    tracker = FundingTracker(paths["state_db"])

    def _on_event(ev: ParsedStreamEvent) -> None:
        if ev.stream_type == "mark_price":
            tracker.apply_mark_price_event(ev.record)

    catalog_root = Path(paths["catalog_dir"]) / "live_ws"
    gap_log = Path(paths["logs_dir"]) / "ws_gaps.jsonl"
    recorder = LiveMarketRecorder(
        symbols=symbols,
        catalog_dir=catalog_root,
        config=cfg,
        benchmark_symbols=benchmark_symbols,
        on_event_hook=_on_event,
        gap_log_path=gap_log,
    )

    task = asyncio.create_task(recorder.run())
    try:
        if duration_sec is not None and duration_sec > 0:
            await asyncio.sleep(duration_sec)
            recorder.stop()
        await task
    except asyncio.CancelledError:
        recorder.stop()
        await task
        raise

    return {
        "symbols": list(symbols),
        "benchmark_symbols": list(benchmark_symbols),
        "public_messages": recorder.public_endpoint.messages_received,
        "market_messages": recorder.market_endpoint.messages_received,
        "duplicates_dropped": recorder.public_endpoint.duplicates_dropped + recorder.market_endpoint.duplicates_dropped,
        "flush_errors": recorder.flush_error_count,
        "gap_log_path": str(gap_log),
        "catalog_dir": str(catalog_root),
    }


def main() -> None:
    import argparse

    from dotenv import load_dotenv

    load_dotenv()
    parser = argparse.ArgumentParser(description="Binance USDS-M 24/7 Mainnet WS L2 Live Recorder")
    parser.add_argument("--settings", default="config/settings.yaml", help="Path to settings.yaml")
    parser.add_argument("--symbols", default=None, help="Comma-separated symbols (default: universe selector)")
    parser.add_argument("--duration-sec", type=float, default=None, help="Optional duration for smoke testing")
    args = parser.parse_args()

    symbols, bench = _load_symbols_for_cli(args.symbols, args.settings, allow_degraded_recorder=True)
    print(f"[live_recorder] Starting mainnet WS recording for symbols={symbols}, benchmark={bench}")
    try:
        stats = asyncio.run(
            _run_cli_async(
                symbols=symbols,
                benchmark_symbols=bench,
                settings_path=args.settings,
                duration_sec=args.duration_sec,
            )
        )
        print("[live_recorder] Stopped cleanly:", json.dumps(stats, ensure_ascii=False))
    except KeyboardInterrupt:
        print("[live_recorder] Interrupted by user.")


if __name__ == "__main__":
    main()

