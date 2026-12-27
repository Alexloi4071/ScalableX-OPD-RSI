"""
歷史冷啟動數據下載與 Nautilus ParquetDataCatalog 轉換器 (trading/data/hist_downloader.py)

雙軌零付費冷啟動設計（對齊 GEMINI.md §2 & §7）：
  1. Tardis.dev 每月 1 號免費全量樣本（免 API Key）：
     - book_snapshot_25 -> 轉為 Nautilus Trader 1.231.0 CryptoPerpetual + OrderBookDelta
       寫入 ParquetDataCatalog，同時可被 BacktestNode 與 DuckDB 直接讀取（用於校準做法 A 撮合）。
     - liquidations -> 轉為 Zstd Parquet 存於 {catalog_dir}/tardis/liquidations/。
  2. data.binance.vision 歷史數據：
     - 僅允許下載 aggTrades 與 klines（用於宏觀波動率與插針分佈統計）。
     - 硬性拒絕 bookDepth（百分比彙總深度，嚴禁誤當逐檔 L2 餵進做法 A）。
"""

from __future__ import annotations

import csv
import gzip
import hashlib
import io
import os
import zipfile
import zlib
from dataclasses import dataclass
from datetime import date
from decimal import Decimal
from pathlib import Path
from typing import Any, Iterable, Sequence

import aiohttp
import duckdb
import pyarrow as pa
import pyarrow.parquet as pq
from nautilus_trader.model.data import BookOrder, OrderBookDelta
from nautilus_trader.model.enums import BookAction, OrderSide, RecordFlag
from nautilus_trader.model.identifiers import InstrumentId, Symbol, Venue
from nautilus_trader.model.instruments import CryptoPerpetual
from nautilus_trader.model.objects import Currency, Price, Quantity
from nautilus_trader.persistence.catalog import ParquetDataCatalog


TARDIS_BASE_URL = "https://datasets.tardis.dev/v1"
BINANCE_VISION_BASE_URL = "https://data.binance.vision/data/futures/um/daily"

ALLOWED_TARDIS_DATASETS = frozenset({"book_snapshot_25", "liquidations"})
ALLOWED_BINANCE_VISION_DATASETS = frozenset({"aggTrades", "klines"})
FORBIDDEN_BINANCE_VISION_DATASETS = frozenset({"bookDepth"})

MAX_DECIMALS_GUARDRAIL = 8  # Windows 64-bit precision safety guardrail


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def _sha256_catalog_files(catalog_path: Path) -> str:
    h = hashlib.sha256()
    files = sorted(p for p in catalog_path.rglob("*.parquet") if p.is_file())
    for p in files:
        rel = p.relative_to(catalog_path).as_posix().encode("utf-8")
        h.update(rel)
        h.update(b"\x00")
        h.update(_sha256_file(p).encode("ascii"))
        h.update(b"\n")
    return h.hexdigest()


@dataclass(frozen=True)
class ConversionSummary:
    symbol: str
    dataset: str
    rows_processed: int
    deltas_written: int
    output_path: str
    instrument_id: str | None = None
    truncated: bool = False
    decode_replacement_count: int = 0
    inferred_precision: bool = False
    precision_capped: bool = False
    sha256_checksum: str = ""
    warnings: tuple[str, ...] = ()


def build_tardis_free_url(
    symbol: str,
    target_date: date,
    data_type: str = "book_snapshot_25",
    exchange: str = "binance-futures",
    allow_paid_dates: bool = False,
) -> str:
    """Build Tardis.dev CSV.gz download URL; enforces 1st-of-month free sample rule by default."""
    if data_type not in ALLOWED_TARDIS_DATASETS:
        raise ValueError(f"Unsupported Tardis data_type={data_type!r}; allowed={sorted(ALLOWED_TARDIS_DATASETS)}")
    if not allow_paid_dates and target_date.day != 1:
        raise ValueError(
            f"Tardis 免費全量樣本僅開放每月 1 號，收到日期 {target_date.isoformat()}（不買付費 Tardis）。"
        )
    sym = symbol.upper().strip()
    return (
        f"{TARDIS_BASE_URL}/{exchange}/{data_type}/"
        f"{target_date.year:04d}/{target_date.month:02d}/{target_date.day:02d}/{sym}.csv.gz"
    )


def build_binance_vision_url(
    symbol: str,
    target_date: date,
    dataset: str = "klines",
    interval: str = "1m",
) -> str:
    """Build data.binance.vision USDS-M daily zip URL; explicitly rejects bookDepth."""
    if dataset in FORBIDDEN_BINANCE_VISION_DATASETS:
        raise ValueError(
            "嚴禁使用 data.binance.vision 的 bookDepth（為百分比彙總，非逐檔 L2）；"
            "請改用 Tardis 每月 1 號免費 book_snapshot_25 或 live_recorder.py 自錄主網 L2。"
        )
    if dataset not in ALLOWED_BINANCE_VISION_DATASETS:
        raise ValueError(
            f"Unsupported data.binance.vision dataset={dataset!r}; allowed={sorted(ALLOWED_BINANCE_VISION_DATASETS)}"
        )
    sym = symbol.upper().strip()
    d = target_date.isoformat()
    if dataset == "klines":
        return f"{BINANCE_VISION_BASE_URL}/klines/{sym}/{interval}/{sym}-{interval}-{d}.zip"
    return f"{BINANCE_VISION_BASE_URL}/aggTrades/{sym}/{sym}-aggTrades-{d}.zip"


def _count_decimals(val_str: str) -> int:
    s = val_str.strip()
    if not s or "." not in s:
        return 0
    frac = s.split(".", 1)[1].rstrip("0")
    return len(frac)


def make_binance_perpetual_instrument(
    symbol: str,
    price_precision: int,
    size_precision: int,
    ts_ns: int = 0,
    maker_fee: str = "0.0002",
    taker_fee: str = "0.0005",
) -> CryptoPerpetual:
    """Create a Nautilus 1.231 CryptoPerpetual instrument for Binance USDS-M."""
    if price_precision > MAX_DECIMALS_GUARDRAIL or size_precision > MAX_DECIMALS_GUARDRAIL:
        raise ValueError(
            f"Precision exceeds Windows 64-bit <=8 guardrail: "
            f"price_precision={price_precision}, size_precision={size_precision}"
        )
    sym = symbol.upper().strip()
    if not sym.endswith("USDT"):
        raise ValueError(f"Expected USDT perpetual symbol, got {sym!r}")
    base_code = sym[:-4]
    quote_code = "USDT"
    inst_id = InstrumentId(Symbol(f"{sym}-PERP"), Venue("BINANCE"))
    price_inc = Price.from_str(f"1e-{price_precision}" if price_precision > 0 else "1")
    size_inc = Quantity.from_str(f"1e-{size_precision}" if size_precision > 0 else "1")
    return CryptoPerpetual(
        instrument_id=inst_id,
        raw_symbol=Symbol(sym),
        base_currency=Currency.from_str(base_code),
        quote_currency=Currency.from_str(quote_code),
        settlement_currency=Currency.from_str(quote_code),
        is_inverse=False,
        price_precision=price_precision,
        size_precision=size_precision,
        price_increment=price_inc,
        size_increment=size_inc,
        ts_event=ts_ns,
        ts_init=ts_ns,
        maker_fee=Decimal(maker_fee),
        taker_fee=Decimal(taker_fee),
    )


def _format_fixed(val_str: str, decimals: int) -> str:
    d = Decimal(val_str.strip())
    q = Decimal(1) if decimals == 0 else Decimal(f"1e-{decimals}")
    return str(d.quantize(q))


def convert_tardis_book_snapshot_25_rows_to_catalog(
    rows: Sequence[dict[str, str]],
    symbol: str,
    catalog_dir: Path | str,
    levels: int = 25,
    price_precision: int | None = None,
    size_precision: int | None = None,
    *,
    truncated: bool = False,
    decode_replacement_count: int = 0,
    extra_warnings: Sequence[str] = (),
) -> ConversionSummary:
    """
    Convert Tardis book_snapshot_25 CSV dict rows into Nautilus 1.231 OrderBookDelta objects
    and write both the CryptoPerpetual instrument and deltas to ParquetDataCatalog.
    S7-5: Scans ALL rows and ALL levels when inferring precision, records inference/capping/truncation/
    UTF-8 replacement warnings, and computes a deterministic SHA-256 checksum over written Parquet files.
    """
    if not rows:
        raise ValueError("No book_snapshot_25 rows provided for conversion")

    warnings_list: list[str] = list(extra_warnings)
    was_inferred = price_precision is None or size_precision is None
    inferred_p = 0
    inferred_q = 0
    if was_inferred:
        for r in rows:
            for lvl in range(levels):
                for side in ("asks", "bids"):
                    p_str = r.get(f"{side}[{lvl}].price", "")
                    q_str = r.get(f"{side}[{lvl}].amount", "")
                    if p_str:
                        inferred_p = max(inferred_p, _count_decimals(p_str))
                    if q_str:
                        inferred_q = max(inferred_q, _count_decimals(q_str))

    raw_p = price_precision if price_precision is not None else max(1, inferred_p)
    raw_q = size_precision if size_precision is not None else max(0, inferred_q)
    precision_capped = (raw_p > MAX_DECIMALS_GUARDRAIL) or (raw_q > MAX_DECIMALS_GUARDRAIL)
    if precision_capped:
        warnings_list.append(
            f"Precision capped to {MAX_DECIMALS_GUARDRAIL} decimals (raw_p={raw_p}, raw_q={raw_q})"
        )
    if was_inferred:
        warnings_list.append(f"Precision inferred from {len(rows)} rows (p={min(MAX_DECIMALS_GUARDRAIL, raw_p)}, q={min(MAX_DECIMALS_GUARDRAIL, raw_q)})")
    if truncated:
        warnings_list.append(f"Input stream truncated at {len(rows)} rows")
    if decode_replacement_count > 0:
        warnings_list.append(f"UTF-8 decode replaced {decode_replacement_count} invalid byte sequence(s)")

    p_prec = min(MAX_DECIMALS_GUARDRAIL, raw_p)
    q_prec = min(MAX_DECIMALS_GUARDRAIL, raw_q)

    first_ts_ns = int(rows[0]["timestamp"]) * 1_000
    instrument = make_binance_perpetual_instrument(
        symbol=symbol,
        price_precision=p_prec,
        size_precision=q_prec,
        ts_ns=first_ts_ns,
    )
    inst_id = instrument.id

    deltas: list[OrderBookDelta] = []
    seq = 0
    for r in rows:
        ts_event_ns = int(r["timestamp"]) * 1_000
        ts_init_ns = int(r.get("local_timestamp") or r["timestamp"]) * 1_000
        if ts_init_ns < ts_event_ns:
            ts_init_ns = ts_event_ns

        seq += 1
        snapshot_deltas: list[OrderBookDelta] = [
            OrderBookDelta.clear(
                instrument_id=inst_id,
                sequence=seq,
                ts_event=ts_event_ns,
                ts_init=ts_init_ns,
            )
        ]

        level_entries: list[tuple[OrderSide, str, str, int]] = []
        for lvl in range(levels):
            ap = r.get(f"asks[{lvl}].price", "").strip()
            aq = r.get(f"asks[{lvl}].amount", "").strip()
            if ap and aq and Decimal(aq) > 0:
                level_entries.append((OrderSide.SELL, ap, aq, lvl + 1))

            bp = r.get(f"bids[{lvl}].price", "").strip()
            bq = r.get(f"bids[{lvl}].amount", "").strip()
            if bp and bq and Decimal(bq) > 0:
                level_entries.append((OrderSide.BUY, bp, bq, 1000 + lvl + 1))

        total_entries = len(level_entries)
        for idx, (side, px_str, qty_str, order_id) in enumerate(level_entries):
            is_last = idx == total_entries - 1
            flags = int(RecordFlag.F_SNAPSHOT | RecordFlag.F_LAST) if is_last else int(RecordFlag.F_SNAPSHOT)
            order = BookOrder(
                side=side,
                price=Price.from_str(_format_fixed(px_str, p_prec)),
                size=Quantity.from_str(_format_fixed(qty_str, q_prec)),
                order_id=order_id,
            )
            snapshot_deltas.append(
                OrderBookDelta(
                    instrument_id=inst_id,
                    action=BookAction.ADD,
                    order=order,
                    flags=flags,
                    sequence=seq,
                    ts_event=ts_event_ns,
                    ts_init=ts_init_ns,
                )
            )
        deltas.extend(snapshot_deltas)

    catalog_path = Path(catalog_dir)
    catalog_path.mkdir(parents=True, exist_ok=True)
    catalog = ParquetDataCatalog(str(catalog_path))
    catalog.write_data([instrument])
    catalog.write_data(deltas)

    return ConversionSummary(
        symbol=symbol.upper(),
        dataset="book_snapshot_25",
        rows_processed=len(rows),
        deltas_written=len(deltas),
        output_path=str(catalog_path),
        instrument_id=str(inst_id),
        truncated=truncated,
        decode_replacement_count=decode_replacement_count,
        inferred_precision=was_inferred,
        precision_capped=precision_capped,
        sha256_checksum=_sha256_catalog_files(catalog_path),
        warnings=tuple(warnings_list),
    )


def convert_tardis_liquidations_rows_to_parquet(
    rows: Sequence[dict[str, str]],
    symbol: str,
    catalog_dir: Path | str,
    target_date: date,
    *,
    truncated: bool = False,
    decode_replacement_count: int = 0,
) -> ConversionSummary:
    """Convert Tardis liquidations CSV rows into a DuckDB-readable Zstd Parquet file with SHA-256 checksum."""
    records = []
    for r in rows:
        ts_us = int(r["timestamp"])
        local_us = int(r.get("local_timestamp") or ts_us)
        px = float(r["price"])
        amt = float(r["amount"])
        records.append(
            {
                "exchange": r.get("exchange", "binance-futures"),
                "symbol": (r.get("symbol") or symbol).upper(),
                "timestamp_us": ts_us,
                "local_timestamp_us": local_us,
                "side": str(r.get("side", "")).upper(),
                "price": px,
                "amount": amt,
                "notional_usdt": px * amt,
            }
        )

    out_dir = Path(catalog_dir) / "tardis" / "liquidations" / f"date={target_date.isoformat()}"
    out_dir.mkdir(parents=True, exist_ok=True)
    out_path = out_dir / f"{symbol.upper()}.parquet"
    tmp_path = out_dir / f".{symbol.upper()}.parquet.tmp"

    schema = pa.schema(
        [
            ("exchange", pa.string()),
            ("symbol", pa.string()),
            ("timestamp_us", pa.int64()),
            ("local_timestamp_us", pa.int64()),
            ("side", pa.string()),
            ("price", pa.float64()),
            ("amount", pa.float64()),
            ("notional_usdt", pa.float64()),
        ]
    )
    table = pa.Table.from_pylist(records, schema=schema)
    pq.write_table(table, tmp_path, compression="zstd")
    os.replace(tmp_path, out_path)

    warnings_list: list[str] = []
    if truncated:
        warnings_list.append(f"Input stream truncated at {len(records)} rows")
    if decode_replacement_count > 0:
        warnings_list.append(f"UTF-8 decode replaced {decode_replacement_count} invalid byte sequence(s)")

    return ConversionSummary(
        symbol=symbol.upper(),
        dataset="liquidations",
        rows_processed=len(records),
        deltas_written=len(records),
        output_path=str(out_path),
        truncated=truncated,
        decode_replacement_count=decode_replacement_count,
        sha256_checksum=_sha256_file(out_path),
        warnings=tuple(warnings_list),
    )


def parse_binance_vision_klines_csv(csv_text: str, symbol: str) -> list[dict[str, Any]]:
    """Parse data.binance.vision USDS-M klines CSV (with or without header row)."""
    reader = csv.reader(io.StringIO(csv_text))
    records: list[dict[str, Any]] = []
    for row in reader:
        if not row or not row[0].strip() or not row[0].strip()[0].isdigit():
            continue
        records.append(
            {
                "symbol": symbol.upper(),
                "open_time_ms": int(row[0]),
                "open": float(row[1]),
                "high": float(row[2]),
                "low": float(row[3]),
                "close": float(row[4]),
                "volume": float(row[5]),
                "close_time_ms": int(row[6]),
                "quote_volume": float(row[7]),
                "trade_count": int(row[8]),
                "taker_buy_volume": float(row[9]),
                "taker_buy_quote_volume": float(row[10]),
            }
        )
    return records


def parse_binance_vision_agg_trades_csv(csv_text: str, symbol: str) -> list[dict[str, Any]]:
    """Parse data.binance.vision USDS-M aggTrades CSV (with or without header row)."""
    reader = csv.reader(io.StringIO(csv_text))
    records: list[dict[str, Any]] = []
    for row in reader:
        if not row or not row[0].strip() or not row[0].strip()[0].isdigit():
            continue
        price = float(row[1])
        qty = float(row[2])
        records.append(
            {
                "symbol": symbol.upper(),
                "agg_trade_id": int(row[0]),
                "price": price,
                "qty": qty,
                "notional_usdt": price * qty,
                "first_trade_id": int(row[3]),
                "last_trade_id": int(row[4]),
                "transact_time_ms": int(row[5]),
                "is_buyer_maker": str(row[6]).strip().lower() == "true",
            }
        )
    return records


@dataclass(frozen=True)
class StreamReadMetadata:
    truncated: bool
    decode_replacement_count: int
    raw_sha256: str


async def stream_tardis_csv_rows_with_meta(
    url: str,
    max_rows: int | None = None,
    session: aiohttp.ClientSession | None = None,
    headers: dict[str, str] | None = None,
) -> tuple[list[dict[str, str]], StreamReadMetadata]:
    """
    S7-5: Stream-decompress a Tardis .csv.gz URL directly into dict rows while explicitly
    tracking truncation (`max_rows` cutoff), UTF-8 decode replacement count, and raw SHA-256 digest.
    """
    own_session = session is None
    if own_session:
        session = aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=120))

    assert session is not None
    rows: list[dict[str, str]] = []
    truncated = False
    decode_replacements = 0
    raw_hasher = hashlib.sha256()

    try:
        async with session.get(url, headers=headers) as resp:
            resp.raise_for_status()
            decompressor = zlib.decompressobj(16 + zlib.MAX_WBITS)
            text_buf = ""
            fieldnames: list[str] | None = None

            async for chunk in resp.content.iter_chunked(32_768):
                raw_hasher.update(chunk)
                decompressed = decompressor.decompress(chunk)
                if not decompressed:
                    continue
                decoded = decompressed.decode("utf-8", errors="replace")
                decode_replacements += decoded.count("\ufffd")
                text_buf += decoded
                lines = text_buf.split("\n")
                text_buf = lines.pop()  # Keep incomplete trailing line

                for idx, line in enumerate(lines):
                    line = line.strip()
                    if not line:
                        continue
                    if fieldnames is None:
                        fieldnames = next(csv.reader([line]))
                        continue
                    if max_rows is not None and len(rows) >= max_rows:
                        truncated = True
                        return rows, StreamReadMetadata(
                            truncated=True,
                            decode_replacement_count=decode_replacements,
                            raw_sha256=raw_hasher.hexdigest(),
                        )
                    values = next(csv.reader([line]))
                    rows.append(dict(zip(fieldnames, values)))

            # Flush remaining bytes if stream ended naturally
            tail = decompressor.flush().decode("utf-8", errors="replace")
            decode_replacements += tail.count("\ufffd")
            text_buf += tail
            for line in text_buf.splitlines():
                line = line.strip()
                if not line:
                    continue
                if fieldnames is None:
                    fieldnames = next(csv.reader([line]))
                    continue
                if max_rows is not None and len(rows) >= max_rows:
                    truncated = True
                    break
                values = next(csv.reader([line]))
                rows.append(dict(zip(fieldnames, values)))
        return rows, StreamReadMetadata(
            truncated=truncated,
            decode_replacement_count=decode_replacements,
            raw_sha256=raw_hasher.hexdigest(),
        )
    finally:
        if own_session:
            await session.close()


async def stream_tardis_csv_rows(
    url: str,
    max_rows: int | None = None,
    session: aiohttp.ClientSession | None = None,
    headers: dict[str, str] | None = None,
) -> list[dict[str, str]]:
    """Stream-decompress a Tardis .csv.gz URL directly into dict rows."""
    rows, _ = await stream_tardis_csv_rows_with_meta(
        url=url,
        max_rows=max_rows,
        session=session,
        headers=headers,
    )
    return rows


async def download_tardis_free_sample(
    symbol: str,
    target_date: date,
    catalog_dir: Path | str,
    data_type: str = "book_snapshot_25",
    max_rows: int | None = None,
    session: aiohttp.ClientSession | None = None,
) -> ConversionSummary:
    """Download a 1st-of-month free Tardis sample and convert it into ParquetDataCatalog / Zstd Parquet."""
    url = build_tardis_free_url(symbol=symbol, target_date=target_date, data_type=data_type)
    rows, meta = await stream_tardis_csv_rows_with_meta(url, max_rows=max_rows, session=session)
    if data_type == "book_snapshot_25":
        return convert_tardis_book_snapshot_25_rows_to_catalog(
            rows=rows,
            symbol=symbol,
            catalog_dir=catalog_dir,
            truncated=meta.truncated,
            decode_replacement_count=meta.decode_replacement_count,
        )
    return convert_tardis_liquidations_rows_to_parquet(
        rows=rows,
        symbol=symbol,
        catalog_dir=catalog_dir,
        target_date=target_date,
        truncated=meta.truncated,
        decode_replacement_count=meta.decode_replacement_count,
    )


async def download_binance_vision_daily(
    symbol: str,
    target_date: date,
    catalog_dir: Path | str,
    dataset: str = "klines",
    interval: str = "1m",
    session: aiohttp.ClientSession | None = None,
) -> ConversionSummary:
    """Download a data.binance.vision daily zip (klines or aggTrades ONLY) and write Zstd Parquet with checksum."""
    url = build_binance_vision_url(symbol=symbol, target_date=target_date, dataset=dataset, interval=interval)
    own_session = session is None
    if own_session:
        session = aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=120))

    assert session is not None
    try:
        async with session.get(url) as resp:
            resp.raise_for_status()
            zip_bytes = await resp.read()
    finally:
        if own_session:
            await session.close()

    with zipfile.ZipFile(io.BytesIO(zip_bytes)) as zf:
        csv_names = [n for n in zf.namelist() if n.endswith(".csv")]
        if not csv_names:
            raise ValueError(f"No CSV found inside {url}")
        raw_csv_bytes = zf.read(csv_names[0])
        csv_text = raw_csv_bytes.decode("utf-8", errors="replace")
        decode_replacements = csv_text.count("\ufffd")

    if dataset == "klines":
        records = parse_binance_vision_klines_csv(csv_text, symbol=symbol)
        sub_dir = Path(catalog_dir) / "binance_vision" / f"klines_{interval}" / f"date={target_date.isoformat()}"
    else:
        records = parse_binance_vision_agg_trades_csv(csv_text, symbol=symbol)
        sub_dir = Path(catalog_dir) / "binance_vision" / "aggTrades" / f"date={target_date.isoformat()}"

    sub_dir.mkdir(parents=True, exist_ok=True)
    out_path = sub_dir / f"{symbol.upper()}.parquet"
    tmp_path = sub_dir / f".{symbol.upper()}.parquet.tmp"
    table = pa.Table.from_pylist(records)
    pq.write_table(table, tmp_path, compression="zstd")
    os.replace(tmp_path, out_path)

    warnings_list: list[str] = []
    if decode_replacements > 0:
        warnings_list.append(f"UTF-8 decode replaced {decode_replacements} invalid byte sequence(s)")

    return ConversionSummary(
        symbol=symbol.upper(),
        dataset=dataset,
        rows_processed=len(records),
        deltas_written=len(records),
        output_path=str(out_path),
        decode_replacement_count=decode_replacements,
        sha256_checksum=_sha256_file(out_path),
        warnings=tuple(warnings_list),
    )


def verify_catalog_with_duckdb(catalog_dir: Path | str) -> dict[str, Any]:
    """Verify Nautilus OrderBookDelta Parquet files in catalog_dir using DuckDB + ParquetDataCatalog."""
    catalog_path = Path(catalog_dir)
    delta_parquets = sorted(catalog_path.glob("data/order_book_deltas/**/*.parquet"))
    con = duckdb.connect(":memory:")
    try:
        if not delta_parquets:
            return {"parquet_files": 0, "duckdb_row_count": 0, "catalog_delta_count": 0}
        glob_expr = str(catalog_path / "data" / "order_book_deltas" / "**" / "*.parquet")
        row = con.execute(
            "SELECT COUNT(*), MIN(ts_event), MAX(ts_event) FROM read_parquet(?)",
            [glob_expr],
        ).fetchone()
        catalog = ParquetDataCatalog(str(catalog_path))
        instruments = catalog.instruments()
        deltas = catalog.order_book_deltas()
        return {
            "parquet_files": len(delta_parquets),
            "duckdb_row_count": int(row[0]) if row else 0,
            "min_ts_event_ns": int(row[1]) if row and row[1] is not None else None,
            "max_ts_event_ns": int(row[2]) if row and row[2] is not None else None,
            "catalog_instruments": [str(i.id) for i in instruments],
            "catalog_delta_count": len(deltas),
        }
    finally:
        con.close()
