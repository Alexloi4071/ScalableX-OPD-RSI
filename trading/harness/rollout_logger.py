"""
不可繞過硬風控：Rollout 雙寫記錄器、動態 Funding 補扣與 1.0R / 6h 時間桶標記 (trading/harness/rollout_logger.py)
Codex CLI 唯讀區域（Immutable Harness）。

已鎖定規格（GEMINI.md §4 & §6）：
  1. 雙寫持久化：原子寫入 SQLite WAL (storage/state.db rollouts 表) ＋ storage/rollouts/YYYY-MM-DD/{rollout_id}.json。
  2. 動態 Funding 補扣：因應 Nautilus 1.231.0 native_funding_settlement_supported=false，
     由 FundingTracker 依各幣種實際週期 (1h/2h/4h/8h，預設 8h) 精準結算並寫入 funding_usdt。
  3. 單筆快圈分桶：1R = $0.50 USDT (loss_unit_r_usdt=0.50)；net_pnl_usdt < -0.50 標記 bucket="bad"，其餘為 "good"。
  4. 主配對時間桶：預設 bucket_hours=6 (UTC 00/06/12/18 -> YYYY-MM-DD_B0..B3)，供 PairedIntervalSelector 檢驗。
"""

from __future__ import annotations

import json
import os
import re
import sqlite3
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Mapping

from trading.data.funding_tracker import (
    DEFAULT_FUNDING_INTERVAL_HOURS,
    FUNDING_TABLE_SQL,
    FundingTracker,
    list_funding_timestamps_ms,
)
from trading.harness.kelly_guard import ACCOUNT_STATE_TABLE_SQL, CST


VALID_EXIT_REASONS = frozenset({"TAKE_PROFIT", "HARD_STOP", "TTL_FLATTEN", "KILL_SWITCH"})
BUCKET_ATTRIBUTION_RULE = "exit_ts_utc"  # Every rollout belongs to the UTC 6h bucket of its exit_ts_utc (consistent with rsi_core/judge.py)
ALLOWED_ROLLOUT_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
MAX_MAKER_REBATE_RATE_PER_SIDE = 0.0002  # 2 bps per side -> max round-trip rebate = 4 bps (0.04% of notional)
MAX_OVERRIDE_FUNDING_NOTIONAL_FRACTION = 0.05  # Max |override_funding_usdt| <= 5% of notional_usdt
# #16a: Strict allowlists blocking arbitrary override_funding_source and unverified 0.0 override on crossed settlements
ALLOWED_CROSSED_OVERRIDE_FUNDING_SOURCES = frozenset(
    {
        "exchange_income_api",
        "binance_income_api_funding_fee",
        "exchange_funding_ledger",
        "binance_income_api_verified_zero",
    }
)
ALLOWED_UNCROSSED_OVERRIDE_FUNDING_SOURCES = ALLOWED_CROSSED_OVERRIDE_FUNDING_SOURCES | frozenset({"test_fixture"})


def compute_rollout_row_hmac(
    *,
    rollout_id: str,
    symbol: str,
    side: str,
    entry_price: float,
    exit_price: float,
    qty: float,
    notional_usdt: float,
    gross_pnl_usdt: float,
    fee_usdt: float,
    funding_usdt: float,
    net_pnl_usdt: float,
    return_pct: float,
    execution_mode: str,
    hmac_key: bytes,
    trade_date_cst: str = "",
    trade_date_utc: str = "",
    entry_ts_utc: str = "",
    exit_ts_utc: str = "",
    bucket_window_id: str = "",
    row_seq: int = 0,
    prev_row_hmac: str = "GENESIS",
) -> str:
    """
    Compute external-keyed chained HMAC-SHA256 authenticating a persisted SQLite rollout row (#38):
      - Binds ALL economic columns AND `trade_date_cst`/`trade_date_utc`/`entry_ts_utc`/`exit_ts_utc`/
        `bucket_window_id` so rewriting dates across 10 days to unlock canary is immediately detected!
      - Chains `(row_seq, prev_row_hmac)` so deleting interior/first losing rows breaks continuity!
    """
    import hashlib
    import hmac

    payload = json.dumps(
        {
            "rollout_id": str(rollout_id),
            "trade_date_cst": str(trade_date_cst).strip(),
            "trade_date_utc": str(trade_date_utc).strip(),
            "entry_ts_utc": str(entry_ts_utc).strip(),
            "exit_ts_utc": str(exit_ts_utc).strip(),
            "bucket_window_id": str(bucket_window_id).strip(),
            "row_seq": int(row_seq),
            "prev_row_hmac": str(prev_row_hmac).strip(),
            "symbol": str(symbol).upper().strip(),
            "side": str(side).upper().strip(),
            "entry_price": round(float(entry_price), 8),
            "exit_price": round(float(exit_price), 8),
            "qty": round(float(qty), 8),
            "notional_usdt": round(float(notional_usdt), 8),
            "gross_pnl_usdt": round(float(gross_pnl_usdt), 8),
            "fee_usdt": round(float(fee_usdt), 8),
            "funding_usdt": round(float(funding_usdt), 8),
            "net_pnl_usdt": round(float(net_pnl_usdt), 8),
            "return_pct": round(float(return_pct), 10),
            "execution_mode": str(execution_mode).lower().strip(),
        },
        sort_keys=True,
        separators=(",", ":"),
        allow_nan=False,
    ).encode("utf-8")
    return hmac.new(hmac_key, b"rollout_row|" + payload, hashlib.sha256).hexdigest()


def compute_rollout_anchor_hmac(
    *,
    row_count: int,
    last_row_seq: int,
    tail_row_hmac: str,
    cumulative_net_pnl_usdt: float,
    hmac_key: bytes,
) -> str:
    """Compute external-keyed HMAC-SHA256 over the monotonic rollout-chain tail anchor (#38)."""
    import hashlib
    import hmac

    payload = json.dumps(
        {
            "row_count": int(row_count),
            "last_row_seq": int(last_row_seq),
            "tail_row_hmac": str(tail_row_hmac).strip(),
            "cumulative_net_pnl_usdt": round(float(cumulative_net_pnl_usdt), 8),
        },
        sort_keys=True,
        separators=(",", ":"),
        allow_nan=False,
    ).encode("utf-8")
    return hmac.new(hmac_key, b"rollout_anchor|" + payload, hashlib.sha256).hexdigest()


import threading

_ROLLOUT_HIGH_WATER_LOCK = threading.Lock()
# #38: In-process monotonic high-water mark per resolved DB path -> (row_count, last_row_seq, tail_row_hmac, cum_pnl)
_ROLLOUT_HIGH_WATER: dict[str, tuple[int, int, str, float]] = {}


def record_rollout_high_water(
    db_path: Path | str,
    *,
    row_count: int,
    last_row_seq: int,
    tail_row_hmac: str,
    cumulative_net_pnl_usdt: float,
) -> None:
    key = str(Path(db_path).resolve())
    with _ROLLOUT_HIGH_WATER_LOCK:
        prev = _ROLLOUT_HIGH_WATER.get(key)
        if prev is None or int(row_count) >= prev[0]:
            _ROLLOUT_HIGH_WATER[key] = (
                int(row_count),
                int(last_row_seq),
                str(tail_row_hmac).strip(),
                round(float(cumulative_net_pnl_usdt), 8),
            )


def get_rollout_high_water(db_path: Path | str) -> tuple[int, int, str, float] | None:
    key = str(Path(db_path).resolve())
    with _ROLLOUT_HIGH_WATER_LOCK:
        return _ROLLOUT_HIGH_WATER.get(key)


def rollout_external_anchor_path(db_path: Path | str) -> Path:
    """Return the external monotonic rollout anchor path outside the repository workspace (#38)."""
    import hashlib
    from rsi_core.judge import default_registry_anchors_dir

    key = hashlib.sha256(str(Path(db_path).resolve()).encode("utf-8")).hexdigest()[:24]
    return default_registry_anchors_dir() / f"rollout_anchor_{key}.json"


def read_and_verify_rollout_external_anchor(
    db_path: Path | str,
    *,
    hmac_key: bytes | None,
) -> tuple[dict[str, Any] | None, str | None]:
    """
    Read and HMAC-verify the external monotonic rollout anchor outside the workspace (#38).
    Returns `(anchor_dict_or_None, error_reason_or_None)`.
    """
    import hmac as _hmac

    ap = rollout_external_anchor_path(db_path)
    if not ap.exists():
        return None, None
    if hmac_key is None:
        return None, "unverifiable_external_rollout_anchor_missing_key"
    try:
        loaded = json.loads(ap.read_text(encoding="utf-8"))
    except Exception:
        return None, "corrupt_external_rollout_anchor"
    if not isinstance(loaded, dict):
        return None, "corrupt_external_rollout_anchor"
    try:
        ext_rc = int(loaded["row_count"])
        ext_seq = int(loaded["last_row_seq"])
        ext_tail = str(loaded["tail_row_hmac"]).strip()
        ext_pnl = float(loaded["cumulative_net_pnl_usdt"])
        ext_hmac = str(loaded["anchor_hmac"]).strip()
    except (KeyError, TypeError, ValueError):
        return None, "corrupt_external_rollout_anchor_fields"
    expected_hmac = compute_rollout_anchor_hmac(
        row_count=ext_rc,
        last_row_seq=ext_seq,
        tail_row_hmac=ext_tail,
        cumulative_net_pnl_usdt=ext_pnl,
        hmac_key=hmac_key,
    )
    if len(ext_hmac) != 64 or not _hmac.compare_digest(ext_hmac, expected_hmac):
        return None, "external_rollout_anchor_hmac_mismatch"
    return (
        {
            "row_count": ext_rc,
            "last_row_seq": ext_seq,
            "tail_row_hmac": ext_tail,
            "cumulative_net_pnl_usdt": ext_pnl,
        },
        None,
    )


def write_rollout_external_anchor(
    db_path: Path | str,
    *,
    row_count: int,
    last_row_seq: int,
    tail_row_hmac: str,
    cumulative_net_pnl_usdt: float,
    hmac_key: bytes,
) -> Path:
    """Atomically persist the external-keyed monotonic rollout tail anchor outside workspace using O_EXCL (#13/#38)."""
    from rsi_core.judge import atomic_write_exclusive_file

    ap = rollout_external_anchor_path(db_path)
    anchor_hmac = compute_rollout_anchor_hmac(
        row_count=row_count,
        last_row_seq=last_row_seq,
        tail_row_hmac=tail_row_hmac,
        cumulative_net_pnl_usdt=cumulative_net_pnl_usdt,
        hmac_key=hmac_key,
    )
    payload = {
        "db_path": str(Path(db_path).resolve()),
        "row_count": int(row_count),
        "last_row_seq": int(last_row_seq),
        "tail_row_hmac": str(tail_row_hmac).strip(),
        "cumulative_net_pnl_usdt": round(float(cumulative_net_pnl_usdt), 8),
        "anchor_hmac": anchor_hmac,
    }
    raw = (json.dumps(payload, indent=2, ensure_ascii=False, sort_keys=True) + "\n").encode("utf-8")
    atomic_write_exclusive_file(ap, raw, mode=0o600)
    record_rollout_high_water(
        db_path,
        row_count=row_count,
        last_row_seq=last_row_seq,
        tail_row_hmac=tail_row_hmac,
        cumulative_net_pnl_usdt=cumulative_net_pnl_usdt,
    )
    return ap


def validate_rollout_id(rollout_id: str) -> str:
    """S7-3: Strict allowlist sanitizing rollout_id to block path traversal (.., /, \\, spaces, control chars)."""
    rid = str(rollout_id or "")
    if not rid or rid != rid.strip():
        raise ValueError(f"Invalid rollout_id {rollout_id!r}: must be non-empty without surrounding whitespace")
    if ".." in rid or "/" in rid or "\\" in rid or "\x00" in rid:
        raise ValueError(f"Invalid rollout_id {rollout_id!r}: path traversal characters forbidden")
    if not ALLOWED_ROLLOUT_ID_RE.fullmatch(rid):
        raise ValueError(
            f"Invalid rollout_id {rollout_id!r}: must match allowlist {ALLOWED_ROLLOUT_ID_RE.pattern}"
        )
    return rid


POSITIONS_TABLE_SQL = """
CREATE TABLE IF NOT EXISTS positions (
    rollout_id TEXT PRIMARY KEY,
    symbol TEXT NOT NULL,
    state TEXT NOT NULL,
    side TEXT NOT NULL,
    entry_price REAL,
    qty REAL,
    notional_usdt REAL,
    tp_price REAL,
    sl_price REAL,
    opened_ts_utc TEXT,
    ttl_deadline_utc TEXT,
    strategy_version TEXT NOT NULL,
    harness_hash TEXT NOT NULL,
    memory_hash TEXT NOT NULL,
    expected_funding_usdt REAL,
    expected_funding_json TEXT NOT NULL DEFAULT '',
    updated_ts_utc TEXT NOT NULL
);
"""

ROLLOUTS_TABLE_SQL = """
CREATE TABLE IF NOT EXISTS rollouts (
    rollout_id TEXT PRIMARY KEY,
    trade_date_cst TEXT NOT NULL,
    trade_date_utc TEXT NOT NULL,
    bucket_window_id TEXT NOT NULL,
    bucket_attribution_rule TEXT NOT NULL DEFAULT 'exit_ts_utc',
    symbol TEXT NOT NULL,
    side TEXT NOT NULL DEFAULT 'BUY',
    entry_price REAL,
    exit_price REAL,
    qty REAL,
    entry_ts_utc TEXT NOT NULL,
    exit_ts_utc TEXT NOT NULL,
    exit_reason TEXT NOT NULL,
    notional_usdt REAL,
    gross_pnl_usdt REAL NOT NULL,
    fee_usdt REAL NOT NULL,
    funding_usdt REAL NOT NULL,
    funding_interval_hours INTEGER NOT NULL DEFAULT 8,
    funding_source TEXT NOT NULL DEFAULT '',
    expected_funding_usdt REAL,
    expected_funding_json TEXT NOT NULL DEFAULT '',
    net_pnl_usdt REAL NOT NULL,
    return_pct REAL,
    r_multiple REAL NOT NULL,
    bucket TEXT NOT NULL,
    reviewed INTEGER NOT NULL DEFAULT 0,
    strategy_version TEXT NOT NULL,
    harness_hash TEXT NOT NULL,
    memory_hash TEXT NOT NULL,
    risk_limits_hash TEXT NOT NULL DEFAULT '',
    execution_mode TEXT NOT NULL DEFAULT 'sandbox',
    row_seq INTEGER NOT NULL DEFAULT 0,
    prev_row_hmac TEXT NOT NULL DEFAULT '',
    row_hmac TEXT NOT NULL DEFAULT ''
);
"""

ROLLOUT_ANCHOR_TABLE_SQL = """
CREATE TABLE IF NOT EXISTS rollout_chain_anchor (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    row_count INTEGER NOT NULL,
    last_row_seq INTEGER NOT NULL,
    tail_row_hmac TEXT NOT NULL,
    cumulative_net_pnl_usdt REAL NOT NULL,
    anchor_hmac TEXT NOT NULL
);
"""

RECONCILE_LOGS_TABLE_SQL = """
CREATE TABLE IF NOT EXISTS reconcile_logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts_utc TEXT NOT NULL,
    drift_detected INTEGER NOT NULL,
    detail_json TEXT
);
"""


def _ensure_position_columns(conn: sqlite3.Connection) -> None:
    cols = {row[1] for row in conn.execute("PRAGMA table_info(positions)").fetchall()}
    migrations = [
        ("expected_funding_usdt", "ALTER TABLE positions ADD COLUMN expected_funding_usdt REAL"),
        ("expected_funding_json", "ALTER TABLE positions ADD COLUMN expected_funding_json TEXT NOT NULL DEFAULT ''"),
    ]
    for col, ddl in migrations:
        if col not in cols:
            conn.execute(ddl)


def _ensure_rollout_columns(conn: sqlite3.Connection) -> None:
    cols = {row[1] for row in conn.execute("PRAGMA table_info(rollouts)").fetchall()}
    migrations = [
        ("notional_usdt", "ALTER TABLE rollouts ADD COLUMN notional_usdt REAL"),
        ("return_pct", "ALTER TABLE rollouts ADD COLUMN return_pct REAL"),
        ("review_attempts", "ALTER TABLE rollouts ADD COLUMN review_attempts INTEGER NOT NULL DEFAULT 0"),
        ("last_review_attempt_utc", "ALTER TABLE rollouts ADD COLUMN last_review_attempt_utc TEXT"),
        ("risk_limits_hash", "ALTER TABLE rollouts ADD COLUMN risk_limits_hash TEXT NOT NULL DEFAULT ''"),
        ("side", "ALTER TABLE rollouts ADD COLUMN side TEXT NOT NULL DEFAULT 'BUY'"),
        ("entry_price", "ALTER TABLE rollouts ADD COLUMN entry_price REAL"),
        ("exit_price", "ALTER TABLE rollouts ADD COLUMN exit_price REAL"),
        ("qty", "ALTER TABLE rollouts ADD COLUMN qty REAL"),
        ("funding_source", "ALTER TABLE rollouts ADD COLUMN funding_source TEXT NOT NULL DEFAULT ''"),
        ("expected_funding_usdt", "ALTER TABLE rollouts ADD COLUMN expected_funding_usdt REAL"),
        ("expected_funding_json", "ALTER TABLE rollouts ADD COLUMN expected_funding_json TEXT NOT NULL DEFAULT ''"),
        (
            "bucket_attribution_rule",
            "ALTER TABLE rollouts ADD COLUMN bucket_attribution_rule TEXT NOT NULL DEFAULT 'exit_ts_utc'",
        ),
        (
            "execution_mode",
            "ALTER TABLE rollouts ADD COLUMN execution_mode TEXT NOT NULL DEFAULT 'sandbox'",
        ),
        ("row_seq", "ALTER TABLE rollouts ADD COLUMN row_seq INTEGER NOT NULL DEFAULT 0"),
        ("prev_row_hmac", "ALTER TABLE rollouts ADD COLUMN prev_row_hmac TEXT NOT NULL DEFAULT ''"),
        ("row_hmac", "ALTER TABLE rollouts ADD COLUMN row_hmac TEXT NOT NULL DEFAULT ''"),
    ]
    for col, ddl in migrations:
        if col not in cols:
            conn.execute(ddl)


def init_state_db(db_path: Path | str) -> Path:
    """Initialize all canonical SQLite WAL tables defined in GEMINI.md §6.1 (+ #38 rollout_chain_anchor)."""
    path = Path(db_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with sqlite3.connect(path) as conn:
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA synchronous=FULL;")
        conn.execute(ACCOUNT_STATE_TABLE_SQL)
        conn.execute(POSITIONS_TABLE_SQL)
        _ensure_position_columns(conn)
        conn.execute(ROLLOUTS_TABLE_SQL)
        _ensure_rollout_columns(conn)
        conn.execute(ROLLOUT_ANCHOR_TABLE_SQL)
        conn.execute(FUNDING_TABLE_SQL)
        conn.execute(RECONCILE_LOGS_TABLE_SQL)
        conn.commit()
    return path


def compute_bucket_window_id(ts_utc: datetime, bucket_hours: int = 6) -> str:
    """
    Compute non-overlapping UTC portfolio time-bucket ID (attributed by exit_ts_utc per BUCKET_ATTRIBUTION_RULE).
    Default bucket_hours=6 -> UTC 00/06/12/18 => YYYY-MM-DD_B0..B3 (4 buckets/day).
    """
    if bucket_hours <= 0 or 24 % bucket_hours != 0:
        raise ValueError(f"bucket_hours must evenly divide 24, got {bucket_hours}")
    if ts_utc.tzinfo is None:
        ts_utc = ts_utc.replace(tzinfo=timezone.utc)
    utc = ts_utc.astimezone(timezone.utc)
    bucket_idx = utc.hour // bucket_hours
    return f"{utc.strftime('%Y-%m-%d')}_B{bucket_idx}"


@dataclass(frozen=True)
class RolloutRecord:
    rollout_id: str
    trade_date_cst: str
    trade_date_utc: str
    bucket_window_id: str
    symbol: str
    entry_ts_utc: str
    exit_ts_utc: str
    exit_reason: str
    entry_price: float
    exit_price: float
    qty: float
    notional_usdt: float
    gross_pnl_usdt: float
    fee_usdt: float
    funding_usdt: float
    funding_interval_hours: int
    net_pnl_usdt: float
    r_multiple: float
    bucket: str
    reviewed: int
    strategy_version: str
    harness_hash: str
    memory_hash: str
    risk_limits_hash: str = ""
    side: str = "BUY"
    funding_source: str = ""
    bucket_attribution_rule: str = BUCKET_ATTRIBUTION_RULE
    execution_mode: str = "sandbox"
    funding_events: list[dict[str, Any]] = field(default_factory=list)
    metadata: dict[str, Any] = field(default_factory=dict)


HARD_MAX_LOSS_UNIT_R_USDT: float = 0.50
ALLOWED_EXECUTION_MODES: frozenset[str] = frozenset({"sandbox", "testnet", "live_canary", "live_production"})


def normalize_execution_mode(mode: Any) -> str:
    """Validate execution_mode against allowed ExecutionMode values (fail-closed on arbitrary strings)."""
    if hasattr(mode, "value") and isinstance(getattr(mode, "value"), str):
        raw = str(getattr(mode, "value")).strip().lower()
    elif isinstance(mode, str):
        raw = mode.strip().lower()
    else:
        raise ValueError(f"Invalid execution_mode type {type(mode).__name__!r}; allowed={sorted(ALLOWED_EXECUTION_MODES)}")
    if raw not in ALLOWED_EXECUTION_MODES:
        raise ValueError(f"Invalid execution_mode {mode!r}; allowed={sorted(ALLOWED_EXECUTION_MODES)}")
    return raw


class RolloutLogger:
    """Dual-writes completed rollouts to SQLite WAL and JSON with dynamic funding deduction & 1.0R bucketing."""

    def __init__(
        self,
        db_path: Path | str,
        rollouts_dir: Path | str,
        funding_tracker: FundingTracker | None = None,
        loss_unit_r_usdt: float = 0.50,
        bad_rollout_threshold_r: float = 1.0,
        bucket_hours: int = 6,
        max_maker_rebate_rate: float = MAX_MAKER_REBATE_RATE_PER_SIDE,
    ) -> None:
        import math

        if isinstance(loss_unit_r_usdt, bool) or not math.isfinite(float(loss_unit_r_usdt)):
            raise ValueError(f"loss_unit_r_usdt must be finite, got {loss_unit_r_usdt!r}")
        loss_r = float(loss_unit_r_usdt)
        if loss_r <= 0.0 or loss_r > HARD_MAX_LOSS_UNIT_R_USDT:
            raise ValueError(
                f"loss_unit_r_usdt ({loss_r}) must be in (0, {HARD_MAX_LOSS_UNIT_R_USDT}] (hardcoded 1R ceiling)"
            )
        if isinstance(bad_rollout_threshold_r, bool) or not math.isfinite(float(bad_rollout_threshold_r)) or float(bad_rollout_threshold_r) <= 0.0 or float(bad_rollout_threshold_r) > 1.0:
            raise ValueError(
                f"bad_rollout_threshold_r ({bad_rollout_threshold_r}) must be in (0, 1.0]"
            )
        self.db_path = init_state_db(db_path)
        self.rollouts_dir = Path(rollouts_dir)
        self.rollouts_dir.mkdir(parents=True, exist_ok=True)
        self.funding_tracker = funding_tracker or FundingTracker(self.db_path)
        self.loss_unit_r_usdt = loss_r
        self.bad_rollout_threshold_r = float(bad_rollout_threshold_r)
        self.bucket_hours = int(bucket_hours)
        self.max_maker_rebate_rate = float(max_maker_rebate_rate)

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path)
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA synchronous=FULL;")
        return conn

    def log_rollout(
        self,
        *,
        rollout_id: str,
        symbol: str,
        side: str,
        entry_price: float,
        exit_price: float,
        qty: float,
        entry_ts_utc: datetime,
        exit_ts_utc: datetime,
        exit_reason: str,
        fee_usdt: float,
        strategy_version: str,
        harness_hash: str,
        memory_hash: str,
        risk_limits_hash: str | None = None,
        execution_mode: Any = "sandbox",
        funding_rates_by_ts_ms: Mapping[int, float] | None = None,
        funding_rates_by_ts_ms_source: str | None = None,
        mark_prices_by_ts_ms: Mapping[int, float] | None = None,
        fallback_funding_rate: float | None = None,
        fallback_funding_source: str | None = None,
        override_funding_usdt: float | None = None,
        override_funding_source: str | None = None,
        require_settlement_mark_price: bool = False,
        metadata: dict[str, Any] | None = None,
    ) -> RolloutRecord:
        import math

        rollout_id = validate_rollout_id(rollout_id)
        if exit_reason not in VALID_EXIT_REASONS:
            raise ValueError(f"Invalid exit_reason {exit_reason!r}; allowed={sorted(VALID_EXIT_REASONS)}")
        if not (
            math.isfinite(entry_price)
            and math.isfinite(exit_price)
            and math.isfinite(qty)
            and math.isfinite(fee_usdt)
        ):
            raise ValueError("entry_price, exit_price, qty, and fee_usdt must all be finite")
        if entry_price <= 0.0 or exit_price <= 0.0 or qty <= 0.0:
            raise ValueError("entry_price, exit_price, and qty must be strictly positive")
        if override_funding_usdt is not None and not math.isfinite(override_funding_usdt):
            raise ValueError(f"override_funding_usdt must be finite, got {override_funding_usdt}")
        if entry_ts_utc.tzinfo is None:
            entry_ts_utc = entry_ts_utc.replace(tzinfo=timezone.utc)
        if exit_ts_utc.tzinfo is None:
            exit_ts_utc = exit_ts_utc.replace(tzinfo=timezone.utc)
        if exit_ts_utc < entry_ts_utc:
            raise ValueError("exit_ts_utc cannot be earlier than entry_ts_utc")

        resolved_rlh = str(risk_limits_hash or "").strip()
        if not resolved_rlh:
            from rsi_core.chain import compute_risk_limits_hash

            resolved_rlh = compute_risk_limits_hash("config/risk_limits.yaml")

        sym = symbol.upper().strip()
        notional_usdt = entry_price * qty
        # S7-3: Lower bound on negative fee_usdt (Maker rebate cap) to block fake PnL injection
        max_round_trip_rebate_usdt = 2.0 * self.max_maker_rebate_rate * notional_usdt
        if fee_usdt < -max_round_trip_rebate_usdt - 1e-9:
            raise ValueError(
                f"Negative fee_usdt ({fee_usdt:.6f}) exceeds maximum Maker rebate cap "
                f"(-{max_round_trip_rebate_usdt:.6f} USDT = 2x {self.max_maker_rebate_rate:.4%} of notional)"
            )

        side_norm = side.upper().strip()
        if side_norm in ("BUY", "LONG"):
            gross_pnl_usdt = (exit_price - entry_price) * qty
        elif side_norm in ("SELL", "SHORT"):
            gross_pnl_usdt = (entry_price - exit_price) * qty
        else:
            raise ValueError(f"Unsupported side {side!r}")

        sched = self.funding_tracker.get_schedule(sym)
        interval_hours = sched.funding_interval_hours
        meta_out = dict(metadata or {})
        meta_out.setdefault("bucket_attribution_rule", BUCKET_ATTRIBUTION_RULE)
        meta_out.setdefault("funding_interval_source", sched.interval_source)

        entry_ms = int(entry_ts_utc.timestamp() * 1000)
        exit_ms = int(exit_ts_utc.timestamp() * 1000)
        if override_funding_usdt is not None:
            ovr_src = str(override_funding_source or "").strip()
            if not ovr_src:
                raise ValueError(
                    "override_funding_usdt requires a non-empty override_funding_source for audit traceability"
                )
            max_override_abs = MAX_OVERRIDE_FUNDING_NOTIONAL_FRACTION * notional_usdt
            if abs(float(override_funding_usdt)) > max_override_abs + 1e-9:
                raise ValueError(
                    f"override_funding_usdt ({override_funding_usdt:.6f}) exceeds allowed range "
                    f"[{-max_override_abs:.6f}, +{max_override_abs:.6f}] (5% of notional)"
                )
            crossed_settlements = list_funding_timestamps_ms(
                entry_ms, exit_ms, interval_hours or DEFAULT_FUNDING_INTERVAL_HOURS
            )
            if crossed_settlements:
                if ovr_src not in ALLOWED_CROSSED_OVERRIDE_FUNDING_SOURCES:
                    raise ValueError(
                        f"override_funding_source={ovr_src!r} is not allowed on crossed funding settlements "
                        f"(allowed={sorted(ALLOWED_CROSSED_OVERRIDE_FUNDING_SOURCES)})"
                    )
                if abs(float(override_funding_usdt)) <= 1e-12 and ovr_src != "binance_income_api_verified_zero":
                    raise ValueError(
                        "override_funding_usdt=0.0 on a crossed funding settlement is forbidden without "
                        "override_funding_source='binance_income_api_verified_zero' (fail-closed)"
                    )
            else:
                if ovr_src not in ALLOWED_UNCROSSED_OVERRIDE_FUNDING_SOURCES:
                    raise ValueError(
                        f"override_funding_source={ovr_src!r} is not in allowed override_funding sources "
                        f"(allowed={sorted(ALLOWED_UNCROSSED_OVERRIDE_FUNDING_SOURCES)})"
                    )
            funding_usdt = float(override_funding_usdt)
            funding_events: list[dict[str, Any]] = []
            funding_source = ovr_src
            meta_out["funding_override_source"] = ovr_src
        else:
            funding_usdt, funding_events = self.funding_tracker.compute_position_funding(
                symbol=sym,
                notional_usdt=notional_usdt,
                side=side_norm,
                entry_ts_ms=entry_ms,
                exit_ts_ms=exit_ms,
                rates_by_ts_ms=funding_rates_by_ts_ms,
                rates_by_ts_ms_source=funding_rates_by_ts_ms_source,
                fallback_rate=fallback_funding_rate,
                fallback_rate_source=fallback_funding_source,
                qty=qty,
                mark_prices_by_ts_ms=mark_prices_by_ts_ms,
                require_settlement_mark_price=require_settlement_mark_price,
            )
            if funding_events:
                sources = sorted({str(ev.get("rate_source", "unknown")) for ev in funding_events})
                funding_source = ",".join(sources)
                if any(bool(ev.get("is_estimated")) for ev in funding_events):
                    meta_out["funding_mark_price_status"] = "unknown_estimated_from_entry_notional"
                else:
                    meta_out["funding_mark_price_status"] = "observed"
            else:
                funding_source = "no_settlement_crossed"

        # #16a: Extract expected_funding_at_entry snapshot for durable SQLite persistence (never JSON-only)
        exp_funding_raw = meta_out.get("expected_funding_at_entry")
        exp_funding_usdt: float | None = None
        exp_funding_json = ""
        if isinstance(exp_funding_raw, Mapping):
            exp_funding_json = json.dumps(dict(exp_funding_raw), sort_keys=True, ensure_ascii=False)
            cand_val = exp_funding_raw.get("expected_settlement_funding_usdt")
            if cand_val is None:
                cand_val = exp_funding_raw.get("prorata_funding_usdt")
            if cand_val is not None and not isinstance(cand_val, bool):
                try:
                    num = float(cand_val)
                    if math.isfinite(num):
                        exp_funding_usdt = num
                except (TypeError, ValueError):
                    pass

        # Signed fee_usdt: positive = fee paid; negative = Maker rebate credited (bounded above; NEVER abs(fee)!)
        net_pnl_usdt = gross_pnl_usdt - fee_usdt + funding_usdt
        r_multiple = net_pnl_usdt / self.loss_unit_r_usdt if self.loss_unit_r_usdt > 0 else 0.0
        bad_threshold_usdt = -(self.loss_unit_r_usdt * self.bad_rollout_threshold_r)
        bucket = "bad" if net_pnl_usdt < bad_threshold_usdt - 1e-12 else "good"

        trade_date_cst = exit_ts_utc.astimezone(CST).strftime("%Y-%m-%d")
        trade_date_utc = exit_ts_utc.astimezone(timezone.utc).strftime("%Y-%m-%d")
        bucket_window_id = compute_bucket_window_id(exit_ts_utc, bucket_hours=self.bucket_hours)

        record = RolloutRecord(
            rollout_id=rollout_id,
            trade_date_cst=trade_date_cst,
            trade_date_utc=trade_date_utc,
            bucket_window_id=bucket_window_id,
            symbol=sym,
            entry_ts_utc=entry_ts_utc.astimezone(timezone.utc).isoformat(),
            exit_ts_utc=exit_ts_utc.astimezone(timezone.utc).isoformat(),
            exit_reason=exit_reason,
            entry_price=entry_price,
            exit_price=exit_price,
            qty=qty,
            notional_usdt=notional_usdt,
            gross_pnl_usdt=gross_pnl_usdt,
            fee_usdt=float(fee_usdt),
            funding_usdt=funding_usdt,
            funding_interval_hours=interval_hours or DEFAULT_FUNDING_INTERVAL_HOURS,
            net_pnl_usdt=net_pnl_usdt,
            r_multiple=r_multiple,
            bucket=bucket,
            reviewed=0,
            strategy_version=strategy_version,
            harness_hash=harness_hash,
            memory_hash=memory_hash,
            risk_limits_hash=resolved_rlh,
            side=side_norm,
            funding_source=funding_source,
            bucket_attribution_rule=BUCKET_ATTRIBUTION_RULE,
            execution_mode=normalize_execution_mode(execution_mode),
            funding_events=funding_events,
            metadata=meta_out,
        )

        # Stage JSON temp file with O_EXCL BEFORE DB insert, then append-only INSERT into SQLite, then atomic rename
        import hmac as _hmac
        import tempfile as _tempfile

        day_dir = (self.rollouts_dir / record.trade_date_cst).resolve()
        day_dir.mkdir(parents=True, exist_ok=True)
        final_json = (day_dir / f"{record.rollout_id}.json").resolve()
        if day_dir not in final_json.parents:
            raise ValueError(f"rollout_id path traversal blocked: {record.rollout_id!r}")
        fd_j, tmp_json_str = _tempfile.mkstemp(prefix=f".{record.rollout_id}.", suffix=".json.tmp", dir=str(day_dir))
        tmp_json = Path(tmp_json_str)
        with os.fdopen(fd_j, "w", encoding="utf-8") as fh:
            fh.write(json.dumps(asdict(record), indent=2, ensure_ascii=False))
            fh.flush()
            os.fsync(fh.fileno())

        try:
            from rsi_core.judge import require_registry_hmac_key
            from trading.harness.kelly_guard import REQUIRED_ROLLOUT_INTEGRITY_COLUMNS

            hmac_key = require_registry_hmac_key()
            return_pct = (record.net_pnl_usdt / record.notional_usdt) if record.notional_usdt > 0.0 else 0.0
            conn = sqlite3.connect(self.db_path, timeout=15.0, isolation_level=None)
            try:
                conn.execute("PRAGMA journal_mode=WAL;")
                conn.execute("PRAGMA synchronous=FULL;")
                conn.execute("PRAGMA busy_timeout=10000;")
                conn.execute("BEGIN IMMEDIATE;")
                _ensure_rollout_columns(conn)
                conn.execute(ROLLOUT_ANCHOR_TABLE_SQL)

                # #38(1) PRIORITY: Verify DB anchor HMAC + FULL existing row chain + external monotonic anchor
                # INSIDE BEGIN IMMEDIATE BEFORE appending! Prevents laundering a deleted losing tail row +
                # unsigned DB anchor edit on the next legitimate append!
                ext_anchor, ext_err = read_and_verify_rollout_external_anchor(self.db_path, hmac_key=hmac_key)
                if ext_err is not None:
                    raise ValueError(
                        f"Refusing rollout append: external rollout anchor invalid ({ext_err}; fail-closed, #38)"
                    )
                mem_hw = get_rollout_high_water(self.db_path)

                cols = {r[1] for r in conn.execute("PRAGMA table_info(rollouts)").fetchall()}
                missing_cols = sorted(REQUIRED_ROLLOUT_INTEGRITY_COLUMNS - cols)
                if missing_cols:
                    raise ValueError(
                        f"Refusing rollout append: missing integrity columns {missing_cols} (tamper detected, #38)"
                    )

                anchor_row = conn.execute(
                    "SELECT row_count, last_row_seq, tail_row_hmac, cumulative_net_pnl_usdt, anchor_hmac "
                    "FROM rollout_chain_anchor WHERE id = 1"
                ).fetchone()
                existing_cnt_row = conn.execute("SELECT COUNT(*) FROM rollouts").fetchone()
                existing_cnt = int(existing_cnt_row[0] or 0) if existing_cnt_row is not None else 0

                if existing_cnt == 0:
                    if (
                        (anchor_row is not None and int(anchor_row[0] or 0) > 0)
                        or (ext_anchor is not None and int(ext_anchor["row_count"]) > 0)
                        or (mem_hw is not None and mem_hw[0] > 0)
                    ):
                        raise ValueError(
                            "Refusing rollout append: rollouts table was wiped while monotonic anchor exists "
                            "(laundering blocked, fail-closed, #38)"
                        )
                    prev_count = 0
                    prev_seq = 0
                    prev_hmac = "GENESIS"
                    prev_cum_pnl = 0.0
                else:
                    if anchor_row is None:
                        raise ValueError(
                            "Refusing rollout append: rollout_chain_anchor missing while rollouts table is non-empty "
                            "(tamper detected, #38)"
                        )
                    prev_count = int(anchor_row[0])
                    prev_seq = int(anchor_row[1])
                    prev_hmac = str(anchor_row[2]).strip()
                    prev_cum_pnl = float(anchor_row[3])
                    db_anchor_hmac = str(anchor_row[4]).strip()
                    expected_db_anchor_hmac = compute_rollout_anchor_hmac(
                        row_count=prev_count,
                        last_row_seq=prev_seq,
                        tail_row_hmac=prev_hmac,
                        cumulative_net_pnl_usdt=prev_cum_pnl,
                        hmac_key=hmac_key,
                    )
                    if len(db_anchor_hmac) != 64 or not _hmac.compare_digest(db_anchor_hmac, expected_db_anchor_hmac):
                        raise ValueError(
                            "Refusing rollout append: rollout_chain_anchor HMAC mismatch "
                            "(unsigned DB anchor edit / laundering blocked, #38)"
                        )
                    if ext_anchor is None:
                        raise ValueError(
                            "Refusing rollout append: external rollout anchor missing while rollouts exist "
                            "(tamper detected, #38)"
                        )

                    conn.row_factory = sqlite3.Row
                    existing_rows = conn.execute(
                        "SELECT * FROM rollouts ORDER BY row_seq ASC, exit_ts_utc ASC"
                    ).fetchall()
                    conn.row_factory = None

                    exp_seq = 1
                    exp_prev = "GENESIS"
                    verified_cum = 0.0
                    verified_by_seq: dict[int, tuple[str, float]] = {}
                    for er in existing_rows:
                        r_seq = int(er["row_seq"] or 0)
                        r_prev = str(er["prev_row_hmac"] or "").strip()
                        r_hmac = str(er["row_hmac"] or "").strip()
                        if r_seq != exp_seq or r_prev != exp_prev or len(r_hmac) != 64:
                            raise ValueError(
                                "Refusing rollout append: existing rollout chain continuity broken "
                                "(deleted/tampered rows detected, #38)"
                            )
                        ep = float(er["entry_price"])
                        xp = float(er["exit_price"])
                        q = float(er["qty"])
                        r_side = str(er["side"] or "BUY").upper().strip()
                        r_notional = float(er["notional_usdt"]) if er["notional_usdt"] is not None else (ep * q)
                        r_gross = float(er["gross_pnl_usdt"])
                        r_fee = float(er["fee_usdt"])
                        r_fund = float(er["funding_usdt"])
                        r_net = float(er["net_pnl_usdt"])
                        r_ret = (
                            float(er["return_pct"])
                            if er["return_pct"] is not None
                            else ((r_net / r_notional) if r_notional > 0.0 else 0.0)
                        )
                        recomputed_r_hmac = compute_rollout_row_hmac(
                            rollout_id=str(er["rollout_id"]),
                            trade_date_cst=str(er["trade_date_cst"] or "").strip(),
                            trade_date_utc=str(er["trade_date_utc"] or "").strip(),
                            entry_ts_utc=str(er["entry_ts_utc"] or "").strip(),
                            exit_ts_utc=str(er["exit_ts_utc"] or "").strip(),
                            bucket_window_id=str(er["bucket_window_id"] or "").strip(),
                            row_seq=r_seq,
                            prev_row_hmac=r_prev,
                            symbol=str(er["symbol"]),
                            side=r_side,
                            entry_price=ep,
                            exit_price=xp,
                            qty=q,
                            notional_usdt=r_notional,
                            gross_pnl_usdt=r_gross,
                            fee_usdt=r_fee,
                            funding_usdt=r_fund,
                            net_pnl_usdt=r_net,
                            return_pct=r_ret,
                            execution_mode=str(er["execution_mode"] or "sandbox").lower().strip(),
                            hmac_key=hmac_key,
                        )
                        if not _hmac.compare_digest(r_hmac, recomputed_r_hmac):
                            raise ValueError(
                                f"Refusing rollout append: existing row {er['rollout_id']!r} HMAC mismatch (#38)"
                            )
                        verified_cum += r_net
                        verified_by_seq[r_seq] = (r_hmac, round(verified_cum, 8))
                        exp_prev = r_hmac
                        exp_seq += 1

                    if (
                        prev_count != len(existing_rows)
                        or prev_seq != exp_seq - 1
                        or not _hmac.compare_digest(prev_hmac, exp_prev)
                        or abs(prev_cum_pnl - verified_cum) > 1e-3
                    ):
                        raise ValueError(
                            "Refusing rollout append: DB anchor diverges from verified rollout rows "
                            "(deleted tail row / laundering blocked, #38)"
                        )

                    ext_rc = int(ext_anchor["row_count"])
                    ext_seq = int(ext_anchor["last_row_seq"])
                    ext_tail = str(ext_anchor["tail_row_hmac"])
                    ext_pnl = float(ext_anchor["cumulative_net_pnl_usdt"])
                    if ext_rc > len(existing_rows) or ext_seq > exp_seq - 1:
                        raise ValueError(
                            "Refusing rollout append: external monotonic anchor ahead of DB rows "
                            "(deleted rows / laundering blocked, #38)"
                        )
                    if ext_rc > 0:
                        prefix_rec = verified_by_seq.get(ext_seq)
                        if (
                            prefix_rec is None
                            or not _hmac.compare_digest(ext_tail, prefix_rec[0])
                            or abs(ext_pnl - prefix_rec[1]) > 1e-3
                        ):
                            raise ValueError(
                                "Refusing rollout append: DB chain diverges from external monotonic anchor "
                                "(history fork / laundering blocked, #38)"
                            )

                    if mem_hw is not None and mem_hw[0] > 0:
                        hw_rc, hw_seq, hw_tail, hw_pnl = mem_hw
                        if hw_rc > len(existing_rows) or hw_seq > exp_seq - 1:
                            raise ValueError(
                                "Refusing rollout append: DB rolled back below in-process high-water mark (#38)"
                            )
                        hw_prefix = verified_by_seq.get(hw_seq)
                        if (
                            hw_prefix is None
                            or not _hmac.compare_digest(hw_tail, hw_prefix[0])
                            or abs(hw_pnl - hw_prefix[1]) > 1e-3
                        ):
                            raise ValueError(
                                "Refusing rollout append: DB chain forked from in-process high-water mark (#38)"
                            )

                new_seq = prev_seq + 1
                new_count = prev_count + 1
                new_cum_pnl = round(prev_cum_pnl + float(record.net_pnl_usdt), 8)
                row_hmac = compute_rollout_row_hmac(
                    rollout_id=record.rollout_id,
                    trade_date_cst=record.trade_date_cst,
                    trade_date_utc=record.trade_date_utc,
                    entry_ts_utc=record.entry_ts_utc,
                    exit_ts_utc=record.exit_ts_utc,
                    bucket_window_id=record.bucket_window_id,
                    row_seq=new_seq,
                    prev_row_hmac=prev_hmac,
                    symbol=record.symbol,
                    side=record.side,
                    entry_price=record.entry_price,
                    exit_price=record.exit_price,
                    qty=record.qty,
                    notional_usdt=record.notional_usdt,
                    gross_pnl_usdt=record.gross_pnl_usdt,
                    fee_usdt=record.fee_usdt,
                    funding_usdt=record.funding_usdt,
                    net_pnl_usdt=record.net_pnl_usdt,
                    return_pct=return_pct,
                    execution_mode=record.execution_mode,
                    hmac_key=hmac_key,
                )
                new_anchor_hmac = compute_rollout_anchor_hmac(
                    row_count=new_count,
                    last_row_seq=new_seq,
                    tail_row_hmac=row_hmac,
                    cumulative_net_pnl_usdt=new_cum_pnl,
                    hmac_key=hmac_key,
                )
                conn.execute(
                    """
                    INSERT INTO rollouts (
                        rollout_id, trade_date_cst, trade_date_utc, bucket_window_id, bucket_attribution_rule,
                        symbol, side, entry_price, exit_price, qty,
                        entry_ts_utc, exit_ts_utc, exit_reason, notional_usdt, gross_pnl_usdt, fee_usdt,
                        funding_usdt, funding_interval_hours, funding_source,
                        expected_funding_usdt, expected_funding_json,
                        net_pnl_usdt, return_pct, r_multiple,
                        bucket, reviewed, strategy_version, harness_hash, memory_hash, risk_limits_hash,
                        execution_mode, row_seq, prev_row_hmac, row_hmac
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        record.rollout_id,
                        record.trade_date_cst,
                        record.trade_date_utc,
                        record.bucket_window_id,
                        record.bucket_attribution_rule,
                        record.symbol,
                        record.side,
                        record.entry_price,
                        record.exit_price,
                        record.qty,
                        record.entry_ts_utc,
                        record.exit_ts_utc,
                        record.exit_reason,
                        record.notional_usdt,
                        record.gross_pnl_usdt,
                        record.fee_usdt,
                        record.funding_usdt,
                        record.funding_interval_hours,
                        record.funding_source,
                        exp_funding_usdt,
                        exp_funding_json,
                        record.net_pnl_usdt,
                        return_pct,
                        record.r_multiple,
                        record.bucket,
                        record.reviewed,
                        record.strategy_version,
                        record.harness_hash,
                        record.memory_hash,
                        record.risk_limits_hash,
                        record.execution_mode,
                        new_seq,
                        prev_hmac,
                        row_hmac,
                    ),
                )
                conn.execute(
                    """
                    INSERT INTO rollout_chain_anchor (
                        id, row_count, last_row_seq, tail_row_hmac, cumulative_net_pnl_usdt, anchor_hmac
                    ) VALUES (1, ?, ?, ?, ?, ?)
                    ON CONFLICT(id) DO UPDATE SET
                        row_count = excluded.row_count,
                        last_row_seq = excluded.last_row_seq,
                        tail_row_hmac = excluded.tail_row_hmac,
                        cumulative_net_pnl_usdt = excluded.cumulative_net_pnl_usdt,
                        anchor_hmac = excluded.anchor_hmac
                    """,
                    (new_count, new_seq, row_hmac, new_cum_pnl, new_anchor_hmac),
                )
                conn.execute("COMMIT;")
            except Exception:
                if conn.in_transaction:
                    conn.execute("ROLLBACK;")
                raise
            finally:
                conn.close()

            write_rollout_external_anchor(
                self.db_path,
                row_count=new_count,
                last_row_seq=new_seq,
                tail_row_hmac=row_hmac,
                cumulative_net_pnl_usdt=new_cum_pnl,
                hmac_key=hmac_key,
            )
        except sqlite3.IntegrityError as exc:
            tmp_json.unlink(missing_ok=True)
            raise ValueError(
                f"Duplicate rollout_id={record.rollout_id!r} already exists (rollouts table is append-only)"
            ) from exc
        except Exception:
            tmp_json.unlink(missing_ok=True)
            raise

        os.replace(tmp_json, final_json)
        return record

    def get_rollout(self, rollout_id: str) -> RolloutRecord | None:
        """Load a complete RolloutRecord from SQLite (full DB reconstruction even without JSON sidecar)."""
        rollout_id = validate_rollout_id(rollout_id)
        with self._connect() as conn:
            _ensure_rollout_columns(conn)
            conn.row_factory = sqlite3.Row
            row = conn.execute("SELECT * FROM rollouts WHERE rollout_id = ?", (rollout_id,)).fetchone()
        if row is None:
            return None
        json_path = self.rollouts_dir / str(row["trade_date_cst"]) / f"{rollout_id}.json"
        sidecar: dict[str, Any] = {}
        if json_path.exists():
            try:
                loaded = json.loads(json_path.read_text(encoding="utf-8"))
                if isinstance(loaded, dict):
                    sidecar = loaded
            except Exception:
                sidecar = {}
        notional = float(row["notional_usdt"] or 0.0)
        entry_px = float(row["entry_price"] if row["entry_price"] is not None else (sidecar.get("entry_price") or 0.0))
        exit_px = float(row["exit_price"] if row["exit_price"] is not None else (sidecar.get("exit_price") or 0.0))
        qty = float(row["qty"] if row["qty"] is not None else (sidecar.get("qty") or 0.0))
        row_keys = row.keys()
        raw_exec_mode = row["execution_mode"] if "execution_mode" in row_keys else "sandbox"
        exec_mode = normalize_execution_mode(raw_exec_mode if raw_exec_mode is not None else "sandbox")
        rebuilt_meta = dict(sidecar.get("metadata") or {})
        if "expected_funding_at_entry" not in rebuilt_meta and "expected_funding_json" in row_keys:
            raw_exp_json = str(row["expected_funding_json"] or "").strip()
            if raw_exp_json:
                try:
                    parsed_exp = json.loads(raw_exp_json)
                    if isinstance(parsed_exp, dict):
                        rebuilt_meta["expected_funding_at_entry"] = parsed_exp
                except Exception:
                    pass
        return RolloutRecord(
            rollout_id=str(row["rollout_id"]),
            trade_date_cst=str(row["trade_date_cst"]),
            trade_date_utc=str(row["trade_date_utc"]),
            bucket_window_id=str(row["bucket_window_id"]),
            symbol=str(row["symbol"]),
            entry_ts_utc=str(row["entry_ts_utc"]),
            exit_ts_utc=str(row["exit_ts_utc"]),
            exit_reason=str(row["exit_reason"]),
            entry_price=entry_px,
            exit_price=exit_px,
            qty=qty,
            notional_usdt=notional,
            gross_pnl_usdt=float(row["gross_pnl_usdt"]),
            fee_usdt=float(row["fee_usdt"]),
            funding_usdt=float(row["funding_usdt"]),
            funding_interval_hours=int(row["funding_interval_hours"]),
            net_pnl_usdt=float(row["net_pnl_usdt"]),
            r_multiple=float(row["r_multiple"]),
            bucket=str(row["bucket"]),
            reviewed=int(row["reviewed"]),
            strategy_version=str(row["strategy_version"]),
            harness_hash=str(row["harness_hash"]),
            memory_hash=str(row["memory_hash"]),
            risk_limits_hash=str(row["risk_limits_hash"] or ""),
            side=str(row["side"] or "BUY"),
            funding_source=str(row["funding_source"] or ""),
            bucket_attribution_rule=str(row["bucket_attribution_rule"] or BUCKET_ATTRIBUTION_RULE),
            execution_mode=exec_mode,
            funding_events=list(sidecar.get("funding_events") or []),
            metadata=rebuilt_meta,
        )

    def ensure_rollout_json(self, record: RolloutRecord) -> Path:
        """Materialize final rollout JSON atomically (O_EXCL) if a crash occurred between DB commit and os.replace."""
        from rsi_core.judge import atomic_write_exclusive_file

        validate_rollout_id(record.rollout_id)
        day_dir = (self.rollouts_dir / record.trade_date_cst).resolve()
        day_dir.mkdir(parents=True, exist_ok=True)
        final_json = (day_dir / f"{record.rollout_id}.json").resolve()
        if day_dir not in final_json.parents:
            raise ValueError(f"rollout_id path traversal blocked: {record.rollout_id!r}")
        legacy_tmp = day_dir / f".{record.rollout_id}.json.tmp"
        if not final_json.exists():
            atomic_write_exclusive_file(
                final_json,
                json.dumps(asdict(record), indent=2, ensure_ascii=False).encode("utf-8"),
                mode=0o600,
            )
        if legacy_tmp.exists():
            legacy_tmp.unlink(missing_ok=True)
        return final_json

    def ensure_rollout_external_anchor(self) -> Path | None:
        """
        Crash-recovery helper for `log_rollout_idempotent()`:
        If SQLite committed a verified HMAC-signed `rollout_chain_anchor` & chain before a crash
        interrupted `write_rollout_external_anchor()`'s `os.replace`, verify the entire DB chain
        and existing external anchor prefix (fail-closed on any tampering/fork/rollback) before
        materializing or advancing the external monotonic anchor.
        """
        import hmac as _hmac

        from rsi_core.judge import require_registry_hmac_key

        hmac_key = require_registry_hmac_key()
        ext_anchor, ext_err = read_and_verify_rollout_external_anchor(self.db_path, hmac_key=hmac_key)
        if ext_err is not None:
            raise ValueError(f"Refusing external rollout anchor recovery: {ext_err} (#38)")

        with self._connect() as conn:
            has_rollouts = conn.execute(
                "SELECT 1 FROM sqlite_master WHERE type='table' AND name='rollouts'"
            ).fetchone()
            has_anchor = conn.execute(
                "SELECT 1 FROM sqlite_master WHERE type='table' AND name='rollout_chain_anchor'"
            ).fetchone()
            if has_rollouts is None or has_anchor is None:
                return None
            anchor_row = conn.execute(
                "SELECT row_count, last_row_seq, tail_row_hmac, cumulative_net_pnl_usdt, anchor_hmac "
                "FROM rollout_chain_anchor WHERE id = 1"
            ).fetchone()
            if anchor_row is None:
                return None
            db_rc = int(anchor_row[0])
            db_seq = int(anchor_row[1])
            db_tail = str(anchor_row[2]).strip()
            db_cum_pnl = float(anchor_row[3])
            db_anchor_hmac = str(anchor_row[4]).strip()
            expected_db_anchor_hmac = compute_rollout_anchor_hmac(
                row_count=db_rc,
                last_row_seq=db_seq,
                tail_row_hmac=db_tail,
                cumulative_net_pnl_usdt=db_cum_pnl,
                hmac_key=hmac_key,
            )
            if len(db_anchor_hmac) != 64 or not _hmac.compare_digest(db_anchor_hmac, expected_db_anchor_hmac):
                raise ValueError(
                    "Refusing external rollout anchor recovery: DB rollout_chain_anchor HMAC mismatch (#38)"
                )

            conn.row_factory = sqlite3.Row
            rows = conn.execute("SELECT * FROM rollouts ORDER BY row_seq ASC, exit_ts_utc ASC").fetchall()

        if len(rows) != db_rc or db_rc <= 0:
            raise ValueError(
                "Refusing external rollout anchor recovery: DB anchor row_count diverges from rollouts table (#38)"
            )

        exp_seq = 1
        exp_prev = "GENESIS"
        verified_cum = 0.0
        verified_by_seq: dict[int, tuple[str, float]] = {}
        for er in rows:
            r_seq = int(er["row_seq"] or 0)
            r_prev = str(er["prev_row_hmac"] or "").strip()
            r_hmac = str(er["row_hmac"] or "").strip()
            if r_seq != exp_seq or r_prev != exp_prev or len(r_hmac) != 64:
                raise ValueError("Refusing external rollout anchor recovery: DB chain continuity broken (#38)")
            ep = float(er["entry_price"])
            xp = float(er["exit_price"])
            q = float(er["qty"])
            r_side = str(er["side"] or "BUY").upper().strip()
            r_notional = float(er["notional_usdt"]) if er["notional_usdt"] is not None else (ep * q)
            r_gross = float(er["gross_pnl_usdt"])
            r_fee = float(er["fee_usdt"])
            r_fund = float(er["funding_usdt"])
            r_net = float(er["net_pnl_usdt"])
            r_ret = (
                float(er["return_pct"])
                if er["return_pct"] is not None
                else ((r_net / r_notional) if r_notional > 0.0 else 0.0)
            )
            recomputed = compute_rollout_row_hmac(
                rollout_id=str(er["rollout_id"]),
                trade_date_cst=str(er["trade_date_cst"] or "").strip(),
                trade_date_utc=str(er["trade_date_utc"] or "").strip(),
                entry_ts_utc=str(er["entry_ts_utc"] or "").strip(),
                exit_ts_utc=str(er["exit_ts_utc"] or "").strip(),
                bucket_window_id=str(er["bucket_window_id"] or "").strip(),
                row_seq=r_seq,
                prev_row_hmac=r_prev,
                symbol=str(er["symbol"]),
                side=r_side,
                entry_price=ep,
                exit_price=xp,
                qty=q,
                notional_usdt=r_notional,
                gross_pnl_usdt=r_gross,
                fee_usdt=r_fee,
                funding_usdt=r_fund,
                net_pnl_usdt=r_net,
                return_pct=r_ret,
                execution_mode=str(er["execution_mode"] or "sandbox").lower().strip(),
                hmac_key=hmac_key,
            )
            if not _hmac.compare_digest(r_hmac, recomputed):
                raise ValueError(
                    f"Refusing external rollout anchor recovery: row {er['rollout_id']!r} HMAC mismatch (#38)"
                )
            verified_cum += r_net
            verified_by_seq[r_seq] = (r_hmac, round(verified_cum, 8))
            exp_prev = r_hmac
            exp_seq += 1

        if db_seq != exp_seq - 1 or not _hmac.compare_digest(db_tail, exp_prev) or abs(db_cum_pnl - verified_cum) > 1e-3:
            raise ValueError("Refusing external rollout anchor recovery: DB anchor tail mismatch (#38)")

        mem_hw = get_rollout_high_water(self.db_path)
        if ext_anchor is None:
            row1_closing = False
            if db_rc == 1 and mem_hw is None:
                with self._connect() as conn:
                    has_pos = conn.execute(
                        "SELECT 1 FROM sqlite_master WHERE type='table' AND name='positions'"
                    ).fetchone()
                    if has_pos is not None:
                        pos_row = conn.execute(
                            "SELECT state FROM positions WHERE rollout_id = ?",
                            (str(rows[0]["rollout_id"]),),
                        ).fetchone()
                        row1_closing = pos_row is not None and str(pos_row[0]).upper().strip() == "CLOSING"
            if not (db_rc == 1 and mem_hw is None and row1_closing):
                raise ValueError(
                    "Refusing external rollout anchor recovery: external rollout anchor missing (#38)"
                )
        else:
            ext_rc = int(ext_anchor["row_count"])
            ext_seq = int(ext_anchor["last_row_seq"])
            ext_tail = str(ext_anchor["tail_row_hmac"])
            ext_pnl = float(ext_anchor["cumulative_net_pnl_usdt"])
            if ext_rc > db_rc or ext_seq > db_seq:
                raise ValueError(
                    "Refusing external rollout anchor recovery: external anchor ahead of DB (#38)"
                )
            if ext_rc > 0:
                prefix_rec = verified_by_seq.get(ext_seq)
                if (
                    prefix_rec is None
                    or not _hmac.compare_digest(ext_tail, prefix_rec[0])
                    or abs(ext_pnl - prefix_rec[1]) > 1e-3
                ):
                    raise ValueError(
                        "Refusing external rollout anchor recovery: DB chain forked from external anchor (#38)"
                    )
            if ext_rc == db_rc:
                return rollout_external_anchor_path(self.db_path)

        return write_rollout_external_anchor(
            self.db_path,
            row_count=db_rc,
            last_row_seq=db_seq,
            tail_row_hmac=db_tail,
            cumulative_net_pnl_usdt=db_cum_pnl,
            hmac_key=hmac_key,
        )

    def log_rollout_idempotent(
        self,
        *,
        rollout_id: str,
        symbol: str,
        side: str,
        entry_price: float,
        exit_price: float,
        qty: float,
        entry_ts_utc: datetime,
        exit_ts_utc: datetime,
        exit_reason: str,
        fee_usdt: float,
        strategy_version: str,
        harness_hash: str,
        memory_hash: str,
        risk_limits_hash: str | None = None,
        execution_mode: Any = "sandbox",
        funding_rates_by_ts_ms: Mapping[int, float] | None = None,
        mark_prices_by_ts_ms: Mapping[int, float] | None = None,
        fallback_funding_rate: float | None = None,
        fallback_funding_source: str | None = None,
        override_funding_usdt: float | None = None,
        override_funding_source: str | None = None,
        require_settlement_mark_price: bool = False,
        metadata: dict[str, Any] | None = None,
    ) -> tuple[RolloutRecord, bool]:
        """
        S6-3 crash-safe idempotent dual-write settlement:
          - Returns (record, already_existed).
          - If rollout_id already committed in SQLite (e.g., crash after DB commit before JSON rename
            or before FSM CLOSING->CLOSED), loads the canonical DB record, verifies execution_mode matches
            (fail-closed on replay mode mismatch), guarantees final JSON and external monotonic anchor
            exist on disk without modifying DB, and returns (canonical_record, True).
        """
        rollout_id = validate_rollout_id(rollout_id)
        norm_mode = normalize_execution_mode(execution_mode)
        existing = self.get_rollout(rollout_id)
        if existing is not None:
            if existing.execution_mode != norm_mode:
                raise ValueError(
                    f"Idempotent replay execution_mode mismatch for {rollout_id!r}: "
                    f"db={existing.execution_mode!r} != caller={norm_mode!r}"
                )
            # Fill in price/qty for sidecar reconstruction if JSON was lost before os.replace
            enriched = RolloutRecord(
                **{
                    **asdict(existing),
                    "entry_price": existing.entry_price or float(entry_price),
                    "exit_price": existing.exit_price or float(exit_price),
                    "qty": existing.qty or float(qty),
                }
            )
            self.ensure_rollout_external_anchor()
            self.ensure_rollout_json(enriched)
            return enriched, True
        try:
            rec = self.log_rollout(
                rollout_id=rollout_id,
                symbol=symbol,
                side=side,
                entry_price=entry_price,
                exit_price=exit_price,
                qty=qty,
                entry_ts_utc=entry_ts_utc,
                exit_ts_utc=exit_ts_utc,
                exit_reason=exit_reason,
                fee_usdt=fee_usdt,
                strategy_version=strategy_version,
                harness_hash=harness_hash,
                memory_hash=memory_hash,
                risk_limits_hash=risk_limits_hash,
                execution_mode=norm_mode,
                funding_rates_by_ts_ms=funding_rates_by_ts_ms,
                mark_prices_by_ts_ms=mark_prices_by_ts_ms,
                fallback_funding_rate=fallback_funding_rate,
                fallback_funding_source=fallback_funding_source,
                override_funding_usdt=override_funding_usdt,
                override_funding_source=override_funding_source,
                require_settlement_mark_price=require_settlement_mark_price,
                metadata=metadata,
            )
            return rec, False
        except ValueError as exc:
            if "Duplicate rollout_id" not in str(exc):
                raise
            existing_race = self.get_rollout(rollout_id)
            if existing_race is None:
                raise
            if existing_race.execution_mode != norm_mode:
                raise ValueError(
                    f"Idempotent replay execution_mode mismatch for {rollout_id!r}: "
                    f"db={existing_race.execution_mode!r} != caller={norm_mode!r}"
                ) from exc
            enriched_race = RolloutRecord(
                **{
                    **asdict(existing_race),
                    "entry_price": existing_race.entry_price or float(entry_price),
                    "exit_price": existing_race.exit_price or float(exit_price),
                    "qty": existing_race.qty or float(qty),
                }
            )
            self.ensure_rollout_external_anchor()
            self.ensure_rollout_json(enriched_race)
            return enriched_race, True

    def list_unreviewed_bad_rollouts(
        self,
        *,
        now_utc: datetime | None = None,
        retry_cooldown_sec: float = 0.0,
    ) -> list[dict[str, Any]]:
        with self._connect() as conn:
            _ensure_rollout_columns(conn)
            conn.row_factory = sqlite3.Row
            rows = conn.execute(
                "SELECT * FROM rollouts WHERE bucket = 'bad' AND reviewed = 0 ORDER BY exit_ts_utc ASC"
            ).fetchall()
        items = [dict(r) for r in rows]
        if retry_cooldown_sec <= 0.0:
            return items
        ref_utc = now_utc or datetime.now(timezone.utc)
        if ref_utc.tzinfo is None:
            ref_utc = ref_utc.replace(tzinfo=timezone.utc)
        eligible: list[dict[str, Any]] = []
        for row in items:
            last_raw = row.get("last_review_attempt_utc")
            if last_raw:
                try:
                    last_dt = datetime.fromisoformat(str(last_raw))
                    if last_dt.tzinfo is None:
                        last_dt = last_dt.replace(tzinfo=timezone.utc)
                    if (ref_utc - last_dt).total_seconds() < retry_cooldown_sec:
                        continue
                except ValueError:
                    pass
            eligible.append(row)
        return eligible

    def record_invalid_review_attempt(
        self,
        rollout_id: str,
        *,
        now_utc: datetime | None = None,
        max_invalid_attempts: int = 2,
    ) -> tuple[int, bool]:
        """Increment invalid attempt counter; quarantine (reviewed=-1) once attempts >= max_invalid_attempts."""
        ts_utc = now_utc or datetime.now(timezone.utc)
        if ts_utc.tzinfo is None:
            ts_utc = ts_utc.replace(tzinfo=timezone.utc)
        ts_str = ts_utc.astimezone(timezone.utc).isoformat()
        with self._connect() as conn:
            _ensure_rollout_columns(conn)
            row = conn.execute(
                "SELECT review_attempts FROM rollouts WHERE rollout_id = ?",
                (rollout_id,),
            ).fetchone()
            prev = int(row[0]) if (row is not None and row[0] is not None) else 0
            attempts = prev + 1
            quarantined = attempts >= max(1, int(max_invalid_attempts))
            new_reviewed = -1 if quarantined else 0
            conn.execute(
                """
                UPDATE rollouts
                SET review_attempts = ?, last_review_attempt_utc = ?, reviewed = ?
                WHERE rollout_id = ?
                """,
                (attempts, ts_str, new_reviewed, rollout_id),
            )
            conn.commit()
        return attempts, quarantined

    def mark_reviewed(self, rollout_id: str) -> None:
        with self._connect() as conn:
            conn.execute("UPDATE rollouts SET reviewed = 1 WHERE rollout_id = ?", (rollout_id,))
            conn.commit()
