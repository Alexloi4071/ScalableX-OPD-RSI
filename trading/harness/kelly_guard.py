"""
不可繞過硬風控：1/4 凱利與單向升倉棘輪 (trading/harness/kelly_guard.py)
Codex CLI 唯讀區域（Immutable Harness）。

已鎖定規格（config/risk_limits.yaml）：
  - 金絲雀門檻：單筆限 $20.0 USDT (2%)，必須跑滿 40 筆真實成交、橫跨 >= 10 個不同交易日，
    且通過四道加量門檻後，方解鎖凱利加倉。
  - 1/4 凱利上限：kelly_fraction = 0.25，單筆硬封頂 min($80.0 USDT, equity * 8%)。
  - 單向升倉棘輪（Ratchet）：僅允許於 UTC+8 (Asia/Macau) 03:00–03:59 向上調整倉位上限；
    其餘任何盤中時段「只降不升」，任何調高請求 100% 攔截拒絕。
"""

from __future__ import annotations

import json
import math
import sqlite3
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import yaml


CST = timezone(timedelta(hours=8))

ACCOUNT_STATE_TABLE_SQL = """
CREATE TABLE IF NOT EXISTS account_state (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts_utc TEXT NOT NULL,
    equity_usdt REAL NOT NULL,
    allowed_order_cap_usdt REAL NOT NULL,
    daily_realized_pnl REAL NOT NULL DEFAULT 0.0,
    daily_kill_switch_locked INTEGER NOT NULL DEFAULT 0,
    lock_until_cst TEXT,
    canary_unlocked INTEGER NOT NULL DEFAULT 0,
    capital_stage TEXT NOT NULL DEFAULT 'SHADOW_PAPER'
);
"""


def _ensure_account_state_columns(conn: sqlite3.Connection) -> None:
    cols = {row[1] for row in conn.execute("PRAGMA table_info(account_state)").fetchall()}
    if "canary_unlocked" not in cols:
        conn.execute("ALTER TABLE account_state ADD COLUMN canary_unlocked INTEGER NOT NULL DEFAULT 0")
    if "capital_stage" not in cols:
        conn.execute(
            "ALTER TABLE account_state ADD COLUMN capital_stage TEXT NOT NULL DEFAULT 'SHADOW_PAPER'"
        )


HARD_MAX_CANARY_ORDER_USDT: float = 20.0
HARD_MAX_KELLY_ORDER_USDT: float = 80.0
HARD_MAX_KELLY_FRACTION: float = 0.25
HARD_MAX_KELLY_ORDER_PCT: float = 0.08
HARD_MIN_CANARY_TRADES: int = 40
HARD_MIN_CANARY_DAYS: int = 10
HARD_MAX_HARD_STOP_PCT: float = 0.025
LIVE_EXECUTION_MODES: tuple[str, ...] = ("live_canary", "live_production")
ALLOWED_KELLY_EXECUTION_MODES: frozenset[str] = frozenset({"sandbox", "testnet", "live_canary", "live_production"})


def _normalize_kelly_execution_mode(mode: Any) -> str:
    if hasattr(mode, "value") and isinstance(getattr(mode, "value"), str):
        raw = str(getattr(mode, "value")).strip().lower()
    elif isinstance(mode, str):
        raw = mode.strip().lower()
    else:
        raise ValueError(f"Invalid execution_mode type {type(mode).__name__!r}")
    if raw not in ALLOWED_KELLY_EXECUTION_MODES:
        raise ValueError(f"Invalid execution_mode {mode!r}; allowed={sorted(ALLOWED_KELLY_EXECUTION_MODES)}")
    return raw


def verify_registry_four_gates(
    registry_path: Path | str | None,
    *,
    hmac_key: bytes | str | None = None,
) -> bool:
    """
    S1-2 / S3-3 / #13 Fail-closed proof check against `rsi_core/registry.json`:
    Returns True ONLY if at least one selected entry carries a cryptographically verified
    `gate_summary` (decision_digest + keyed `decision_hmac` + all REQUIRED_GATE_NAMES including
    `deflated_sharpe_passed` + positive trades/coverage + valid scale_usdt bounds + mandatory
    non-empty `row_integrity_sha256` + keyed `row_integrity_hmac` + `paired_tasks_sha256` binding).
    Deleting hashes OR recomputing unkeyed SHA-256 hashes on disk fails closed immediately (#13).
    """
    import hmac as _hmac

    from rsi_core.judge import resolve_registry_hmac_key, verify_persisted_gate_summary
    from rsi_core.registry import Registry

    if registry_path is None:
        return False
    p = Path(registry_path)
    if not p.exists():
        return False
    try:
        auth_key = resolve_registry_hmac_key(hmac_key=hmac_key, create_if_missing=False)
    except ValueError:
        return False
    if auth_key is None:
        return False
    try:
        items = json.loads(p.read_text(encoding="utf-8"))
    except Exception:
        return False
    if not isinstance(items, list):
        return False

    for entry in reversed(items):
        if not isinstance(entry, dict):
            continue
        verdict = entry.get("verdict")
        if isinstance(verdict, dict):
            is_selected = (
                verdict.get("selected") is True
                and str(verdict.get("status", "")).lower().strip() == "selected"
            )
        else:
            is_selected = str(verdict or "").lower().strip() == "selected"
        if not is_selected:
            continue

        # Fail-closed (#13): BOTH row_integrity_sha256 AND keyed row_integrity_hmac are MANDATORY!
        stored_row_hash = entry.get("row_integrity_sha256")
        if not isinstance(stored_row_hash, str) or len(stored_row_hash.strip()) != 64:
            continue
        recomputed_row_hash = Registry._row_integrity_sha256(entry)
        if not _hmac.compare_digest(stored_row_hash.strip(), recomputed_row_hash):
            continue

        stored_row_hmac = entry.get("row_integrity_hmac")
        if not isinstance(stored_row_hmac, str) or len(stored_row_hmac.strip()) != 64:
            continue
        expected_row_hmac = Registry._row_integrity_hmac(recomputed_row_hash, hmac_key=auth_key)
        if not _hmac.compare_digest(stored_row_hmac.strip(), expected_row_hmac):
            continue

        gs = entry.get("gate_summary")
        if not verify_persisted_gate_summary(gs, hmac_key=auth_key):
            continue

        locked_tasks = entry.get("paired_tasks")
        if isinstance(locked_tasks, list) and locked_tasks:
            expected_tasks_hash = Registry._tasks_sha256([str(x) for x in locked_tasks])
            if str(entry.get("paired_tasks_sha256", "")) != expected_tasks_hash:
                continue
            if str(gs.get("locked_bucket_ids_sha256", "")) != expected_tasks_hash:
                continue

        return True
    return False


def verify_canary_proof_from_sources(
    db_path: Path | str,
    registry_path: Path | str | None,
    limits: "KellyLimits",
    *,
    require_live_execution_mode: bool = False,
    hmac_key: bytes | str | None = None,
) -> tuple[bool, "CanaryProgress", str]:
    """
    Independently verify Stage 3 (LIVE_KELLY) unlock proofs directly from authoritative sources:
      0. #38: Full cryptographic rollout chain & anchor audit (`audit_rollouts_from_db`) FIRST so
         forged/rewritten `trade_date_cst` (10-day spoofing) or deleted losing rows ALWAYS fail closed!
      1. SQLite `rollouts` table: completed_trades >= canary_min_trades (40)
         (when require_live_execution_mode=True, ONLY counts live_canary/live_production fills,
         so shadow/sandbox fills can NEVER unlock live Kelly!).
      2. SQLite `rollouts` table: distinct trade_date_cst >= canary_min_days (10)
      3. `registry_path`: verified selected experiment passing authentic S3-3 / #13 HMAC-authenticated 4-gate summary
    Never trusts DB `canary_unlocked` flag alone.
    """
    p_db = Path(db_path)
    audit_ok, audit_reason, _recomp_eq, _w, _l, _n = audit_rollouts_from_db(
        p_db,
        limits=limits,
        require_live_execution_mode=require_live_execution_mode,
        hmac_key=hmac_key,
    )
    if not audit_ok:
        empty_prog = CanaryProgress(completed_trades=0, distinct_trade_days=0, four_gates_passed=False)
        return False, empty_prog, f"rollout_audit_failed ({audit_reason})"

    completed = 0
    distinct_days = 0
    if p_db.exists():
        with sqlite3.connect(p_db) as conn:
            has_rollouts = conn.execute(
                "SELECT 1 FROM sqlite_master WHERE type='table' AND name='rollouts'"
            ).fetchone()
            if has_rollouts is not None:
                cols = {r[1] for r in conn.execute("PRAGMA table_info(rollouts)").fetchall()}
                if require_live_execution_mode:
                    if "execution_mode" in cols:
                        row = conn.execute(
                            "SELECT COUNT(*), COUNT(DISTINCT trade_date_cst) FROM rollouts "
                            "WHERE LOWER(TRIM(execution_mode)) IN ('live_canary', 'live_production')"
                        ).fetchone()
                    else:
                        row = (0, 0)
                else:
                    row = conn.execute(
                        "SELECT COUNT(*), COUNT(DISTINCT trade_date_cst) FROM rollouts"
                    ).fetchone()
                if row is not None:
                    completed = int(row[0] or 0)
                    distinct_days = int(row[1] or 0)
    four_gates = verify_registry_four_gates(registry_path, hmac_key=hmac_key)
    prog = CanaryProgress(
        completed_trades=completed,
        distinct_trade_days=distinct_days,
        four_gates_passed=four_gates,
    )
    if completed < limits.canary_min_trades:
        mode_note = "live_" if require_live_execution_mode else ""
        return False, prog, f"insufficient_{mode_note}trades ({completed} < {limits.canary_min_trades})"
    if distinct_days < limits.canary_min_days:
        return False, prog, f"insufficient_distinct_days ({distinct_days} < {limits.canary_min_days})"
    if not four_gates:
        return False, prog, "four_gates_proof_missing_or_failed"
    return True, prog, "proof_verified"


REQUIRED_ROLLOUT_INTEGRITY_COLUMNS = frozenset(
    {
        "rollout_id",
        "trade_date_cst",
        "trade_date_utc",
        "bucket_window_id",
        "symbol",
        "side",
        "entry_price",
        "exit_price",
        "qty",
        "entry_ts_utc",
        "exit_ts_utc",
        "notional_usdt",
        "gross_pnl_usdt",
        "fee_usdt",
        "funding_usdt",
        "net_pnl_usdt",
        "return_pct",
        "execution_mode",
        "row_seq",
        "prev_row_hmac",
        "row_hmac",
    }
)


def audit_rollouts_from_db(
    db_path: Path | str,
    *,
    limits: "KellyLimits",
    require_live_execution_mode: bool = False,
    hmac_key: bytes | str | None = None,
) -> tuple[bool, str, float, list[float], list[float], int]:
    """
    Authoritatively audit persisted SQLite `rollouts` rows for #38 anti-tamper Kelly recomputation:
      - Unconditionally requires ALL integrity columns (`row_hmac`, `row_seq`, `prev_row_hmac`,
        `trade_date_cst`, `exit_ts_utc`, etc.) in ALL modes — dropping `row_hmac` in non-live mode fails closed!
      - Verifies chained `(row_seq, prev_row_hmac)` + keyed `row_hmac` (signing `trade_date_cst` and
        timestamps!) + `trade_date_cst == exit_ts_utc.astimezone(CST)` across ALL rows in `rollouts`.
      - Verifies BOTH SQLite `rollout_chain_anchor` AND external monotonic anchor file outside workspace
        so deleting ANY losing row (interior, first, last, or all rows) immediately fails closed!
      - Recomputes `notional`, `gross_pnl`, `net_pnl`, `return_pct`, and authoritative
        `equity = max(0.0, initial_equity_usdt + sum(net_pnls))` directly from raw trade columns.
    Returns `(ok, reason, recomputed_equity_usdt, win_rets, loss_rets, scoped_row_count)`.
    """
    import hmac as _hmac

    from rsi_core.judge import resolve_registry_hmac_key
    from trading.harness.rollout_logger import (
        compute_rollout_anchor_hmac,
        compute_rollout_row_hmac,
        get_rollout_high_water,
        read_and_verify_rollout_external_anchor,
        record_rollout_high_water,
    )

    p_db = Path(db_path)
    try:
        auth_key = resolve_registry_hmac_key(hmac_key=hmac_key, create_if_missing=False)
    except ValueError:
        return False, "invalid_external_hmac_key", 0.0, [], [], 0

    ext_anchor, ext_err = read_and_verify_rollout_external_anchor(p_db, hmac_key=auth_key)
    if ext_err is not None:
        return False, ext_err, 0.0, [], [], 0
    mem_hw = get_rollout_high_water(p_db)

    if not p_db.exists():
        if (ext_anchor is not None and ext_anchor["row_count"] > 0) or (mem_hw is not None and mem_hw[0] > 0):
            return False, "rollout_db_deleted_while_anchor_exists", 0.0, [], [], 0
        return True, "no_db", limits.initial_equity_usdt, [], [], 0

    with sqlite3.connect(p_db) as conn:
        has_rollouts = conn.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name='rollouts'"
        ).fetchone()
        has_anchor_tbl = conn.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name='rollout_chain_anchor'"
        ).fetchone()
        db_anchor_row = (
            conn.execute(
                "SELECT row_count, last_row_seq, tail_row_hmac, cumulative_net_pnl_usdt, anchor_hmac "
                "FROM rollout_chain_anchor WHERE id = 1"
            ).fetchone()
            if has_anchor_tbl is not None
            else None
        )
        if has_rollouts is None:
            if (
                (ext_anchor is not None and ext_anchor["row_count"] > 0)
                or (db_anchor_row is not None and int(db_anchor_row[0] or 0) > 0)
                or (mem_hw is not None and mem_hw[0] > 0)
            ):
                return False, "rollouts_table_dropped_while_anchor_exists", 0.0, [], [], 0
            return True, "no_rollouts_table", limits.initial_equity_usdt, [], [], 0

        conn.row_factory = sqlite3.Row
        cols = {r[1] for r in conn.execute("PRAGMA table_info(rollouts)").fetchall()}
        cnt_row = conn.execute("SELECT COUNT(*) FROM rollouts").fetchone()
        raw_row_count = int(cnt_row[0] or 0) if cnt_row is not None else 0

        if raw_row_count == 0:
            if (
                (ext_anchor is not None and ext_anchor["row_count"] > 0)
                or (db_anchor_row is not None and int(db_anchor_row[0] or 0) > 0)
                or (mem_hw is not None and mem_hw[0] > 0)
            ):
                return False, "rollout_rows_deleted_against_anchor", 0.0, [], [], 0
            return True, "empty", limits.initial_equity_usdt, [], [], 0

        # #38(3): Check required integrity columns BEFORE running ORDER BY exit_ts_utc / row_seq
        # so DROP COLUMN exit_ts_utc returns a fail-closed tuple instead of crashing with OperationalError!
        missing_cols = sorted(REQUIRED_ROLLOUT_INTEGRITY_COLUMNS - cols)
        if missing_cols:
            return (
                False,
                f"missing_required_integrity_columns:{','.join(missing_cols)}",
                0.0,
                [],
                [],
                raw_row_count,
            )

        all_rows = conn.execute("SELECT * FROM rollouts ORDER BY row_seq ASC, exit_ts_utc ASC").fetchall()
        row1_closing_in_positions = False
        if len(all_rows) == 1:
            has_positions = conn.execute(
                "SELECT 1 FROM sqlite_master WHERE type='table' AND name='positions'"
            ).fetchone()
            if has_positions is not None:
                pos_row = conn.execute(
                    "SELECT state FROM positions WHERE rollout_id = ?",
                    (str(all_rows[0]["rollout_id"]),),
                ).fetchone()
                row1_closing_in_positions = (
                    pos_row is not None and str(pos_row[0]).upper().strip() == "CLOSING"
                )

    if auth_key is None:
        return False, "unverifiable_rollout_row_hmac_missing_key", 0.0, [], [], len(all_rows)
    if db_anchor_row is None:
        return False, "missing_rollout_chain_anchor_table_or_row", 0.0, [], [], len(all_rows)

    win_rets: list[float] = []
    loss_rets: list[float] = []
    scoped_total_net_pnl = 0.0
    scoped_count = 0
    all_total_net_pnl = 0.0
    expected_seq = 1
    expected_prev_hmac = "GENESIS"
    last_verified_hmac = "GENESIS"
    verified_by_seq: dict[int, tuple[str, float]] = {}

    for r in all_rows:
        raw_pnl = r["net_pnl_usdt"]
        if raw_pnl is None or isinstance(raw_pnl, bool) or not math.isfinite(float(raw_pnl)):
            return False, "non_finite_net_pnl_usdt", 0.0, [], [], len(all_rows)
        stored_net = float(raw_pnl)

        entry_px = r["entry_price"]
        exit_px = r["exit_price"]
        qty_raw = r["qty"]
        raw_notional = r["notional_usdt"]
        raw_gross = r["gross_pnl_usdt"]
        raw_fee = r["fee_usdt"]
        raw_funding = r["funding_usdt"]
        raw_ret = r["return_pct"]
        side_raw = str(r["side"] if r["side"] is not None else "BUY").upper().strip()

        if (
            entry_px is None
            or exit_px is None
            or qty_raw is None
            or raw_gross is None
            or raw_fee is None
            or raw_funding is None
        ):
            return False, "missing_fields_for_rollout_row_hmac", 0.0, [], [], len(all_rows)

        ep = float(entry_px)
        xp = float(exit_px)
        q = float(qty_raw)
        if not (math.isfinite(ep) and math.isfinite(xp) and math.isfinite(q)) or ep <= 0.0 or xp <= 0.0 or q <= 0.0:
            return False, "invalid_trade_price_or_qty", 0.0, [], [], len(all_rows)
        auth_notional = ep * q
        if raw_notional is not None and abs(float(raw_notional) - auth_notional) > 1e-3:
            return False, "tampered_notional_usdt_mismatch", 0.0, [], [], len(all_rows)
        auth_gross = (xp - ep) * q if side_raw in ("BUY", "LONG") else (ep - xp) * q
        if abs(float(raw_gross) - auth_gross) > 1e-3:
            return False, "tampered_gross_pnl_usdt_mismatch", 0.0, [], [], len(all_rows)
        fee_v = float(raw_fee)
        fund_v = float(raw_funding)
        if not (math.isfinite(fee_v) and math.isfinite(fund_v)):
            return False, "non_finite_fee_or_funding", 0.0, [], [], len(all_rows)
        auth_net = auth_gross - fee_v + fund_v
        if abs(stored_net - auth_net) > 1e-3:
            return False, "tampered_net_pnl_usdt_mismatch", 0.0, [], [], len(all_rows)

        auth_ret = (auth_net / auth_notional) if auth_notional > 0.0 else 0.0
        if raw_ret is not None:
            stored_ret = float(raw_ret)
            if not math.isfinite(stored_ret) or abs(stored_ret - auth_ret) > 1e-4:
                return False, "tampered_return_pct_mismatch", 0.0, [], [], len(all_rows)

        # #38: Verify trade_date_cst matches exit_ts_utc in CST (blocks rewriting trade_date_cst across 10 days!)
        trade_date_cst = str(r["trade_date_cst"] or "").strip()
        trade_date_utc = str(r["trade_date_utc"] or "").strip()
        entry_ts_utc_str = str(r["entry_ts_utc"] or "").strip()
        exit_ts_utc_str = str(r["exit_ts_utc"] or "").strip()
        bucket_window_id = str(r["bucket_window_id"] or "").strip()
        try:
            exit_dt = datetime.fromisoformat(exit_ts_utc_str)
            if exit_dt.tzinfo is None:
                exit_dt = exit_dt.replace(tzinfo=timezone.utc)
        except Exception:
            return False, "invalid_exit_ts_utc", 0.0, [], [], len(all_rows)
        if trade_date_cst != exit_dt.astimezone(CST).strftime("%Y-%m-%d"):
            return False, "tampered_trade_date_cst_mismatch", 0.0, [], [], len(all_rows)
        if trade_date_utc != exit_dt.astimezone(timezone.utc).strftime("%Y-%m-%d"):
            return False, "tampered_trade_date_utc_mismatch", 0.0, [], [], len(all_rows)

        # #38: Verify monotonic row_seq & prev_row_hmac chain continuity (blocks deleting any first/interior row!)
        row_seq_val = int(r["row_seq"] or 0)
        prev_hmac_val = str(r["prev_row_hmac"] or "").strip()
        if row_seq_val != expected_seq or prev_hmac_val != expected_prev_hmac:
            return False, "rollout_chain_continuity_broken_deleted_rows", 0.0, [], [], len(all_rows)

        stored_hmac = str(r["row_hmac"]).strip() if r["row_hmac"] is not None else ""
        if not stored_hmac or len(stored_hmac) != 64:
            return False, "missing_or_invalid_rollout_row_hmac", 0.0, [], [], len(all_rows)
        exec_mode_norm = str(r["execution_mode"] if r["execution_mode"] is not None else "sandbox").lower().strip()
        expected_hmac = compute_rollout_row_hmac(
            rollout_id=str(r["rollout_id"]),
            trade_date_cst=trade_date_cst,
            trade_date_utc=trade_date_utc,
            entry_ts_utc=entry_ts_utc_str,
            exit_ts_utc=exit_ts_utc_str,
            bucket_window_id=bucket_window_id,
            row_seq=row_seq_val,
            prev_row_hmac=prev_hmac_val,
            symbol=str(r["symbol"]),
            side=side_raw,
            entry_price=ep,
            exit_price=xp,
            qty=q,
            notional_usdt=float(raw_notional) if raw_notional is not None else auth_notional,
            gross_pnl_usdt=float(raw_gross),
            fee_usdt=fee_v,
            funding_usdt=fund_v,
            net_pnl_usdt=stored_net,
            return_pct=float(raw_ret) if raw_ret is not None else auth_ret,
            execution_mode=exec_mode_norm,
            hmac_key=auth_key,
        )
        if not _hmac.compare_digest(stored_hmac, expected_hmac):
            return False, "tampered_rollout_row_hmac_mismatch", 0.0, [], [], len(all_rows)

        all_total_net_pnl += auth_net
        verified_by_seq[row_seq_val] = (stored_hmac, round(all_total_net_pnl, 8))
        expected_seq += 1
        expected_prev_hmac = stored_hmac
        last_verified_hmac = stored_hmac

        if (not require_live_execution_mode) or (exec_mode_norm in LIVE_EXECUTION_MODES):
            scoped_count += 1
            scoped_total_net_pnl += auth_net
            if auth_ret > 0.0:
                win_rets.append(auth_ret)
            elif auth_ret < 0.0:
                loss_rets.append(abs(auth_ret))

    # #38: Verify SQLite rollout_chain_anchor (blocks deleting trailing losing rows!)
    db_rc = int(db_anchor_row[0])
    db_seq = int(db_anchor_row[1])
    db_tail = str(db_anchor_row[2]).strip()
    db_cum_pnl = float(db_anchor_row[3])
    db_anchor_hmac = str(db_anchor_row[4]).strip()
    expected_db_anchor_hmac = compute_rollout_anchor_hmac(
        row_count=db_rc,
        last_row_seq=db_seq,
        tail_row_hmac=db_tail,
        cumulative_net_pnl_usdt=db_cum_pnl,
        hmac_key=auth_key,
    )
    if len(db_anchor_hmac) != 64 or not _hmac.compare_digest(db_anchor_hmac, expected_db_anchor_hmac):
        return False, "rollout_chain_anchor_hmac_mismatch", 0.0, [], [], len(all_rows)
    if (
        db_rc != len(all_rows)
        or db_seq != expected_seq - 1
        or not _hmac.compare_digest(db_tail, last_verified_hmac)
        or abs(db_cum_pnl - all_total_net_pnl) > 1e-3
    ):
        return False, "rollout_chain_anchor_mismatch_deleted_rows", 0.0, [], [], len(all_rows)

    # #38(2): External monotonic anchor outside workspace MUST exist & match exact tail or exact prefix!
    # Razor-narrow crash-recovery exception: ONLY when row 1 committed to SQLite (with valid
    # external-keyed HMAC on both row 1 and rollout_chain_anchor) and crashed BEFORE the very first
    # external anchor os.replace completed — proven by:
    #   len(all_rows) == 1 AND mem_hw is None AND positions(rollout_id).state == 'CLOSING'.
    # Once log_rollout_idempotent() recovers row 1, it materializes the external anchor before any
    # second rollout can be appended.
    if ext_anchor is None:
        if not (len(all_rows) == 1 and mem_hw is None and row1_closing_in_positions):
            return False, "missing_external_rollout_anchor", 0.0, [], [], len(all_rows)
    else:
        ext_rc = int(ext_anchor["row_count"])
        ext_seq = int(ext_anchor["last_row_seq"])
        ext_tail = str(ext_anchor["tail_row_hmac"])
        ext_pnl = float(ext_anchor["cumulative_net_pnl_usdt"])
        if ext_rc > len(all_rows) or ext_seq > expected_seq - 1:
            return False, "external_rollout_anchor_mismatch_deleted_rows", 0.0, [], [], len(all_rows)
        if ext_rc == len(all_rows):
            if not _hmac.compare_digest(ext_tail, last_verified_hmac) or abs(ext_pnl - all_total_net_pnl) > 1e-3:
                return False, "external_rollout_anchor_mismatch_deleted_rows", 0.0, [], [], len(all_rows)
        elif ext_rc > 0:
            # Stale/fork external anchor check: anchor MUST be an exact verified prefix of the current chain!
            prefix_rec = verified_by_seq.get(ext_seq)
            if (
                prefix_rec is None
                or not _hmac.compare_digest(ext_tail, prefix_rec[0])
                or abs(ext_pnl - prefix_rec[1]) > 1e-3
            ):
                return False, "external_rollout_anchor_stale_or_fork_mismatch", 0.0, [], [], len(all_rows)

    # In-process monotonic high-water verification (blocks full DB + dual-anchor wipe/rollback in-process)
    if mem_hw is not None and mem_hw[0] > 0:
        hw_rc, hw_seq, hw_tail, hw_pnl = mem_hw
        if hw_rc > len(all_rows) or hw_seq > expected_seq - 1:
            return False, "rollout_high_water_rollback_detected", 0.0, [], [], len(all_rows)
        hw_prefix = verified_by_seq.get(hw_seq)
        if hw_prefix is None or not _hmac.compare_digest(hw_tail, hw_prefix[0]) or abs(hw_pnl - hw_prefix[1]) > 1e-3:
            return False, "rollout_high_water_fork_detected", 0.0, [], [], len(all_rows)

    if ext_anchor is not None:
        record_rollout_high_water(
            p_db,
            row_count=len(all_rows),
            last_row_seq=expected_seq - 1,
            tail_row_hmac=last_verified_hmac,
            cumulative_net_pnl_usdt=all_total_net_pnl,
        )
    recomputed_equity = round(max(0.0, limits.initial_equity_usdt + scoped_total_net_pnl), 6)
    return True, "ok", recomputed_equity, win_rets, loss_rets, scoped_count


def recompute_kelly_cap_from_db(
    db_path: Path | str,
    *,
    limits: "KellyLimits",
    equity_usdt: float,
    canary: "CanaryProgress",
    require_live_execution_mode: bool = False,
    execution_mode: str = "sandbox",
    hmac_key: bytes | str | None = None,
) -> float:
    """
    Recompute the exact authoritative quarter-Kelly cap directly from audited persisted SQLite
    `rollouts` (#38). Tampering `account_state.equity_usdt`, `rollouts.return_pct`, `net_pnl_usdt`,
    or HMAC-signed trade columns fails closed (returns 0.0 or clamps to true recomputed equity).
    """
    ok, _reason, recomputed_equity, win_rets, loss_rets, total_rows = audit_rollouts_from_db(
        db_path,
        limits=limits,
        require_live_execution_mode=require_live_execution_mode,
        hmac_key=hmac_key,
    )
    if not ok or total_rows == 0 or not win_rets:
        return 0.0
    if not math.isfinite(equity_usdt) or equity_usdt <= 0.0:
        return 0.0
    # #38: NEVER allow caller/DB equity_usdt to exceed authoritative (initial_equity + sum(net_pnl))!
    effective_equity = min(float(equity_usdt), recomputed_equity)
    if effective_equity <= 0.0:
        return 0.0

    avg_w = sum(win_rets) / float(len(win_rets))
    if not loss_rets:
        # 100% historical win rate (e.g. 40/40 wins): apply conservative Laplace shrinkage with 1 pseudo-loss at hard stop
        win_rate = len(win_rets) / float(total_rows + 1)
        avg_l = limits.default_hard_stop_pct
    else:
        win_rate = len(win_rets) / float(total_rows)
        avg_l = sum(loss_rets) / float(len(loss_rets))
    return compute_kelly_from_returns(
        equity_usdt=effective_equity,
        win_rate=win_rate,
        avg_win_return_pct=avg_w,
        avg_loss_return_pct=avg_l,
        canary=canary,
        limits=limits,
        execution_mode=execution_mode,
    ).capped_notional_usdt


def validate_finite_yaml_tree(data: Any, *, source: str = "yaml", _prefix: str = "") -> None:
    """
    Fail-closed recursive scanner rejecting ANY NaN or Inf float anywhere inside a loaded YAML config.
    Never substitutes 0.0 for NaN/Inf.
    """
    if isinstance(data, bool) or data is None:
        return
    if isinstance(data, float):
        if not math.isfinite(data):
            loc = _prefix or "<root>"
            raise ValueError(f"Non-finite numeric value ({data!r}) in {source} at '{loc}'; refusing startup.")
        return
    if isinstance(data, dict):
        for k, v in data.items():
            sub = f"{_prefix}.{k}" if _prefix else str(k)
            validate_finite_yaml_tree(v, source=source, _prefix=sub)
        return
    if isinstance(data, (list, tuple)):
        for idx, item in enumerate(data):
            sub = f"{_prefix}[{idx}]"
            validate_finite_yaml_tree(item, source=source, _prefix=sub)


def require_finite_float(
    name: str,
    value: Any,
    *,
    min_value: float | None = None,
    max_value: float | None = None,
    strict_min: bool = False,
) -> float:
    """Validate that value is a finite real number (not bool, NaN, or Inf) within optional bounds."""
    if isinstance(value, bool):
        raise ValueError(f"{name} must be a finite number, got bool {value!r}")
    try:
        num = float(value)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"{name} must be a finite number, got {value!r}") from exc
    if not math.isfinite(num):
        raise ValueError(f"{name} must be finite (got {num!r}); refusing startup.")
    if min_value is not None:
        if strict_min and num <= min_value:
            raise ValueError(f"{name} must be > {min_value} (got {num})")
        if not strict_min and num < min_value:
            raise ValueError(f"{name} must be >= {min_value} (got {num})")
    if max_value is not None and num > max_value:
        raise ValueError(f"{name} must be <= {max_value} (got {num})")
    return num


def require_int_in_range(name: str, value: Any, *, min_value: int, max_value: int | None = None) -> int:
    """Validate that value is a finite integer (not bool, NaN, or Inf) within bounds."""
    if isinstance(value, bool):
        raise ValueError(f"{name} must be an integer, got bool {value!r}")
    if isinstance(value, float):
        if not math.isfinite(value) or not value.is_integer():
            raise ValueError(f"{name} must be a finite integer, got {value!r}")
    try:
        num = int(value)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"{name} must be a finite integer, got {value!r}") from exc
    if num < min_value:
        raise ValueError(f"{name} must be >= {min_value} (got {num})")
    if max_value is not None and num > max_value:
        raise ValueError(f"{name} must be <= {max_value} (got {num})")
    return num


@dataclass(frozen=True)
class KellyLimits:
    initial_equity_usdt: float = 1000.0
    canary_order_usdt: float = 20.0
    canary_min_trades: int = 40
    canary_min_days: int = 10
    kelly_fraction: float = 0.25
    kelly_max_order_pct: float = 0.08
    kelly_max_order_usdt: float = 80.0
    ratchet_scale_up_hour_cst: int = 3
    default_hard_stop_pct: float = 0.025

    def __post_init__(self) -> None:
        require_finite_float("initial_equity_usdt", self.initial_equity_usdt, min_value=0.0, strict_min=True)
        require_finite_float(
            "canary_order_usdt",
            self.canary_order_usdt,
            min_value=0.0,
            max_value=HARD_MAX_CANARY_ORDER_USDT,
            strict_min=True,
        )
        require_int_in_range("canary_min_trades", self.canary_min_trades, min_value=HARD_MIN_CANARY_TRADES)
        require_int_in_range("canary_min_days", self.canary_min_days, min_value=HARD_MIN_CANARY_DAYS)
        require_finite_float(
            "kelly_fraction",
            self.kelly_fraction,
            min_value=0.0,
            max_value=HARD_MAX_KELLY_FRACTION,
            strict_min=True,
        )
        require_finite_float(
            "kelly_max_order_pct",
            self.kelly_max_order_pct,
            min_value=0.0,
            max_value=HARD_MAX_KELLY_ORDER_PCT,
            strict_min=True,
        )
        require_finite_float(
            "kelly_max_order_usdt",
            self.kelly_max_order_usdt,
            min_value=0.0,
            max_value=HARD_MAX_KELLY_ORDER_USDT,
            strict_min=True,
        )
        require_int_in_range("ratchet_scale_up_hour_cst", self.ratchet_scale_up_hour_cst, min_value=0, max_value=23)
        require_finite_float(
            "default_hard_stop_pct",
            self.default_hard_stop_pct,
            min_value=0.0,
            max_value=HARD_MAX_HARD_STOP_PCT,
            strict_min=True,
        )

    @classmethod
    def from_yaml(cls, path: Path | str = "config/risk_limits.yaml") -> "KellyLimits":
        raw = yaml.safe_load(Path(path).read_text(encoding="utf-8"))
        validate_finite_yaml_tree(raw, source=str(path))
        acct = raw["account"]
        ps = raw["position_sizing"]
        rlb = raw.get("rollout_and_loss_budget", {})
        return cls(
            initial_equity_usdt=require_finite_float("account.initial_equity_usdt", acct["initial_equity_usdt"], min_value=0.0, strict_min=True),
            canary_order_usdt=require_finite_float("position_sizing.canary_order_usdt", ps["canary_order_usdt"], min_value=0.0, strict_min=True),
            canary_min_trades=require_int_in_range("position_sizing.canary_min_trades", ps["canary_min_trades"], min_value=1),
            canary_min_days=require_int_in_range("position_sizing.canary_min_days", ps["canary_min_days"], min_value=1),
            kelly_fraction=require_finite_float("position_sizing.kelly_fraction", ps["kelly_fraction"], min_value=0.0, max_value=1.0, strict_min=True),
            kelly_max_order_pct=require_finite_float("position_sizing.kelly_max_order_pct", ps["kelly_max_order_pct"], min_value=0.0, max_value=1.0, strict_min=True),
            kelly_max_order_usdt=require_finite_float("position_sizing.kelly_max_order_usdt", ps["kelly_max_order_usdt"], min_value=0.0, strict_min=True),
            ratchet_scale_up_hour_cst=require_int_in_range("position_sizing.ratchet_scale_up_hour_cst", ps["ratchet_scale_up_hour_cst"], min_value=0, max_value=23),
            default_hard_stop_pct=require_finite_float(
                "rollout_and_loss_budget.default_hard_stop_pct",
                rlb.get("default_hard_stop_pct", 0.025),
                min_value=0.0,
                max_value=HARD_MAX_HARD_STOP_PCT,
                strict_min=True,
            ),
        )


@dataclass(frozen=True)
class CanaryProgress:
    completed_trades: int
    distinct_trade_days: int
    four_gates_passed: bool = False

    def is_unlocked(self, limits: KellyLimits) -> bool:
        return (
            self.completed_trades >= limits.canary_min_trades
            and self.distinct_trade_days >= limits.canary_min_days
            and self.four_gates_passed
        )


@dataclass(frozen=True)
class KellyComputation:
    """Dimensionless fractional Kelly breakdown for stop-loss bounded notional sizing."""

    full_kelly_risk_fraction: float          # f_risk* = p - q / b (fraction of equity risked per trade)
    full_kelly_notional_fraction: float      # f_notional* = f_risk* / L = p/L - q/W (notional / equity)
    quarter_kelly_notional_fraction: float   # kelly_fraction * f_notional*
    payoff_ratio_b: float                    # b = W / L = avg_win_r / avg_loss_r
    avg_win_return_pct: float                # W > 0 (dimensionless net return per winning notional)
    avg_loss_return_pct: float               # L in (0, 1] (dimensionless net loss per losing notional)
    break_even_win_rate: float               # p_BE = L / (W + L)
    raw_notional_usdt: float                 # equity * kelly_fraction * f_notional*
    capped_notional_usdt: float              # final cap after canary / 8% / $80 ceiling
    canary_unlocked: bool


@dataclass(frozen=True)
class KellyUpdateDecision:
    allowed: bool
    previous_cap_usdt: float
    proposed_cap_usdt: float
    effective_cap_usdt: float
    reason: str
    canary_unlocked: bool


def compute_kelly_from_returns(
    *,
    equity_usdt: float,
    win_rate: float,
    avg_win_return_pct: float,
    avg_loss_return_pct: float,
    canary: CanaryProgress,
    limits: KellyLimits,
    execution_mode: str = "sandbox",
) -> KellyComputation:
    """
    Dimensionally-correct Kelly sizing for finite stop-loss positions:
      Let W = avg_win_return_pct > 0, L = avg_loss_return_pct in (0, 1], b = W / L, q = 1 - p.
      Log-wealth growth: g(f_notional) = p * ln(1 + f_notional * W) + q * ln(1 - f_notional * L).
      Optimal notional fraction of equity:
          f_notional* = p / L - q / W = (p - q / b) / L = f_risk* / L.
      - live_production mode with zero trades or un-unlocked canary: ALWAYS $0.00 (fail-closed).
      - shadow/sandbox/testnet/live_canary before unlock: hard-capped at min(canary_order_usdt, equity_usdt) ($20U).
      - After canary unlock: if edge <= 0 (f_notional* <= 0) or invalid/non-finite inputs -> $0.00 (fail-closed).
        Otherwise equity * kelly_fraction * f_notional*, capped at min($80, equity * 8%).
    """
    norm_mode = _normalize_kelly_execution_mode(execution_mode)
    unlocked = canary.is_unlocked(limits)
    if not math.isfinite(equity_usdt) or equity_usdt <= 0.0:
        return KellyComputation(0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 1.0, 0.0, 0.0, unlocked)

    if not unlocked:
        if norm_mode == "live_production":
            return KellyComputation(0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 1.0, 0.0, 0.0, False)
        canary_cap = round(min(limits.canary_order_usdt, equity_usdt), 4)
        return KellyComputation(0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 1.0, canary_cap, canary_cap, False)

    if not (
        math.isfinite(win_rate)
        and math.isfinite(avg_win_return_pct)
        and math.isfinite(avg_loss_return_pct)
        and 0.0 < win_rate < 1.0
        and avg_win_return_pct > 0.0
        and 0.0 < avg_loss_return_pct <= 1.0
    ):
        return KellyComputation(0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 1.0, 0.0, 0.0, True)

    W = float(avg_win_return_pct)
    L = float(avg_loss_return_pct)
    p = float(win_rate)
    q = 1.0 - p
    b = W / L
    break_even = L / (W + L)
    f_risk = p - (q / b)
    f_notional = (p / L) - (q / W)  # Identical to f_risk / L

    if f_notional <= 0.0 or not math.isfinite(f_notional):
        return KellyComputation(
            full_kelly_risk_fraction=f_risk,
            full_kelly_notional_fraction=f_notional,
            quarter_kelly_notional_fraction=0.0,
            payoff_ratio_b=b,
            avg_win_return_pct=W,
            avg_loss_return_pct=L,
            break_even_win_rate=break_even,
            raw_notional_usdt=0.0,
            capped_notional_usdt=0.0,
            canary_unlocked=True,
        )

    frac_notional = limits.kelly_fraction * f_notional
    raw_notional = equity_usdt * frac_notional
    hard_cap = min(limits.kelly_max_order_usdt, equity_usdt * limits.kelly_max_order_pct)
    capped = round(max(0.0, min(raw_notional, hard_cap)), 4)
    return KellyComputation(
        full_kelly_risk_fraction=f_risk,
        full_kelly_notional_fraction=f_notional,
        quarter_kelly_notional_fraction=frac_notional,
        payoff_ratio_b=b,
        avg_win_return_pct=W,
        avg_loss_return_pct=L,
        break_even_win_rate=break_even,
        raw_notional_usdt=raw_notional,
        capped_notional_usdt=capped,
        canary_unlocked=True,
    )


def compute_kelly_from_r_multiples(
    *,
    equity_usdt: float,
    win_rate: float,
    avg_win_r: float,
    avg_loss_r: float,
    risk_pct_per_r: float,
    canary: CanaryProgress,
    limits: KellyLimits,
    execution_mode: str = "sandbox",
) -> KellyComputation:
    """
    Dimensionless R-multiple Kelly sizing (100% invariant to historical USDT order sizes):
      W = avg_win_r * risk_pct_per_r, L = avg_loss_r * risk_pct_per_r.
    """
    if not (
        math.isfinite(avg_win_r)
        and math.isfinite(avg_loss_r)
        and math.isfinite(risk_pct_per_r)
        and avg_win_r > 0.0
        and avg_loss_r > 0.0
        and 0.0 < risk_pct_per_r <= 1.0
    ):
        return compute_kelly_from_returns(
            equity_usdt=equity_usdt,
            win_rate=win_rate,
            avg_win_return_pct=0.0,
            avg_loss_return_pct=0.0,
            canary=canary,
            limits=limits,
            execution_mode=execution_mode,
        )
    return compute_kelly_from_returns(
        equity_usdt=equity_usdt,
        win_rate=win_rate,
        avg_win_return_pct=avg_win_r * risk_pct_per_r,
        avg_loss_return_pct=avg_loss_r * risk_pct_per_r,
        canary=canary,
        limits=limits,
        execution_mode=execution_mode,
    )


def compute_quarter_kelly_cap_usdt(
    equity_usdt: float,
    win_rate: float,
    avg_win_return_pct: float | None = None,
    avg_loss_return_pct: float | None = None,
    canary: CanaryProgress | None = None,
    limits: KellyLimits | None = None,
    *,
    avg_win_r: float | None = None,
    avg_loss_r: float | None = None,
    risk_pct_per_r: float | None = None,
    execution_mode: str = "sandbox",
    allow_zero_trade_canary_starter: bool = False,
) -> float:
    """
    Deterministically compute target single-order notional cap (USDT) using dimensionless
    returns (avg_win_return_pct, avg_loss_return_pct) or R-multiples (avg_win_r, avg_loss_r, risk_pct_per_r).

    Zero-trade / empty-return policy (Alex Decision #3):
      - `live_production`: ALWAYS 0.0 (fail-closed) when trades == 0 or return/R inputs are missing.
      - `sandbox` / `testnet` / `live_canary`: when `allow_zero_trade_canary_starter=True` and canary is not
        yet unlocked (e.g. 0-trade day in 03:10 job), returns starter cap min($20U, equity_usdt);
        direct calls with missing return/R inputs default to `allow_zero_trade_canary_starter=False` -> 0.0.
    """
    lim = limits or KellyLimits()
    can = canary or CanaryProgress(completed_trades=0, distinct_trade_days=0, four_gates_passed=False)
    norm_mode = _normalize_kelly_execution_mode(execution_mode)

    if avg_win_r is not None or avg_loss_r is not None:
        if avg_win_r is None or avg_loss_r is None:
            return 0.0
        r_pct = lim.default_hard_stop_pct if risk_pct_per_r is None else risk_pct_per_r
        return compute_kelly_from_r_multiples(
            equity_usdt=equity_usdt,
            win_rate=win_rate,
            avg_win_r=avg_win_r,
            avg_loss_r=avg_loss_r,
            risk_pct_per_r=r_pct,
            canary=can,
            limits=lim,
            execution_mode=norm_mode,
        ).capped_notional_usdt

    if avg_win_return_pct is None or avg_loss_return_pct is None:
        if (
            allow_zero_trade_canary_starter
            and norm_mode != "live_production"
            and not can.is_unlocked(lim)
            and math.isfinite(equity_usdt)
            and equity_usdt > 0.0
        ):
            return round(min(lim.canary_order_usdt, equity_usdt), 4)
        return 0.0

    return compute_kelly_from_returns(
        equity_usdt=equity_usdt,
        win_rate=win_rate,
        avg_win_return_pct=avg_win_return_pct,
        avg_loss_return_pct=avg_loss_return_pct,
        canary=can,
        limits=lim,
        execution_mode=norm_mode,
    ).capped_notional_usdt


def is_scale_up_window_cst(now_utc: datetime, limits: KellyLimits) -> bool:
    """Return True strictly when UTC+8 hour == ratchet_scale_up_hour_cst (03:00-03:59 CST)."""
    if now_utc.tzinfo is None:
        now_utc = now_utc.replace(tzinfo=timezone.utc)
    now_cst = now_utc.astimezone(CST)
    return now_cst.hour == limits.ratchet_scale_up_hour_cst


class KellyGuard:
    """
    Enforces canary cap, 1/4 Kelly cap, 03:00-03:59 CST one-way scale-up ratchet,
    and boot-time re-verification + recomputation of Stage 3 unlock proofs (never trusting DB flag or cap alone).
    """

    def __init__(
        self,
        limits: KellyLimits,
        db_path: Path | str | None = None,
        initial_cap_usdt: float | None = None,
        registry_path: Path | str | None = None,
        *,
        require_live_execution_mode: bool = False,
        execution_mode: str = "sandbox",
    ) -> None:
        self.limits = limits
        self.db_path = Path(db_path) if db_path is not None else None
        self.registry_path = Path(registry_path) if registry_path is not None else None
        self.execution_mode: str = _normalize_kelly_execution_mode(execution_mode)
        self.require_live_execution_mode = bool(
            require_live_execution_mode or self.execution_mode in LIVE_EXECUTION_MODES
        )
        if initial_cap_usdt is not None:
            init_cap = require_finite_float(
                "initial_cap_usdt",
                initial_cap_usdt,
                min_value=0.0,
                max_value=limits.kelly_max_order_usdt,
            )
            # Before DB proof verification: live_production starts fail-closed at 0.0; canary/shadow capped at $20U
            pre_boot_ceiling = 0.0 if self.execution_mode == "live_production" else limits.canary_order_usdt
            self.current_cap_usdt: float = min(init_cap, pre_boot_ceiling)
        else:
            self.current_cap_usdt = 0.0 if self.execution_mode == "live_production" else limits.canary_order_usdt
        self.current_equity_usdt: float = limits.initial_equity_usdt
        self.canary_unlocked: bool = False
        self.unlock_revoked_reason: str | None = None

        if self.db_path is not None:
            self.db_path.parent.mkdir(parents=True, exist_ok=True)
            self._init_db()
            self._load_latest_state()

    def _connect(self) -> sqlite3.Connection:
        assert self.db_path is not None
        conn = sqlite3.connect(self.db_path)
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA synchronous=FULL;")
        return conn

    def _init_db(self) -> None:
        with self._connect() as conn:
            conn.execute(ACCOUNT_STATE_TABLE_SQL)
            _ensure_account_state_columns(conn)
            conn.commit()

    def _load_latest_state(self) -> None:
        assert self.db_path is not None
        with self._connect() as conn:
            _ensure_account_state_columns(conn)
            row = conn.execute(
                "SELECT equity_usdt, allowed_order_cap_usdt, canary_unlocked "
                "FROM account_state ORDER BY id DESC LIMIT 1"
            ).fetchone()

        # #38: ALWAYS audit persisted rollouts & recompute authoritative equity on EVERY boot
        # (even when db_unlocked=False or cap <= $20U, so inflated account_state.equity_usdt or
        # deleted/tampered rollouts can NEVER survive boot unclamped!).
        audit_ok, audit_reason, recomputed_equity, _w, _l, total_rows = audit_rollouts_from_db(
            self.db_path,
            limits=self.limits,
            require_live_execution_mode=self.require_live_execution_mode,
        )
        if not audit_ok:
            self.canary_unlocked = False
            self.unlock_revoked_reason = f"boot_rollout_tamper_detected: {audit_reason}"
            self.current_equity_usdt = 0.0
            self.current_cap_usdt = 0.0
            self._persist_state(0.0, 0.0, datetime.now(timezone.utc), canary_unlocked=False)
            return

        if row is not None:
            raw_eq = float(row[0])
            raw_cap = float(row[1])
            db_unlocked = bool(int(row[2] or 0))
            self.current_equity_usdt = raw_eq if (math.isfinite(raw_eq) and raw_eq >= 0.0) else 0.0
            self.current_cap_usdt = raw_cap if (math.isfinite(raw_cap) and raw_cap >= 0.0) else 0.0
            self.canary_unlocked = db_unlocked

            # Unconditionally clamp tampered/inflated account_state.equity_usdt down to authoritative
            # (initial_equity_usdt + sum(audited_net_pnl)) on EVERY boot (unlocked or locked)!
            equity_tampered = (
                not math.isfinite(raw_eq)
                or raw_eq < 0.0
                or self.current_equity_usdt > recomputed_equity + 1e-6
            )
            if equity_tampered:
                self.current_equity_usdt = recomputed_equity

            pre_unlock_ceiling = 0.0 if self.execution_mode == "live_production" else self.limits.canary_order_usdt
            if db_unlocked or self.current_cap_usdt > pre_unlock_ceiling + 1e-9:
                eff_registry = self.registry_path or Path("rsi_core/registry.json")
                proof_ok, canary_prog, reason = verify_canary_proof_from_sources(
                    self.db_path,
                    eff_registry,
                    self.limits,
                    require_live_execution_mode=self.require_live_execution_mode,
                )
                if not proof_ok:
                    self.canary_unlocked = False
                    self.unlock_revoked_reason = f"boot_proof_reverification_failed: {reason}"
                    clamped_cap = (
                        0.0
                        if self.execution_mode == "live_production"
                        else round(min(self.limits.canary_order_usdt, max(0.0, self.current_equity_usdt)), 4)
                    )
                    self.current_cap_usdt = clamped_cap
                    self._persist_state(
                        self.current_equity_usdt,
                        clamped_cap,
                        datetime.now(timezone.utc),
                        canary_unlocked=False,
                    )
                else:
                    hard_ceiling = round(
                        min(
                            self.limits.kelly_max_order_usdt,
                            max(0.0, self.current_equity_usdt) * self.limits.kelly_max_order_pct,
                        ),
                        4,
                    )
                    recomputed_cap = recompute_kelly_cap_from_db(
                        self.db_path,
                        limits=self.limits,
                        equity_usdt=self.current_equity_usdt,
                        canary=canary_prog,
                        require_live_execution_mode=self.require_live_execution_mode,
                        execution_mode=self.execution_mode,
                    )
                    auth_ceiling = round(min(hard_ceiling, recomputed_cap), 4)
                    if (
                        equity_tampered
                        or not math.isfinite(raw_cap)
                        or raw_cap < 0.0
                        or self.current_cap_usdt > auth_ceiling + 1e-9
                    ):
                        clamped = max(0.0, min(self.current_cap_usdt, auth_ceiling))
                        self.current_cap_usdt = round(clamped, 4)
                        self._persist_state(
                            self.current_equity_usdt,
                            self.current_cap_usdt,
                            datetime.now(timezone.utc),
                            canary_unlocked=True,
                        )
            else:
                # Non-unlocked boot: STILL clamp cap to min(pre_unlock_ceiling, authoritative equity) & persist!
                locked_ceiling = round(min(pre_unlock_ceiling, max(0.0, self.current_equity_usdt)), 4)
                cap_needs_clamp = (
                    not math.isfinite(raw_cap)
                    or raw_cap < 0.0
                    or self.current_cap_usdt > locked_ceiling + 1e-9
                )
                if equity_tampered or cap_needs_clamp:
                    self.current_cap_usdt = round(max(0.0, min(self.current_cap_usdt, locked_ceiling)), 4)
                    self._persist_state(
                        self.current_equity_usdt,
                        self.current_cap_usdt,
                        datetime.now(timezone.utc),
                        canary_unlocked=False,
                    )
        elif total_rows > 0:
            # No account_state row yet, but rollouts exist: initialize authoritative equity & cap
            self.current_equity_usdt = recomputed_equity
            pre_unlock_ceiling = 0.0 if self.execution_mode == "live_production" else self.limits.canary_order_usdt
            self.current_cap_usdt = round(min(self.current_cap_usdt, pre_unlock_ceiling, max(0.0, recomputed_equity)), 4)

    def _persist_state(
        self,
        equity_usdt: float,
        cap_usdt: float,
        now_utc: datetime,
        *,
        canary_unlocked: bool = False,
    ) -> None:
        if self.db_path is None:
            return
        stage = "LIVE_KELLY" if canary_unlocked else "CANARY_OR_SHADOW"
        with self._connect() as conn:
            _ensure_account_state_columns(conn)
            prev = conn.execute(
                "SELECT daily_realized_pnl, daily_kill_switch_locked, lock_until_cst "
                "FROM account_state ORDER BY id DESC LIMIT 1"
            ).fetchone()
            daily_pnl = float(prev[0]) if prev else 0.0
            locked = int(prev[1]) if prev else 0
            lock_until = prev[2] if prev else None
            conn.execute(
                """
                INSERT INTO account_state (
                    ts_utc, equity_usdt, allowed_order_cap_usdt,
                    daily_realized_pnl, daily_kill_switch_locked, lock_until_cst,
                    canary_unlocked, capital_stage
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    now_utc.astimezone(timezone.utc).isoformat(),
                    equity_usdt,
                    cap_usdt,
                    daily_pnl,
                    locked,
                    lock_until,
                    1 if canary_unlocked else 0,
                    stage,
                ),
            )
            conn.commit()

    def update_cap(
        self,
        proposed_cap_usdt: float,
        equity_usdt: float,
        now_utc: datetime,
        canary: CanaryProgress,
    ) -> KellyUpdateDecision:
        """
        Apply the one-way intraday ratchet:
          - Hard-clamp proposed_cap_usdt by canary / 8% / $80U ceiling first (0.0 in un-unlocked live_production).
          - If clamped > current_cap_usdt and NOT in 03:00-03:59 CST -> REJECT scale-up, keep current_cap_usdt.
          - Decreasing or maintaining cap is ALWAYS allowed at any hour.
        """
        if now_utc.tzinfo is None:
            now_utc = now_utc.replace(tzinfo=timezone.utc)

        if not (math.isfinite(proposed_cap_usdt) and math.isfinite(equity_usdt)):
            return KellyUpdateDecision(
                allowed=False,
                previous_cap_usdt=self.current_cap_usdt,
                proposed_cap_usdt=0.0,
                effective_cap_usdt=self.current_cap_usdt,
                reason="non_finite_proposed_cap_or_equity_fail_closed",
                canary_unlocked=canary.is_unlocked(self.limits),
            )

        prev_cap = self.current_cap_usdt
        unlocked = canary.is_unlocked(self.limits)

        if unlocked:
            ceiling = min(self.limits.kelly_max_order_usdt, max(0.0, equity_usdt) * self.limits.kelly_max_order_pct)
        elif self.execution_mode == "live_production":
            ceiling = 0.0
        else:
            ceiling = min(self.limits.canary_order_usdt, max(0.0, equity_usdt))
        clamped = round(max(0.0, min(float(proposed_cap_usdt), ceiling)), 4)

        if clamped > prev_cap + 1e-9:
            if not is_scale_up_window_cst(now_utc, self.limits):
                return KellyUpdateDecision(
                    allowed=False,
                    previous_cap_usdt=prev_cap,
                    proposed_cap_usdt=clamped,
                    effective_cap_usdt=prev_cap,
                    reason=(
                        f"ratchet_blocked_scale_up_outside_window "
                        f"(cst_hour={now_utc.astimezone(CST).hour}, allowed_hour={self.limits.ratchet_scale_up_hour_cst})"
                    ),
                    canary_unlocked=unlocked,
                )
            self.current_cap_usdt = clamped
            self.current_equity_usdt = equity_usdt
            self.canary_unlocked = unlocked
            self._persist_state(equity_usdt, clamped, now_utc, canary_unlocked=unlocked)
            return KellyUpdateDecision(
                allowed=True,
                previous_cap_usdt=prev_cap,
                proposed_cap_usdt=clamped,
                effective_cap_usdt=clamped,
                reason="scale_up_approved_in_03_cst_window",
                canary_unlocked=unlocked,
            )

        # Decreasing or equal is always permitted
        self.current_cap_usdt = clamped
        self.current_equity_usdt = equity_usdt
        self.canary_unlocked = unlocked
        self._persist_state(equity_usdt, clamped, now_utc, canary_unlocked=unlocked)
        reason = "scaled_down_intraday" if clamped < prev_cap - 1e-9 else "unchanged"
        return KellyUpdateDecision(
            allowed=True,
            previous_cap_usdt=prev_cap,
            proposed_cap_usdt=clamped,
            effective_cap_usdt=clamped,
            reason=reason,
            canary_unlocked=unlocked,
        )

    def recalculate_from_stats(
        self,
        equity_usdt: float,
        win_rate: float,
        avg_win_return_pct: float | None = None,
        avg_loss_return_pct: float | None = None,
        canary: CanaryProgress | None = None,
        now_utc: datetime | None = None,
        *,
        avg_win_r: float | None = None,
        avg_loss_r: float | None = None,
        risk_pct_per_r: float | None = None,
        execution_mode: str | None = None,
    ) -> KellyUpdateDecision:
        can = canary or CanaryProgress(completed_trades=0, distinct_trade_days=0, four_gates_passed=False)
        ts_utc = now_utc or datetime.now(timezone.utc)
        eff_mode = _normalize_kelly_execution_mode(execution_mode or self.execution_mode)
        target = compute_quarter_kelly_cap_usdt(
            equity_usdt=equity_usdt,
            win_rate=win_rate,
            avg_win_return_pct=avg_win_return_pct,
            avg_loss_return_pct=avg_loss_return_pct,
            canary=can,
            limits=self.limits,
            avg_win_r=avg_win_r,
            avg_loss_r=avg_loss_r,
            risk_pct_per_r=risk_pct_per_r,
            execution_mode=eff_mode,
            allow_zero_trade_canary_starter=(eff_mode != "live_production"),
        )
        return self.update_cap(
            proposed_cap_usdt=target,
            equity_usdt=equity_usdt,
            now_utc=ts_utc,
            canary=can,
        )

    def check_order_notional(self, requested_notional_usdt: float) -> tuple[bool, str]:
        if not math.isfinite(requested_notional_usdt) or not math.isfinite(self.current_cap_usdt):
            return False, "non_finite_order_notional_fail_closed"
        if requested_notional_usdt <= 0.0:
            return False, "non_positive_order_notional"
        if requested_notional_usdt > self.current_cap_usdt + 1e-9:
            return (
                False,
                f"order_notional_exceeds_kelly_cap ({requested_notional_usdt:.2f} > {self.current_cap_usdt:.2f})",
            )
        return True, "ok"
