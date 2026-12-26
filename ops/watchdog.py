"""
獨立看門狗監控 (ops/watchdog.py) — S4-2 Fail-Closed 版

監控三大異常條件並強制執行真實緊急處置＋無狀態 Discord Webhook 紅燈警報：
  1. 心跳超時（預設 30 秒，config/risk_limits.yaml kill_switch.watchdog_heartbeat_timeout_sec）
  2. 主網 WebSocket 斷線異常（由心跳檔真實狀態讀取）
  3. 單日虧損熔斷觸發（由 SQLite WAL account_state 即時讀取）

S4-2 紅線：
  - 嚴禁 emergency_cancel_fn=None 靜默跳過（建構時強制檢查）。
  - 任何緊急清倉後必持久化鎖定 kill switch（不自動解鎖，重啟仍鎖）。
  - 異常持續期間每一輪均重新執行緊急清倉檢查，絕不因警報去重而跳過重複清倉（防止異常期間引擎再開倉）。
  - Webhook 警報送出失敗必誠實回報 `alert_sent=False` 與 `alert_error`，絕不假稱已送出。
"""

from __future__ import annotations

import asyncio
import json
import logging
import sqlite3
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Awaitable, Callable

import yaml

from ops.notifier_discord import DiscordWebhookNotifier


logger = logging.getLogger(__name__)

EmergencyAction = Callable[[str], Any | Awaitable[Any]]


@dataclass(frozen=True)
class WatchdogStatus:
    healthy: bool
    heartbeat_age_sec: float | None
    ws_connected: bool
    kill_switch_locked: bool
    alerts_triggered: list[str]
    emergency_action_ok: bool = True
    emergency_error: str | None = None
    alert_sent: bool | None = None
    alert_error: str | None = None


def _check_webhook_result(res: Any) -> tuple[bool, str | None]:
    if res is not None and hasattr(res, "ok"):
        if bool(res.ok):
            return True, None
        reason = getattr(res, "reason", None) or f"http_{getattr(res, 'status_code', None)}"
        return False, str(reason)
    if isinstance(res, bool):
        return (True, None) if res else (False, "webhook_returned_false")
    return True, None


class EngineWatchdog:
    """Fail-closed heartbeat & safety monitor requiring a real emergency cancel/flatten callback."""

    def __init__(
        self,
        heartbeat_path: Path | str,
        notifier: DiscordWebhookNotifier,
        timeout_sec: float = 30.0,
        emergency_cancel_fn: EmergencyAction | None = None,
        db_path: Path | str | None = None,
        *,
        correlation_guard: Any | None = None,
        lock_kill_switch_on_emergency: bool = True,
    ) -> None:
        if emergency_cancel_fn is None or not callable(emergency_cancel_fn):
            raise ValueError(
                "EngineWatchdog requires a callable emergency_cancel_fn; silent None skip is forbidden."
            )
        self.heartbeat_path = Path(heartbeat_path)
        self.notifier = notifier
        self.timeout_sec = float(timeout_sec)
        self.emergency_cancel_fn = emergency_cancel_fn
        self.db_path = Path(db_path) if db_path is not None else None
        self.correlation_guard = correlation_guard
        self.lock_kill_switch_on_emergency = bool(lock_kill_switch_on_emergency)
        self._confirmed_alert_reasons: set[str] = set()

    def read_heartbeat(self, now_unix_ts: float | None = None) -> tuple[float | None, dict[str, Any] | None]:
        if not self.heartbeat_path.exists():
            return None, None
        try:
            data = json.loads(self.heartbeat_path.read_text(encoding="utf-8"))
            hb_ts = float(data["unix_ts"])
        except Exception:
            return None, None
        ref = now_unix_ts if now_unix_ts is not None else time.time()
        return max(0.0, ref - hb_ts), data

    def read_heartbeat_age_sec(self, now_unix_ts: float | None = None) -> float | None:
        age, _ = self.read_heartbeat(now_unix_ts=now_unix_ts)
        return age

    def _read_db_kill_switch_locked(self) -> bool:
        if self.db_path is None or not self.db_path.exists():
            return False
        try:
            with sqlite3.connect(self.db_path) as conn:
                row = conn.execute(
                    "SELECT daily_kill_switch_locked FROM account_state ORDER BY id DESC LIMIT 1"
                ).fetchone()
            return bool(int(row[0])) if row is not None else False
        except Exception:
            # Fail-closed: unreadable ledger during watchdog check is treated as unhealthy
            return True

    def _ensure_kill_switch_locked(self, reason: str) -> tuple[bool, str | None]:
        if not self.lock_kill_switch_on_emergency:
            return True, None
        now = datetime.now(timezone.utc)
        try:
            if self.correlation_guard is not None:
                self.correlation_guard.force_manual_kill_lock(now, reason=f"watchdog:{reason}")
                return True, None
            if self.db_path is not None:
                from trading.harness.correlation_guard import CorrelationGuard, CorrelationLimits

                guard = CorrelationGuard(CorrelationLimits(), db_path=self.db_path)
                guard.force_manual_kill_lock(now, reason=f"watchdog:{reason}")
                return True, None
            return True, None
        except Exception as exc:
            return False, f"watchdog_kill_lock_error: {type(exc).__name__}: {exc}"

    async def _send_alert(self, *, title: str, description: str) -> tuple[bool, str | None]:
        try:
            res = await self.notifier.send(
                channel="alerts",
                title=title,
                description=description,
                severity="critical",
            )
        except Exception as exc:
            err = f"{type(exc).__name__}: {exc}"
            logger.critical("Watchdog alert webhook exception (%s): %s", err, title)
            return False, err
        ok, err = _check_webhook_result(res)
        if not ok:
            logger.critical("Watchdog alert webhook delivery failed (%s): %s", err, title)
        return ok, err

    async def _trigger_emergency(
        self,
        reason: str,
        details: str,
        *,
        already_alerted: bool,
    ) -> tuple[bool, str | None, bool | None, str | None]:
        action_ok = True
        error_msg: str | None = None
        action_summary = ""
        acted_count = 0

        lock_ok, lock_err = self._ensure_kill_switch_locked(reason)
        if not lock_ok:
            action_ok = False
            error_msg = lock_err

        try:
            res = self.emergency_cancel_fn(reason)
            if asyncio.iscoroutine(res):
                res = await res
            if res is not None and hasattr(res, "ok"):
                res_ok = bool(getattr(res, "ok"))
                action_summary = str(getattr(res, "message", ""))
                acted_count = int(getattr(res, "canceled_count", 0)) + int(getattr(res, "flattened_count", 0))
                if not res_ok:
                    action_ok = False
                    errs = getattr(res, "errors", ())
                    res_err = "; ".join(str(e) for e in errs) if errs else (action_summary or "emergency_action_returned_false")
                    error_msg = f"{error_msg}; {res_err}" if error_msg else res_err
            elif isinstance(res, bool) and not res:
                action_ok = False
                res_err = "emergency_cancel_fn returned False"
                error_msg = f"{error_msg}; {res_err}" if error_msg else res_err
        except Exception as exc:
            action_ok = False
            res_err = f"{type(exc).__name__}: {exc}"
            error_msg = f"{error_msg}; {res_err}" if error_msg else res_err

        if action_ok:
            # Always re-alert if new orders/positions were just cleared during an ongoing fault,
            # or if this reason has not yet had a confirmed alert delivery.
            if (not already_alerted) or acted_count > 0:
                desc = f"{details}" + (f"\n執行回報：{action_summary}" if action_summary else "")
                alert_ok, alert_err = await self._send_alert(
                    title=f"[WATCHDOG 警報] {reason}",
                    description=desc,
                )
                return True, None, alert_ok, alert_err
            return True, None, True, None

        alert_ok, alert_err = await self._send_alert(
            title=f"[WATCHDOG 緊急處置失敗 — 紅燈] {reason}",
            description=(
                f"偵測到異常 `{reason}`，但緊急處置執行**失敗**（絕非安全狀態，需立即人工介入）：\n"
                f"`{error_msg}`"
            ),
        )
        return False, error_msg, alert_ok, alert_err

    async def check_once(
        self,
        *,
        now_unix_ts: float | None = None,
        ws_connected: bool | None = None,
        kill_switch_locked: bool | None = None,
    ) -> WatchdogStatus:
        age, hb_data = self.read_heartbeat(now_unix_ts=now_unix_ts)
        effective_ws = (
            bool(ws_connected)
            if ws_connected is not None
            else (bool(hb_data.get("ws_connected", False)) if hb_data is not None else False)
        )
        effective_kill = (
            bool(kill_switch_locked)
            if kill_switch_locked is not None
            else self._read_db_kill_switch_locked()
        )

        triggered: list[str] = []
        pending_actions: list[tuple[str, str]] = []

        if age is None:
            triggered.append("heartbeat_missing")
            pending_actions.append(
                ("heartbeat_missing", f"找不到或無法解析引擎心跳檔案：{self.heartbeat_path}，已觸發緊急處置並鎖定 kill switch。")
            )
        elif age > self.timeout_sec:
            triggered.append("heartbeat_timeout")
            pending_actions.append(
                (
                    "heartbeat_timeout",
                    f"引擎心跳逾時 {age:.1f}s（紅線 {self.timeout_sec:.0f}s），已觸發緊急處置並鎖定 kill switch。",
                )
            )

        if not effective_ws:
            triggered.append("ws_disconnected")
            pending_actions.append(
                ("ws_disconnected", "主網 WebSocket 斷線異常，已觸發緊急處置並鎖定 kill switch。")
            )

        if effective_kill:
            triggered.append("daily_kill_switch_locked")
            pending_actions.append(
                (
                    "daily_kill_switch_locked",
                    "單日虧損或手動熔斷已鎖定，持續確認全帳清倉並鎖死至翌日 08:00 (UTC+8)。",
                )
            )

        overall_ok = True
        errors: list[str] = []
        next_confirmed: set[str] = set()
        alert_sent: bool | None = None
        alert_errors: list[str] = []

        # S4-2: NEVER skip emergency_cancel_fn during ongoing fault (re-flatten any newly opened positions!)
        for reason, desc in pending_actions:
            already_alerted = reason in self._confirmed_alert_reasons
            ok, err, a_ok, a_err = await self._trigger_emergency(
                reason,
                desc,
                already_alerted=already_alerted,
            )
            if a_ok is not None:
                alert_sent = a_ok if alert_sent is None else (alert_sent and a_ok)
            if a_err:
                alert_errors.append(f"{reason}: {a_err}")
            if ok and a_ok is True:
                next_confirmed.add(reason)
            if not ok:
                overall_ok = False
                if err:
                    errors.append(f"{reason}: {err}")

        self._confirmed_alert_reasons = next_confirmed
        final_kill = effective_kill or (self._read_db_kill_switch_locked() if self.db_path is not None else False)
        return WatchdogStatus(
            healthy=len(triggered) == 0,
            heartbeat_age_sec=age,
            ws_connected=effective_ws,
            kill_switch_locked=final_kill,
            alerts_triggered=triggered,
            emergency_action_ok=overall_ok,
            emergency_error="; ".join(errors) if errors else None,
            alert_sent=alert_sent,
            alert_error="; ".join(alert_errors) if alert_errors else None,
        )

    async def run_forever(
        self,
        *,
        poll_interval_sec: float = 5.0,
        stop_event: asyncio.Event | None = None,
    ) -> None:
        stop = stop_event or asyncio.Event()
        while not stop.is_set():
            await self.check_once()
            try:
                await asyncio.wait_for(stop.wait(), timeout=poll_interval_sec)
            except asyncio.TimeoutError:
                continue


def main() -> None:
    import argparse

    from dotenv import load_dotenv

    from ops.emergency import EmergencyExecutor, SandboxFsmBrokerAdapter
    from trading.harness.correlation_guard import CorrelationGuard, CorrelationLimits

    load_dotenv()
    parser = argparse.ArgumentParser(description="Independent Engine Watchdog (30s heartbeat / WS / kill-switch)")
    parser.add_argument("--settings", default="config/settings.yaml")
    parser.add_argument("--risk-limits", default="config/risk_limits.yaml")
    parser.add_argument("--poll-sec", type=float, default=5.0)
    parser.add_argument("--once", action="store_true", help="Run a single check_once() and exit")
    args = parser.parse_args()

    s_raw = yaml.safe_load(Path(args.settings).read_text(encoding="utf-8"))
    r_raw = yaml.safe_load(Path(args.risk_limits).read_text(encoding="utf-8"))
    db_path = Path(s_raw["paths"]["state_db"])
    hb_path = Path(s_raw["paths"]["logs_dir"]) / "engine_heartbeat.json"
    timeout_sec = float(r_raw["kill_switch"]["watchdog_heartbeat_timeout_sec"])

    notifier = DiscordWebhookNotifier.from_env()
    guard = CorrelationGuard(CorrelationLimits.from_yaml(args.risk_limits), db_path=db_path)
    broker = SandboxFsmBrokerAdapter(db_path=db_path)
    executor = EmergencyExecutor(broker=broker, correlation_guard=guard, db_path=db_path, notifier=notifier)

    wd = EngineWatchdog(
        heartbeat_path=hb_path,
        notifier=notifier,
        timeout_sec=timeout_sec,
        emergency_cancel_fn=lambda reason: executor.execute_flatten_and_cancel(
            reason=f"watchdog:{reason}",
            lock_kill_switch=True,
        ),
        db_path=db_path,
        correlation_guard=guard,
    )
    if args.once:
        st = asyncio.run(wd.check_once())
        print(st)
        raise SystemExit(0 if (st.healthy or st.emergency_action_ok) else 1)

    print(f"[watchdog] Monitoring {hb_path} (timeout={timeout_sec}s, db={db_path})")
    try:
        asyncio.run(wd.run_forever(poll_interval_sec=args.poll_sec))
    except KeyboardInterrupt:
        print("[watchdog] Interrupted by user.")


if __name__ == "__main__":
    main()
