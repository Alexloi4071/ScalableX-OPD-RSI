"""
獨立看門狗監控 (ops/watchdog.py) — R1 Fail-Closed 版

監控三大異常條件並強制執行真實緊急處置＋無狀態 Discord Webhook 紅燈警報：
  1. 心跳超時（預設 30 秒，config/risk_limits.yaml kill_switch.watchdog_heartbeat_timeout_sec）
  2. 主網 WebSocket 斷線異常（由心跳檔真實狀態讀取）
  3. 單日虧損熔斷觸發（由 SQLite WAL account_state 即時讀取）

R1 紅線：
  - 嚴禁 emergency_cancel_fn=None 靜默跳過（建構時強制檢查）。
  - 緊急撤單／平倉失敗或拋出例外時，必發 `[CRITICAL 失敗]` 紅燈警報、回報 `emergency_action_ok=False`，
    絕不假報「已觸發緊急撤單」，且不納入去重，下一輪立即重試直到真正清除成功。
"""

from __future__ import annotations

import asyncio
import json
import sqlite3
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Awaitable, Callable

import yaml

from ops.notifier_discord import DiscordWebhookNotifier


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


class EngineWatchdog:
    """Fail-closed heartbeat & safety monitor requiring a real emergency cancel/flatten callback."""

    def __init__(
        self,
        heartbeat_path: Path | str,
        notifier: DiscordWebhookNotifier,
        timeout_sec: float = 30.0,
        emergency_cancel_fn: EmergencyAction | None = None,
        db_path: Path | str | None = None,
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

    async def _trigger_emergency(self, reason: str, success_details: str) -> tuple[bool, str | None]:
        action_ok = True
        error_msg: str | None = None
        action_summary = ""

        try:
            res = self.emergency_cancel_fn(reason)
            if asyncio.iscoroutine(res):
                res = await res
            if res is not None and hasattr(res, "ok"):
                action_ok = bool(getattr(res, "ok"))
                action_summary = str(getattr(res, "message", ""))
                if not action_ok:
                    errs = getattr(res, "errors", ())
                    error_msg = "; ".join(str(e) for e in errs) if errs else (action_summary or "emergency_action_returned_false")
            elif isinstance(res, bool) and not res:
                action_ok = False
                error_msg = "emergency_cancel_fn returned False"
        except Exception as exc:
            action_ok = False
            error_msg = f"{type(exc).__name__}: {exc}"

        if action_ok:
            desc = f"{success_details}" + (f"\n執行回報：{action_summary}" if action_summary else "")
            await self.notifier.send(
                channel="alerts",
                title=f"[WATCHDOG 警報] {reason}",
                description=desc,
                severity="critical",
            )
            return True, None

        await self.notifier.send(
            channel="alerts",
            title=f"[WATCHDOG 緊急處置失敗 — 紅燈] {reason}",
            description=(
                f"偵測到異常 `{reason}`，但緊急撤單／平倉執行**失敗**（絕非安全狀態，需立即人工介入）：\n"
                f"`{error_msg}`"
            ),
            severity="critical",
        )
        return False, error_msg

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
                ("heartbeat_missing", f"找不到或無法解析引擎心跳檔案：{self.heartbeat_path}，已執行緊急撤單平倉。")
            )
        elif age > self.timeout_sec:
            triggered.append("heartbeat_timeout")
            pending_actions.append(
                (
                    "heartbeat_timeout",
                    f"引擎心跳逾時 {age:.1f}s（紅線 {self.timeout_sec:.0f}s），已執行緊急撤單平倉。",
                )
            )

        if not effective_ws:
            triggered.append("ws_disconnected")
            pending_actions.append(
                ("ws_disconnected", "主網 WebSocket 斷線異常，已執行緊急撤單平倉。")
            )

        if effective_kill:
            triggered.append("daily_kill_switch_locked")
            pending_actions.append(
                (
                    "daily_kill_switch_locked",
                    "單日虧損或手動熔斷已鎖定，已確認全帳平倉撤單並鎖死至翌日 08:00 (UTC+8)。",
                )
            )

        overall_ok = True
        errors: list[str] = []
        next_confirmed: set[str] = set()

        for reason, desc in pending_actions:
            if reason in self._confirmed_alert_reasons:
                next_confirmed.add(reason)
                continue
            ok, err = await self._trigger_emergency(reason, desc)
            if ok:
                next_confirmed.add(reason)
            else:
                overall_ok = False
                if err:
                    errors.append(f"{reason}: {err}")

        self._confirmed_alert_reasons = next_confirmed
        return WatchdogStatus(
            healthy=len(triggered) == 0,
            heartbeat_age_sec=age,
            ws_connected=effective_ws,
            kill_switch_locked=effective_kill,
            alerts_triggered=triggered,
            emergency_action_ok=overall_ok,
            emergency_error="; ".join(errors) if errors else None,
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
            lock_kill_switch=(reason == "daily_kill_switch_locked"),
        ),
        db_path=db_path,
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
