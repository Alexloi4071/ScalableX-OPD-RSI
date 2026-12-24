"""
獨立心跳與安全看門狗 (ops/watchdog.py)
對齊 config/risk_limits.yaml 與 GEMINI.md §4.2：
  - 監控引擎心跳檔（預設超時 30 秒）、WebSocket 斷線狀態與單日虧損熔斷。
  - 一旦觸發：立即呼叫緊急撤單回呼 (emergency_cancel_fn) ＋ 透過無狀態 Discord Webhook
    推送紅燈警報至 #警報與熔斷-alerts（即使 discord.py Bot 斷線仍保證送達）。
"""

from __future__ import annotations

import asyncio
import json
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Awaitable, Callable

from ops.notifier_discord import DiscordWebhookNotifier


EmergencyAction = Callable[[str], Awaitable[None] | None]


@dataclass(frozen=True)
class WatchdogStatus:
    healthy: bool
    heartbeat_age_sec: float | None
    ws_connected: bool
    kill_switch_locked: bool
    alerts_triggered: list[str]


class EngineWatchdog:
    """Independent heartbeat & safety monitor triggering emergency cancel + Discord Webhook alert."""

    def __init__(
        self,
        heartbeat_path: Path | str,
        notifier: DiscordWebhookNotifier,
        timeout_sec: float = 30.0,
        emergency_cancel_fn: EmergencyAction | None = None,
    ) -> None:
        self.heartbeat_path = Path(heartbeat_path)
        self.notifier = notifier
        self.timeout_sec = float(timeout_sec)
        self.emergency_cancel_fn = emergency_cancel_fn
        self._last_alert_reasons: set[str] = set()

    def read_heartbeat_age_sec(self, now_unix_ts: float | None = None) -> float | None:
        if not self.heartbeat_path.exists():
            return None
        try:
            data = json.loads(self.heartbeat_path.read_text(encoding="utf-8"))
            hb_ts = float(data["unix_ts"])
        except Exception:
            return None
        ref = now_unix_ts if now_unix_ts is not None else time.time()
        return max(0.0, ref - hb_ts)

    async def _trigger_emergency(self, reason: str, details: str) -> None:
        if self.emergency_cancel_fn is not None:
            res = self.emergency_cancel_fn(reason)
            if asyncio.iscoroutine(res):
                await res
        await self.notifier.send(
            channel="alerts",
            title=f"[WATCHDOG 警報] {reason}",
            description=details,
            severity="critical",
        )

    async def check_once(
        self,
        *,
        now_unix_ts: float | None = None,
        ws_connected: bool = True,
        kill_switch_locked: bool = False,
    ) -> WatchdogStatus:
        age = self.read_heartbeat_age_sec(now_unix_ts=now_unix_ts)
        triggered: list[str] = []

        if age is None:
            triggered.append("heartbeat_missing")
            if "heartbeat_missing" not in self._last_alert_reasons:
                await self._trigger_emergency(
                    "heartbeat_missing",
                    f"找不到引擎心跳檔案：{self.heartbeat_path}，已觸發緊急撤單。",
                )
        elif age > self.timeout_sec:
            triggered.append("heartbeat_timeout")
            if "heartbeat_timeout" not in self._last_alert_reasons:
                await self._trigger_emergency(
                    "heartbeat_timeout",
                    f"引擎心跳逾時 {age:.1f}s（紅線 {self.timeout_sec:.0f}s），已觸發緊急撤單。",
                )

        if not ws_connected:
            triggered.append("ws_disconnected")
            if "ws_disconnected" not in self._last_alert_reasons:
                await self._trigger_emergency(
                    "ws_disconnected",
                    "主網 WebSocket 斷線異常，已觸發緊急撤單與警報。",
                )

        if kill_switch_locked:
            triggered.append("daily_kill_switch_locked")
            if "daily_kill_switch_locked" not in self._last_alert_reasons:
                await self._trigger_emergency(
                    "daily_kill_switch_locked",
                    "單日虧損達 -$30U (-3%) 熔斷紅線，全帳已平倉撤單並鎖死至翌日 08:00 (UTC+8)。",
                )

        self._last_alert_reasons = set(triggered)
        return WatchdogStatus(
            healthy=len(triggered) == 0,
            heartbeat_age_sec=age,
            ws_connected=ws_connected,
            kill_switch_locked=kill_switch_locked,
            alerts_triggered=triggered,
        )
