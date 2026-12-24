"""
Discord 4 頻道無狀態 Webhook 推播器 (ops/notifier_discord.py — Phase 1 基礎版)
四頻道獨立配置（推播與互動 Bot 解耦，防止 Bot 斷線漏報警）：
  - daily    -> DISCORD_WEBHOOK_DAILY     (#日報-daily-report)
  - alerts   -> DISCORD_WEBHOOK_ALERTS    (#警報與熔斷-alerts)
  - rollouts -> DISCORD_WEBHOOK_ROLLOUTS  (#成交與復盤-rollouts)
  - infra    -> DISCORD_WEBHOOK_INFRA     (#平台變更-infra-watch)

Phase 2 將在此檔或同模組擴充 discord.py 互動指令 (/status, /pause, /kill, /registry) 與審批按鈕。
"""

from __future__ import annotations

import asyncio
import os
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any, Mapping, Sequence

import aiohttp


CST = timezone(timedelta(hours=8))

CHANNEL_ENV_MAP: dict[str, str] = {
    "daily": "DISCORD_WEBHOOK_DAILY",
    "alerts": "DISCORD_WEBHOOK_ALERTS",
    "rollouts": "DISCORD_WEBHOOK_ROLLOUTS",
    "infra": "DISCORD_WEBHOOK_INFRA",
}

SEVERITY_COLORS: dict[str, int] = {
    "info": 0x3498DB,      # Blue
    "success": 0x2ECC71,   # Green
    "warning": 0xF39C12,   # Orange
    "error": 0xE74C3C,     # Red
    "critical": 0x992D22,  # Dark red
}


@dataclass(frozen=True)
class NotificationResult:
    channel: str
    ok: bool
    status_code: int | None = None
    skipped: bool = False
    reason: str | None = None
    attempts: int = 0


def build_embed_payload(
    title: str,
    description: str,
    severity: str = "info",
    fields: Sequence[Mapping[str, Any]] | None = None,
    content: str | None = None,
    username: str = "nautilus-binance-rsi",
    now_cst: datetime | None = None,
) -> dict[str, Any]:
    """Build a Discord webhook JSON payload with an embed formatted in UTC+8."""
    ts = (now_cst or datetime.now(CST)).isoformat()
    color = SEVERITY_COLORS.get(severity.lower(), SEVERITY_COLORS["info"])

    embed: dict[str, Any] = {
        "title": title[:256],
        "description": description[:4096],
        "color": color,
        "timestamp": ts,
    }
    if fields:
        embed["fields"] = [
            {
                "name": str(f["name"])[:256],
                "value": str(f["value"])[:1024],
                "inline": bool(f.get("inline", True)),
            }
            for f in list(fields)[:25]
        ]

    payload: dict[str, Any] = {
        "username": username,
        "embeds": [embed],
    }
    if content:
        payload["content"] = content[:2000]
    return payload


class DiscordWebhookNotifier:
    """Stateless async 4-channel Discord Webhook dispatcher with rate-limit retry."""

    def __init__(
        self,
        webhooks: Mapping[str, str | None],
        max_retries: int = 3,
        timeout_sec: float = 10.0,
    ) -> None:
        self.webhooks: dict[str, str] = {}
        for ch in CHANNEL_ENV_MAP:
            url = (webhooks.get(ch) or "").strip()
            if url:
                self.webhooks[ch] = url
        self.max_retries = max(1, max_retries)
        self.timeout_sec = timeout_sec

    @classmethod
    def from_env(
        cls,
        environ: Mapping[str, str] | None = None,
        max_retries: int = 3,
        timeout_sec: float = 10.0,
    ) -> "DiscordWebhookNotifier":
        env = environ if environ is not None else os.environ
        webhooks = {ch: env.get(env_key, "") for ch, env_key in CHANNEL_ENV_MAP.items()}
        return cls(webhooks=webhooks, max_retries=max_retries, timeout_sec=timeout_sec)

    def configured_channels(self) -> list[str]:
        return [ch for ch in CHANNEL_ENV_MAP if ch in self.webhooks]

    async def send(
        self,
        channel: str,
        title: str,
        description: str,
        severity: str = "info",
        fields: Sequence[Mapping[str, Any]] | None = None,
        content: str | None = None,
        session: aiohttp.ClientSession | None = None,
    ) -> NotificationResult:
        if channel not in CHANNEL_ENV_MAP:
            raise ValueError(f"Unknown Discord channel {channel!r}; expected one of {list(CHANNEL_ENV_MAP)}")

        url = self.webhooks.get(channel)
        if not url:
            return NotificationResult(
                channel=channel,
                ok=False,
                skipped=True,
                reason="webhook_not_configured",
                attempts=0,
            )

        payload = build_embed_payload(
            title=title,
            description=description,
            severity=severity,
            fields=fields,
            content=content,
        )

        own_session = session is None
        if own_session:
            session = aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=self.timeout_sec))

        assert session is not None
        last_status: int | None = None
        last_reason: str | None = None

        try:
            for attempt in range(1, self.max_retries + 1):
                try:
                    async with session.post(url, json=payload) as resp:
                        last_status = resp.status
                        if 200 <= resp.status < 300:
                            return NotificationResult(
                                channel=channel,
                                ok=True,
                                status_code=resp.status,
                                attempts=attempt,
                            )

                        if resp.status == 429 and attempt < self.max_retries:
                            retry_after = await self._parse_retry_after(resp)
                            await asyncio.sleep(retry_after)
                            continue

                        if resp.status >= 500 and attempt < self.max_retries:
                            await asyncio.sleep(0.5 * attempt)
                            continue

                        body = (await resp.text())[:240]
                        last_reason = f"http_{resp.status}: {body}"
                        return NotificationResult(
                            channel=channel,
                            ok=False,
                            status_code=resp.status,
                            reason=last_reason,
                            attempts=attempt,
                        )
                except (aiohttp.ClientError, asyncio.TimeoutError) as exc:
                    last_reason = f"{type(exc).__name__}: {exc}"
                    if attempt < self.max_retries:
                        await asyncio.sleep(0.5 * attempt)
                        continue
                    return NotificationResult(
                        channel=channel,
                        ok=False,
                        status_code=last_status,
                        reason=last_reason,
                        attempts=attempt,
                    )

            return NotificationResult(
                channel=channel,
                ok=False,
                status_code=last_status,
                reason=last_reason or "max_retries_exceeded",
                attempts=self.max_retries,
            )
        finally:
            if own_session:
                await session.close()

    @staticmethod
    async def _parse_retry_after(resp: aiohttp.ClientResponse) -> float:
        header_val = resp.headers.get("Retry-After")
        if header_val:
            try:
                return max(0.05, min(float(header_val), 10.0))
            except ValueError:
                pass
        try:
            data = await resp.json()
            if isinstance(data, dict) and "retry_after" in data:
                return max(0.05, min(float(data["retry_after"]), 10.0))
        except Exception:
            pass
        return 1.0

    async def test_connectivity(
        self,
        channels: Sequence[str] | None = None,
        session: aiohttp.ClientSession | None = None,
    ) -> dict[str, NotificationResult]:
        targets = list(channels) if channels is not None else list(CHANNEL_ENV_MAP)
        results: dict[str, NotificationResult] = {}
        for ch in targets:
            results[ch] = await self.send(
                channel=ch,
                title=f"[{ch.upper()}] 啟動連通性檢查",
                description="nautilus-binance-rsi Phase 1 Webhook 通道就緒。",
                severity="success",
                session=session,
            )
        return results
