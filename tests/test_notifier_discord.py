"""Unit tests for ops/notifier_discord.py (4-channel Webhook routing, embeds, 429 retry, unset no-op)."""

from __future__ import annotations

from typing import Any

import pytest

from ops.notifier_discord import DiscordWebhookNotifier, build_embed_payload


class _FakeResponse:
    def __init__(self, status: int, headers: dict[str, str] | None = None, body: str = "") -> None:
        self.status = status
        self.headers = headers or {}
        self._body = body

    async def text(self) -> str:
        return self._body

    async def json(self) -> dict[str, Any]:
        return {}

    async def __aenter__(self) -> "_FakeResponse":
        return self

    async def __aexit__(self, *args: Any) -> None:
        return None


class _FakeSession:
    def __init__(self, responses: list[_FakeResponse]) -> None:
        self._responses = list(responses)
        self.calls: list[tuple[str, dict[str, Any]]] = []

    def post(self, url: str, json: dict[str, Any]) -> _FakeResponse:
        self.calls.append((url, json))
        return self._responses.pop(0)


def test_build_embed_payload_structure() -> None:
    payload = build_embed_payload(
        title="熔斷警報",
        description="BTC 5m 急跌觸發冷卻",
        severity="critical",
        fields=[{"name": "BTC 5m", "value": "-2.4%"}],
    )
    assert payload["embeds"][0]["title"] == "熔斷警報"
    assert payload["embeds"][0]["fields"][0]["name"] == "BTC 5m"
    assert "+08:00" in payload["embeds"][0]["timestamp"]


async def test_notifier_skips_unconfigured_channel_and_routes_4_channels() -> None:
    notifier = DiscordWebhookNotifier.from_env(
        {
            "DISCORD_WEBHOOK_DAILY": "https://discord.com/api/webhooks/1/daily",
            "DISCORD_WEBHOOK_ALERTS": "https://discord.com/api/webhooks/2/alerts",
            "DISCORD_WEBHOOK_ROLLOUTS": "",
            "DISCORD_WEBHOOK_INFRA": "https://discord.com/api/webhooks/4/infra",
        }
    )
    assert notifier.configured_channels() == ["daily", "alerts", "infra"]

    skipped = await notifier.send("rollouts", "成交", "測試")
    assert skipped.skipped is True
    assert skipped.ok is False

    session = _FakeSession([_FakeResponse(204)])
    res = await notifier.send("alerts", "心跳警報", "30s 超時", severity="error", session=session)  # type: ignore[arg-type]
    assert res.ok is True
    assert res.status_code == 204
    assert session.calls[0][0] == "https://discord.com/api/webhooks/2/alerts"


async def test_notifier_retries_on_429_rate_limit() -> None:
    notifier = DiscordWebhookNotifier(
        {"daily": "https://discord.com/api/webhooks/1/daily"},
        max_retries=3,
    )
    session = _FakeSession(
        [
            _FakeResponse(429, headers={"Retry-After": "0.05"}),
            _FakeResponse(204),
        ]
    )
    res = await notifier.send("daily", "日報", "內容", session=session)  # type: ignore[arg-type]
    assert res.ok is True
    assert res.attempts == 2
    assert len(session.calls) == 2

    with pytest.raises(ValueError, match="Unknown Discord channel"):
        await notifier.send("invalid_channel", "x", "y")
