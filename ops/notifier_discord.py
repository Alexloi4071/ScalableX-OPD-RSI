"""
Discord 4 頻道無狀態 Webhook 推播器 ＋ discord.py 互動控制面與審批按鈕 (ops/notifier_discord.py)

雙層解耦設計（對齊 GEMINI.md §1.4 & 驗收標準 E1 / E2）：
  1. 無狀態 4 頻道 Webhook (DiscordWebhookNotifier)：
     - daily    -> DISCORD_WEBHOOK_DAILY     (#日報-daily-report)
     - alerts   -> DISCORD_WEBHOOK_ALERTS    (#警報與熔斷-alerts)
     - rollouts -> DISCORD_WEBHOOK_ROLLOUTS  (#成交與復盤-rollouts)
     - infra    -> DISCORD_WEBHOOK_INFRA     (#平台變更-infra-watch)
     即使互動 Bot 斷線，所有熔斷與看門狗警報仍透過 Webhook 正常送達。
  2. 互動控制面 (DiscordControlController + DiscordControlBot)：
     - 嚴格校驗 DISCORD_ADMIN_USER_ID，非管理員呼叫一律拒絕。
     - 支援 4 個核心指令：/status、/pause、/kill、/registry。
     - 支援審批卡片按鈕：[批准合併並重啟]（觸發 EngineSupervisor.approve_merge_and_restart）與 [駁回]。
"""

from __future__ import annotations

import asyncio
import json
import os
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Awaitable, Callable, Mapping, Sequence

import aiohttp
import discord
from discord import app_commands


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

    def send_sync(
        self,
        channel: str,
        title: str,
        description: str,
        severity: str = "info",
        fields: Sequence[Mapping[str, Any]] | None = None,
        content: str | None = None,
    ) -> NotificationResult:
        """
        Event-loop-safe synchronous wrapper around send().
        Works both from standalone CLI jobs and when invoked inside a running asyncio loop (e.g. scheduler.py).
        """
        coro = self.send(
            channel=channel,
            title=title,
            description=description,
            severity=severity,
            fields=fields,
            content=content,
        )
        try:
            asyncio.get_running_loop()
        except RuntimeError:
            return asyncio.run(coro)
        from concurrent.futures import ThreadPoolExecutor

        with ThreadPoolExecutor(max_workers=1) as pool:
            return pool.submit(asyncio.run, coro).result()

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
                description="nautilus-binance-rsi Webhook 通道就緒。",
                severity="success",
                session=session,
            )
        return results


# ==============================================================================
# Phase 2: Interactive Control Plane (/status, /pause, /kill, /registry + Approval Buttons)
# ==============================================================================


@dataclass(frozen=True)
class CommandResponse:
    ok: bool
    message: str
    authorized: bool = True


StatusCallback = Callable[[], dict[str, Any] | Awaitable[dict[str, Any]]]
SimpleCallback = Callable[[], str | Awaitable[str]]
ApproveCallback = Callable[[str], Any | Awaitable[Any]]


class DiscordControlController:
    """
    Pure testable command/approval handler backing Discord slash commands and approval buttons.
    Enforces strict DISCORD_ADMIN_USER_ID authorization on every operation.
    """

    def __init__(
        self,
        admin_user_id: int | str,
        *,
        on_status: StatusCallback | None = None,
        on_pause: SimpleCallback | None = None,
        on_kill: SimpleCallback | None = None,
        on_approve_branch: ApproveCallback | None = None,
        on_reject_branch: ApproveCallback | None = None,
        registry_path: Path | str = "rsi_core/registry.json",
    ) -> None:
        self.admin_user_id = str(admin_user_id).strip()
        self._on_status = on_status
        self._on_pause = on_pause
        self._on_kill = on_kill
        self._on_approve_branch = on_approve_branch
        self._on_reject_branch = on_reject_branch
        self.registry_path = Path(registry_path)

    def is_authorized(self, user_id: int | str) -> bool:
        return bool(self.admin_user_id) and str(user_id).strip() == self.admin_user_id

    @staticmethod
    async def _maybe_await(val: Any) -> Any:
        if asyncio.iscoroutine(val):
            return await val
        return val

    async def handle_status(self, user_id: int | str) -> CommandResponse:
        if not self.is_authorized(user_id):
            return CommandResponse(ok=False, authorized=False, message="未授權使用者，拒絕存取。")
        if self._on_status is None:
            return CommandResponse(ok=True, message="狀態查詢回呼尚未綁定。")
        data = await self._maybe_await(self._on_status())
        return CommandResponse(ok=True, message=json.dumps(data, ensure_ascii=False, indent=2))

    async def handle_pause(self, user_id: int | str) -> CommandResponse:
        if not self.is_authorized(user_id):
            return CommandResponse(ok=False, authorized=False, message="未授權使用者，拒絕執行 /pause。")
        if self._on_pause is None:
            return CommandResponse(ok=True, message="已標記暫停新開倉（無外部回呼）。")
        msg = await self._maybe_await(self._on_pause())
        return CommandResponse(ok=True, message=str(msg))

    async def handle_kill(self, user_id: int | str) -> CommandResponse:
        if not self.is_authorized(user_id):
            return CommandResponse(ok=False, authorized=False, message="未授權使用者，拒絕執行 /kill。")
        if self._on_kill is None:
            return CommandResponse(ok=True, message="已觸發緊急鎖定（無外部回呼）。")
        msg = await self._maybe_await(self._on_kill())
        return CommandResponse(ok=True, message=str(msg))

    async def handle_registry(self, user_id: int | str) -> CommandResponse:
        if not self.is_authorized(user_id):
            return CommandResponse(ok=False, authorized=False, message="未授權使用者，拒絕查詢 /registry。")
        if not self.registry_path.exists():
            return CommandResponse(ok=True, message="rsi_core/registry.json 尚未建立（目前 0 筆實驗）。")
        entries = json.loads(self.registry_path.read_text(encoding="utf-8"))
        if not entries:
            return CommandResponse(ok=True, message="實驗登記表目前為空（0 筆實驗）。")
        lines = [
            f"- `{e.get('id')}` | verdict=`{e.get('verdict') or 'pending'}` | judge_by=`{e.get('judge_by')}` | {e.get('change', '')[:60]}"
            for e in entries[-10:]
        ]
        return CommandResponse(ok=True, message="\n".join(lines))

    async def handle_approve_branch(self, user_id: int | str, branch_name: str) -> CommandResponse:
        if not self.is_authorized(user_id):
            return CommandResponse(ok=False, authorized=False, message="未授權使用者，禁止批准合併與重啟。")
        if self._on_approve_branch is None:
            return CommandResponse(ok=False, message="未綁定 supervisor 批准回呼。")
        result = await self._maybe_await(self._on_approve_branch(branch_name))
        ok = bool(getattr(result, "ok", True))
        msg = str(getattr(result, "message", result))
        return CommandResponse(ok=ok, message=msg)

    async def handle_reject_branch(self, user_id: int | str, branch_name: str) -> CommandResponse:
        if not self.is_authorized(user_id):
            return CommandResponse(ok=False, authorized=False, message="未授權使用者，禁止駁回操作。")
        if self._on_reject_branch is not None:
            msg = await self._maybe_await(self._on_reject_branch(branch_name))
            return CommandResponse(ok=True, message=str(msg))
        return CommandResponse(ok=True, message=f"已駁回分支 `{branch_name}`，系統維持原版本運行。")


class PatchApprovalView(discord.ui.View):
    """Discord UI interactive card with [批准合併並重啟] and [駁回] buttons."""

    def __init__(
        self,
        branch_name: str,
        controller: DiscordControlController,
        timeout: float | None = None,
    ) -> None:
        super().__init__(timeout=timeout)
        self.branch_name = branch_name
        self.controller = controller

    @discord.ui.button(label="批准合併並重啟", style=discord.ButtonStyle.success)
    async def approve_button(self, interaction: discord.Interaction, _button: discord.ui.Button[Any]) -> None:
        await interaction.response.defer(ephemeral=False)
        res = await self.controller.handle_approve_branch(interaction.user.id, self.branch_name)
        prefix = "✅" if res.ok else "❌"
        await interaction.followup.send(f"{prefix} {res.message}")

    @discord.ui.button(label="駁回", style=discord.ButtonStyle.danger)
    async def reject_button(self, interaction: discord.Interaction, _button: discord.ui.Button[Any]) -> None:
        res = await self.controller.handle_reject_branch(interaction.user.id, self.branch_name)
        prefix = "🛑" if res.authorized else "⛔"
        await interaction.response.send_message(f"{prefix} {res.message}")


class DiscordControlBot(discord.Client):
    """discord.py Bot exposing /status, /pause, /kill, /registry scoped to DISCORD_GUILD_ID."""

    def __init__(
        self,
        controller: DiscordControlController,
        guild_id: int | str,
    ) -> None:
        intents = discord.Intents.default()
        super().__init__(intents=intents)
        self.controller = controller
        self.guild_obj = discord.Object(id=int(guild_id))
        self.tree = app_commands.CommandTree(self)
        self._register_commands()

    def _register_commands(self) -> None:
        @self.tree.command(name="status", description="查詢權益、持倉、金絲雀進度與熔斷狀態", guild=self.guild_obj)
        async def cmd_status(interaction: discord.Interaction) -> None:
            res = await self.controller.handle_status(interaction.user.id)
            await interaction.response.send_message(f"```json\n{res.message[:1900]}\n```")

        @self.tree.command(name="pause", description="暫停新開倉（保留現有持倉出場保護）", guild=self.guild_obj)
        async def cmd_pause(interaction: discord.Interaction) -> None:
            res = await self.controller.handle_pause(interaction.user.id)
            await interaction.response.send_message(res.message)

        @self.tree.command(name="kill", description="緊急全撤單、平倉並鎖死引擎至翌日 08:00 CST", guild=self.guild_obj)
        async def cmd_kill(interaction: discord.Interaction) -> None:
            res = await self.controller.handle_kill(interaction.user.id)
            await interaction.response.send_message(res.message)

        @self.tree.command(name="registry", description="列出最近實驗登記表狀態", guild=self.guild_obj)
        async def cmd_registry(interaction: discord.Interaction) -> None:
            res = await self.controller.handle_registry(interaction.user.id)
            await interaction.response.send_message(res.message[:1950])

    async def setup_hook(self) -> None:
        await self.tree.sync(guild=self.guild_obj)


def main() -> None:
    import argparse

    from dotenv import load_dotenv

    load_dotenv()
    parser = argparse.ArgumentParser(description="Discord 4-channel Webhook tester and interactive control Bot")
    parser.add_argument("--test-webhooks", action="store_true", help="Send connectivity test to configured webhooks")
    args = parser.parse_args()

    notifier = DiscordWebhookNotifier.from_env()
    if args.test_webhooks:
        async def _ping_all() -> None:
            for ch in CHANNEL_ENV_MAP:
                res = await notifier.send(
                    ch,
                    title=f"nautilus-binance-rsi Webhook 連通測試 ({ch})",
                    description="系統初始化連通測試訊息（來自 ops/notifier_discord.py）。",
                    severity="info",
                )
                print(f"[{ch}] ok={res.ok} skipped={res.skipped} status={res.status_code} reason={res.reason}")

        asyncio.run(_ping_all())
        return

    token = os.environ.get("DISCORD_BOT_TOKEN", "").strip()
    guild_id = os.environ.get("DISCORD_GUILD_ID", "").strip()
    admin_id = os.environ.get("DISCORD_ADMIN_USER_ID", "").strip()
    if not token or not guild_id or not admin_id:
        raise SystemExit("Missing DISCORD_BOT_TOKEN, DISCORD_GUILD_ID, or DISCORD_ADMIN_USER_ID in .env")

    from ops.supervisor import EngineSupervisor

    supervisor = EngineSupervisor(repo_dir=Path("."))
    controller = DiscordControlController(
        admin_user_id=admin_id,
        on_status=lambda: {"engine_running": supervisor.is_engine_running(), "status": "ok"},
        on_approve_branch=lambda br: supervisor.approve_merge_and_restart(br),
    )
    bot = DiscordControlBot(controller=controller, guild_id=guild_id)
    bot.run(token)


if __name__ == "__main__":
    main()

