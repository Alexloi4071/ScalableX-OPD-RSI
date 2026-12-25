"""
R1 紅隊攻擊與整合測試：緊急路徑真動作（tests/test_r1_emergency_paths.py）

嚴格對齊審計報告 R1 驗收門：
  - /kill、/pause、watchdog、日虧熔斷、BTC 急跌全部接真撤單／平倉；
  - 任何未綁定或執行失敗必須回傳失敗＋紅燈警報，絕不假成功；
  - 重啟後已鎖定仍必須執行平倉與撤單確認；
  - BTC 急跌冷卻持久化跨重啟，撤單失敗時重試並發紅燈；
  - Discord main() 綁定全部 4 個真回呼且 /status 不會 crash。
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import pytest

from ops.notifier_discord import DiscordControlController, DiscordWebhookNotifier
from ops.watchdog import EngineWatchdog
from trading.harness.correlation_guard import CorrelationGuard, CorrelationLimits
from trading.nodes.run_sandbox import write_heartbeat


@dataclass
class _MockExchangeBroker:
    """Deterministic mock exchange tracking every cancel/flatten call and supporting failure injection."""

    open_orders: dict[str, str] = field(default_factory=dict)  # order_id -> symbol
    open_positions: dict[str, float] = field(default_factory=dict)  # symbol -> qty
    fail_cancel: bool = False
    fail_flatten: bool = False
    cancel_calls: int = 0
    flatten_calls: int = 0
    canceled_order_ids: list[str] = field(default_factory=list)
    flattened_symbols: list[str] = field(default_factory=list)

    def cancel_all_orders(self, reason: str = "") -> list[str]:
        self.cancel_calls += 1
        if self.fail_cancel:
            raise RuntimeError("mock_exchange_cancel_failed_503")
        ids = list(self.open_orders.keys())
        self.canceled_order_ids.extend(ids)
        self.open_orders.clear()
        return ids

    def flatten_all_positions(self, reason: str = "") -> list[str]:
        self.flatten_calls += 1
        if self.fail_flatten:
            raise RuntimeError("mock_exchange_flatten_failed_503")
        syms = [s for s, q in self.open_positions.items() if abs(q) > 0]
        self.flattened_symbols.extend(syms)
        self.open_positions.clear()
        return syms

    def get_open_order_count(self) -> int:
        return len(self.open_orders)

    def get_open_position_count(self) -> int:
        return sum(1 for q in self.open_positions.values() if abs(q) > 0)


class _RecordingNotifier(DiscordWebhookNotifier):
    def __init__(self) -> None:
        super().__init__(webhooks={"alerts": "https://discord.invalid/alerts"})
        self.sent: list[dict[str, Any]] = []

    async def send(
        self,
        channel: str,
        title: str,
        description: str,
        severity: str = "info",
        fields: Any = None,
        content: str | None = None,
    ) -> Any:
        self.sent.append(
            {
                "channel": channel,
                "title": title,
                "description": description,
                "severity": severity,
                "fields": fields,
            }
        )
        return None


@pytest.mark.asyncio
async def test_r1_discord_unbound_commands_fail_closed_and_unauth_rejected_everywhere(tmp_path: Path):
    ctrl = DiscordControlController(admin_user_id="999999", registry_path=tmp_path / "reg.json")

    # Unbound /kill, /pause, /status MUST fail closed (NEVER ok=True fake success!)
    assert (await ctrl.handle_kill("999999")).ok is False
    assert (await ctrl.handle_pause("999999")).ok is False
    assert (await ctrl.handle_status("999999")).ok is False

    # Unauthorized user MUST be rejected across ALL commands
    for coro in (
        ctrl.handle_status("111"),
        ctrl.handle_pause("111"),
        ctrl.handle_kill("111"),
        ctrl.handle_registry("111"),
        ctrl.handle_approve_branch("111", "fix/x"),
        ctrl.handle_reject_branch("111", "fix/x"),
    ):
        res = await coro
        assert res.ok is False and res.authorized is False


@pytest.mark.asyncio
async def test_r1_watchdog_rejects_none_callback_and_redlights_on_failure(tmp_path: Path):
    hb_path = tmp_path / "heartbeat.json"
    write_heartbeat(hb_path)
    notifier = _RecordingNotifier()

    # Passing emergency_cancel_fn=None MUST be refused (no silent skip!)
    with pytest.raises(ValueError, match="emergency_cancel_fn"):
        EngineWatchdog(
            heartbeat_path=hb_path,
            notifier=notifier,
            timeout_sec=30.0,
            emergency_cancel_fn=None,  # type: ignore[arg-type]
        )

    # Failing emergency cancel MUST emit explicit FAILURE red-light and NEVER falsely say "已觸發緊急撤單"
    attempts = 0

    async def failing_cancel(reason: str) -> None:
        nonlocal attempts
        attempts += 1
        raise RuntimeError("exchange_timeout_on_cancel")

    wd = EngineWatchdog(
        heartbeat_path=hb_path,
        notifier=notifier,
        timeout_sec=30.0,
        emergency_cancel_fn=failing_cancel,
    )
    now = time.time()
    st1 = await wd.check_once(now_unix_ts=now + 40.0, ws_connected=True, kill_switch_locked=False)
    assert st1.healthy is False
    assert st1.emergency_action_ok is False
    assert attempts == 1
    assert any(
        a["channel"] == "alerts"
        and a["severity"] == "critical"
        and "失敗" in (a["title"] + a["description"])
        and "exchange_timeout_on_cancel" in a["description"]
        for a in notifier.sent
    )
    # Next tick MUST retry because previous emergency action FAILED (must not suppress retries!)
    st2 = await wd.check_once(now_unix_ts=now + 45.0, ws_connected=True, kill_switch_locked=False)
    assert attempts == 2
    assert st2.emergency_action_ok is False


@pytest.mark.asyncio
async def test_r1_kill_pause_and_restart_flatten_reconfirm_with_mock_exchange(tmp_path: Path):
    from ops.emergency import EmergencyExecutor

    db_path = tmp_path / "state.db"
    broker = _MockExchangeBroker(
        open_orders={"O1": "WIFUSDT", "O2": "DOGEUSDT"},
        open_positions={"WIFUSDT": 10.0},
    )
    notifier = _RecordingNotifier()
    guard = CorrelationGuard(CorrelationLimits(), db_path=db_path)
    executor = EmergencyExecutor(
        broker=broker,
        correlation_guard=guard,
        db_path=db_path,
        notifier=notifier,
    )

    ctrl = DiscordControlController(
        admin_user_id="999999",
        on_pause=lambda: executor.execute_pause("discord_pause"),
        on_kill=lambda: executor.execute_kill("discord_kill"),
        on_status=lambda: executor.get_status(),
    )

    # 1. /pause persists paused=True across restart
    p_res = await ctrl.handle_pause("999999")
    assert p_res.ok is True
    assert executor.is_paused() is True
    restarted_guard = CorrelationGuard(CorrelationLimits(), db_path=db_path)
    assert restarted_guard.is_paused() is True

    # 2. /kill when flatten fails -> MUST return ok=False + critical red-light, still cancel + lock DB!
    broker.fail_flatten = True
    k_fail = await ctrl.handle_kill("999999")
    assert k_fail.ok is False
    assert broker.cancel_calls == 1
    assert broker.flatten_calls == 1
    assert guard.is_kill_switch_locked(datetime.now(timezone.utc)) is True
    assert any(a["severity"] == "critical" and "失敗" in (a["title"] + a["description"]) for a in notifier.sent)

    # 3. Simulate restart while ALREADY locked, with lingering open position still on exchange!
    #    Daily loss check after restart MUST STILL demand flatten_all_and_cancel=True and flatten it!
    broker.fail_flatten = False
    restarted_guard2 = CorrelationGuard(CorrelationLimits(), db_path=db_path)
    now_utc = datetime.now(timezone.utc)
    ks_after_restart = restarted_guard2.evaluate_daily_loss(
        daily_realized_pnl_usdt=-35.0,
        unrealized_pnl_usdt=0.0,
        equity_usdt=965.0,
        now_utc=now_utc,
    )
    assert ks_after_restart.locked is True
    assert ks_after_restart.flatten_all_and_cancel is True

    restarted_exec = EmergencyExecutor(
        broker=broker,
        correlation_guard=restarted_guard2,
        db_path=db_path,
        notifier=notifier,
    )
    reconfirm = await restarted_exec.execute_flatten_and_cancel("post_restart_locked_reconfirm", lock_kill_switch=True)
    assert reconfirm.ok is True
    assert broker.get_open_order_count() == 0
    assert broker.get_open_position_count() == 0
    assert "WIFUSDT" in broker.flattened_symbols


@pytest.mark.asyncio
async def test_r1_btc_crash_persists_cooldown_and_retries_cancel_on_failure(tmp_path: Path):
    from ops.emergency import EmergencyExecutor

    db_path = tmp_path / "state.db"
    broker = _MockExchangeBroker(open_orders={"B1": "SUIUSDT"})
    notifier = _RecordingNotifier()
    guard = CorrelationGuard(CorrelationLimits(), db_path=db_path)
    executor = EmergencyExecutor(
        broker=broker,
        correlation_guard=guard,
        db_path=db_path,
        notifier=notifier,
    )

    t0 = datetime(2026, 12, 25, 10, 0, tzinfo=timezone.utc)
    guard.record_btc_price(100_000.0, t0)

    # 2.5% drop in 1m -> triggers BTC crash cancel + persists cooldown
    t1 = t0 + timedelta(minutes=1)
    r1 = guard.record_btc_price(97_500.0, t1)
    assert r1.triggered is True
    assert r1.cancel_all_resting_buys is True

    # First cancel attempt FAILS -> red-light alert, resting order still open
    broker.fail_cancel = True
    c1 = await executor.execute_cancel_resting_buys("btc_crash_5m")
    assert c1.ok is False
    assert broker.get_open_order_count() == 1
    assert any(a["severity"] == "critical" and "失敗" in (a["title"] + a["description"]) for a in notifier.sent)

    # Next tick during cooldown MUST STILL request cancel_all_resting_buys=True (retry!)
    t2 = t1 + timedelta(seconds=10)
    r2 = guard.record_btc_price(97_600.0, t2)
    assert r2.cancel_all_resting_buys is True

    broker.fail_cancel = False
    c2 = await executor.execute_cancel_resting_buys("btc_crash_retry")
    assert c2.ok is True
    assert broker.get_open_order_count() == 0

    # Simulated restart MUST preserve BTC cooldown in SQLite WAL!
    guard_after_restart = CorrelationGuard(CorrelationLimits(), db_path=db_path)
    assert guard_after_restart.is_btc_cooldown_active(t2 + timedelta(minutes=5)) is True


@pytest.mark.asyncio
async def test_r1_discord_default_controller_binds_all_callbacks_and_status_works(tmp_path: Path):
    from ops.notifier_discord import build_runtime_discord_controller

    db_path = tmp_path / "state.db"
    broker = _MockExchangeBroker(open_orders={"O1": "WIFUSDT"}, open_positions={"WIFUSDT": 5.0})
    notifier = _RecordingNotifier()

    ctrl = build_runtime_discord_controller(
        admin_user_id="999999",
        repo_dir=tmp_path,
        db_path=db_path,
        broker=broker,
        notifier=notifier,
        registry_path=tmp_path / "registry.json",
    )

    st = await ctrl.handle_status("999999")
    assert st.ok is True
    assert "engine_running" in st.message

    ps = await ctrl.handle_pause("999999")
    assert ps.ok is True

    kl = await ctrl.handle_kill("999999")
    assert kl.ok is True
    assert broker.get_open_order_count() == 0
    assert broker.get_open_position_count() == 0
