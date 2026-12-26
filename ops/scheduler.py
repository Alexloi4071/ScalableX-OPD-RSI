"""
跨平台純 Python 排程守護進程 (ops/scheduler.py)

嚴格遵守 GEMINI.md §2 / §4.1：
  - 零外部系統排程依賴（不使用 Windows Task Scheduler、Linux Cron 或 uvloop）。
  - 統一管理全部 6 項定時任務（時區精確區分 UTC 與 UTC+8 Asia/Macau）：
      1. 00:05 UTC  -> universe_refresh（動態選幣更新）
      2. 03:10 CST  -> kelly_recalc（1/4 凱利與單向升倉棘輪唯一窗口）
      3. 07:40 CST  -> whip_nudge（純規則 5 項自查與帳本反算）
      4. 07:53 CST  -> daily_report（雙版日報：Discord 一頁版 ＋ 本地溯源審計版）
      5. 08:05 CST  -> infra_watch（Binance USDS-M Changelog 監控）
      6. 每 5 分鐘   -> bad_rollout_review（掃描未復盤 Bad 桶觸發三層歸因）
  - 內建按日去重（同一日期同一排程槽僅觸發一次）與確定性 tick(now_utc) 介面供單元測試驗證。
"""

from __future__ import annotations

import asyncio
import inspect
import json
import logging
import os
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Awaitable, Callable

import yaml


logger = logging.getLogger(__name__)

CST = timezone(timedelta(hours=8))

JobCallable = Callable[[], Any] | Callable[[], Awaitable[Any]]
ErrorCallback = Callable[[str, Exception], Any]
SkipCallback = Callable[[str, dict[str, Any]], Any]


@dataclass(frozen=True)
class DailyScheduleSlot:
    name: str
    hour: int
    minute: int
    tz: timezone
    handler: JobCallable


@dataclass(frozen=True)
class IntervalScheduleSlot:
    name: str
    interval_sec: int
    handler: JobCallable


@dataclass
class SchedulerConfig:
    universe_refresh_utc: str = "00:05"
    kelly_recalc_cst: str = "03:10"
    whip_nudge_cst: str = "07:40"
    daily_report_cst: str = "07:53"
    infra_watch_cst: str = "08:05"
    bad_rollout_interval_sec: int = 300

    @classmethod
    def from_settings(cls, settings_path: Path | str = "config/settings.yaml") -> "SchedulerConfig":
        raw = yaml.safe_load(Path(settings_path).read_text(encoding="utf-8"))
        sc = raw.get("schedule_cst", {})
        return cls(
            universe_refresh_utc=str(sc.get("universe_refresh_utc", "00:05")),
            kelly_recalc_cst=str(sc.get("kelly_recalc", "03:10")),
            whip_nudge_cst=str(sc.get("whip_nudge", "07:40")),
            daily_report_cst=str(sc.get("daily_report", "07:53")),
            infra_watch_cst=str(sc.get("infra_watch", "08:05")),
            bad_rollout_interval_sec=int(sc.get("bad_rollout_interval_sec", 300)),
        )


def _parse_hhmm(value: str) -> tuple[int, int]:
    parts = value.strip().split(":")
    if len(parts) != 2:
        raise ValueError(f"Expected HH:MM time string, got {value!r}")
    hour, minute = int(parts[0]), int(parts[1])
    if not (0 <= hour <= 23 and 0 <= minute <= 59):
        raise ValueError(f"Invalid HH:MM time string: {value!r}")
    return hour, minute


async def _invoke(fn: JobCallable) -> Any:
    res = fn()
    if inspect.isawaitable(res):
        return await res
    return res


@dataclass
class PurePythonScheduler:
    """
    Deterministic cross-platform asyncio scheduler (S4-4 hardened):
      - Exception isolation: one failing job never kills the scheduler or blocks peer jobs.
      - Exponential retry backoff with hard cap (`retry_base_backoff_sec` .. `retry_max_backoff_sec`),
        eliminating 15-second retry storms on persistent failures.
      - Pre-execution `in_flight` marker persisted BEFORE running handler; NEVER treated as succeeded
        on crash/restart (`last_daily_run` / `last_interval_run` written ONLY after handler returns cleanly).
      - Persistent deduplication (`state_path`): survives restarts without double-firing.
      - Missed-minute catch-up window (`catch_up_window_minutes`) + explicit persistent skip record
        (`skipped_daily_runs` + `on_skip` callback) when a window is missed beyond catch-up.
    """

    daily_slots: list[DailyScheduleSlot] = field(default_factory=list)
    interval_slots: list[IntervalScheduleSlot] = field(default_factory=list)
    state_path: Path | None = None
    catch_up_window_minutes: int = 10
    retry_base_backoff_sec: float = 60.0
    retry_max_backoff_sec: float = 900.0
    max_consecutive_retries: int = 10
    on_error: ErrorCallback | None = None
    on_skip: SkipCallback | None = None
    _last_daily_run: dict[str, str] = field(default_factory=dict, init=False)
    _last_interval_run: dict[str, datetime] = field(default_factory=dict, init=False)
    _retry_state: dict[str, dict[str, Any]] = field(default_factory=dict, init=False)
    in_flight: dict[str, dict[str, Any]] = field(default_factory=dict, init=False)
    skipped_daily_runs: dict[str, dict[str, Any]] = field(default_factory=dict, init=False)
    last_errors: dict[str, str] = field(default_factory=dict, init=False)

    def __post_init__(self) -> None:
        self.retry_base_backoff_sec = max(1.0, float(self.retry_base_backoff_sec))
        self.retry_max_backoff_sec = max(self.retry_base_backoff_sec, float(self.retry_max_backoff_sec))
        self.max_consecutive_retries = max(1, int(self.max_consecutive_retries))
        if self.state_path is not None:
            self.state_path = Path(self.state_path)
            self._load_state()

    def _load_state(self) -> None:
        if self.state_path is None or not self.state_path.exists():
            return
        try:
            data = json.loads(self.state_path.read_text(encoding="utf-8"))
        except Exception:
            return
        daily = data.get("last_daily_run", {})
        if isinstance(daily, dict):
            self._last_daily_run = {str(k): str(v) for k, v in daily.items()}
        intervals = data.get("last_interval_run", {})
        if isinstance(intervals, dict):
            for k, v in intervals.items():
                try:
                    dt = datetime.fromisoformat(str(v))
                    if dt.tzinfo is None:
                        dt = dt.replace(tzinfo=timezone.utc)
                    self._last_interval_run[str(k)] = dt.astimezone(timezone.utc)
                except ValueError:
                    continue
        retries = data.get("retry_state", {})
        if isinstance(retries, dict):
            self._retry_state = {str(k): dict(v) for k, v in retries.items() if isinstance(v, dict)}
        skipped = data.get("skipped_daily_runs", {})
        if isinstance(skipped, dict):
            self.skipped_daily_runs = {str(k): dict(v) for k, v in skipped.items() if isinstance(v, dict)}
        errs = data.get("last_errors", {})
        if isinstance(errs, dict):
            self.last_errors = {str(k): str(v) for k, v in errs.items()}
        # Load any crashed in_flight markers for audit visibility; NEVER treat them as succeeded!
        inflight = data.get("in_flight", {})
        if isinstance(inflight, dict) and inflight:
            for k, v in inflight.items():
                logger.warning("Scheduler recovered interrupted in-flight job %s: %s (will NOT treat as succeeded)", k, v)
            self.in_flight = {}

    def _save_state(self) -> None:
        if self.state_path is None:
            return
        self.state_path.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "last_daily_run": dict(self._last_daily_run),
            "last_interval_run": {k: v.isoformat() for k, v in self._last_interval_run.items()},
            "retry_state": dict(self._retry_state),
            "in_flight": dict(self.in_flight),
            "skipped_daily_runs": dict(self.skipped_daily_runs),
            "last_errors": dict(self.last_errors),
        }
        tmp = self.state_path.with_name(f".{self.state_path.name}.tmp")
        with tmp.open("w", encoding="utf-8") as fh:
            fh.write(json.dumps(payload, indent=2, ensure_ascii=False, sort_keys=True) + "\n")
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, self.state_path)

    @classmethod
    def from_config(
        cls,
        config: SchedulerConfig,
        handlers: dict[str, JobCallable],
        *,
        state_path: Path | str | None = None,
        catch_up_window_minutes: int = 10,
        retry_base_backoff_sec: float = 60.0,
        retry_max_backoff_sec: float = 900.0,
        max_consecutive_retries: int = 10,
        on_error: ErrorCallback | None = None,
        on_skip: SkipCallback | None = None,
    ) -> "PurePythonScheduler":
        sched = cls(
            state_path=Path(state_path) if state_path is not None else None,
            catch_up_window_minutes=max(0, int(catch_up_window_minutes)),
            retry_base_backoff_sec=retry_base_backoff_sec,
            retry_max_backoff_sec=retry_max_backoff_sec,
            max_consecutive_retries=max_consecutive_retries,
            on_error=on_error,
            on_skip=on_skip,
        )
        daily_defs = [
            ("universe_refresh", config.universe_refresh_utc, timezone.utc),
            ("kelly_recalc", config.kelly_recalc_cst, CST),
            ("whip_nudge", config.whip_nudge_cst, CST),
            ("daily_report", config.daily_report_cst, CST),
            ("infra_watch", config.infra_watch_cst, CST),
        ]
        for name, hhmm, tz in daily_defs:
            if name in handlers:
                hour, minute = _parse_hhmm(hhmm)
                sched.daily_slots.append(
                    DailyScheduleSlot(name=name, hour=hour, minute=minute, tz=tz, handler=handlers[name])
                )

        if "bad_rollout_review" in handlers:
            sched.interval_slots.append(
                IntervalScheduleSlot(
                    name="bad_rollout_review",
                    interval_sec=config.bad_rollout_interval_sec,
                    handler=handlers["bad_rollout_review"],
                )
            )
        return sched

    @staticmethod
    def _daily_delta_minutes(slot: DailyScheduleSlot, local_now: datetime) -> int:
        scheduled_min = slot.hour * 60 + slot.minute
        current_min = local_now.hour * 60 + local_now.minute
        return current_min - scheduled_min

    def _is_daily_slot_due(self, slot: DailyScheduleSlot, local_now: datetime) -> bool:
        delta_min = self._daily_delta_minutes(slot, local_now)
        return 0 <= delta_min <= self.catch_up_window_minutes

    def _can_retry_now(self, job_name: str, ts_utc: datetime, *, day_key: str | None = None) -> bool:
        st = self._retry_state.get(job_name)
        if not st:
            return True
        if day_key is not None and st.get("day_key") not in (None, day_key):
            # New day resets daily retry backoff state
            self._retry_state.pop(job_name, None)
            return True
        failures = int(st.get("consecutive_failures", 0))
        if failures >= self.max_consecutive_retries:
            return False
        next_iso = st.get("next_retry_after_utc")
        if next_iso:
            try:
                next_dt = datetime.fromisoformat(str(next_iso))
                if next_dt.tzinfo is None:
                    next_dt = next_dt.replace(tzinfo=timezone.utc)
                if ts_utc < next_dt.astimezone(timezone.utc):
                    return False
            except ValueError:
                pass
        return True

    def _record_failure(self, job_name: str, exc: Exception, ts_utc: datetime, *, day_key: str | None = None) -> None:
        prev = self._retry_state.get(job_name, {})
        if day_key is not None and prev.get("day_key") not in (None, day_key):
            failures = 1
        else:
            failures = int(prev.get("consecutive_failures", 0)) + 1
        backoff_sec = min(self.retry_max_backoff_sec, self.retry_base_backoff_sec * (2 ** (failures - 1)))
        next_retry = ts_utc + timedelta(seconds=backoff_sec)
        self._retry_state[job_name] = {
            "consecutive_failures": failures,
            "backoff_sec": backoff_sec,
            "next_retry_after_utc": next_retry.isoformat(),
            "last_failed_at_utc": ts_utc.isoformat(),
            "day_key": day_key,
        }
        self.last_errors[job_name] = f"{type(exc).__name__}: {exc}"

    def _record_success(self, job_name: str) -> None:
        self._retry_state.pop(job_name, None)
        self.last_errors.pop(job_name, None)

    async def tick(self, now_utc: datetime | None = None) -> list[str]:
        """Evaluate all daily and interval slots for `now_utc`; return names of succeeded jobs."""
        ts = now_utc or datetime.now(timezone.utc)
        if ts.tzinfo is None:
            ts = ts.replace(tzinfo=timezone.utc)
        ts_utc = ts.astimezone(timezone.utc)

        triggered: list[str] = []
        state_dirty = False

        for slot in self.daily_slots:
            local = ts_utc.astimezone(slot.tz)
            day_key = local.date().isoformat()
            if self._last_daily_run.get(slot.name) == day_key:
                continue

            delta_min = self._daily_delta_minutes(slot, local)
            if delta_min > self.catch_up_window_minutes:
                # Explicitly log & persist missed-window skip once per day (NEVER silent all day!)
                prev_skip = self.skipped_daily_runs.get(slot.name)
                if not prev_skip or prev_skip.get("day") != day_key:
                    skip_info = {
                        "day": day_key,
                        "scheduled": f"{slot.hour:02d}:{slot.minute:02d}",
                        "detected_at_utc": ts_utc.isoformat(),
                        "missed_by_minutes": delta_min,
                        "reason": "missed_catch_up_window",
                    }
                    self.skipped_daily_runs[slot.name] = skip_info
                    state_dirty = True
                    logger.warning(
                        "Scheduler daily slot %s missed catch-up window (%dm > %dm) on %s; recorded explicit skip",
                        slot.name,
                        delta_min,
                        self.catch_up_window_minutes,
                        day_key,
                    )
                    if self.on_skip is not None:
                        try:
                            self.on_skip(slot.name, skip_info)
                        except Exception:
                            pass
                continue

            if not (0 <= delta_min <= self.catch_up_window_minutes):
                continue
            if not self._can_retry_now(slot.name, ts_utc, day_key=day_key):
                continue

            # Persist pre-execution in-flight marker BEFORE invoking handler (NEVER counts as succeeded!)
            self.in_flight[slot.name] = {
                "kind": "daily",
                "day_key": day_key,
                "started_at_utc": ts_utc.isoformat(),
                "status": "running",
            }
            self._save_state()

            try:
                await _invoke(slot.handler)
            except Exception as exc:
                self.in_flight.pop(slot.name, None)
                self._record_failure(slot.name, exc, ts_utc, day_key=day_key)
                self._save_state()
                if self.on_error is not None:
                    try:
                        self.on_error(slot.name, exc)
                    except Exception:
                        pass
                continue

            # Mark completed ONLY AFTER handler succeeds!
            self.in_flight.pop(slot.name, None)
            self._last_daily_run[slot.name] = day_key
            self._record_success(slot.name)
            state_dirty = True
            triggered.append(slot.name)

        for islot in self.interval_slots:
            last = self._last_interval_run.get(islot.name)
            if last is not None and (ts_utc - last).total_seconds() < islot.interval_sec:
                continue
            if not self._can_retry_now(islot.name, ts_utc):
                continue

            self.in_flight[islot.name] = {
                "kind": "interval",
                "started_at_utc": ts_utc.isoformat(),
                "status": "running",
            }
            self._save_state()

            try:
                await _invoke(islot.handler)
            except Exception as exc:
                self.in_flight.pop(islot.name, None)
                self._record_failure(islot.name, exc, ts_utc)
                self._save_state()
                if self.on_error is not None:
                    try:
                        self.on_error(islot.name, exc)
                    except Exception:
                        pass
                continue

            self.in_flight.pop(islot.name, None)
            self._last_interval_run[islot.name] = ts_utc
            self._record_success(islot.name)
            state_dirty = True
            triggered.append(islot.name)

        if state_dirty:
            self._save_state()
        return triggered

    async def run_forever(
        self,
        stop_event: asyncio.Event | None = None,
        poll_interval_sec: float = 15.0,
    ) -> None:
        stop = stop_event or asyncio.Event()
        while not stop.is_set():
            await self.tick()
            try:
                await asyncio.wait_for(stop.wait(), timeout=poll_interval_sec)
            except asyncio.TimeoutError:
                continue


def build_default_scheduler(
    settings_path: Path | str = "config/settings.yaml",
    risk_limits_path: Path | str = "config/risk_limits.yaml",
    universe_path: Path | str = "config/universe.yaml",
    *,
    state_path: Path | str | None = None,
) -> PurePythonScheduler:
    """Wire all 6 canonical UTC / UTC+8 recurring jobs into PurePythonScheduler with persistent state."""
    from jobs import (
        job_0310_recalc_size,
        job_0740_nudge,
        job_0753_daily_report,
        job_bad_rollout_review,
        job_infra_watch,
    )
    from ops.notifier_discord import DiscordWebhookNotifier
    from rsi_core.agent_bridge import CodexAgentBridge
    from trading.data.universe_selector import UniverseConfig, refresh_universe_file

    raw = yaml.safe_load(Path(settings_path).read_text(encoding="utf-8"))
    rest_url = str(raw["binance"]["rest_base_url"])
    logs_dir = Path(raw["paths"]["logs_dir"])
    resolved_state = Path(state_path) if state_path is not None else (logs_dir / "scheduler_state.json")
    notifier = DiscordWebhookNotifier.from_env()
    bridge = CodexAgentBridge.from_settings(settings_path)

    async def _run_universe_refresh() -> None:
        u_cfg = UniverseConfig.from_yaml(universe_path)
        await refresh_universe_file(u_cfg, Path("storage/universe.json"), base_url=rest_url)

    def _on_job_error(job_name: str, exc: Exception) -> None:
        notifier.send_sync(
            "alerts",
            title=f"[SCHEDULER 異常隔離] {job_name} 執行失敗",
            description=f"`{type(exc).__name__}: {exc}`（其他排程不受影響，已套用指數退避上限）",
            severity="warning",
        )

    def _on_job_skip(job_name: str, info: dict[str, Any]) -> None:
        notifier.send_sync(
            "alerts",
            title=f"[SCHEDULER 錯過窗口跳過] {job_name}",
            description=f"日期 `{info.get('day')}` 排程 `{info.get('scheduled')}` 錯過補跑窗口（延遲 {info.get('missed_by_minutes')}m），已明確記錄跳過。",
            severity="warning",
        )

    handlers: dict[str, JobCallable] = {
        "universe_refresh": _run_universe_refresh,
        "kelly_recalc": lambda: job_0310_recalc_size.run_job(
            settings_path=settings_path,
            risk_limits_path=risk_limits_path,
            notifier=notifier,
        ),
        "whip_nudge": lambda: job_0740_nudge.run_job(
            settings_path=settings_path,
            risk_limits_path=risk_limits_path,
            notifier=notifier,
        ),
        "daily_report": lambda: job_0753_daily_report.run_job(
            settings_path=settings_path,
            risk_limits_path=risk_limits_path,
            bridge=bridge,
            notifier=notifier,
        ),
        "infra_watch": lambda: job_infra_watch.run_job(
            settings_path=settings_path,
            notifier=notifier,
        ),
        "bad_rollout_review": lambda: job_bad_rollout_review.run_job(
            bridge=bridge,
            settings_path=settings_path,
            risk_limits_path=risk_limits_path,
            notifier=notifier,
        ),
    }
    cfg = SchedulerConfig.from_settings(settings_path)
    return PurePythonScheduler.from_config(
        cfg,
        handlers,
        state_path=resolved_state,
        catch_up_window_minutes=10,
        retry_base_backoff_sec=60.0,
        retry_max_backoff_sec=900.0,
        on_error=_on_job_error,
        on_skip=_on_job_skip,
    )


def main() -> None:
    import argparse

    from dotenv import load_dotenv

    load_dotenv()
    parser = argparse.ArgumentParser(description="nautilus-binance-rsi Pure-Python Scheduler Daemon")
    parser.add_argument("--settings", default="config/settings.yaml")
    parser.add_argument("--risk-limits", default="config/risk_limits.yaml")
    parser.add_argument("--poll-sec", type=float, default=15.0)
    parser.add_argument("--run-once-check", action="store_true", help="Run a single scheduler tick and exit")
    args = parser.parse_args()

    sched = build_default_scheduler(settings_path=args.settings, risk_limits_path=args.risk_limits)
    if args.run_once_check:
        fired = asyncio.run(sched.tick())
        print(f"[scheduler] Single check complete. Triggered jobs: {fired}")
        return

    print(
        "[scheduler] Starting pure-Python scheduler (00:05 UTC, 03:10 / 07:40 / 07:53 / 08:05 CST, 5m bad-rollout scan)"
    )
    try:
        asyncio.run(sched.run_forever(poll_interval_sec=args.poll_sec))
    except KeyboardInterrupt:
        print("[scheduler] Interrupted by user.")


if __name__ == "__main__":
    main()

