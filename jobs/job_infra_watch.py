"""
08:05 CST 交易所平台變更監控任務 (jobs/job_infra_watch.py)

抓取 Binance USDS-M Changelog，比對 rsi_core/infra_snap/ 歷史快照，
有新增變更時推播至 Discord `#平台變更-infra-watch`。
"""

from __future__ import annotations

import asyncio
from pathlib import Path
from typing import Callable

import yaml

from ops.notifier_discord import DiscordWebhookNotifier
from rsi_core.infra_watch import InfraDiffResult, check_sources, fetch_url_text


def run_job(
    *,
    settings_path: Path | str = "config/settings.yaml",
    snap_dir: Path | str | None = None,
    today: str | None = None,
    fetcher: Callable[[str], str] = fetch_url_text,
    notifier: DiscordWebhookNotifier | None = None,
) -> list[InfraDiffResult]:
    settings = yaml.safe_load(Path(settings_path).read_text(encoding="utf-8"))
    url = str(settings["binance"]["changelog_url"])
    resolved_snap = snap_dir or settings["paths"]["infra_snap_dir"]

    results = check_sources(
        sources={"binance_usds_m_changelog": url},
        snap_dir=resolved_snap,
        fetcher=fetcher,
        today=today,
    )

    if notifier is not None:
        for res in results:
            if res.is_baseline:
                asyncio.run(
                    notifier.send(
                        "infra",
                        title=f"Infra Watch 基線已建立：{res.name}",
                        description=f"已建立首份快照 `{res.snapshot_path}`，來源：{res.url}",
                        severity="info",
                    )
                )
            elif res.added_lines:
                preview = "\n".join(f"+ {line}" for line in res.added_lines[:15])
                asyncio.run(
                    notifier.send(
                        "infra",
                        title=f"Binance 平台變更偵測（新增 {len(res.added_lines)} 行）",
                        description=f"來源：{res.url}\n```diff\n{preview[:3500]}\n```",
                        severity="warning",
                    )
                )
    return results


if __name__ == "__main__":
    out = run_job()
    for item in out:
        print(item.name, "baseline" if item.is_baseline else f"{len(item.added_lines)} added")
