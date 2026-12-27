"""
交易所平台變更監控 (rsi_core/infra_watch.py)

對齊 agent-rsi/infra_watch.py ＋ GEMINI.md §3：
  - 每日 08:05 CST 抓取 Binance USDS-M Changelog，去除 HTML 標籤後快照至 rsi_core/infra_snap/。
  - 以 difflib.unified_diff 比對前次快照，產出新增條目與 diff 檔供推播至 #平台變更-infra-watch。
"""

from __future__ import annotations

import datetime as dt
import difflib
import html
import os
import re
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Mapping

from rsi_core.registry import CST


DEFAULT_SOURCES: dict[str, str] = {
    "binance_usds_m_changelog": "https://developers.binance.com/docs/derivatives/change-log",
}

_SCRIPT_STYLE_RE = re.compile(r"<(script|style)\b[^>]*>.*?</\1>", re.IGNORECASE | re.DOTALL)
_TAG_RE = re.compile(r"<[^>]+>")


@dataclass(frozen=True)
class InfraDiffResult:
    name: str
    url: str
    is_baseline: bool
    added_lines: tuple[str, ...]
    diff_text: str
    snapshot_path: Path
    diff_path: Path | None = None


def strip_html_lines(raw_html: str) -> list[str]:
    """Strip scripts/styles/HTML tags and return clean non-empty text lines."""
    no_script = _SCRIPT_STYLE_RE.sub("\n", raw_html)
    plain = html.unescape(_TAG_RE.sub("\n", no_script))
    return [line.strip() for line in plain.splitlines() if line.strip()]


def fetch_url_text(url: str, timeout: float = 30.0) -> str:
    req = urllib.request.Request(
        url,
        headers={"User-Agent": "nautilus-binance-rsi/infra-watch"},
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return resp.read().decode("utf-8", errors="replace")


def check_sources(
    sources: Mapping[str, str] | None = None,
    snap_dir: Path | str = "rsi_core/infra_snap",
    *,
    fetcher: Callable[[str], str] = fetch_url_text,
    today: str | None = None,
    on_diff: Callable[[InfraDiffResult], None] | None = None,
) -> list[InfraDiffResult]:
    """
    Fetch all configured changelog sources, compute unified diffs, persist `.diff` and invoke
    optional `on_diff` callback BEFORE overwriting the baseline snapshot (S7-5: prevents failed
    diff write or failed notification from swallowing a platform change!).
    """
    targets = dict(sources or DEFAULT_SOURCES)
    snap_root = Path(snap_dir)
    snap_root.mkdir(parents=True, exist_ok=True)
    day = today or dt.datetime.now(CST).date().isoformat()

    results: list[InfraDiffResult] = []
    for name, url in targets.items():
        raw_html = fetcher(url)
        new_lines = strip_html_lines(raw_html)
        snap_file = snap_root / f"{name}.txt"
        old_lines = snap_file.read_text(encoding="utf-8").splitlines() if snap_file.exists() else None
        snap_payload = "\n".join(new_lines) + ("\n" if new_lines else "")

        if old_lines is None:
            res = InfraDiffResult(
                name=name,
                url=url,
                is_baseline=True,
                added_lines=(),
                diff_text="",
                snapshot_path=snap_file,
            )
            if on_diff is not None:
                on_diff(res)
            tmp = snap_root / f".{name}.txt.tmp"
            tmp.write_text(snap_payload, encoding="utf-8")
            os.replace(tmp, snap_file)
            results.append(res)
            continue

        diff_lines = list(
            difflib.unified_diff(
                old_lines,
                new_lines,
                fromfile=f"{name}.prev",
                tofile=f"{name}.{day}",
                lineterm="",
                n=0,
            )
        )
        added = tuple(
            line[1:]
            for line in diff_lines
            if line.startswith("+") and not line.startswith("+++")
        )
        diff_text = "\n".join(diff_lines)
        diff_path: Path | None = None
        if added:
            diff_path = snap_root / f"{day}_{name}.diff"
            tmp_diff = snap_root / f".{day}_{name}.diff.tmp"
            tmp_diff.write_text(diff_text + "\n", encoding="utf-8")
            os.replace(tmp_diff, diff_path)

        res = InfraDiffResult(
            name=name,
            url=url,
            is_baseline=False,
            added_lines=added,
            diff_text=diff_text,
            snapshot_path=snap_file,
            diff_path=diff_path,
        )
        # Notify/process diff BEFORE replacing snapshot so a notification failure never swallows the diff!
        if on_diff is not None:
            on_diff(res)

        tmp = snap_root / f".{name}.txt.tmp"
        tmp.write_text(snap_payload, encoding="utf-8")
        os.replace(tmp, snap_file)
        results.append(res)
    return results
