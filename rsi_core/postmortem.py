"""
錯單三層歸因復盤 (rsi_core/postmortem.py)

對齊 agent-rsi/rsi/postmortem.py ＋ GEMINI.md §6.2 規格：
  - 每筆虧損超 1.0R (-$0.50 USDT) 的 Bad Rollout 必須當日產出復盤至：
    rsi_core/postmortems/YYYY-MM-DD_{task}.md
  - 單選四類歸因 Checkbox：
      [x] algorithm  -> 寫入 rsi_core/registry.json 走慢圈配對驗證
      [x] model      -> 寫入 rsi_core/memory/{name}.md ＋ 進蒸餾樣本
      [x] harness    -> 開 Git 分支寫守衛與 pytest -> Discord 人工批准重啟
      [x] uncertain  -> 僅標記 [x] uncertain 並自動列入 07:53 Discord 一頁決策日報待人工檢視，
                        絕不自動改動策略、風控或記憶！
"""

from __future__ import annotations

import datetime as dt
import os
import re
from pathlib import Path
from typing import Mapping

from rsi_core.registry import CST


VALID_LAYERS = frozenset({"algorithm", "model", "harness", "uncertain"})

TEMPLATE = """# 復盤 {task}（{date}）

- 淨盈虧：{pnl:+.4f} USDT（超過單筆復盤紅線 1R = -{unit:.2f} USDT）
- 標的與出場：{symbol} / {exit_reason}
- 診斷信心度：{confidence_str}
- 審計雜湊（SHA-256）：`prompt={prompt_sha256}` | `schema={schema_sha256}` | `input={input_sha256}`

## 發生了什麼（訂單與微觀結構證據）
{facts}

## 錯在哪一層（只選一個）
- [{a}] algorithm：參數、標的篩選、倉位或進出場邏輯 -> 走 `rsi_core/registry.json` 慢圈配對驗證
- [{m}] model：判斷或操作習慣出錯 -> 寫入 `rsi_core/memory/{{name}}.md` 並進蒸餾樣本
- [{h}] harness：缺少硬風控守衛或排程檢查 -> 開 Git 分支補碼與 `pytest`，送 Discord 審批
- [{u}] uncertain：證據不足棄權 -> **列入 07:53 Discord 一頁決策日報待人工檢視，絕不自動改動策略、風控或記憶**

## 行動項與改法
{fix}
"""


def _safe_filename(task: str) -> str:
    return re.sub(r"[^A-Za-z0-9._-]+", "_", task.strip()) or "unknown"


def write(
    task: str,
    pnl: float,
    unit: float,
    facts: str,
    layer: str,
    fix: str,
    out_dir: Path | str = "rsi_core/postmortems",
    *,
    date_cst: str | None = None,
    symbol: str = "UNKNOWN",
    exit_reason: str = "UNKNOWN",
    confidence: float | None = None,
    evidence_hashes: Mapping[str, str] | None = None,
) -> Path:
    """Write a structured postmortem markdown file with single-choice attribution and SHA-256 trail."""
    if layer not in VALID_LAYERS:
        raise ValueError(f"Invalid layer {layer!r}; must be one of {sorted(VALID_LAYERS)}")

    day = date_cst or dt.datetime.now(CST).date().isoformat()
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)

    hashes = evidence_hashes or {}
    effective_fix = fix.strip()
    if layer == "uncertain":
        notice = "【棄權保護】標記為 uncertain：已自動列入 07:53 Discord 一頁決策日報待人工檢視，未對策略、風控或記憶做任何自動改動。"
        effective_fix = f"{notice}\n\n{effective_fix}" if effective_fix else notice

    content = TEMPLATE.format(
        task=task,
        date=day,
        pnl=float(pnl),
        unit=float(unit),
        symbol=symbol,
        exit_reason=exit_reason,
        confidence_str=f"{confidence:.2f}" if confidence is not None else "N/A",
        prompt_sha256=hashes.get("prompt_sha256", "n/a"),
        schema_sha256=hashes.get("schema_sha256", "n/a"),
        input_sha256=hashes.get("input_sha256", "n/a"),
        facts=facts.strip(),
        fix=effective_fix,
        a="x" if layer == "algorithm" else " ",
        m="x" if layer == "model" else " ",
        h="x" if layer == "harness" else " ",
        u="x" if layer == "uncertain" else " ",
    )

    filename = f"{day}_{_safe_filename(task)}.md"
    target = out / filename
    tmp = out / f".{filename}.tmp"
    tmp.write_text(content, encoding="utf-8")
    os.replace(tmp, target)
    return target


def list_uncertain_postmortems(
    postmortem_dir: Path | str = "rsi_core/postmortems",
    date_prefix: str | None = None,
) -> list[dict[str, str]]:
    """
    Scan postmortems directory and return all entries marked `[x] uncertain`
    so the 07:53 Discord 1-page decision report highlights them for human review.
    """
    root = Path(postmortem_dir)
    if not root.exists():
        return []

    items: list[dict[str, str]] = []
    for path in sorted(root.glob("*.md")):
        if date_prefix and not path.name.startswith(date_prefix):
            continue
        text = path.read_text(encoding="utf-8")
        if "- [x] uncertain" in text:
            first_line = text.splitlines()[0].lstrip("# ").strip() if text.splitlines() else path.stem
            items.append({"file": path.name, "path": str(path), "title": first_line})
    return items
