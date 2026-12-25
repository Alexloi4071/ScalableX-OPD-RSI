"""
OPD 蒸餾樣本導出器 (rsi_core/distill.py)

對齊 agent-rsi/rsi/distill.py ＋ GEMINI.md §6.3：
  - 掃描 rsi_core/memory/*.md（不含 INDEX.md）與 rsi_core/postmortems/*.md。
  - 過濾標記為 `[x] uncertain` 的復盤（避免將棄權未知樣本污染 SFT/DPO 訓練集）。
  - 輸出標準 OpenAI chat JSONL 至 storage/distill.jsonl（進 .gitignore）。
"""

from __future__ import annotations

import json
import os
from pathlib import Path


def export(
    mem_dir: Path | str = "rsi_core/memory",
    postmortem_dir: Path | str = "rsi_core/postmortems",
    out: Path | str = "storage/distill.jsonl",
) -> tuple[Path, int]:
    """Export memory rules and resolved postmortems as OpenAI chat JSONL samples."""
    rows: list[dict[str, object]] = []

    mem_root = Path(mem_dir)
    if mem_root.exists():
        for f in sorted(mem_root.glob("*.md")):
            if f.name == "INDEX.md":
                continue
            raw = f.read_text(encoding="utf-8")
            body = raw.split("---", 2)[-1].strip() if raw.startswith("---") else raw.strip()
            if not body:
                continue
            rows.append(
                {
                    "messages": [
                        {"role": "user", "content": "你要遵守的一条规则是什么，为什么，什么时候用？"},
                        {"role": "assistant", "content": body},
                    ]
                }
            )

    pm_root = Path(postmortem_dir)
    if pm_root.exists():
        for f in sorted(pm_root.glob("*.md")):
            t = f.read_text(encoding="utf-8")
            # Skip uncertain abstentions so unresolved guesses never enter training weights
            if "- [x] uncertain" in t:
                continue
            marker = "## 錯在哪一層" if "## 錯在哪一層" in t else "## 错在哪一层"
            if marker in t:
                q, a = t.split(marker, 1)
                assistant_text = (marker + a).strip()
            else:
                q, assistant_text = t, ""
            if not assistant_text:
                continue
            rows.append(
                {
                    "messages": [
                        {"role": "user", "content": q.strip() + "\n\n這次錯在哪一層，怎麼改？"},
                        {"role": "assistant", "content": assistant_text},
                    ]
                }
            )

    out_path = Path(out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    tmp = out_path.with_name(f".{out_path.name}.tmp")
    tmp.write_text(
        "".join(json.dumps(r, ensure_ascii=False) + "\n" for r in rows),
        encoding="utf-8",
    )
    os.replace(tmp, out_path)
    return out_path, len(rows)
