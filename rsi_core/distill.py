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
import re
from pathlib import Path


_UNCERTAIN_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"(?im)^\s*[-*]\s*\[\s*x\s*\]\s*[*_`]*uncertain[*_`]*\b"),
    re.compile(r"(?im)^\s*cause\s*:\s*['\"]?uncertain['\"]?\s*$"),
    re.compile(r"(?i)歸因\s*[：:]\s*[*_`]*uncertain[*_`]*\b"),
    re.compile(r"(?i)归因\s*[：:]\s*[*_`]*uncertain[*_`]*\b"),
)

_SECRET_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"https?://(?:canary\.|ptb\.)?discord(?:app)?\.com/api/webhooks/\d+/[A-Za-z0-9._-]+"),
    re.compile(r"\bsk-(?:proj-|live-|test-)?[A-Za-z0-9_-]{16,}\b"),
    re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b"),
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._\-]{16,}"),
    re.compile(
        r"(?i)(\b(?:API_KEY|API_SECRET|SECRET_KEY|BOT_TOKEN|DISCORD_TOKEN|OPENAI_API_KEY|BINANCE_API_KEY|BINANCE_API_SECRET|REEF_TOKEN|PASSWORD|PASSWD)\s*[=:]\s*)([^\s'\",;]+)"
    ),
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----"),
)


def is_uncertain_postmortem(text: str) -> bool:
    """S7-5: Robust uncertain detection across markdown checkbox, YAML frontmatter, and Chinese attribution variants."""
    return any(pat.search(text) is not None for pat in _UNCERTAIN_PATTERNS)


def redact_secrets(text: str) -> str:
    """S7-5: Redact secret tokens, API keys, webhooks, and private keys before exporting training samples."""
    out = text
    for pat in _SECRET_PATTERNS:
        if pat.groups >= 2:
            out = pat.sub(r"\1[REDACTED]", out)
        else:
            out = pat.sub("[REDACTED]", out)
    return out


def export(
    mem_dir: Path | str = "rsi_core/memory",
    postmortem_dir: Path | str = "rsi_core/postmortems",
    out: Path | str = "storage/distill.jsonl",
) -> tuple[Path, int]:
    """Export memory rules and resolved postmortems as secret-redacted OpenAI chat JSONL samples."""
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
                        {"role": "assistant", "content": redact_secrets(body)},
                    ]
                }
            )

    pm_root = Path(postmortem_dir)
    if pm_root.exists():
        for f in sorted(pm_root.glob("*.md")):
            t = f.read_text(encoding="utf-8")
            # Skip uncertain abstentions (across all formatting variants) so guesses never enter training weights
            if is_uncertain_postmortem(t):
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
                        {"role": "user", "content": redact_secrets(q.strip()) + "\n\n這次錯在哪一層，怎麼改？"},
                        {"role": "assistant", "content": redact_secrets(assistant_text)},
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
