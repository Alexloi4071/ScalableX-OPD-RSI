"""
檔案型記憶系統 (rsi_core/memory.py)

對齊 agent-rsi/rsi/memory.py ＋ GEMINI.md §6.2：
  - 規則存放於 rsi_core/memory/{name}.md（進 Git 版控），格式含 YAML frontmatter (name, type: feedback)、
    規則本體、**Why:**、**How to apply:**。
  - 自動維護 rsi_core/memory/INDEX.md。
  - 提供確定性 compute_memory_hash() 與 load_memory_snapshot()，供 chain.py 原子發布/回滾與
    rules.py 的 batch_from_one_release 校驗使用。
"""

from __future__ import annotations

import hashlib
import json
import os
import re
from pathlib import Path


def _safe_name(name: str) -> str:
    cleaned = re.sub(r"[^A-Za-z0-9._-]+", "_", name.strip())
    if not cleaned or cleaned.upper() == "INDEX":
        raise ValueError(f"Invalid memory rule name: {name!r}")
    return cleaned


def remember(
    name: str,
    rule: str,
    why: str,
    how: str,
    mem_dir: Path | str = "rsi_core/memory",
) -> Path:
    """Write or update a memory rule markdown file and keep INDEX.md synchronized."""
    safe = _safe_name(name)
    if not rule.strip() or not why.strip() or not how.strip():
        raise ValueError("rule, why, and how must all be non-empty")

    d = Path(mem_dir)
    d.mkdir(parents=True, exist_ok=True)

    target = d / f"{safe}.md"
    body = (
        f"---\n"
        f"name: {safe}\n"
        f"type: feedback\n"
        f"---\n"
        f"{rule.strip()}\n\n"
        f"**Why:** {why.strip()}\n"
        f"**How to apply:** {how.strip()}\n"
    )
    tmp = d / f".{safe}.md.tmp"
    tmp.write_text(body, encoding="utf-8")
    os.replace(tmp, target)

    idx = d / "INDEX.md"
    lines = idx.read_text(encoding="utf-8").splitlines() if idx.exists() else ["# Memory index"]
    entry = f"- [{safe}]({safe}.md) {rule.strip()[:80]}"
    prefix = f"- [{safe}]"
    replaced = False
    for i, line in enumerate(lines):
        if line.startswith(prefix):
            lines[i] = entry
            replaced = True
            break
    if not replaced:
        lines.append(entry)

    tmp_idx = d / ".INDEX.md.tmp"
    tmp_idx.write_text("\n".join(lines) + "\n", encoding="utf-8")
    os.replace(tmp_idx, idx)
    return target


def load_memory_snapshot(
    mem_dir: Path | str = "rsi_core/memory",
    *,
    require_exists: bool = True,
) -> dict[str, str]:
    """
    Read all memory markdown files (including INDEX.md) into a deterministic {filename: content} dict.
    S7-5 Fail-Closed: raises FileNotFoundError if `mem_dir` does not exist (never treats a missing
    directory as a valid empty memory hash!).
    """
    d = Path(mem_dir)
    if not d.exists() or not d.is_dir():
        if require_exists:
            raise FileNotFoundError(
                f"Memory directory does not exist (fail-closed; refusing empty memory hash): {d}"
            )
        return {}
    return {
        p.name: p.read_text(encoding="utf-8")
        for p in sorted(d.glob("*.md"))
    }


def compute_memory_hash(mem_dir: Path | str = "rsi_core/memory") -> str:
    """Compute deterministic SHA-256 digest of the entire memory directory (fails closed if missing)."""
    snap = load_memory_snapshot(mem_dir, require_exists=True)
    payload = json.dumps(snap, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()
