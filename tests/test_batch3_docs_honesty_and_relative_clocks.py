"""
Batch 3 Verification Tests — Documentation Honesty (#15/#32/#33), Probe 6 Alignment,
and Anti-Time-Bomb Audit for All `BudgetLedger` Relative-Date Fixtures.

Scope declaration:
  - Anti-tamper security track was sealed at Batch 1f+2e (`ab56094`); Batch 3 touches ZERO
    core trading/security logic modules and keeps `#29/#31` residuals + all 5 Class B items
    explicitly OPEN (not closed) in `PROGRESS.md` and `docs/PRE_LIVE_SECURITY_PREREQUISITES.md`.
"""

from __future__ import annotations

import ast
import re
import tomllib
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
INTENTIONAL_NEGATIVE_CLOCK_DATES = frozenset({"1999-01-01", "2020-01-01", "2099-01-01"})


def test_b3_33_pyproject_description_has_no_opd_overclaim() -> None:
    """#33: pyproject.toml description must not claim OPD dual-loop training."""
    data = tomllib.loads((REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    desc = str(data["project"]["description"])
    assert "OPD" not in desc.upper(), f"pyproject.toml description still overclaims OPD: {desc!r}"
    assert "Evidence-Gated Memory" in desc


def test_b3_15_32_33_progress_md_consistency_honest_push_history_and_open_master_ledger() -> None:
    """
    Verify #15, #32, and #33 in PROGRESS.md & docs/PRE_LIVE_SECURITY_PREREQUISITES.md:
      - #15: No legacy $100–$200 / $10–$15 figures contradicting locked $20U/$80U limits;
        provisional thresholds (25% liq distance, min_dsr=0.95) explicitly marked provisional/unverified.
      - #32: No stale "尚未推送至遠端" / "停留於 devbox 本地" stage-gate falsehoods; records ab56094 sealed.
      - #33: Explicit Open Master Ledger keeping #29, #31, Class B B-1..B-5, #34, and strategy edge
        (0 progress) explicitly OPEN (never closed), plus complete test file inventory.
    """
    progress = (REPO_ROOT / "PROGRESS.md").read_text(encoding="utf-8")
    prereq = (REPO_ROOT / "docs/PRE_LIVE_SECURITY_PREREQUISITES.md").read_text(encoding="utf-8")

    # #15: Legacy contradictory amounts gone; locked values + provisional tags present
    assert "$100–$200" not in progress and "$100-$200" not in progress
    assert "$10–$15" not in progress and "$10-$15" not in progress
    assert "$20U" in progress and "$80U" in progress
    assert "[暫定，未經數據驗證，錄盤後重估]" in progress
    assert "min_liquidation_distance_pct = 25%" in progress
    assert "min_dsr = 0.95" in progress

    # #32: Stale unpushed falsehoods removed; sealed anti-tamper commit recorded
    assert "尚未推送至遠端" not in progress
    assert "停留於 devbox 本地" not in progress
    assert "Devbox 本地提交待 Alex 審閱與決定推送" not in progress
    assert "關閉 `VERIFICATION_a9ee3a9` 全數實證缺口" not in progress
    assert "ab56094" in progress
    assert "防偽線正式封版" in progress or "防偽安全線正式封版" in progress

    # #33: Open Master Ledger keeps #29, #31, Class B 5 items, #34, and 0-progress edge explicitly OPEN
    assert "## 7. 未關閉項目總帳" in progress
    for required_open_marker in (
        "`#29` 殘口",
        "`#31` 殘口",
        "B-1 (#38)",
        "B-2 (#13)",
        "B-3 (#12)",
        "B-4 (#28)",
        "B-5 (#29)",
        "`#34`",
        "docs/PRE_LIVE_SECURITY_PREREQUISITES.md",
        "OPEN（未關閉",
        "0 進展",
    ):
        assert required_open_marker in progress, f"Missing Open Master Ledger entry: {required_open_marker!r}"

    # Every batch test file on disk is inventoried in PROGRESS.md Section 3.4
    for p in sorted((REPO_ROOT / "tests").glob("test_batch*.py")):
        assert p.name in progress, f"PROGRESS.md test inventory missing {p.name}"

    # Class B prerequisites doc still keeps all 5 Class B items OPEN and live_capital_unlocked=false
    assert "OPEN（未關閉" in prereq
    assert "live_capital_unlocked" in prereq


def test_b3_all_budget_ledger_fixtures_use_relative_cst_dates_no_time_bomb() -> None:
    """
    Verify ZERO hardcoded historical dates remain in any `BudgetLedger(..., clock_fn=...)`
    call (or inline subprocess `BudgetLedger` snippet) across `tests/test_*.py`, excluding
    intentional negative spoofing tests (`1999-01-01`, `2020-01-01`, `2099-01-01`).
    """
    date_re = re.compile(r"(?:19|20)\d{2}-\d{2}-\d{2}")
    offenders: list[tuple[str, int, str]] = []

    for p in sorted((REPO_ROOT / "tests").glob("test_*.py")):
        src = p.read_text(encoding="utf-8")
        tree = ast.parse(src, filename=str(p))

        for node in ast.walk(tree):
            if isinstance(node, ast.Call):
                fn = node.func
                name = fn.id if isinstance(fn, ast.Name) else (fn.attr if isinstance(fn, ast.Attribute) else "")
                if name == "BudgetLedger":
                    for kw in node.keywords:
                        if kw.arg == "clock_fn":
                            seg = ast.get_source_segment(src, kw.value) or ""
                            found_dates = [d for d in date_re.findall(seg) if d not in INTENTIONAL_NEGATIVE_CLOCK_DATES]
                            if found_dates:
                                offenders.append((p.name, node.lineno, seg))

        # Also catch inline child-subprocess Python strings constructing BudgetLedger with hardcoded 2026-12-xx
        for lineno, line in enumerate(src.splitlines(), 1):
            if "BudgetLedger(" in line and "clock_fn" in line:
                found_dates = [d for d in date_re.findall(line) if d not in INTENTIONAL_NEGATIVE_CLOCK_DATES]
                if found_dates:
                    offenders.append((p.name, lineno, line.strip()))

    assert not offenders, f"Found hardcoded BudgetLedger clock_fn time-bomb fixtures: {offenders}"


def test_b3_probe_6_genuinely_asserts_unlocked_db_cap_clamping() -> None:
    """#33: Probe 6 title claims unlocked DB cap clamping; verify its test body genuinely asserts SQLite DB clamping."""
    src = (REPO_ROOT / "tests/test_post_s8b_delta_probes.py").read_text(encoding="utf-8")
    tree = ast.parse(src)
    probe6_node = next(
        (
            n
            for n in tree.body
            if isinstance(n, ast.FunctionDef)
            and n.name == "test_probe_6_kelly_empty_inputs_initial_cap_db_clamp_and_weakening_floors"
        ),
        None,
    )
    assert probe6_node is not None
    body_src = ast.get_source_segment(src, probe6_node) or ""
    assert "account_state" in body_src
    assert "canary_unlocked" in body_src
    assert "allowed_order_cap_usdt" in body_src
    assert "reloaded_unlocked.canary_unlocked is True" in body_src
    assert "reloaded_unlocked.current_cap_usdt <= 80.0" in body_src
