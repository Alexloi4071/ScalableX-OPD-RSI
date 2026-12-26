"""
Offline, zero-network verification CLI for EXP-20261224-01 blind-set evidence (scripts/verify_plan_blind.py).

Usage:
    uv run python scripts/verify_plan_blind.py
    uv run python scripts/verify_plan_blind.py --manifest rsi_core/evidence/exp_20261224_01_manifest.json
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

_REPO_ROOT = Path(__file__).resolve().parents[1]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from rsi_core.plan_verifier import verify_blind_evidence_bundle


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Verify EXP-20261224-01 blind-set evidence offline (no network).")
    parser.add_argument(
        "--manifest",
        default="rsi_core/evidence/exp_20261224_01_manifest.json",
        help="Path to the blind evidence manifest JSON.",
    )
    args = parser.parse_args(argv)
    report = verify_blind_evidence_bundle(Path(args.manifest))
    print(json.dumps(report, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
