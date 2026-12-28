"""
Pytest session fixtures for nautilus-binance-rsi.

Provisions an ephemeral test-only external HMAC key (`RSI_REGISTRY_HMAC_KEY`) and
outside-workspace monotonic anchors directory (`RSI_REGISTRY_ANCHORS_DIR` under pytest's
temp directory) so tests never plant keyfiles inside the repository workspace and never
pollute the developer's `~/.config/nautilus-binance-rsi/`.

Tests exercising missing-key fail-closed behavior explicitly clear `RSI_REGISTRY_HMAC_KEY`
via `monkeypatch.delenv(...)`.
"""

from __future__ import annotations

import os
from pathlib import Path

import pytest


@pytest.fixture(scope="session", autouse=True)
def _isolated_external_hmac_env(tmp_path_factory: pytest.TempPathFactory) -> None:
    anchors_dir: Path = tmp_path_factory.mktemp("rsi_external_anchors")
    os.environ.setdefault("RSI_REGISTRY_HMAC_KEY", "pytest_ephemeral_external_hmac_key_0123456789abcdef")
    os.environ["RSI_REGISTRY_ANCHORS_DIR"] = str(anchors_dir)
