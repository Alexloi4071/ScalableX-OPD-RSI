"""
Phase 5 單元測試：Testnet 臨轉真錢 API 驗收腳本與 SQLite+Parquet 一鍵熱備份/校驗還原
(tests/test_phase5_ops_and_backup.py)
"""

from __future__ import annotations

import json
import sqlite3
import tarfile
import urllib.parse
from pathlib import Path
from typing import Mapping

import pytest

from scripts.backup_state import BackupIntegrityError, create_backup, restore_backup
from trading.harness.rollout_logger import init_state_db
from trading.nodes.run_testnet_check import (
    TESTNET_BASE_URL,
    BinanceTestnetClient,
    HttpResponse,
    TestnetSafetyError,
    run_testnet_acceptance_check,
)


def test_testnet_client_refuses_mainnet_url():
    with pytest.raises(TestnetSafetyError, match="strictly Testnet-only"):
        BinanceTestnetClient(
            api_key="k",
            api_secret="s",
            base_url="https://fapi.binance.com",
        )


def test_run_testnet_acceptance_check_all_five_steps_mocked():
    calls: list[tuple[str, str, dict[str, str]]] = []
    position_amt = 0.002

    def mock_transport(method: str, url: str, headers: Mapping[str, str], timeout: float) -> HttpResponse:
        nonlocal position_amt
        parsed = urllib.parse.urlparse(url)
        qs = {k: v[0] for k, v in urllib.parse.parse_qs(parsed.query).items()}
        calls.append((method, parsed.path, qs))

        if parsed.path == "/fapi/v1/marginType":
            # Idempotent Binance error when already ISOLATED
            return HttpResponse(400, {"code": -4046, "msg": "No need to change margin type."})
        if parsed.path == "/fapi/v1/leverage":
            assert qs["leverage"] == "1"
            return HttpResponse(200, {"symbol": qs["symbol"], "leverage": 1})
        if parsed.path == "/fapi/v1/ticker/bookTicker":
            return HttpResponse(200, {"symbol": qs["symbol"], "bidPrice": "95000.00", "askPrice": "95001.00"})
        if parsed.path == "/fapi/v1/order" and method == "POST":
            if qs.get("type") == "LIMIT":
                assert qs["timeInForce"] == "GTX"
                # First crossing attempt at ask price rejected with -5022 Post-Only reject
                if float(qs["price"]) >= 95001.0:
                    return HttpResponse(400, {"code": -5022, "msg": "Due to the order could not be executed as maker, the Post Only order will be rejected."})
                return HttpResponse(200, {"orderId": 987654, "status": "NEW"})
            if qs.get("type") == "MARKET":
                assert qs["reduceOnly"] == "true"
                position_amt = 0.0
                return HttpResponse(200, {"orderId": 987655, "status": "FILLED"})
        if parsed.path == "/fapi/v1/order" and method == "DELETE":
            assert qs["orderId"] == "987654"
            return HttpResponse(200, {"orderId": 987654, "status": "CANCELED"})
        if parsed.path == "/fapi/v2/positionRisk":
            # Return live mock position (0.002 before MARKET reduceOnly flatten, 0.0 after)
            return HttpResponse(200, [{"symbol": qs["symbol"], "positionAmt": f"{position_amt:.4f}"}])
        if parsed.path == "/fapi/v1/openOrders":
            return HttpResponse(200, [])
        if parsed.path == "/fapi/v1/allOpenOrders" and method == "DELETE":
            return HttpResponse(200, {"code": 200, "msg": "done"})
        return HttpResponse(500, {"msg": f"Unexpected {method} {parsed.path}"})

    client = BinanceTestnetClient(
        api_key="test_key",
        api_secret="test_secret",
        base_url=TESTNET_BASE_URL,
        transport=mock_transport,
        clock_ms=lambda: 1735084800000,
    )
    report = run_testnet_acceptance_check(client, symbol="BTCUSDT", test_qty=0.002)

    assert report.passed is True
    assert len(report.steps) == 5
    assert all(step.passed for step in report.steps)
    # Verify signature was attached to signed requests
    signed_calls = [qs for _, path, qs in calls if path != "/fapi/v1/ticker/bookTicker"]
    assert all("signature" in qs and len(qs["signature"]) == 64 for qs in signed_calls)


def test_backup_and_restore_roundtrip_and_tamper_detection(tmp_path: Path):
    src_root = tmp_path / "src_project"
    src_root.mkdir()

    # 1. Populate WAL SQLite DB
    db_path = init_state_db(src_root / "storage/state.db")
    with sqlite3.connect(db_path) as conn:
        conn.execute(
            "INSERT INTO account_state (ts_utc, equity_usdt, allowed_order_cap_usdt) VALUES (?, ?, ?)",
            ("2026-12-25T00:00:00+00:00", 1012.34, 20.0),
        )
        conn.commit()

    # 2. Populate Parquet placeholder, rollout JSON, budget, and rsi_core governance files
    (src_root / "storage/catalog/data").mkdir(parents=True)
    (src_root / "storage/catalog/data/sample.parquet").write_bytes(b"PAR1dummy_parquet_bytesPAR1")
    (src_root / "storage/rollouts/2026-12-25").mkdir(parents=True)
    (src_root / "storage/rollouts/2026-12-25/R1.json").write_text('{"rollout_id": "R1"}\n', encoding="utf-8")
    (src_root / "storage/budget_summary.json").write_text('{"total_usd": "unrecorded"}\n', encoding="utf-8")
    (src_root / "rsi_core/memory").mkdir(parents=True)
    (src_root / "rsi_core/registry.json").write_text('[{"id": "EXP-1"}]\n', encoding="utf-8")
    (src_root / "rsi_core/memory/INDEX.md").write_text("# Memory index\n", encoding="utf-8")
    (src_root / "config").mkdir(parents=True)
    (src_root / "config/settings.yaml").write_text("project:\n  name: test\n", encoding="utf-8")

    bak = create_backup(project_root=src_root, out_dir=src_root / "storage/backups")
    assert bak.archive_path.exists()
    assert bak.file_count == 7

    # 3. Restore into a fresh VPS directory and verify WAL SQLite & all files
    vps_root = tmp_path / "fresh_vps"
    restored = restore_backup(bak.archive_path, vps_root)
    assert restored.verified_sha256 is True
    assert restored.restored_files == 7

    with sqlite3.connect(vps_root / "storage/state.db") as conn:
        row = conn.execute("SELECT equity_usdt, allowed_order_cap_usdt FROM account_state").fetchone()
    assert row == (1012.34, 20.0)
    assert (vps_root / "storage/catalog/data/sample.parquet").read_bytes() == b"PAR1dummy_parquet_bytesPAR1"
    assert json.loads((vps_root / "rsi_core/registry.json").read_text(encoding="utf-8")) == [{"id": "EXP-1"}]

    # 4. Tamper with one file inside a copied archive -> restore MUST fail with BackupIntegrityError
    tampered_dir = tmp_path / "tamper_stage"
    tampered_dir.mkdir()
    with tarfile.open(bak.archive_path, "r:gz") as tf:
        tf.extractall(tampered_dir, filter="data")
    (tampered_dir / "rsi_core/registry.json").write_text('[{"id": "TAMPERED"}]\n', encoding="utf-8")

    tampered_archive = tmp_path / "tampered.tar.gz"
    with tarfile.open(tampered_archive, "w:gz") as tf:
        for p in sorted(tampered_dir.rglob("*")):
            if p.is_file():
                tf.add(p, arcname=p.relative_to(tampered_dir).as_posix())

    with pytest.raises(BackupIntegrityError, match="SHA-256 mismatch"):
        restore_backup(tampered_archive, tmp_path / "should_not_corrupt")
