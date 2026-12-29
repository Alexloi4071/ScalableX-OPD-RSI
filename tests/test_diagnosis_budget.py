"""
Phase 4 單元測試：結構化診斷 Schema、重試一次判 invalid、防洩漏與跨重啟預算硬熔斷
(tests/test_diagnosis_budget.py)
"""

from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from rsi_core.diagnosis import (
    AnswerSchema,
    BudgetExceededError,
    BudgetLedger,
    DiagnosisContractError,
    ModelReply,
    run_structured_diagnosis,
)

_CST = timezone(timedelta(hours=8))


def _cst_day(offset_days: int = 0) -> str:
    return (datetime.now(_CST).date() + timedelta(days=offset_days)).isoformat()


def test_answer_schema_validates_strictly():
    schema = AnswerSchema()

    # Valid bare JSON
    diag, err = schema.parse(
        json.dumps(
            {
                "cause": "uncertain",
                "confidence": 0.45,
                "explanation": "L2 depth collapsed simultaneously with BTC spike; insufficient signal.",
            }
        ),
        episode_id="R-001",
    )
    assert err is None
    assert diag is not None
    assert diag.cause == "uncertain"

    # Rejects unknown extra key
    diag2, err2 = schema.parse(
        json.dumps(
            {
                "cause": "model",
                "confidence": 0.8,
                "explanation": "Mistake",
                "extra_key": 123,
            }
        ),
        episode_id="R-002",
    )
    assert diag2 is None
    assert err2 is not None and "disallowed fields" in err2

    # Rejects out-of-range confidence
    diag3, err3 = schema.parse(
        json.dumps({"cause": "algorithm", "confidence": 1.5, "explanation": "Bad"}),
        episode_id="R-003",
    )
    assert diag3 is None
    assert err3 is not None


def test_retry_once_on_schema_error_and_invalid_after_second_failure(tmp_path: Path):
    budget_file = tmp_path / "budget_summary.json"
    ledger = BudgetLedger(path=budget_file, max_daily_tokens=300_000, max_daily_calls=10)

    # Case 1: 1st reply malformed, 2nd reply valid
    replies = iter(
        [
            ModelReply(text="not json at all", input_tokens=500, output_tokens=100),
            ModelReply(
                text=json.dumps(
                    {
                        "cause": "algorithm",
                        "confidence": 0.72,
                        "explanation": "Bid depth 3.0 ATR was too shallow during cascade.",
                    }
                ),
                input_tokens=600,
                output_tokens=120,
            ),
        ]
    )
    seen_prompts: list[str] = []

    def invoker(prompt: str, schema_text: str) -> ModelReply:
        seen_prompts.append(prompt)
        return next(replies)

    today = _cst_day(0)
    res = run_structured_diagnosis(
        episode_id="R-100",
        prompt_instruction="Diagnose the rollout.",
        episode_payload={"rollout_id": "R-100", "net_pnl_usdt": -0.62},
        invoker=invoker,
        budget=ledger,
        max_schema_retries=1,
        date_cst=today,
    )
    assert res.status == "ok"
    assert res.attempts == 2
    assert res.cause == "algorithm"
    assert res.cost_usd == "unrecorded"
    assert "VALIDATION ERROR" in seen_prompts[1]
    assert len(res.prompt_sha256) == 64
    assert len(res.schema_sha256) == 64
    assert len(res.input_sha256) == 64

    # Case 2: Both attempts malformed -> status="invalid", retries still billed
    bad_replies = iter(
        [
            ModelReply(text='{"cause": "unknown_layer", "confidence": 0.5, "explanation": "x"}', input_tokens=400, output_tokens=80),
            ModelReply(text='{"cause": "still_bad"}', input_tokens=450, output_tokens=90),
        ]
    )
    res_invalid = run_structured_diagnosis(
        episode_id="R-101",
        prompt_instruction="Diagnose the rollout.",
        episode_payload={"rollout_id": "R-101", "net_pnl_usdt": -0.75},
        invoker=lambda p, s: next(bad_replies),
        budget=ledger,
        max_schema_retries=1,
        date_cst=today,
    )
    assert res_invalid.status == "invalid"
    assert res_invalid.diagnosis is None
    assert res_invalid.attempts == 2
    assert res_invalid.cost_usd == "unrecorded"

    persisted = json.loads(budget_file.read_text(encoding="utf-8"))
    assert persisted["total_usd"] == "unrecorded"
    assert persisted["total_calls"] == 4
    assert persisted["total_tokens"] == (500 + 100 + 600 + 120 + 400 + 80 + 450 + 90)
    assert persisted["unrecorded_retries"] >= 2


def test_forbidden_terms_blocks_before_spending_budget(tmp_path: Path):
    today = _cst_day(0)
    ledger = BudgetLedger(path=tmp_path / "budget.json", max_daily_tokens=300_000, max_daily_calls=10)
    called = False

    def invoker(p: str, s: str) -> ModelReply:
        nonlocal called
        called = True
        return ModelReply(text="{}", input_tokens=10, output_tokens=10)

    with pytest.raises(DiagnosisContractError, match="forbidden terms"):
        run_structured_diagnosis(
            episode_id="R-200",
            prompt_instruction="Diagnose rollout",
            episode_payload={"note": "GroundTruthLabel=harness"},
            invoker=invoker,
            budget=ledger,
            forbidden_terms=("groundtruthlabel",),
            date_cst=today,
        )
    assert called is False
    assert ledger.load(today).total_calls == 0


def test_budget_hard_breaker_persists_across_restarts_for_tokens_and_calls(tmp_path: Path):
    budget_file = tmp_path / "budget_summary.json"
    yesterday = _cst_day(-1)
    today = _cst_day(0)
    day = [yesterday]

    # 1. Token cap (300,000) enforced across a brand-new BudgetLedger instance (simulated restart)
    ledger1 = BudgetLedger(path=budget_file, max_daily_tokens=300_000, max_daily_calls=10, clock_fn=lambda: day[0])
    ledger1.record_usage(tokens=300_000, calls=2)

    restarted_ledger = BudgetLedger(path=budget_file, max_daily_tokens=300_000, max_daily_calls=10, clock_fn=lambda: day[0])
    with pytest.raises(BudgetExceededError, match="daily_token_cap_reached"):
        restarted_ledger.assert_within_budget()

    # Next UTC+8 system clock date rolls over cleanly (while preserving prior day's record)
    day[0] = today
    assert restarted_ledger.assert_within_budget().total_tokens == 0

    # 2. Call cap (10) enforced across restart
    budget_file_calls = tmp_path / "budget_calls.json"
    ledger_c1 = BudgetLedger(path=budget_file_calls, max_daily_tokens=300_000, max_daily_calls=10, clock_fn=lambda: today)
    for _ in range(10):
        ledger_c1.record_usage(tokens=1_000, calls=1)

    ledger_c2 = BudgetLedger(path=budget_file_calls, max_daily_tokens=300_000, max_daily_calls=10, clock_fn=lambda: today)
    with pytest.raises(BudgetExceededError, match="daily_call_cap_reached"):
        ledger_c2.assert_within_budget()
    snap = ledger_c2.load()
    # S8-2: Relay API has no fixed USD pricing table, so total_usd is explicitly "unrecorded"
    # (NOT silently converted to 0.0 USD and NOT deducted from trading PnL/reward); spend is
    # strictly bounded by persisted hard token/call caps across restarts.
    assert snap.total_usd == "unrecorded"
    assert not isinstance(snap.total_usd, (int, float))
    assert ledger_c2.max_daily_tokens == 300_000
    assert ledger_c2.max_daily_calls == 10
    assert snap.total_calls == 10
    assert snap.total_tokens == 10_000
    # Pre-call reservation MUST also reject any additional call once hard cap is reached
    with pytest.raises(BudgetExceededError, match="daily_call_cap_reached"):
        ledger_c2.reserve_call(prompt_text="diagnose rollout", max_output_tokens=100)
