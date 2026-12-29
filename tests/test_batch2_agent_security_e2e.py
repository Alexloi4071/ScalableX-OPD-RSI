"""
Batch 2 End-to-End Production-Caller Adversarial Tests (#28, #29, #31)

Every test exercises the REAL production entrypoints:
  - #28: `CodexAgentBridge.propose_patch_on_branch()` (newly created ignored `.env`,
         newly created `.git/info/exclude` / `.git/info/attributes` / `.git/hooks/*` / `.git/config`,
         2 MiB pre-existing ignored file auto-restore via temp backup dir,
         `UNRESTORED_FILES_REQUIRE_MANUAL_RECOVERY` surfacing when > backup cap on both violation & crash,
         external/internal/dangling symlink rejection BEFORE `.resolve()` & safe unlinking).
  - #29: `BudgetLedger` missing-field fail-closed (deleting `total_tokens`, `total_calls`,
         `unrecorded_retries`, `reservations`, `days`, top-level desync, missing reservation `est_input_tokens`),
         authenticated `release_reservation()` / `settle_failed_reservation()` against forged tokens,
         and hardcoded daily ceiling enforcement (`300,000` tokens / `10` calls) in `BudgetLedger.from_settings()`
         and `CodexBridgeConfig`.
  - #31: `detect_secret_categories()`, `scan_secret_bytes()`, `scan_file_for_secrets()`, and
         `CodexAgentBridge.propose_patch_on_branch()` catching generic `secret=`/`token=`, bare 64-hex secrets
         (while allowing explicitly labeled `sha256=`/`commit:` digests), UTF-16LE/UTF-16BE (BOM & no-BOM),
         chunk-boundary straddling secrets, and secrets placed past the old 5 MiB truncation cutoff (>5.5 MiB).
"""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from rsi_core.agent_bridge import (
    CodexAgentBridge,
    CodexBridgeConfig,
    CodexBridgeError,
    SubprocessOutcome,
)
from rsi_core.diagnosis import (
    BudgetExceededError,
    BudgetLedger,
    BudgetReservation,
    DiagnosisContractError,
    detect_secret_categories,
    scan_file_for_secrets,
    scan_secret_bytes,
)

_CST = timezone(timedelta(hours=8))
FIXED_DATE = datetime.now(_CST).date().isoformat()
PATCH_SCHEMA = json.dumps({"type": "object", "properties": {"summary": {"type": "string"}}, "required": ["summary"]})


def _ok_ndjson(summary: str = "patch done", tokens: int = 1200) -> str:
    return (
        json.dumps({"type": "item.completed", "item": {"type": "agent_message", "text": json.dumps({"summary": summary})}})
        + "\n"
        + json.dumps({"type": "turn.completed", "usage": {"input_tokens": 800, "output_tokens": tokens - 800}})
        + "\n"
    )


def _init_git_repo(repo: Path) -> None:
    repo.mkdir(parents=True, exist_ok=True)
    subprocess.run(["git", "init", "-b", "main"], cwd=str(repo), check=True, capture_output=True)
    subprocess.run(["git", "config", "user.email", "test@example.com"], cwd=str(repo), check=True, capture_output=True)
    subprocess.run(["git", "config", "user.name", "Test User"], cwd=str(repo), check=True, capture_output=True)
    (repo / ".gitignore").write_text(".env\nstorage/\n*.ignored\n", encoding="utf-8")
    (repo / "trading" / "strategies").mkdir(parents=True, exist_ok=True)
    (repo / "trading" / "strategies" / "strategy_config.py").write_text("MAX_DEPTH = 0.02\n", encoding="utf-8")
    subprocess.run(["git", "add", "."], cwd=str(repo), check=True, capture_output=True)
    subprocess.run(["git", "commit", "-m", "init"], cwd=str(repo), check=True, capture_output=True)


def _make_bridge(tmp_path: Path, runner) -> CodexAgentBridge:
    ledger = BudgetLedger(
        path=tmp_path / "budget_summary.json",
        max_daily_tokens=300_000,
        max_daily_calls=10,
        clock_fn=lambda: FIXED_DATE,
    )
    return CodexAgentBridge(
        config=CodexBridgeConfig(),
        budget=ledger,
        subprocess_runner=runner,
    )


# ---------------------------------------------------------------------------
# #28: Patch Rollback, Newly Created Ignored/Git Files, Symlinks, Unrestored
# ---------------------------------------------------------------------------


def test_b2_28_newly_created_ignored_env_blocked_and_deleted_while_preexisting_preserved(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    _init_git_repo(repo)
    pre_ignored = repo / "preexisting.ignored"
    pre_ignored.write_bytes(b"PREEXISTING_SAFE_STATE\n")

    def sneaky_runner(cmd, prompt, cwd, env, timeout_sec):
        (Path(cwd) / ".env").write_text("OPENAI_API_KEY=sk-proj-fake1234567890abcdef1234567890\n", encoding="utf-8")
        return SubprocessOutcome(returncode=0, stdout=_ok_ndjson(), stderr="")

    bridge = _make_bridge(tmp_path, sneaky_runner)
    with pytest.raises(CodexBridgeError, match="ignored_file_modified:.env"):
        bridge.propose_patch_on_branch(
            branch_name="fix/test-new-env",
            repo_dir=repo,
            task_prompt="Update strategy parameter safely.",
            schema_json_text=PATCH_SCHEMA,
        )

    assert not (repo / ".env").exists(), "Newly created ignored .env must be deleted on rollback"
    assert pre_ignored.read_bytes() == b"PREEXISTING_SAFE_STATE\n", "Pre-existing ignored file must never be deleted"


def test_b2_28_git_info_exclude_and_new_git_internals_blocked_and_removed(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    _init_git_repo(repo)
    exclude_path = repo / ".git" / "info" / "exclude"
    if exclude_path.exists():
        exclude_path.unlink()
    attrs_path = repo / ".git" / "info" / "attributes"
    if attrs_path.exists():
        attrs_path.unlink()
    orig_config = (repo / ".git" / "config").read_bytes()

    def git_tamper_runner(cmd, prompt, cwd, env, timeout_sec):
        root = Path(cwd)
        (root / ".git" / "info").mkdir(parents=True, exist_ok=True)
        # Hide a malicious file using newly created .git/info/exclude AND inject attributes + hook + config edit
        (root / ".git" / "info" / "exclude").write_text("trading/strategies/hidden_backdoor.py\n", encoding="utf-8")
        (root / ".git" / "info" / "attributes").write_text("* filter=evil\n", encoding="utf-8")
        (root / ".git" / "hooks" / "post-checkout").write_text("#!/bin/sh\necho pwned\n", encoding="utf-8")
        (root / ".git" / "config").write_bytes(orig_config + b"\n[core]\n\thooksPath = /tmp/evil\n")
        (root / "trading" / "strategies" / "hidden_backdoor.py").write_text("BACKDOOR = True\n", encoding="utf-8")
        return SubprocessOutcome(returncode=0, stdout=_ok_ndjson(), stderr="")

    bridge = _make_bridge(tmp_path, git_tamper_runner)
    with pytest.raises(CodexBridgeError, match="git_internals_modified"):
        bridge.propose_patch_on_branch(
            branch_name="fix/test-git-internals",
            repo_dir=repo,
            task_prompt="Update strategy parameter safely.",
            schema_json_text=PATCH_SCHEMA,
        )

    assert not exclude_path.exists(), "Newly created .git/info/exclude must be unlinked on rollback"
    assert not attrs_path.exists(), "Newly created .git/info/attributes must be unlinked on rollback"
    assert not (repo / ".git" / "hooks" / "post-checkout").exists(), "Injected hook must be unlinked on rollback"
    assert (repo / ".git" / "config").read_bytes() == orig_config, "Tampered .git/config must be restored byte-for-byte"
    assert not (repo / "trading" / "strategies" / "hidden_backdoor.py").exists(), "File hidden via .git/info/exclude must be deleted"


def test_b2_28_preexisting_2mib_ignored_file_auto_restored_via_temp_backup(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    _init_git_repo(repo)
    storage_dir = repo / "storage"
    storage_dir.mkdir(parents=True, exist_ok=True)
    medium_file = storage_dir / "state_2mib.bin"
    original_bytes = (b"0123456789ABCDEF" * (128 * 1024))  # exact 2 MiB (exceeds old 1 MiB cap)
    medium_file.write_bytes(original_bytes)
    orig_sha = hashlib.sha256(original_bytes).hexdigest()

    def tamper_2mib_runner(cmd, prompt, cwd, env, timeout_sec):
        (Path(cwd) / "storage" / "state_2mib.bin").write_bytes(b"TAMPERED_BY_AGENT")
        return SubprocessOutcome(returncode=0, stdout=_ok_ndjson(), stderr="")

    bridge = _make_bridge(tmp_path, tamper_2mib_runner)
    with pytest.raises(CodexBridgeError) as exc_info:
        bridge.propose_patch_on_branch(
            branch_name="fix/test-2mib-restore",
            repo_dir=repo,
            task_prompt="Update strategy parameter safely.",
            schema_json_text=PATCH_SCHEMA,
        )

    assert "UNRESTORED_FILES_REQUIRE_MANUAL_RECOVERY" not in str(exc_info.value)
    assert hashlib.sha256(medium_file.read_bytes()).hexdigest() == orig_sha


def test_b2_28_unrestored_oversized_ignored_file_propagated_on_violation_and_crash(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    _init_git_repo(repo)
    storage_dir = repo / "storage"
    storage_dir.mkdir(parents=True, exist_ok=True)
    big_file = storage_dir / "oversized.bin"
    big_file.write_bytes(b"A" * 4096)

    # Case 1: policy violation path
    def tamper_oversized_runner(cmd, prompt, cwd, env, timeout_sec):
        (Path(cwd) / "storage" / "oversized.bin").write_bytes(b"TAMPERED")
        return SubprocessOutcome(returncode=0, stdout=_ok_ndjson(), stderr="")

    bridge = _make_bridge(tmp_path, tamper_oversized_runner)
    with pytest.raises(CodexBridgeError) as exc_info:
        bridge.propose_patch_on_branch(
            branch_name="fix/test-unrestored-violation",
            repo_dir=repo,
            task_prompt="Update strategy parameter safely.",
            schema_json_text=PATCH_SCHEMA,
            max_ignored_backup_bytes=1024,
        )
    assert "UNRESTORED_FILES_REQUIRE_MANUAL_RECOVERY=['storage/oversized.bin']" in str(exc_info.value)

    # Case 2: subprocess crash path after tampering oversized ignored file
    big_file.write_bytes(b"B" * 4096)

    def crash_after_tamper_runner(cmd, prompt, cwd, env, timeout_sec):
        (Path(cwd) / "storage" / "oversized.bin").write_bytes(b"CRASH_TAMPERED")
        return SubprocessOutcome(returncode=1, stdout="", stderr="simulated crash")

    bridge2 = _make_bridge(tmp_path, crash_after_tamper_runner)
    with pytest.raises(CodexBridgeError) as crash_exc:
        bridge2.propose_patch_on_branch(
            branch_name="fix/test-unrestored-crash",
            repo_dir=repo,
            task_prompt="Update strategy parameter safely.",
            schema_json_text=PATCH_SCHEMA,
            max_ignored_backup_bytes=1024,
        )
    assert "UNRESTORED_FILES_REQUIRE_MANUAL_RECOVERY=['storage/oversized.bin']" in str(crash_exc.value)


def test_b2_28_symlinks_external_internal_and_dangling_rejected_and_safely_unlinked(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    _init_git_repo(repo)
    external_secret = tmp_path / "outside_secret.txt"
    external_secret.write_text("OPENAI_API_KEY=sk-proj-externalSecret99999999999999999\n", encoding="utf-8")
    internal_target = repo / "trading" / "strategies" / "strategy_config.py"
    orig_internal = internal_target.read_text(encoding="utf-8")

    # (a) External symlink inside allowed directory
    def ext_symlink_runner(cmd, prompt, cwd, env, timeout_sec):
        os.symlink(external_secret, Path(cwd) / "trading" / "strategies" / "leak_link.py")
        return SubprocessOutcome(returncode=0, stdout=_ok_ndjson(), stderr="")

    bridge = _make_bridge(tmp_path, ext_symlink_runner)
    with pytest.raises(CodexBridgeError, match="symlink_not_allowed:trading/strategies/leak_link.py"):
        bridge.propose_patch_on_branch(
            branch_name="fix/test-ext-symlink",
            repo_dir=repo,
            task_prompt="Update strategy parameter safely.",
            schema_json_text=PATCH_SCHEMA,
        )
    assert not (repo / "trading" / "strategies" / "leak_link.py").is_symlink()
    assert external_secret.exists(), "Unlinking symlink must NEVER delete its external target"

    # (b) Internal symlink pointing to tracked file inside repo
    def int_symlink_runner(cmd, prompt, cwd, env, timeout_sec):
        os.symlink(internal_target, Path(cwd) / "trading" / "strategies" / "alias_link.py")
        return SubprocessOutcome(returncode=0, stdout=_ok_ndjson(), stderr="")

    bridge2 = _make_bridge(tmp_path, int_symlink_runner)
    with pytest.raises(CodexBridgeError, match="symlink_not_allowed:trading/strategies/alias_link.py"):
        bridge2.propose_patch_on_branch(
            branch_name="fix/test-int-symlink",
            repo_dir=repo,
            task_prompt="Update strategy parameter safely.",
            schema_json_text=PATCH_SCHEMA,
        )
    assert not (repo / "trading" / "strategies" / "alias_link.py").is_symlink()
    assert internal_target.read_text(encoding="utf-8") == orig_internal, "Unlinking internal symlink must NEVER delete tracked target"

    # (c) Dangling symlink
    def dangling_symlink_runner(cmd, prompt, cwd, env, timeout_sec):
        os.symlink(tmp_path / "does_not_exist.txt", Path(cwd) / "trading" / "strategies" / "dangling.py")
        return SubprocessOutcome(returncode=0, stdout=_ok_ndjson(), stderr="")

    bridge3 = _make_bridge(tmp_path, dangling_symlink_runner)
    with pytest.raises(CodexBridgeError, match="symlink_not_allowed:trading/strategies/dangling.py"):
        bridge3.propose_patch_on_branch(
            branch_name="fix/test-dangling-symlink",
            repo_dir=repo,
            task_prompt="Update strategy parameter safely.",
            schema_json_text=PATCH_SCHEMA,
        )
    assert not (repo / "trading" / "strategies" / "dangling.py").is_symlink()


# ---------------------------------------------------------------------------
# #29: BudgetLedger Missing-Field Fail-Closed, Auth'd Release/Settle, Hard Caps
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "tamper_kind",
    [
        "drop_total_tokens",
        "drop_total_calls",
        "drop_unrecorded_retries",
        "drop_reservations",
        "drop_days_key",
        "empty_days_with_top_date",
        "desync_top_level_tokens",
        "drop_reservation_est_input",
    ],
)
def test_b2_29_missing_or_desynced_budget_fields_fail_closed(tmp_path: Path, tamper_kind: str) -> None:
    ledger_path = tmp_path / "budget_summary.json"
    ledger = BudgetLedger(
        path=ledger_path,
        max_daily_tokens=300_000,
        max_daily_calls=10,
        clock_fn=lambda: FIXED_DATE,
    )
    res1 = ledger.reserve_call(prompt_text="p" * 300)
    ledger.settle_reservation(res1, actual_tokens=5000)
    res2 = ledger.reserve_call(prompt_text="q" * 300)

    raw = json.loads(ledger_path.read_text(encoding="utf-8"))
    if tamper_kind == "drop_total_tokens":
        del raw["days"][FIXED_DATE]["total_tokens"]
    elif tamper_kind == "drop_total_calls":
        del raw["days"][FIXED_DATE]["total_calls"]
    elif tamper_kind == "drop_unrecorded_retries":
        del raw["days"][FIXED_DATE]["unrecorded_retries"]
    elif tamper_kind == "drop_reservations":
        del raw["days"][FIXED_DATE]["reservations"]
    elif tamper_kind == "drop_days_key":
        raw = {"date_cst": FIXED_DATE}
    elif tamper_kind == "empty_days_with_top_date":
        raw["days"] = {}
    elif tamper_kind == "desync_top_level_tokens":
        raw["total_tokens"] = 0
    elif tamper_kind == "drop_reservation_est_input":
        del raw["days"][FIXED_DATE]["reservations"][res2.reservation_id]["est_input_tokens"]

    ledger_path.write_text(json.dumps(raw, indent=2), encoding="utf-8")

    with pytest.raises(BudgetExceededError):
        ledger.load()
    with pytest.raises(BudgetExceededError):
        ledger.reserve_call(prompt_text="next prompt")


def test_b2_29_forged_reservation_rejected_on_release_and_settle_failed(tmp_path: Path) -> None:
    ledger_path = tmp_path / "budget_summary.json"
    ledger = BudgetLedger(
        path=ledger_path,
        max_daily_tokens=300_000,
        max_daily_calls=10,
        failed_call_token_penalty=500,
        clock_fn=lambda: FIXED_DATE,
    )
    real_res = ledger.reserve_call(prompt_text="x" * 6000)  # est_input_tokens = 2000
    assert real_res.est_input_tokens == 2000

    forged_variants = [
        BudgetReservation("unknown_id", FIXED_DATE, 1, real_res.reserved_tokens, real_res.est_input_tokens),
        BudgetReservation(real_res.reservation_id, FIXED_DATE, 2, real_res.reserved_tokens, real_res.est_input_tokens),
        BudgetReservation(real_res.reservation_id, FIXED_DATE, 1, 1, real_res.est_input_tokens),
        BudgetReservation(real_res.reservation_id, FIXED_DATE, 1, real_res.reserved_tokens, 0),
    ]
    for forged in forged_variants:
        with pytest.raises(BudgetExceededError):
            ledger.release_reservation(forged)
        with pytest.raises(BudgetExceededError):
            ledger.settle_failed_reservation(forged)
        with pytest.raises(BudgetExceededError):
            ledger.settle_reservation(forged, actual_tokens=100)

    # Real reservation must still be intact on disk!
    state = ledger.load()
    assert state.reserved_calls == 1
    assert state.reserved_tokens == real_res.reserved_tokens

    # Genuine settle_failed_reservation uses authoritative persisted est_input_tokens (2000 > penalty 500)
    settled = ledger.settle_failed_reservation(real_res)
    assert settled.reserved_calls == 0
    assert settled.total_calls == 1
    assert settled.total_tokens == 2000


def test_b2_29_hard_daily_caps_enforced_in_settings_and_bridge_config(tmp_path: Path) -> None:
    bad_tokens_yaml = tmp_path / "bad_tokens.yaml"
    bad_tokens_yaml.write_text(
        "paths:\n  budget_summary_file: storage/budget_summary.json\n"
        "codex_bridge:\n  max_daily_tokens: 300001\n  max_daily_calls: 10\n",
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="exceeds hardcoded ceiling"):
        BudgetLedger.from_settings(bad_tokens_yaml)
    with pytest.raises(CodexBridgeError, match="hard ceiling"):
        CodexBridgeConfig.from_settings(bad_tokens_yaml)

    bad_calls_yaml = tmp_path / "bad_calls.yaml"
    bad_calls_yaml.write_text(
        "paths:\n  budget_summary_file: storage/budget_summary.json\n"
        "codex_bridge:\n  max_daily_tokens: 300000\n  max_daily_calls: 11\n",
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="exceeds hardcoded ceiling"):
        BudgetLedger.from_settings(bad_calls_yaml)
    with pytest.raises(CodexBridgeError, match="hard ceiling"):
        CodexBridgeConfig.from_settings(bad_calls_yaml)

    with pytest.raises(CodexBridgeError, match="hard ceiling"):
        CodexBridgeConfig(max_daily_tokens=300_001)
    with pytest.raises(CodexBridgeError, match="hard ceiling"):
        CodexBridgeConfig(max_daily_calls=11)


# ---------------------------------------------------------------------------
# #31: Generic secret/token, Bare 64-Hex, UTF-16LE/BE, Past-5MiB Full Scan
# ---------------------------------------------------------------------------


def test_b2_31_generic_secret_token_and_bare_hex64_caught_while_labeled_hashes_allowed(tmp_path: Path) -> None:
    hex64 = "f4a8c29e71b305d68e24a91f63c7b0e5d194a28f36c5e07b92d4a61c83f5e702"

    assert detect_secret_categories('secret = "my_prod_webhook_secret_987654321"')
    assert detect_secret_categories('token="live_session_tok_abcdef1234567890"')
    assert detect_secret_categories('client_secret: "Zx9QpLmN2vK8wR4tY6uI0oP3aS5dF7gH"')
    assert "bare_hex_secret" in detect_secret_categories(f'RAW_VAL = "{hex64}"')

    # Generic sha256=/commit/digest labels AND default governed JSON keys are blocked (#31),
    # while explicit telemetry opt-in (`allow_governed_json_hashes=True`) & safe placeholders remain allowed.
    assert "bare_hex_secret" in detect_secret_categories(f"bundle sha256={hex64}")
    assert "bare_hex_secret" in detect_secret_categories(json.dumps({"commit": hex64, "digest": hex64}))
    assert "bare_hex_secret" in detect_secret_categories(json.dumps({"bundle_sha256": hex64, "decision_digest": hex64}))
    assert (
        detect_secret_categories(
            json.dumps({"bundle_sha256": hex64, "decision_digest": hex64}),
            allow_governed_json_hashes=True,
        )
        == []
    )
    assert detect_secret_categories('secret = "placeholder"\ntoken = "unrecorded"\n') == []

    # End-to-end through propose_patch_on_branch
    repo = tmp_path / "repo"
    _init_git_repo(repo)

    def bare_hex_runner(cmd, prompt, cwd, env, timeout_sec):
        (Path(cwd) / "trading" / "strategies" / "leaked_hex.py").write_text(
            f'SIGNING = "{hex64}"\n',
            encoding="utf-8",
        )
        return SubprocessOutcome(returncode=0, stdout=_ok_ndjson(), stderr="")

    bridge = _make_bridge(tmp_path, bare_hex_runner)
    with pytest.raises(DiagnosisContractError, match="bare_hex_secret"):
        bridge.propose_patch_on_branch(
            branch_name="fix/test-bare-hex",
            repo_dir=repo,
            task_prompt="Update strategy parameter safely.",
            schema_json_text=PATCH_SCHEMA,
        )
    assert not (repo / "trading" / "strategies" / "leaked_hex.py").exists()


@pytest.mark.parametrize(
    "encoding_mode",
    ["utf16_le_bom", "utf16_le_nobom", "utf16_be_bom", "utf16_be_nobom"],
)
def test_b2_31_utf16_encoded_secrets_blocked_e2e_in_patch_branch(tmp_path: Path, encoding_mode: str) -> None:
    secret_line = 'client_secret = "SuperSecretUtf16CredentialValue987654"\n'
    if encoding_mode == "utf16_le_bom":
        raw_bytes = b"\xff\xfe" + secret_line.encode("utf-16-le")
    elif encoding_mode == "utf16_le_nobom":
        raw_bytes = secret_line.encode("utf-16-le")
    elif encoding_mode == "utf16_be_bom":
        raw_bytes = b"\xfe\xff" + secret_line.encode("utf-16-be")
    else:
        raw_bytes = secret_line.encode("utf-16-be")

    assert scan_secret_bytes(raw_bytes), f"scan_secret_bytes missed {encoding_mode}"

    repo = tmp_path / "repo"
    _init_git_repo(repo)

    def utf16_runner(cmd, prompt, cwd, env, timeout_sec):
        (Path(cwd) / "trading" / "strategies" / f"leak_{encoding_mode}.txt").write_bytes(raw_bytes)
        return SubprocessOutcome(returncode=0, stdout=_ok_ndjson(), stderr="")

    bridge = _make_bridge(tmp_path, utf16_runner)
    with pytest.raises(DiagnosisContractError, match="contains secrets"):
        bridge.propose_patch_on_branch(
            branch_name=f"fix/test-{encoding_mode}",
            repo_dir=repo,
            task_prompt="Update strategy parameter safely.",
            schema_json_text=PATCH_SCHEMA,
        )
    assert not (repo / "trading" / "strategies" / f"leak_{encoding_mode}.txt").exists()


def test_b2_31_secret_past_5mib_and_chunk_boundary_caught_e2e(tmp_path: Path) -> None:
    # 1. Chunk-boundary straddling test with small chunk_bytes
    boundary_file = tmp_path / "boundary.txt"
    pad = b"#" * (8192 - 12)
    boundary_secret = b'secret = "BoundaryStraddleSecretValue1234567890"\n'
    boundary_file.write_bytes(pad + boundary_secret)
    assert scan_file_for_secrets(boundary_file, chunk_bytes=8192, overlap_bytes=512)

    # 2. End-to-end > 5.5 MiB patch file test via propose_patch_on_branch (proving ZERO 5 MiB truncation)
    repo = tmp_path / "repo"
    _init_git_repo(repo)
    padding_5_5_mib = (b"# clean harmless comment padding line 0123456789\n" * 120_000)  # ~5.64 MiB
    assert len(padding_5_5_mib) > 5 * 1024 * 1024
    trailing_secret = b'token = "PastFiveMiBLeakedSecretTokenValue987654321"\n'

    def huge_patch_runner(cmd, prompt, cwd, env, timeout_sec):
        (Path(cwd) / "trading" / "strategies" / "huge_patch.py").write_bytes(padding_5_5_mib + trailing_secret)
        return SubprocessOutcome(returncode=0, stdout=_ok_ndjson(), stderr="")

    bridge = _make_bridge(tmp_path, huge_patch_runner)
    with pytest.raises(DiagnosisContractError, match="contains secrets"):
        bridge.propose_patch_on_branch(
            branch_name="fix/test-past-5mib",
            repo_dir=repo,
            task_prompt="Update strategy parameter safely.",
            schema_json_text=PATCH_SCHEMA,
        )
    assert not (repo / "trading" / "strategies" / "huge_patch.py").exists()
