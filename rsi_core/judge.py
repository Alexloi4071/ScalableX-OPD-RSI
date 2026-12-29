"""
統一配對統計判定閘門 (rsi_core/judge.py)

修補 ChokepointPT/agent-rsi 原版 judge.py 漏洞，統一封裝全部 Locked Spec：
  1. 雙尺度防截斷映射：
     - 單筆復盤診斷尺度：DEFAULT_SINGLE_SCALE_USDT = 1.00 (2.0 * 1R)
     - 6h 全組合時間桶配對尺度：DEFAULT_BUCKET_SCALE_USDT = 3.00 (max_concurrent_positions=3 * 2R)
       防止桶內多筆交易加總超過 ±$1.00 時被截斷成 0.0/1.0 導致投注區間對尾端大虧失明。
  2. 雙層配對結構：
     - 主配對單位（進 PairedIntervalSelector / WinLossSelector / NoRegressionSelector）：
       不重疊 6h 全組合時間桶 (YYYY-MM-DD_B0..B3)，順序與數量於評分前鎖死。
     - 輔助診斷維度：symbol × UTC day 拆解，檢查利潤是否過度集中於單一幣種。
  3. 強制內建全部四道加量門檻＋前後兩半各自為正＋延遲檢核：
     - 統計選擇器過關（improve: PairedInterval 或 WinLoss 且不可 Crossed Ends；cut_risk: NoRegression(0.01)）
     - 每筆均利不降（improve）
     - 最差單筆 Rollout 不更差
     - 最差單日 PnL 不更差
     - 前後兩半各自為正（Split-half positive，按時間桶順序切兩半）
     - 回放延遲 >= 真實延遲
"""

from __future__ import annotations

import hashlib
import hmac
import json
import math
import os
from collections import defaultdict
from dataclasses import dataclass, field
from statistics import fmean
from typing import Any, Mapping, Sequence

from rsi_core.rules import check_paired_tasks_locked, check_replay_latency
from rsi_core.selectors import NoRegressionSelector, PairedIntervalSelector, WinLossSelector
from rsi_core.statistics import EvaluationResult, UpdateCandidate


DEFAULT_SINGLE_SCALE_USDT = 1.00
DEFAULT_BUCKET_SCALE_USDT = 3.00
HARD_MIN_BUCKET_SCALE_USDT = 1.00
HARD_MAX_BUCKET_SCALE_USDT = 10.00
HARD_MAX_TOLERANCE_USDT = 1e-6
DEFAULT_MAX_REGRESSION = 0.01
HARD_MAX_REGRESSION = 0.01
HARD_MIN_CONFIDENCE = 0.95
DEFAULT_CONCENTRATION_WARN_SHARE = 0.60
# S3-1: Minimum fraction of pre-locked time buckets that MUST contain >= 1 candidate rollout.
DEFAULT_MIN_CANDIDATE_BUCKET_COVERAGE = 0.50
HARD_MIN_CANDIDATE_BUCKET_COVERAGE = 0.50
# 暫定門檻（未經真實 L2 數據驗證，錄盤後重估；不得弱化，非最終拍板值）
PROVISIONAL_MIN_DSR = 0.95
# #12: Degenerate near-constant / synthetic-variance bucket series guardrails
MIN_DSR_SERIES_STD_USDT = 1e-4
MIN_DSR_COEFFICIENT_OF_VARIATION = 0.20  # >=20% CV -> caps per-6h-bucket |SR| <= 5.0 (blocks CV=1.01% SR~96.5 bypass)
MAX_DSR_OBSERVED_BUCKET_SR = 5.0  # per-6h-bucket SR=5.0 already equals ~191 annualized SR; anything above is synthetic
# S7-3: Canonical bucket attribution rule aligned with trading/harness/rollout_logger.py (exit_ts_utc UTC 6h window).
BUCKET_ATTRIBUTION_RULE = "exit_ts_utc"

# #13: External keyed HMAC configuration (STRICTLY OUTSIDE repository workspace!)
REGISTRY_HMAC_KEY_ENV = "RSI_REGISTRY_HMAC_KEY"
REGISTRY_HMAC_KEY_PATH_ENV = "RSI_REGISTRY_HMAC_KEY_PATH"
REGISTRY_ANCHORS_DIR_ENV = "RSI_REGISTRY_ANCHORS_DIR"
MIN_HMAC_KEY_BYTES = 16
_REPO_ROOT = os.path.realpath(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
_DEFAULT_REGISTRY_SENTINEL: Any = object()
# #12(2): Authoritative repo-anchored absolute path (immune to os.chdir / fake cwd!)
DEFAULT_REGISTRY_PATH = os.path.join(_REPO_ROOT, "rsi_core", "registry.json")


def atomic_write_exclusive_file(
    target: "Path",
    data: bytes,
    *,
    mode: int | None = None,
) -> None:
    """
    Atomically persist bytes using `tempfile.mkstemp` (`O_CREAT | O_EXCL` with unpredictable suffix,
    blocking pre-planted tmp symlink overwrite attacks #13(2)) + `os.fsync` + optional `os.chmod` + `os.replace`.
    """
    import tempfile as _tempfile

    target.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = _tempfile.mkstemp(prefix=f".{target.name}.", suffix=".tmp", dir=str(target.parent))
    tmp = target.parent / os.path.basename(tmp_name)
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        if mode is not None and os.name == "posix":
            os.chmod(tmp, mode)
        os.replace(tmp, target)
    except Exception:
        try:
            tmp.unlink(missing_ok=True)
        except OSError:
            pass
        raise


def _is_path_inside_workspace(target: "Path") -> bool:
    """
    Return True if `target` lies inside the repository workspace root under ANY of:
      - lexical `abspath`
      - resolved `realpath`
      - `normcase` & case-folded (`.casefold()`) comparison (blocks case-insensitive FS bypasses #13(5))
      - filesystem `(st_dev, st_ino)` ancestor equality (`os.path.samefile`) against `_REPO_ROOT`
    """
    from pathlib import Path

    repo_root_abs = os.path.abspath(_REPO_ROOT)
    repo_root_real = os.path.realpath(_REPO_ROOT)
    repo_variants = (
        repo_root_abs,
        repo_root_real,
        os.path.normcase(repo_root_abs),
        os.path.normcase(repo_root_real),
        repo_root_abs.casefold(),
        repo_root_real.casefold(),
    )
    t_abs = os.path.abspath(str(target))
    t_real = os.path.realpath(str(target))
    target_variants = (
        t_abs,
        t_real,
        os.path.normcase(t_abs),
        os.path.normcase(t_real),
        t_abs.casefold(),
        t_real.casefold(),
    )
    for cand, root in zip(target_variants, repo_variants):
        try:
            if os.path.commonpath([cand, root]) == root:
                return True
        except ValueError:
            pass

    # Filesystem-authoritative inode check across all existing ancestors (handles case-insensitive mounts/bind mounts)
    try:
        repo_st = os.stat(repo_root_real)
        repo_dev_ino = (repo_st.st_dev, repo_st.st_ino)
        cur = Path(t_abs)
        for anc in (cur, *cur.parents):
            try:
                ast = os.stat(anc)
                if (ast.st_dev, ast.st_ino) == repo_dev_ino:
                    return True
            except OSError:
                continue
    except OSError:
        pass
    return False


def _assert_no_symlink_components(target: "Path") -> None:
    """Reject if `target` itself or any existing ancestor component is a symlink."""
    import stat as _stat
    from pathlib import Path

    abs_p = Path(os.path.abspath(str(target)))
    cur = Path(abs_p.anchor) if abs_p.anchor else Path(".")
    for part in abs_p.parts[1:] if abs_p.anchor else abs_p.parts:
        cur = cur / part
        try:
            st = os.lstat(cur)
        except FileNotFoundError:
            continue
        if _stat.S_ISLNK(st.st_mode):
            raise ValueError(f"Refusing symlink component in external HMAC/anchor path: {cur} (#13)")


def _external_config_root() -> "Path":
    from pathlib import Path

    if os.name == "nt":
        base = Path(os.environ.get("LOCALAPPDATA") or Path.home())
        root = base / "nautilus-binance-rsi"
    else:
        xdg = os.environ.get("XDG_CONFIG_HOME", "").strip()
        base = Path(xdg) if xdg else (Path.home() / ".config")
        root = base / "nautilus-binance-rsi"
    # #13(4): Reject XDG_CONFIG_HOME / LOCALAPPDATA pointing inside repository workspace or via symlink
    if _is_path_inside_workspace(root):
        raise ValueError(
            f"External config root {root} (from XDG_CONFIG_HOME/LOCALAPPDATA) must NOT reside inside "
            "repository workspace (#13)"
        )
    _assert_no_symlink_components(root)
    return root


def default_registry_hmac_key_path() -> "Path":
    """Return the default external HMAC keyfile path STRICTLY outside the repository workspace (#13)."""
    kp = _external_config_root() / "registry_hmac.key"
    if _is_path_inside_workspace(kp):
        raise ValueError(f"External HMAC keyfile {kp} must NOT reside inside repository workspace (#13)")
    return kp


def default_registry_anchors_dir() -> "Path":
    """Return the default external monotonic anchor directory strictly outside the repository workspace (#12/#13/#38)."""
    from pathlib import Path

    env_dir = os.environ.get(REGISTRY_ANCHORS_DIR_ENV, "").strip()
    if env_dir:
        p = Path(env_dir)
        if _is_path_inside_workspace(p):
            raise ValueError(
                f"External anchor directory {p} must NOT reside inside repository workspace (#13/#38)"
            )
        _assert_no_symlink_components(p)
        return p
    root_anchors = _external_config_root() / "anchors"
    if _is_path_inside_workspace(root_anchors):
        raise ValueError(
            f"External anchor directory {root_anchors} must NOT reside inside repository workspace (#13/#38)"
        )
    _assert_no_symlink_components(root_anchors)
    return root_anchors


def __getattr__(name: str) -> Any:
    """Lazy module attribute lookup so `DEFAULT_REGISTRY_HMAC_KEY_PATH` is never eagerly evaluated at import time (#13)."""
    if name == "DEFAULT_REGISTRY_HMAC_KEY_PATH":
        return str(default_registry_hmac_key_path())
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")

REQUIRED_GATE_NAMES: tuple[str, ...] = (
    "selector_passed",
    "no_crossed_ends",
    "mean_pnl_not_worse",
    "worst_rollout_not_worse",
    "worst_day_not_worse",
    "split_half_positive",
    "non_zero_diff",
    "candidate_non_empty",
    "candidate_bucket_coverage",
    "deflated_sharpe_passed",
)

# Module-private runtime HMAC key so hand-crafted GateEvaluationOutcome instances cannot spoof judge_paired_rollouts().
_JUDGE_SEAL_KEY: bytes = os.urandom(32)


def _validate_and_read_external_keyfile(kp: "Path") -> bytes:
    """
    Validate an external HMAC keyfile strictly BEFORE reading (#13):
      1. MUST reside strictly outside the repository workspace (blocks planted workspace keyfiles).
      2. Neither the keyfile nor any ancestor directory may be a symlink.
      3. MUST be a regular file (never FIFO/device/dir).
      4. On POSIX, MUST be owned by current user with zero group/other permissions (`mode & 0o077 == 0`, e.g. 0600).
      5. Key material MUST be >= MIN_HMAC_KEY_BYTES (16) non-whitespace bytes.
    """
    import stat as _stat

    if _is_path_inside_workspace(kp):
        raise ValueError(
            f"Refusing HMAC keyfile inside repository workspace: {kp} (#13; key must live outside workspace)"
        )
    _assert_no_symlink_components(kp)
    try:
        st = os.lstat(kp)
    except OSError as exc:
        raise ValueError(f"Failed to stat external HMAC keyfile {kp}: {exc}") from None
    if _stat.S_ISLNK(st.st_mode) or not _stat.S_ISREG(st.st_mode):
        raise ValueError(f"External HMAC keyfile {kp} must be a regular non-symlink file (#13)")
    if os.name == "posix":
        mode = _stat.S_IMODE(st.st_mode)
        if (mode & 0o077) != 0:
            raise ValueError(
                f"Insecure permissions {oct(mode)} on external HMAC keyfile {kp}: "
                "must have zero group/other access (e.g. 0o600; #13)"
            )
        if hasattr(os, "getuid") and st.st_uid != os.getuid():
            raise ValueError(
                f"External HMAC keyfile {kp} owned by uid={st.st_uid} != current uid={os.getuid()} (#13)"
            )
    raw = kp.read_bytes().strip()
    if len(raw) < MIN_HMAC_KEY_BYTES:
        raise ValueError(f"External HMAC keyfile {kp} is too short (<{MIN_HMAC_KEY_BYTES} bytes; #13)")
    return hashlib.sha256(raw).digest()


def provision_registry_hmac_key(
    key_path: str | os.PathLike[str] | None = None,
    *,
    overwrite: bool = False,
) -> "Path":
    """
    Explicit operator provisioning utility to generate a mode-0600 external HMAC keyfile
    STRICTLY outside the repository workspace using `O_EXCL` atomic temp files (#13).
    Never invoked silently by read/write APIs.
    """
    from pathlib import Path

    kp = Path(key_path) if key_path is not None else default_registry_hmac_key_path()
    if _is_path_inside_workspace(kp):
        raise ValueError(
            f"Refusing to provision HMAC keyfile inside repository workspace: {kp} (#13)"
        )
    _assert_no_symlink_components(kp)
    if (kp.exists() or kp.is_symlink()) and not overwrite:
        raise FileExistsError(f"External HMAC keyfile already exists at {kp} (pass overwrite=True to rotate)")
    kp.parent.mkdir(parents=True, exist_ok=True)
    if os.name == "posix":
        try:
            os.chmod(kp.parent, 0o700)
        except OSError:
            pass
    generated_hex = os.urandom(32).hex().encode("ascii")
    atomic_write_exclusive_file(kp, generated_hex + b"\n", mode=0o600)
    return kp


def resolve_registry_hmac_key(
    *,
    hmac_key: bytes | str | None = None,
    key_path: str | os.PathLike[str] | None = None,
    create_if_missing: bool = False,
) -> bytes | None:
    """
    Resolve the external HMAC-SHA256 signing key protecting persisted `registry.json` rows,
    `gate_summary` proofs, `commits.jsonl` WAL records, and SQLite `rollouts` rows (#13 / #38).

    Security guarantees (#13):
      1. NEVER silently auto-generates a keyfile (`create_if_missing=True` is unconditionally forbidden).
      2. NEVER loads a keyfile located inside the repository workspace (blocks planted `storage/.registry_hmac.key`).
      3. Rejects symlinks, symlink parents, non-regular files, and loose permissions (`mode & 0o077 != 0`).
      4. Enforces `MIN_HMAC_KEY_BYTES` (16 bytes) across ALL key sources (explicit bytes/str, env, keyfile).
      5. Priority: explicit `hmac_key` -> env `RSI_REGISTRY_HMAC_KEY` -> explicit `key_path` /
         env `RSI_REGISTRY_HMAC_KEY_PATH` -> external default `~/.config/nautilus-binance-rsi/registry_hmac.key`.
      6. Returns `None` when no key is provisioned (verification fails closed; write paths MUST call
         `require_registry_hmac_key()`).
    """
    from pathlib import Path

    if create_if_missing:
        raise ValueError(
            "Silent HMAC key auto-generation (create_if_missing=True) is unconditionally forbidden (#13); "
            "provision explicitly via RSI_REGISTRY_HMAC_KEY or provision_registry_hmac_key()."
        )

    if hmac_key is not None:
        if isinstance(hmac_key, bytes):
            if len(hmac_key) < MIN_HMAC_KEY_BYTES:
                raise ValueError(
                    f"hmac_key bytes must be at least {MIN_HMAC_KEY_BYTES} bytes, got {len(hmac_key)} (#13)"
                )
            return hmac_key
        raw_str = str(hmac_key).strip()
        if len(raw_str.encode("utf-8")) < MIN_HMAC_KEY_BYTES:
            raise ValueError(
                f"hmac_key string must be at least {MIN_HMAC_KEY_BYTES} bytes, got {len(raw_str.encode('utf-8'))} (#13)"
            )
        return hashlib.sha256(raw_str.encode("utf-8")).digest()

    env_val = os.environ.get(REGISTRY_HMAC_KEY_ENV, "").strip()
    if env_val:
        if len(env_val.encode("utf-8")) < MIN_HMAC_KEY_BYTES:
            raise ValueError(
                f"{REGISTRY_HMAC_KEY_ENV} must be at least {MIN_HMAC_KEY_BYTES} bytes, "
                f"got {len(env_val.encode('utf-8'))} (#13)"
            )
        return hashlib.sha256(env_val.encode("utf-8")).digest()

    env_path = os.environ.get(REGISTRY_HMAC_KEY_PATH_ENV, "").strip()
    explicit_path = key_path if key_path is not None else (env_path if env_path else None)
    if explicit_path is not None:
        kp = Path(explicit_path)
        if not kp.exists() and not kp.is_symlink():
            if _is_path_inside_workspace(kp):
                raise ValueError(f"Refusing HMAC keyfile inside repository workspace: {kp} (#13)")
            return None
        return _validate_and_read_external_keyfile(kp)

    default_kp = default_registry_hmac_key_path()
    if default_kp.exists() or default_kp.is_symlink():
        return _validate_and_read_external_keyfile(default_kp)
    return None


def require_registry_hmac_key(
    *,
    hmac_key: bytes | str | None = None,
    key_path: str | os.PathLike[str] | None = None,
) -> bytes:
    """Resolve external HMAC key or raise fail-closed ValueError (NO silent key auto-generation, #13)."""
    key = resolve_registry_hmac_key(hmac_key=hmac_key, key_path=key_path, create_if_missing=False)
    if key is None:
        raise ValueError(
            f"External HMAC key not provisioned (#13): set {REGISTRY_HMAC_KEY_ENV} or run "
            "provision_registry_hmac_key() outside the repository workspace."
        )
    return key


def compute_gate_decision_hmac(decision_digest: str, *, hmac_key: bytes) -> str:
    """Compute keyed HMAC-SHA256 authenticating a persisted gate_summary decision_digest."""
    msg = f"gate_summary|{decision_digest}".encode("utf-8")
    return hmac.new(hmac_key, msg, hashlib.sha256).hexdigest()


def to_unit(pnl_usdt: float, scale_usdt: float) -> float:
    """Map finite non-bool PnL (USDT) to [0.0, 1.0] where 0.5 = break-even so betting interval bounds hold."""
    if isinstance(pnl_usdt, bool) or not isinstance(pnl_usdt, (int, float)) or not math.isfinite(pnl_usdt):
        raise ValueError(f"pnl_usdt must be a finite non-bool number, got {pnl_usdt!r}")
    if isinstance(scale_usdt, bool) or not isinstance(scale_usdt, (int, float)) or not math.isfinite(scale_usdt) or scale_usdt <= 0.0:
        raise ValueError(f"scale_usdt must be a finite non-bool number > 0, got {scale_usdt!r}")
    return min(1.0, max(0.0, 0.5 + float(pnl_usdt) / (2.0 * float(scale_usdt))))


def _canonical_json(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False)


def compute_locked_buckets_sha256(locked_bucket_ids: Sequence[str]) -> str:
    return hashlib.sha256(
        json.dumps(list(locked_bucket_ids), separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    ).hexdigest()


def compute_gate_decision_digest(
    *,
    selected: bool,
    kind: str,
    scale_usdt: float,
    candidate_id: str,
    candidate_strategy_version: str,
    candidate_harness_hash: str,
    candidate_memory_hash: str,
    candidate_risk_limits_hash: str,
    locked_bucket_ids_sha256: str,
    bucket_count: int,
    candidate_trade_count: int,
    candidate_covered_buckets: int,
    min_candidate_bucket_coverage: float,
    gates: Mapping[str, bool],
    selector_details: Mapping[str, Any],
) -> str:
    payload = {
        "selected": bool(selected),
        "kind": str(kind),
        "scale_usdt": round(float(scale_usdt), 8),
        "candidate_id": str(candidate_id),
        "candidate_strategy_version": str(candidate_strategy_version),
        "candidate_harness_hash": str(candidate_harness_hash),
        "candidate_memory_hash": str(candidate_memory_hash),
        "candidate_risk_limits_hash": str(candidate_risk_limits_hash),
        "locked_bucket_ids_sha256": str(locked_bucket_ids_sha256),
        "bucket_count": int(bucket_count),
        "candidate_trade_count": int(candidate_trade_count),
        "candidate_covered_buckets": int(candidate_covered_buckets),
        "min_candidate_bucket_coverage": round(float(min_candidate_bucket_coverage), 8),
        "gates": {str(k): bool(v) for k, v in sorted(gates.items())},
        "selector_outcomes": {
            str(k): bool(v.get("select", False))
            for k, v in sorted(selector_details.items())
            if isinstance(v, Mapping)
        },
    }
    return hashlib.sha256(_canonical_json(payload).encode("utf-8")).hexdigest()


def _sign_judge_seal(decision_digest: str, candidate_strategy_version: str, candidate_trade_count: int) -> str:
    msg = f"{decision_digest}|{candidate_strategy_version}|{candidate_trade_count}".encode("utf-8")
    return hmac.new(_JUDGE_SEAL_KEY, msg, hashlib.sha256).hexdigest()


@dataclass(frozen=True)
class GateEvaluationOutcome:
    selected: bool
    kind: str
    scale_usdt: float
    selector_details: dict[str, dict[str, Any]]
    gates: dict[str, bool]
    gate_reasons: list[str]
    bucket_count: int
    candidate_total_pnl_usdt: float
    incumbent_total_pnl_usdt: float
    candidate_mean_pnl_usdt: float
    incumbent_mean_pnl_usdt: float
    worst_rollout_cand_usdt: float
    worst_rollout_inc_usdt: float
    worst_day_cand_usdt: float
    worst_day_inc_usdt: float
    first_half_mean_diff_usdt: float
    second_half_mean_diff_usdt: float
    symbol_utc_day_diagnostic: dict[str, Any] = field(default_factory=dict)
    zero_diff_anomaly: bool = False
    # S3-1 / S3-3 candidate binding, coverage, and cryptographic proof fields
    candidate_id: str = ""
    candidate_strategy_version: str = ""
    candidate_harness_hash: str = ""
    candidate_memory_hash: str = ""
    candidate_risk_limits_hash: str = ""
    candidate_trade_count: int = 0
    candidate_covered_buckets: int = 0
    candidate_bucket_coverage_ratio: float = 0.0
    min_candidate_bucket_coverage: float = DEFAULT_MIN_CANDIDATE_BUCKET_COVERAGE
    locked_bucket_ids_sha256: str = ""
    decision_digest: str = ""
    _judge_seal: str = field(default="", repr=False)


def verify_gate_outcome_seal(outcome: GateEvaluationOutcome) -> bool:
    """
    Verify that a GateEvaluationOutcome was genuinely produced by `judge_paired_rollouts()`
    in this process and that none of its decision fields were altered after evaluation.
    """
    if not isinstance(outcome, GateEvaluationOutcome):
        return False
    if not outcome.decision_digest or not outcome._judge_seal:
        return False
    expected_digest = compute_gate_decision_digest(
        selected=outcome.selected,
        kind=outcome.kind,
        scale_usdt=outcome.scale_usdt,
        candidate_id=outcome.candidate_id,
        candidate_strategy_version=outcome.candidate_strategy_version,
        candidate_harness_hash=outcome.candidate_harness_hash,
        candidate_memory_hash=outcome.candidate_memory_hash,
        candidate_risk_limits_hash=outcome.candidate_risk_limits_hash,
        locked_bucket_ids_sha256=outcome.locked_bucket_ids_sha256,
        bucket_count=outcome.bucket_count,
        candidate_trade_count=outcome.candidate_trade_count,
        candidate_covered_buckets=outcome.candidate_covered_buckets,
        min_candidate_bucket_coverage=outcome.min_candidate_bucket_coverage,
        gates=outcome.gates,
        selector_details=outcome.selector_details,
    )
    if not hmac.compare_digest(outcome.decision_digest, expected_digest):
        return False
    expected_seal = _sign_judge_seal(
        outcome.decision_digest,
        outcome.candidate_strategy_version,
        outcome.candidate_trade_count,
    )
    return hmac.compare_digest(outcome._judge_seal, expected_seal)


def serialize_gate_summary(
    outcome: GateEvaluationOutcome,
    *,
    hmac_key: bytes | str | None = None,
    key_path: str | os.PathLike[str] | None = None,
) -> dict[str, Any]:
    """
    S8-2 / S3-3 / #13: Serialize a verified runtime-sealed `GateEvaluationOutcome` into a canonical
    JSON-safe `gate_summary` dict stamped with BOTH `decision_digest` AND external-keyed
    `decision_hmac` (refuses forged outcomes).
    """
    if not verify_gate_outcome_seal(outcome):
        raise ValueError("Cannot serialize forged or unsealed GateEvaluationOutcome")
    key = require_registry_hmac_key(hmac_key=hmac_key, key_path=key_path)
    decision_hmac = compute_gate_decision_hmac(str(outcome.decision_digest), hmac_key=key)
    return {
        "selected": bool(outcome.selected),
        "kind": str(outcome.kind),
        "scale_usdt": round(float(outcome.scale_usdt), 8),
        "candidate_id": str(outcome.candidate_id),
        "candidate_strategy_version": str(outcome.candidate_strategy_version),
        "candidate_harness_hash": str(outcome.candidate_harness_hash),
        "candidate_memory_hash": str(outcome.candidate_memory_hash),
        "candidate_risk_limits_hash": str(outcome.candidate_risk_limits_hash),
        "locked_bucket_ids_sha256": str(outcome.locked_bucket_ids_sha256),
        "bucket_count": int(outcome.bucket_count),
        "candidate_trade_count": int(outcome.candidate_trade_count),
        "candidate_covered_buckets": int(outcome.candidate_covered_buckets),
        "min_candidate_bucket_coverage": round(float(outcome.min_candidate_bucket_coverage), 8),
        "gates": {str(k): bool(v) for k, v in sorted(outcome.gates.items())},
        "selector_details": {
            str(k): {"select": bool(v.get("select", False))}
            for k, v in sorted(outcome.selector_details.items())
            if isinstance(v, Mapping)
        },
        "decision_digest": str(outcome.decision_digest),
        "decision_hmac": decision_hmac,
    }


def verify_persisted_gate_summary(
    summary: Any,
    *,
    hmac_key: bytes | str | None = None,
    key_path: str | os.PathLike[str] | None = None,
) -> bool:
    """
    S8-2 / S3-3 / #11 / #12 / #13: Fail-closed verification of a persisted `gate_summary` dict loaded
    from `rsi_core/registry.json` or WAL records. Rejects hand-forged dicts missing valid
    `decision_digest`, missing/invalid external-keyed `decision_hmac`, out-of-bounds `scale_usdt`,
    missing any REQUIRED_GATE_NAMES (including `deflated_sharpe_passed`), or zero trades/coverage.
    """
    if not isinstance(summary, Mapping):
        return False
    if summary.get("selected") is not True:
        return False
    gates = summary.get("gates")
    if not isinstance(gates, Mapping):
        return False
    if any(gates.get(g) is not True for g in REQUIRED_GATE_NAMES):
        return False
    if any(v is not True for v in gates.values()):
        return False

    try:
        trade_count = int(summary["candidate_trade_count"])
        covered_buckets = int(summary["candidate_covered_buckets"])
        bucket_count = int(summary["bucket_count"])
        scale_usdt = float(summary["scale_usdt"])
        min_cov = float(summary["min_candidate_bucket_coverage"])
    except (KeyError, TypeError, ValueError):
        return False
    if (
        trade_count <= 0
        or covered_buckets <= 0
        or bucket_count <= 0
        or not math.isfinite(scale_usdt)
        or scale_usdt < HARD_MIN_BUCKET_SCALE_USDT
        or scale_usdt > HARD_MAX_BUCKET_SCALE_USDT
        or not math.isfinite(min_cov)
        or min_cov < HARD_MIN_CANDIDATE_BUCKET_COVERAGE
    ):
        return False

    digest = str(summary.get("decision_digest", "")).strip()
    if len(digest) != 64:
        return False
    selector_details = summary.get("selector_details")
    if not isinstance(selector_details, Mapping) or not selector_details:
        return False

    expected = compute_gate_decision_digest(
        selected=True,
        kind=str(summary.get("kind", "")),
        scale_usdt=scale_usdt,
        candidate_id=str(summary.get("candidate_id", "")),
        candidate_strategy_version=str(summary.get("candidate_strategy_version", "")),
        candidate_harness_hash=str(summary.get("candidate_harness_hash", "")),
        candidate_memory_hash=str(summary.get("candidate_memory_hash", "")),
        candidate_risk_limits_hash=str(summary.get("candidate_risk_limits_hash", "")),
        locked_bucket_ids_sha256=str(summary.get("locked_bucket_ids_sha256", "")),
        bucket_count=bucket_count,
        candidate_trade_count=trade_count,
        candidate_covered_buckets=covered_buckets,
        min_candidate_bucket_coverage=min_cov,
        gates={str(k): bool(v) for k, v in gates.items()},
        selector_details=selector_details,
    )
    if not hmac.compare_digest(digest, expected):
        return False

    # #13: Require valid external-keyed HMAC-SHA256 so unkeyed SHA-256 recomputation cannot forge pass!
    stored_hmac = str(summary.get("decision_hmac", "")).strip()
    if len(stored_hmac) != 64:
        return False
    try:
        key = resolve_registry_hmac_key(hmac_key=hmac_key, key_path=key_path, create_if_missing=False)
    except ValueError:
        return False
    if key is None:
        return False
    expected_hmac = compute_gate_decision_hmac(digest, hmac_key=key)
    return hmac.compare_digest(stored_hmac, expected_hmac)



def _filter_locked_rollouts(
    rollouts: Sequence[Mapping[str, Any]],
    locked_set: frozenset[str],
) -> list[Mapping[str, Any]]:
    filtered: list[Mapping[str, Any]] = []
    for r in rollouts:
        bid = str(r["bucket_window_id"])
        if bid in locked_set:
            raw_pnl = r["net_pnl_usdt"]
            if isinstance(raw_pnl, bool) or not isinstance(raw_pnl, (int, float)):
                raise ValueError(f"Rollout net_pnl_usdt must be a finite non-bool number, got {raw_pnl!r} in bucket {bid}")
            pnl = float(raw_pnl)
            if not math.isfinite(pnl):
                raise ValueError(f"Rollout net_pnl_usdt must be finite, got {pnl} in bucket {bid}")
            filtered.append(r)
    return filtered


def aggregate_rollouts_by_bucket(
    rollouts: Sequence[Mapping[str, Any]],
    locked_bucket_ids: Sequence[str],
) -> dict[str, float]:
    """Sum net_pnl_usdt across all symbols inside each locked 6h portfolio time bucket."""
    totals: dict[str, float] = {bid: 0.0 for bid in locked_bucket_ids}
    for r in rollouts:
        bid = str(r["bucket_window_id"])
        if bid in totals:
            raw_pnl = r["net_pnl_usdt"]
            if isinstance(raw_pnl, bool) or not isinstance(raw_pnl, (int, float)):
                raise ValueError(f"Rollout net_pnl_usdt must be a finite non-bool number, got {raw_pnl!r} in bucket {bid}")
            pnl = float(raw_pnl)
            if not math.isfinite(pnl):
                raise ValueError(f"Rollout net_pnl_usdt must be finite, got {pnl} in bucket {bid}")
            totals[bid] += pnl
    return totals


def build_symbol_utc_day_diagnostic(
    cand_rollouts: Sequence[Mapping[str, Any]],
    inc_rollouts: Sequence[Mapping[str, Any]],
    concentration_warn_share: float = DEFAULT_CONCENTRATION_WARN_SHARE,
) -> dict[str, Any]:
    """Secondary diagnostic: break down PnL diff by (symbol, trade_date_utc) and check concentration."""
    cand_sym_day: dict[str, float] = defaultdict(float)
    inc_sym_day: dict[str, float] = defaultdict(float)
    cand_by_sym: dict[str, float] = defaultdict(float)
    inc_by_sym: dict[str, float] = defaultdict(float)

    for r in cand_rollouts:
        sym = str(r["symbol"]).upper()
        day = str(r.get("trade_date_utc") or str(r["bucket_window_id"]).split("_")[0])
        pnl = float(r["net_pnl_usdt"])
        cand_sym_day[f"{sym}:{day}"] += pnl
        cand_by_sym[sym] += pnl

    for r in inc_rollouts:
        sym = str(r["symbol"]).upper()
        day = str(r.get("trade_date_utc") or str(r["bucket_window_id"]).split("_")[0])
        pnl = float(r["net_pnl_usdt"])
        inc_sym_day[f"{sym}:{day}"] += pnl
        inc_by_sym[sym] += pnl

    all_keys = sorted(set(cand_sym_day) | set(inc_sym_day))
    diff_by_sym_day = {k: round(cand_sym_day.get(k, 0.0) - inc_sym_day.get(k, 0.0), 6) for k in all_keys}

    all_syms = sorted(set(cand_by_sym) | set(inc_by_sym))
    diff_by_sym = {s: round(cand_by_sym.get(s, 0.0) - inc_by_sym.get(s, 0.0), 6) for s in all_syms}

    total_pos = sum(v for v in diff_by_sym.values() if v > 0.0)
    top_sym = max(diff_by_sym, key=lambda s: diff_by_sym[s]) if diff_by_sym else None
    top_share = (diff_by_sym[top_sym] / total_pos) if (top_sym and total_pos > 0.0) else 0.0

    return {
        "diff_by_symbol_utc_day": diff_by_sym_day,
        "diff_by_symbol": diff_by_sym,
        "top_symbol": top_sym,
        "top_symbol_positive_share": round(top_share, 4),
        "single_symbol_concentration_warning": top_share > concentration_warn_share and len(all_syms) > 1,
    }


def _daily_pnls_from_rollouts(rollouts: Sequence[Mapping[str, Any]]) -> dict[str, float]:
    daily: dict[str, float] = defaultdict(float)
    for r in rollouts:
        day = str(r.get("trade_date_cst") or r.get("trade_date_utc") or str(r["bucket_window_id"]).split("_")[0])
        daily[day] += float(r["net_pnl_usdt"])
    return dict(daily)


def detect_zero_diff_anomaly(
    cand_bucket_pnls: Mapping[str, float],
    inc_bucket_pnls: Mapping[str, float],
    tol: float = 1e-12,
) -> bool:
    """Return True if candidate and incumbent produced identical PnL on every single bucket."""
    keys = sorted(set(cand_bucket_pnls) | set(inc_bucket_pnls))
    if not keys:
        return True
    return all(abs(cand_bucket_pnls.get(k, 0.0) - inc_bucket_pnls.get(k, 0.0)) <= tol for k in keys)


def _extract_unique_field(rollouts: Sequence[Mapping[str, Any]], key: str) -> str:
    vals = {str(r.get(key, "")).strip() for r in rollouts if str(r.get(key, "")).strip()}
    if len(vals) > 1:
        raise ValueError(f"Mixed {key} values inside candidate rollout batch: {sorted(vals)}")
    return next(iter(vals)) if vals else ""


def _compute_bucket_dsr_gate(
    *,
    cand_bucket_series: Sequence[float],
    n_trials: int,
    min_dsr: float,
) -> tuple[bool, dict[str, Any]]:
    """Compute Bailey & López de Prado (2014) DSR on candidate 6h bucket PnL series."""
    from rsi_core.statistics import compute_deflated_sharpe_ratio

    n_obs = len(cand_bucket_series)
    if n_obs < 2:
        return False, {"select": False, "n_obs": n_obs, "n_trials": n_trials, "reason": "insufficient_obs_for_dsr"}
    mean_x = fmean(cand_bucket_series)
    diffs = [x - mean_x for x in cand_bucket_series]
    var = sum(d * d for d in diffs) / (n_obs - 1)
    if var <= 1e-18:
        # Fail-closed on constant/zero-variance synthetic series so a constant PnL
        # can NEVER bypass Deflated Sharpe Ratio across n_trials (e.g. 10,000 trials).
        return False, {
            "select": False,
            "n_obs": n_obs,
            "n_trials": n_trials,
            "observed_sr": 0.0,
            "dsr": 0.0,
            "min_dsr": min_dsr,
            "reason": "degenerate_zero_variance_bucket_series",
        }
    std = math.sqrt(var)
    # #12: Block near-constant epsilon-jitter synthetic series (e.g. [1.0, 1.0+1e-6, ...])
    # whose artificially tiny std inflates obs_sr -> infinity to defeat DSR across any n_trials.
    cv = (std / abs(mean_x)) if abs(mean_x) > 0.0 else 0.0
    if std < MIN_DSR_SERIES_STD_USDT or (abs(mean_x) > 0.0 and cv < MIN_DSR_COEFFICIENT_OF_VARIATION):
        return False, {
            "select": False,
            "n_obs": n_obs,
            "n_trials": n_trials,
            "observed_sr": 0.0,
            "dsr": 0.0,
            "min_dsr": min_dsr,
            "std": std,
            "cv": cv,
            "reason": "degenerate_near_constant_bucket_series",
        }
    obs_sr = mean_x / std
    if abs(obs_sr) > MAX_DSR_OBSERVED_BUCKET_SR:
        return False, {
            "select": False,
            "n_obs": n_obs,
            "n_trials": n_trials,
            "observed_sr": round(obs_sr, 6),
            "dsr": 0.0,
            "min_dsr": min_dsr,
            "std": std,
            "cv": cv,
            "reason": f"degenerate_unrealistic_bucket_sr (|sr|={abs(obs_sr):.4f} > {MAX_DSR_OBSERVED_BUCKET_SR})",
        }
    m3 = sum((d / std) ** 3 for d in diffs) / n_obs
    m4 = max(1.0, sum((d / std) ** 4 for d in diffs) / n_obs)
    res = compute_deflated_sharpe_ratio(
        observed_sr=obs_sr,
        n_obs=n_obs,
        n_trials=n_trials,
        skewness=m3,
        kurtosis=m4,
    )
    passed = res.dsr >= min_dsr
    return passed, {
        "select": passed,
        "n_obs": res.n_obs,
        "n_trials": res.n_trials,
        "observed_sr": round(res.observed_sr, 6),
        "expected_max_sr": round(res.expected_max_sr, 6),
        "dsr": round(res.dsr, 6),
        "min_dsr": min_dsr,
    }


def judge_paired_rollouts(
    *,
    cand_rollouts: Sequence[Mapping[str, Any]],
    inc_rollouts: Sequence[Mapping[str, Any]],
    locked_bucket_ids: Sequence[str],
    kind: str = "improve",
    bucket_scale_usdt: float = DEFAULT_BUCKET_SCALE_USDT,
    max_regression: float = DEFAULT_MAX_REGRESSION,
    confidence: float = 0.95,
    planned_tasks: int | None = None,
    replay_latency_ms: float = 250.0,
    real_latency_ms: float = 250.0,
    min_candidate_bucket_coverage: float = DEFAULT_MIN_CANDIDATE_BUCKET_COVERAGE,
    candidate_meta: UpdateCandidate | None = None,
    tolerance_usdt: float = 1e-9,
    n_trials: int | None = None,
    min_dsr: float = PROVISIONAL_MIN_DSR,
    registry_path: str | os.PathLike[str] | None = _DEFAULT_REGISTRY_SENTINEL,
) -> GateEvaluationOutcome:
    """
    Unified paired evaluation gate enforcing ALL locked criteria (S3-1, S3-2 Option i, S3-3, #11, #12):
      - Pre-locked bucket task order & count (rollouts outside locked_bucket_ids are strictly excluded)
      - Replay latency >= real latency (finite non-negative)
      - S3-1: Non-empty candidate trades AND candidate bucket coverage >= min_candidate_bucket_coverage
        (hard floor >= 50% of locked buckets; zero trades against losing incumbent ALWAYS rejected!)
      - S3-2 Option (i): `PairedIntervalSelector` is MANDATORY for `kind="improve"` (no weak OR bypass);
        `WinLossSelector` is retained strictly as `role="diagnostic_only"`.
      - Hard anti-weakening parameter bounds: bucket_scale_usdt in [1.0, 10.0], tolerance_usdt in [0.0, 1e-6],
        max_regression <= 0.01 (cut_risk), confidence >= 0.95, min_candidate_bucket_coverage >= 0.50,
        min_dsr >= PROVISIONAL_MIN_DSR (0.95 暫定未經數據驗證，不可弱化).
      - Mandatory Deflated Sharpe Ratio (DSR) on BOTH kind="improve" AND kind="cut_risk", with
        fail-closed default binding to `rsi_core/registry.json` (never silently defaults to n_trials=1!).
      - S3-1 / S3-3: Candidate version/hashes, locked_bucket_ids_sha256, decision_digest, and runtime
        HMAC seal are cryptographically bound into the returned GateEvaluationOutcome.
    """
    from pathlib import Path

    if kind not in ("improve", "cut_risk"):
        raise ValueError(f"kind must be 'improve' or 'cut_risk', got {kind!r}")
    if len(locked_bucket_ids) < 2:
        raise ValueError("locked_bucket_ids must have at least 2 time buckets for split-half validation")
    if (
        isinstance(bucket_scale_usdt, bool)
        or not isinstance(bucket_scale_usdt, (int, float))
        or not math.isfinite(bucket_scale_usdt)
        or bucket_scale_usdt < HARD_MIN_BUCKET_SCALE_USDT
        or bucket_scale_usdt > HARD_MAX_BUCKET_SCALE_USDT
    ):
        raise ValueError(
            f"bucket_scale_usdt must be finite in [{HARD_MIN_BUCKET_SCALE_USDT}, {HARD_MAX_BUCKET_SCALE_USDT}] "
            f"(hard anti-weakening bounds), got {bucket_scale_usdt!r}"
        )
    if (
        isinstance(tolerance_usdt, bool)
        or not isinstance(tolerance_usdt, (int, float))
        or not math.isfinite(tolerance_usdt)
        or tolerance_usdt < 0.0
        or tolerance_usdt > HARD_MAX_TOLERANCE_USDT
    ):
        raise ValueError(
            f"tolerance_usdt must be finite in [0.0, {HARD_MAX_TOLERANCE_USDT}] "
            f"(hard anti-weakening ceiling), got {tolerance_usdt!r}"
        )
    if (
        isinstance(max_regression, bool)
        or not isinstance(max_regression, (int, float))
        or not math.isfinite(max_regression)
        or max_regression < 0.0
        or max_regression > HARD_MAX_REGRESSION
    ):
        raise ValueError(
            f"max_regression must be finite in [0.0, {HARD_MAX_REGRESSION}] (hard anti-weakening ceiling), "
            f"got {max_regression!r}"
        )
    if (
        isinstance(confidence, bool)
        or not isinstance(confidence, (int, float))
        or not math.isfinite(confidence)
        or confidence < HARD_MIN_CONFIDENCE
        or confidence >= 1.0
    ):
        raise ValueError(
            f"confidence must be finite in [{HARD_MIN_CONFIDENCE}, 1.0), got {confidence!r}"
        )
    if (
        isinstance(min_candidate_bucket_coverage, bool)
        or not isinstance(min_candidate_bucket_coverage, (int, float))
        or not math.isfinite(min_candidate_bucket_coverage)
        or min_candidate_bucket_coverage < HARD_MIN_CANDIDATE_BUCKET_COVERAGE
        or min_candidate_bucket_coverage > 1.0
    ):
        raise ValueError(
            f"min_candidate_bucket_coverage must be finite in [{HARD_MIN_CANDIDATE_BUCKET_COVERAGE}, 1.0], "
            f"got {min_candidate_bucket_coverage!r}"
        )
    if (
        isinstance(min_dsr, bool)
        or not isinstance(min_dsr, (int, float))
        or not math.isfinite(min_dsr)
        or min_dsr < PROVISIONAL_MIN_DSR
        or min_dsr > 1.0
    ):
        raise ValueError(
            f"min_dsr must be finite in [{PROVISIONAL_MIN_DSR}, 1.0] (provisional anti-weakening floor), "
            f"got {min_dsr!r}"
        )
    if n_trials is not None and (isinstance(n_trials, bool) or not isinstance(n_trials, int) or n_trials < 1):
        raise ValueError(f"n_trials must be a positive integer >= 1, got {n_trials!r}")

    # #12: Fail-closed registry_path resolution (default binds to rsi_core/registry.json; NEVER silently falls back to 1!)
    # Deleting the canonical repo registry MUST fail closed even when `registry_path=None` or an alternate
    # `registry_path` is passed (blocks deleting canonical registry to reset DSR trials_count!).
    from rsi_core.registry import Registry

    def _require_canonical_repo_trials() -> int:
        default_rp = Path(DEFAULT_REGISTRY_PATH)
        if not default_rp.exists() or not default_rp.is_file():
            # Trigger Registry(default_rp) first so external path/lineage anchor tamper raises its exact error
            Registry(default_rp)
            raise ValueError(
                f"Default registry_path does not exist: {default_rp} "
                "(canonical registry missing; fail-closed, refusing trials reset, #12)"
            )
        default_trials = Registry(default_rp).total_trials()
        if default_trials < 1:
            raise ValueError(
                f"Canonical default registry at {default_rp} has 0 recorded trials "
                "(fail-closed; refusing silent fallback to n_trials=1, #12)"
            )
        return default_trials

    if registry_path is _DEFAULT_REGISTRY_SENTINEL:
        reg_trials = _require_canonical_repo_trials()
        if n_trials is not None and int(n_trials) < reg_trials:
            raise ValueError(
                f"Caller n_trials={n_trials} cannot weaken authoritative registry total_trials={reg_trials}"
            )
        eff_trials = max(reg_trials, int(n_trials)) if n_trials is not None else reg_trials
    elif registry_path is None:
        if n_trials is None:
            raise ValueError(
                "judge_paired_rollouts(registry_path=None) without explicit n_trials is forbidden "
                "(fail-closed; refusing silent fallback to n_trials=1, #12)"
            )
        default_trials = _require_canonical_repo_trials()
        if int(n_trials) < default_trials:
            raise ValueError(
                f"Caller n_trials={n_trials} cannot weaken authoritative default registry total_trials={default_trials}"
            )
        eff_trials = int(n_trials)
    else:
        rp = Path(registry_path)
        if not rp.exists() or not rp.is_file():
            raise ValueError(
                f"registry_path does not exist: {rp} (fail-closed; refusing silent fallback to n_trials=1)"
            )
        reg_trials = Registry(rp).total_trials()
        if reg_trials < 1:
            raise ValueError(
                f"Registry at {rp} has 0 recorded trials (fail-closed; refusing silent fallback to n_trials=1)"
            )
        # #12(1): Cross-check canonical repo registry (fail-closed if canonical deleted!) so pointing to
        # a copied/trimmed registry or deleting canonical registry can NEVER weaken eff_trials!
        default_rp = Path(DEFAULT_REGISTRY_PATH)
        if rp.resolve() != default_rp.resolve():
            default_trials = _require_canonical_repo_trials()
            if reg_trials < default_trials:
                raise ValueError(
                    f"Registry at {rp} (total_trials={reg_trials}) cannot weaken authoritative "
                    f"default registry at {default_rp} (total_trials={default_trials}; #12)"
                )
            reg_trials = max(reg_trials, default_trials)
        if n_trials is not None and int(n_trials) < reg_trials:
            raise ValueError(
                f"Caller n_trials={n_trials} cannot weaken authoritative registry total_trials={reg_trials}"
            )
        eff_trials = max(reg_trials, int(n_trials)) if n_trials is not None else reg_trials

    check_replay_latency(replay_latency_ms, real_latency_ms)

    task_ids = tuple(locked_bucket_ids)
    check_paired_tasks_locked(task_ids, task_ids)
    locked_set = frozenset(task_ids)
    locked_sha = compute_locked_buckets_sha256(task_ids)

    # Strictly filter rollouts to pre-locked buckets BEFORE computing any gate metrics
    scoped_cand = _filter_locked_rollouts(cand_rollouts, locked_set)
    scoped_inc = _filter_locked_rollouts(inc_rollouts, locked_set)

    # Bind candidate identity & provenance hashes
    inferred_sv = _extract_unique_field(scoped_cand, "strategy_version")
    inferred_hh = _extract_unique_field(scoped_cand, "harness_hash")
    inferred_mh = _extract_unique_field(scoped_cand, "memory_hash")
    inferred_rlh = _extract_unique_field(scoped_cand, "risk_limits_hash")

    eff_sv = (candidate_meta.strategy_version.strip() if candidate_meta and candidate_meta.strategy_version else "") or inferred_sv
    eff_hh = (candidate_meta.harness_hash.strip() if candidate_meta and candidate_meta.harness_hash else "") or inferred_hh
    eff_mh = (candidate_meta.memory_hash.strip() if candidate_meta and candidate_meta.memory_hash else "") or inferred_mh
    eff_rlh = inferred_rlh
    eff_cand_id = (
        candidate_meta.candidate_id.strip()
        if candidate_meta and candidate_meta.candidate_id.strip()
        else (eff_sv or "unidentified_candidate")
    )

    # Reject mismatch between candidate_meta and actual candidate rollouts when both are present
    if candidate_meta is not None:
        if candidate_meta.strategy_version and inferred_sv and candidate_meta.strategy_version != inferred_sv:
            raise ValueError(
                f"candidate_meta.strategy_version ({candidate_meta.strategy_version!r}) != rollout ({inferred_sv!r})"
            )
        if candidate_meta.harness_hash and inferred_hh and candidate_meta.harness_hash != inferred_hh:
            raise ValueError(
                f"candidate_meta.harness_hash ({candidate_meta.harness_hash!r}) != rollout ({inferred_hh!r})"
            )
        if candidate_meta.memory_hash and inferred_mh and candidate_meta.memory_hash != inferred_mh:
            raise ValueError(
                f"candidate_meta.memory_hash ({candidate_meta.memory_hash!r}) != rollout ({inferred_mh!r})"
            )

    bound_candidate = candidate_meta or UpdateCandidate(
        candidate_id=eff_cand_id,
        strategy_version=eff_sv,
        harness_hash=eff_hh,
        memory_hash=eff_mh,
    )

    cand_buckets = aggregate_rollouts_by_bucket(scoped_cand, task_ids)
    inc_buckets = aggregate_rollouts_by_bucket(scoped_inc, task_ids)
    zero_diff = detect_zero_diff_anomaly(cand_buckets, inc_buckets)

    cand_trade_count = len(scoped_cand)
    cand_active_buckets = {str(r["bucket_window_id"]) for r in scoped_cand}
    cand_covered_count = len(cand_active_buckets)
    cand_coverage_ratio = cand_covered_count / float(len(task_ids))
    min_required_covered = max(1, math.ceil(len(task_ids) * float(min_candidate_bucket_coverage)))

    cand_scores = tuple(to_unit(cand_buckets[t], bucket_scale_usdt) for t in task_ids)
    inc_scores = tuple(to_unit(inc_buckets[t], bucket_scale_usdt) for t in task_ids)

    evaluation = EvaluationResult(
        task_ids=task_ids,
        candidate_scores=cand_scores,
        incumbent_scores=inc_scores,
        evaluated_variant="portfolio_6h_bucket",
    )

    wl_dec = WinLossSelector().decide(bound_candidate, evaluation)
    nr_dec = NoRegressionSelector(max_regression=max_regression).decide(bound_candidate, evaluation)
    pi_dec = PairedIntervalSelector(min_effect=0.0, confidence=confidence).decide(
        bound_candidate, evaluation, planned=planned_tasks or len(task_ids)
    )

    selector_details: dict[str, dict[str, Any]] = {
        wl_dec.policy: {
            "select": wl_dec.outcome == "select",
            "role": "diagnostic_only",
            "candidate_id": wl_dec.candidate_id,
            "why": wl_dec.reason,
            "metrics": dict(wl_dec.metrics),
        },
        nr_dec.policy: {
            "select": nr_dec.outcome == "select",
            "role": "primary" if kind == "cut_risk" else "diagnostic_only",
            "candidate_id": nr_dec.candidate_id,
            "why": nr_dec.reason,
            "metrics": dict(nr_dec.metrics),
        },
        pi_dec.policy: {
            "select": pi_dec.outcome == "select",
            "role": "primary" if kind == "improve" else "diagnostic_only",
            "candidate_id": pi_dec.candidate_id,
            "why": pi_dec.reason,
            "metrics": dict(pi_dec.metrics),
        },
    }

    crossed_ends = bool(pi_dec.metrics.get("crossed_ends", 0.0) > 0.5)
    # S3-2 Option (i): PairedIntervalSelector is MANDATORY for improve (WinLoss is diagnostic-only).
    if kind == "cut_risk":
        selector_ok = nr_dec.outcome == "select" and not crossed_ends
    else:
        selector_ok = pi_dec.outcome == "select" and not crossed_ends

    # Gate metrics strictly from locked-bucket scoped rollouts in USDT
    cand_pnls = [float(r["net_pnl_usdt"]) for r in scoped_cand] or [0.0]
    inc_pnls = [float(r["net_pnl_usdt"]) for r in scoped_inc] or [0.0]

    cand_total = sum(cand_buckets.values())
    inc_total = sum(inc_buckets.values())
    cand_mean = fmean(cand_pnls)
    inc_mean = fmean(inc_pnls)

    worst_rollout_cand = min(cand_pnls)
    worst_rollout_inc = min(inc_pnls)

    cand_days = _daily_pnls_from_rollouts(scoped_cand) or {"empty": 0.0}
    inc_days = _daily_pnls_from_rollouts(scoped_inc) or {"empty": 0.0}
    worst_day_cand = min(cand_days.values())
    worst_day_inc = min(inc_days.values())

    # Split-half positive check across ordered locked time buckets
    mid = len(task_ids) // 2
    first_diffs = [cand_buckets[t] - inc_buckets[t] for t in task_ids[:mid]]
    second_diffs = [cand_buckets[t] - inc_buckets[t] for t in task_ids[mid:]]
    first_half_mean = fmean(first_diffs)
    second_half_mean = fmean(second_diffs)
    bucket_mean_diff = fmean([cand_buckets[t] - inc_buckets[t] for t in task_ids])
    max_allowed_reg_usdt = float(max_regression) * 2.0 * float(bucket_scale_usdt)

    candidate_non_empty = cand_trade_count > 0
    candidate_coverage_ok = cand_covered_count >= min_required_covered
    if kind == "improve":
        mean_not_worse = cand_mean >= inc_mean - tolerance_usdt
    else:
        # #11: Unclamped USDT regression floor + positive candidate expectancy so to_unit() clamping
        # can NEVER allow a -50/bucket loser to pass cut_risk!
        mean_not_worse = (
            bucket_mean_diff >= -max_allowed_reg_usdt - tolerance_usdt
            and cand_mean >= inc_mean - max_allowed_reg_usdt - tolerance_usdt
            and cand_total > 0.0
            and cand_mean > 0.0
        )
    worst_rollout_ok = worst_rollout_cand >= worst_rollout_inc - tolerance_usdt
    worst_day_ok = worst_day_cand >= worst_day_inc - tolerance_usdt
    split_half_ok = (
        (first_half_mean > 0.0 and second_half_mean > 0.0)
        if kind == "improve"
        else (
            first_half_mean >= -max_allowed_reg_usdt - tolerance_usdt
            and second_half_mean >= -max_allowed_reg_usdt - tolerance_usdt
        )
    )
    not_zero_diff = not zero_diff

    gates: dict[str, bool] = {
        "selector_passed": selector_ok,
        "no_crossed_ends": not crossed_ends,
        "mean_pnl_not_worse": mean_not_worse,
        "worst_rollout_not_worse": worst_rollout_ok,
        "worst_day_not_worse": worst_day_ok,
        "split_half_positive": split_half_ok,
        "non_zero_diff": not_zero_diff,
        "candidate_non_empty": candidate_non_empty,
        "candidate_bucket_coverage": candidate_coverage_ok,
    }

    reasons: list[str] = []
    # #12: DSR is MANDATORY for BOTH kind="improve" AND kind="cut_risk"
    dsr_ok, dsr_detail = _compute_bucket_dsr_gate(
        cand_bucket_series=[cand_buckets[t] for t in task_ids],
        n_trials=int(eff_trials),
        min_dsr=float(min_dsr),
    )
    selector_details["deflated_sharpe"] = {"role": "mandatory_gate", **dsr_detail}
    gates["deflated_sharpe_passed"] = dsr_ok
    if not dsr_ok:
        reasons.append(
            f"deflated_sharpe_failed (dsr={dsr_detail.get('dsr')} < {min_dsr}, n_trials={eff_trials}, "
            f"reason={dsr_detail.get('reason', 'below_min_dsr')})"
        )
    if not candidate_non_empty:
        reasons.append("candidate_rollouts_empty_zero_trades")
    if not candidate_coverage_ok:
        reasons.append(
            f"candidate_bucket_coverage_too_low ({cand_covered_count}/{len(task_ids)} = "
            f"{cand_coverage_ratio:.1%} < {min_candidate_bucket_coverage:.1%})"
        )
    if not selector_ok:
        reasons.append(f"selector_rejected ({kind}; paired_interval_required)")
    if crossed_ends:
        reasons.append("crossed_ends_regime_drift_detected")
    if not mean_not_worse:
        reasons.append(f"mean_pnl_regressed ({cand_mean:+.4f} < {inc_mean:+.4f})")
    if not worst_rollout_ok:
        reasons.append(f"worst_rollout_worse ({worst_rollout_cand:+.4f} < {worst_rollout_inc:+.4f})")
    if not worst_day_ok:
        reasons.append(f"worst_day_worse ({worst_day_cand:+.4f} < {worst_day_inc:+.4f})")
    if not split_half_ok:
        reasons.append(f"split_half_not_both_positive (h1={first_half_mean:+.4f}, h2={second_half_mean:+.4f})")
    if zero_diff:
        reasons.append("zero_diff_anomaly_candidate_identical_to_incumbent")

    selected = all(gates.values())
    sym_diag = build_symbol_utc_day_diagnostic(scoped_cand, scoped_inc)

    digest = compute_gate_decision_digest(
        selected=selected,
        kind=kind,
        scale_usdt=bucket_scale_usdt,
        candidate_id=eff_cand_id,
        candidate_strategy_version=eff_sv,
        candidate_harness_hash=eff_hh,
        candidate_memory_hash=eff_mh,
        candidate_risk_limits_hash=eff_rlh,
        locked_bucket_ids_sha256=locked_sha,
        bucket_count=len(task_ids),
        candidate_trade_count=cand_trade_count,
        candidate_covered_buckets=cand_covered_count,
        min_candidate_bucket_coverage=float(min_candidate_bucket_coverage),
        gates=gates,
        selector_details=selector_details,
    )
    seal = _sign_judge_seal(digest, eff_sv, cand_trade_count)

    return GateEvaluationOutcome(
        selected=selected,
        kind=kind,
        scale_usdt=bucket_scale_usdt,
        selector_details=selector_details,
        gates=gates,
        gate_reasons=reasons,
        bucket_count=len(task_ids),
        candidate_total_pnl_usdt=cand_total,
        incumbent_total_pnl_usdt=inc_total,
        candidate_mean_pnl_usdt=cand_mean,
        incumbent_mean_pnl_usdt=inc_mean,
        worst_rollout_cand_usdt=worst_rollout_cand,
        worst_rollout_inc_usdt=worst_rollout_inc,
        worst_day_cand_usdt=worst_day_cand,
        worst_day_inc_usdt=worst_day_inc,
        first_half_mean_diff_usdt=first_half_mean,
        second_half_mean_diff_usdt=second_half_mean,
        symbol_utc_day_diagnostic=sym_diag,
        zero_diff_anomaly=zero_diff,
        candidate_id=eff_cand_id,
        candidate_strategy_version=eff_sv,
        candidate_harness_hash=eff_hh,
        candidate_memory_hash=eff_mh,
        candidate_risk_limits_hash=eff_rlh,
        candidate_trade_count=cand_trade_count,
        candidate_covered_buckets=cand_covered_count,
        candidate_bucket_coverage_ratio=cand_coverage_ratio,
        min_candidate_bucket_coverage=float(min_candidate_bucket_coverage),
        locked_bucket_ids_sha256=locked_sha,
        decision_digest=digest,
        _judge_seal=seal,
    )
