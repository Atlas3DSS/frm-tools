#!/usr/bin/env python3
"""FRM Ratchet v0.2 — Deterministic, Fail-Closed Falsification Ratchet & Atomic
Generation Store.

Pure Python 3.12 stdlib, zero external dependencies. Guarantees:
  - Dual non-conflatable trust scopes: `local_integrity_only` (standalone
    offline) vs
`externally_anchored` (verified ADMIT -> FREEZE -> ACQUIRE -> RELEASE* ->
PUBLISH chain).
  - Exact integer rational two-sided McNemar tails (d <= 10_000, configurable
    cap) with exact
rational Holm-Bonferroni comparisons (never binary64), plus formally
outward-rounded
Robbins/Stirling certified intervals [p_lo, p_hi] above the cap (never rejects
straddling
intervals, never underflows to 0).
  - Unit-level paired provenance, cluster-repeat rejection, verified
    shared-control parity,
mandatory measured invariants with evidence digests, pinned scorer/model
digests, predeclared
release-alphabet accounting, witnessed sequential e-process (exact/certified
lower-bound wealth),
constant-size selector releases, strict byte/depth/record/float/surrogate
guards, FIFO-safe
non-blocking IO, path-traversal/symlink rejection, and atomic generation
commits.
"""
from __future__ import annotations

import argparse
import decimal
import fcntl
import hashlib
import hmac
import json
import math
import os
import re
import secrets
import stat
from collections import Counter
from collections.abc import Callable
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import datetime, timezone
from fractions import Fraction
from pathlib import Path
from typing import Any, Iterator, Literal, Protocol

SCHEMA_PLAN, SCHEMA_BATCH, SCHEMA_RESULT, SCHEMA_BUNDLE = (
    "frm/plan/4", "frm/batch/4", "frm/family_result/4", "frm/bundle/4"
)
SCHEMA_RECEIPT, SCHEMA_RELEASE, SCHEMA_CHECKPOINT = (
    "frm/witness_receipt/4", "frm/release/4", "frm/registry_checkpoint/4"
)
TRUST_LOCAL, TRUST_ANCHORED, DEFAULT_DOMAIN = (
    "local_integrity_only", "externally_anchored", "frm.ratchet.v0.2"
)
DEFAULT_EXACT_CAP, MAX_EXACT_CAP, MIN_CONFIRM_UNITS = 10_000, 10_000, 500
MAX_JSON_BYTES, MAX_NESTING_DEPTH, MAX_RECORDS, MAX_STRING_LEN = (
    16 * 1024 * 1024, 32, 500_000, 4096
)
MAX_RELEASE_COUNT, MAX_SAFE_INT = 10_000, 10**15

_ID_RE, _ARM_RE = (
    re.compile(r"\A[A-Za-z0-9][A-Za-z0-9._-]{0,63}\Z"),
    re.compile(r"\A[A-Za-z0-9][A-Za-z0-9_-]{0,63}\Z")
)
_SHA_RE, _UTC_RE, _GEN_RE = (
    re.compile(r"\A[0-9a-f]{64}\Z"),
    re.compile(r"\A\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z\Z"),
    re.compile(r"\Agen_\d{4,}\Z")
)
_STAGING_RE, _CUR_TMP_RE = (
    re.compile(r"\A\.staging_\d+_[0-9a-f]{16}\Z"),
    re.compile(r"\A\.CURRENT\.tmp\.\d+\.[0-9a-f]{16}\Z")
)
_ZERO_SHA = "0" * 64
_O_NOFOLLOW, _O_DIR, _O_CLOEXEC, _O_NONBLOCK = getattr(os, "O_NOFOLLOW",
    0), getattr(os, "O_DIRECTORY", 0), getattr(os, "O_CLOEXEC", 0), getattr(os,
    "O_NONBLOCK", 0)

_D = decimal.Decimal
# Certified 50-digit outward bounds verified against 80-digit AGM/Decimal
# calculation
_LN2_LO, _LN2_HI = (
    _D("0.69314718055994530941723212145817656807550013436025"),
    _D("0.69314718055994530941723212145817656807550013436026")
)
_HLN2PI_LO, _HLN2PI_HI = _D("0.91893853320467274178032973640561763986139747363"
    "778"), _D("0.91893853320467274178032973640561763986139747363779")
_LN10_LO, _LN10_HI, _DEC_PAD = _D("2.30258509299404568401799145468436420760110"
    "148862877"
    ), _D("2.30258509299404568401799145468436420760110148862878"), _D("1e-45")

_K = {
    "plan": frozenset(
        {"schema", "study_id", "family_id", "attempt_id", "arms", "control_id",
        "protocol_sha256", "model_sha256_by_arm", "scorer_sha256", "design",
        "looks", "release_policy", "invariants", "confirm_slot"}),
    "design": frozenset(
        {"unit_kind", "sampling_frame_sha256", "acquisition_policy_sha256",
        "cluster_policy", "weighting", "shared_control"}),
    "design_opt": frozenset(
        {"exact_mcnemar_cap", "beyond_exact_policy", "expected_unit_ids"}),
    "look": frozenset(
        {"look_id", "arms", "method", "expected_n", "order", "alpha_num",
        "alpha_den", "peek_policy", "fresh_draw"}),
    "rp": frozenset({"alphabets", "schedule", "extra_selection_choices"}),
    "inv": frozenset(
        {"max_side_effect_drift", "max_null_toggle_diff", "min_pos_neg_ratio",
        "gate_on_pos_neg_ratio", "extra_invariants"}),
    "cs": frozenset(
        {"enabled", "min_independent_units", "max_alpha_num",
        "max_alpha_den"}),
    "batch": frozenset(
        {"schema", "study_id", "attempt_id", "look_id", "plan_sha256",
        "scorer_sha256", "model_sha256_by_arm", "peek_mode",
        "acquisition_receipt", "pairs", "invariant_measurements"}),
    "pair": frozenset(
        {"arm_id", "unit_id", "cluster_id", "acquisition_seq", "control",
        "treated"}),
    "meas": frozenset({"arm_id", "metric_id", "value", "evidence_sha256"}),
    "receipt": frozenset(
        {"schema", "domain", "study_id", "attempt_id", "event_type",
        "subject_sha256", "prev_receipt_sha256", "sequence", "witnessed_utc",
        "signer_id", "signature"}),
    "cp": frozenset(
        {"schema", "domain", "study_id", "latest_sequence", "receipt_count",
        "head_receipt_sha256", "attempt_ids", "witnessed_utc", "signer_id",
        "signature"}),
    "manifest": frozenset(
        {"schema", "study_id", "family_id", "attempt_id", "look_id",
        "plan_sha256", "batch_sha256", "acquisition_sha256", "trust_scope",
        "survived_ids", "context_failed_1x_ids", "qa_non_confirmatory_ids",
        "file_sha256"}),
    "release": frozenset(
        {"schema", "study_id", "attempt_id", "look_id", "alphabet_id",
        "symbol"}),
}
_VALID_EVENTS = frozenset({"ADMIT", "FREEZE", "ACQUIRE", "RELEASE", "PUBLISH",
    "CANCEL", "FAIL"})


# ---- Exceptions & Wire Validation ----

class FRMError(ValueError):
    """Exception raised for FRM error conditions."""
    def __init__(self, code: str, detail: str) -> None:
        """Initialize instance state."""
        super().__init__(f"{code}: {detail}")
        self.code, self.detail = code, detail
    def to_record(self) -> dict[str, Any]:
        """Serialize error details to a structured record."""
        return {"error": True, "code": self.code, "detail": self.detail}

RatchetError = FRMError  # Alias for callers referencing RatchetError
class SchemaError(FRMError):
    """Exception raised for schema error conditions."""
class ProvenanceError(FRMError):
    """Exception raised for provenance error conditions."""
class RegistryError(FRMError):
    """Exception raised for registry error conditions."""
class FileSecurityError(FRMError):
    """Exception raised for file security error conditions."""
class BudgetError(FRMError):
    """Exception raised for budget error conditions."""

def sha256_bytes(data: bytes) -> str:
    """Handle SHA-256 bytes."""
    return hashlib.sha256(data).hexdigest()
def canonical_json_bytes(obj: Any) -> bytes:
    """Handle canonical JSON bytes."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"),
        ensure_ascii=True, allow_nan=False).encode("utf-8")

def _reject_const(tok: str) -> Any:
    """Reject const."""
    raise SchemaError("NON_RFC_JSON_CONSTANT", repr(tok))
def _reject_dups(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    """Reject dups."""
    out: dict[str, Any] = {}
    for k, v in pairs:
        if k in out:
            raise SchemaError("DUPLICATE_JSON_KEY", repr(k))
        out[k] = v
    return out

def _check_utf8_no_surrogates(s: str, *, max_str: int, label: str) -> None:
    """Check UTF-8 no surrogates and return validation results."""
    if len(s) > max_str:
        raise BudgetError("MAX_STRING_LEN_EXCEEDED",
            f"{label} len {len(s)} > {max_str}")
    try:
        s.encode("utf-8", errors="strict")
    except UnicodeEncodeError as exc:
        raise SchemaError("INVALID_UNICODE_SURROGATE",
            f"{label} contains lone surrogate") from exc

def strict_json_loads(raw: bytes | str, *, max_bytes: int = MAX_JSON_BYTES,
    max_depth: int = MAX_NESTING_DEPTH, max_records: int = MAX_RECORDS,
    max_str: int = MAX_STRING_LEN) -> Any:
    """Handle strict JSON loads."""
    if isinstance(raw, str):
        try:
            raw_b = raw.encode("utf-8", errors="strict")
        except UnicodeEncodeError as exc:
            raise SchemaError("INVALID_UNICODE_SURROGATE",
                "input string contains lone surrogate") from exc
    else:
        raw_b = raw
    if len(raw_b) > max_bytes:
        raise BudgetError("MAX_JSON_BYTES_EXCEEDED",
            f"{len(raw_b)} > {max_bytes}")
    try:
        doc = json.loads(raw_b.decode("utf-8", errors="strict"),
            parse_constant=_reject_const, object_pairs_hook=_reject_dups)
    except FRMError:
        raise
    except Exception as exc:
        raise SchemaError("JSON_PARSE_ERROR", str(exc)) from exc
    count, stack = 0, [(doc, 1)]
    while stack:
        cur, depth = stack.pop()
        if depth > max_depth:
            raise BudgetError("MAX_NESTING_DEPTH_EXCEEDED",
                f"{depth} > {max_depth}")
        if isinstance(cur, (dict, list)):
            count += len(cur)
            if count > max_records:
                raise BudgetError("MAX_RECORDS_EXCEEDED",
                    f"{count} > {max_records}")
            if isinstance(cur, dict):
                for k, v in cur.items():
                    _check_utf8_no_surrogates(k, max_str=max_str, label="key")
                    stack.append((v, depth + 1))
            else:
                stack.extend((item, depth + 1) for item in cur)
        elif isinstance(cur, str):
            _check_utf8_no_surrogates(cur, max_str=max_str, label="str")
        elif isinstance(cur, float) and not math.isfinite(cur):
            raise SchemaError("NON_FINITE_JSON_FLOAT", repr(cur))
    return doc

def strict_json_equal(a: Any, b: Any) -> bool:
    """Handle strict JSON equal."""
    if type(a) is not type(b):
        return False
    if isinstance(a, dict):
        return a.keys() == b.keys() and all(strict_json_equal(a[k], b[k])
            for k in a)
    if isinstance(a, list):
        return len(a) == len(b) and all(strict_json_equal(x, y) for x,
            y in zip(a, b))
    return (a == b and math.copysign(1.0, a)
        == math.copysign(1.0, b)) if isinstance(a, float) else (a == b)

def _req_dict(name: str, val: Any, req: frozenset[str],
    opt: frozenset[str] = frozenset()) -> dict[str, Any]:
    """Require and validate dict."""
    if not isinstance(val, dict):
        raise SchemaError("TYPE_ERROR", f"{name} must be JSON object")
    keys = set(val)
    if extra := sorted(keys - (req | opt)):
        raise SchemaError("UNKNOWN_SCHEMA_KEY", f"{name}: {extra}")
    if missing := sorted(req - keys):
        raise SchemaError("MISSING_SCHEMA_KEY", f"{name}: {missing}")
    return val

def _req_id(name: str, val: Any, *, arm: bool = False) -> str:
    """Require and validate id."""
    if not isinstance(val,
        str) or not (_ARM_RE if arm else _ID_RE).match(val) or ".." in val:
        raise SchemaError("INVALID_ID", f"{name}={val!r}")
    return val
def _req_sha(name: str, val: Any) -> str:
    """Require and validate SHA."""
    if not isinstance(val, str) or not _SHA_RE.match(val):
        raise SchemaError("INVALID_SHA256", name)
    return val
def _req_int(name: str, val: Any, *, lo: int | None = None,
    hi: int | None = None) -> int:
    """Require and validate int."""
    if type(val) is not int:
        raise SchemaError("INVALID_INT", name)
    if (lo is not None and val < lo) or (hi is not None and val > hi):
        raise SchemaError("INT_OUT_OF_RANGE", f"{name}={val}")
    return val
def _req_bin(name: str, val: Any) -> int:
    """Require and validate bin."""
    if type(val) is not int or val not in (0, 1):
        raise SchemaError("INVALID_BINARY_SCORE", name)
    return val
def _req_bool(name: str, val: Any) -> bool:
    """Require and validate bool."""
    if type(val) is not bool:
        raise SchemaError("INVALID_BOOL", name)
    return val
def _req_finite(name: str, val: Any, *, non_neg: bool = False) -> float:
    """Require and validate finite."""
    if isinstance(val, bool) or not isinstance(val, (int, float)):
        raise SchemaError("INVALID_NUMBER", name)
    try:
        fv = float(val)
    except OverflowError as exc:
        raise SchemaError("NUMBER_OVERFLOW", name) from exc
    if not math.isfinite(fv) or (non_neg and fv < 0.0):
        raise SchemaError("INVALID_NUMBER_RANGE", f"{name}={fv!r}")
    return 0.0 if fv == 0.0 else fv
def _req_utc(name: str, val: Any) -> str:
    """Require and validate UTC."""
    if not isinstance(val, str) or not _UTC_RE.match(val):
        raise SchemaError("INVALID_UTC_TIMESTAMP", f"{name}={val!r}")
    try:
        datetime.strptime(val, "%Y-%m-%dT%H:%M:%SZ")
    except ValueError as exc:
        raise SchemaError("INVALID_UTC_CALENDAR", f"{name}={val!r}") from exc
    return val
def _req_symbol(name: str, val: Any) -> str:
    """Require and validate symbol."""
    if not isinstance(val, str) or not val or val != val.strip():
        raise SchemaError("INVALID_ALPHABET_SYMBOL",
            f"{name}: leading/trailing whitespace or empty")
    if any(ord(c) < 0x20 or ord(c) > 0x7E or c in "|\n\r" for c in val):
        raise SchemaError("INVALID_ALPHABET_SYMBOL",
            f"{name}: forbidden char in {val!r}")
    return val


# ---- Safe Filesystem & Atomic Generation Store ----

def assert_no_symlink_ancestors(path: Path) -> Path:
    """Reject '..' and NUL BEFORE normalization, then lstat EVERY path
    component from root.
    """
    try:
        raw_str = os.fspath(path)
    except TypeError as exc:
        raise FileSecurityError("INVALID_PATH_TYPE", repr(path)) from exc
    if not isinstance(raw_str, str) or not raw_str:
        raise FileSecurityError("EMPTY_PATH", repr(raw_str))
    if "\x00" in raw_str:
        raise FileSecurityError("NULL_BYTE_IN_PATH", repr(raw_str))
    try:
        raw_str.encode("utf-8", errors="strict")
    except UnicodeEncodeError as exc:
        raise FileSecurityError("INVALID_PATH_ENCODING",
            repr(raw_str)) from exc
    raw_p = Path(raw_str)
    if ".." in raw_p.parts:
        raise FileSecurityError("PATH_TRAVERSAL_FORBIDDEN",
            f"Parent traversal '..' forbidden: {raw_str!r}")
    full_p = raw_p if raw_p.is_absolute() else (Path(os.getcwd()) / raw_p)
    if ".." in full_p.parts:
        raise FileSecurityError("PATH_TRAVERSAL_FORBIDDEN", repr(str(full_p)))
    cur = Path(full_p.anchor) if full_p.anchor else Path(".")
    for part in (full_p.parts[1:] if full_p.anchor else full_p.parts):
        if part in ("", "."):
            continue
        cur = cur / part
        try:
            st = os.lstat(cur)
        except FileNotFoundError:
            continue
        except OSError as exc:
            raise FileSecurityError("PATH_STAT_ERROR",
                f"{cur}: {exc}") from exc
        if stat.S_ISLNK(st.st_mode):
            raise FileSecurityError("SYMLINK_FORBIDDEN", str(cur))
    return full_p

def safe_read_bytes(path: Path, *, max_bytes: int = MAX_JSON_BYTES,
    expected_uid: int | None = None) -> bytes:
    """FIFO-safe, symlink-refusing, bounded regular-file read (lstat before
    nonblocking O_NOFOLLOW open).
    """
    full_p = assert_no_symlink_ancestors(path)
    try:
        lst = os.lstat(full_p)
    except OSError as exc:
        raise FileSecurityError("SAFE_STAT_FAILED",
            f"{full_p}: {exc}") from exc
    if stat.S_ISLNK(lst.st_mode):
        raise FileSecurityError("SYMLINK_FORBIDDEN", str(full_p))
    if not stat.S_ISREG(lst.st_mode):
        raise FileSecurityError("NON_REGULAR_FILE", str(full_p))
    try:
        fd = os.open(str(full_p),
            os.O_RDONLY | _O_NOFOLLOW | _O_CLOEXEC | _O_NONBLOCK)
    except OSError as exc:
        raise FileSecurityError("SAFE_OPEN_FAILED",
            f"{full_p}: {exc}") from exc
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise FileSecurityError("NON_REGULAR_FILE", str(full_p))
        if expected_uid is not None and st.st_uid != expected_uid:
            raise FileSecurityError("UNOWNED_FILE_FORBIDDEN",
                f"uid {st.st_uid}")
        if st.st_size > max_bytes:
            raise BudgetError("MAX_JSON_BYTES_EXCEEDED",
                f"{st.st_size} > {max_bytes}")
        chunks, total = [], 0
        with os.fdopen(fd, "rb") as fh:
            fd = -1
            while buf := fh.read(65536):
                total += len(buf)
                if total > max_bytes:
                    raise BudgetError("MAX_JSON_BYTES_EXCEEDED",
                        f"{total} > {max_bytes}")
                chunks.append(buf)
        return b"".join(chunks)
    finally:
        if fd >= 0:
            os.close(fd)

def _fsync_dir(path: Path) -> None:
    """Handle fsync dir."""
    full_p = assert_no_symlink_ancestors(path)
    fd = os.open(str(full_p), os.O_RDONLY | _O_DIR | _O_NOFOLLOW | _O_CLOEXEC)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)

def _write_fsync_new(path: Path, data: bytes) -> None:
    """Perform write fsync new."""
    full_p = assert_no_symlink_ancestors(path)
    fd = os.open(str(full_p),
        os.O_WRONLY | os.O_CREAT | os.O_EXCL | _O_NOFOLLOW | _O_CLOEXEC, 0o644)
    try:
        with os.fdopen(fd, "wb") as fh:
            fd = -1
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
    finally:
        if fd >= 0:
            os.close(fd)

def _atomic_swap(target: Path, data: bytes) -> None:
    """Handle atomic swap."""
    full_t = assert_no_symlink_ancestors(target)
    tmp = full_t.parent / f".{full_t.name}.tmp.{os.getpid()}.{secrets
        .token_hex(
        8)}"
    try:
        _write_fsync_new(tmp, data)
        os.replace(tmp, full_t)
        _fsync_dir(full_t.parent)
    except Exception:
        try:
            tmp.unlink(missing_ok=True)
        except OSError:
            pass
        raise

class BundleStore:
    """Immutable generation store with exclusive flock, file+dir fsync, and
    atomic CURRENT swap.
    """
    def __init__(self, root: Path) -> None:
        """Initialize instance state."""
        self.root = assert_no_symlink_ancestors(root)

    def _validate_root(self) -> None:
        """Validate root."""
        assert_no_symlink_ancestors(self.root)
        if not self.root.exists():
            return
        if not stat.S_ISDIR(os.lstat(self.root).st_mode):
            raise FileSecurityError("STORE_ROOT_NOT_DIR", str(self.root))
        my_uid = os.getuid()
        with os.scandir(self.root) as it:
            for ent in it:
                if ent.is_symlink():
                    raise FileSecurityError("SYMLINK_FORBIDDEN", ent.name)
                if ent.name in (".lock", "CURRENT"):
                    if not ent.is_file(follow_symlinks=False):
                        raise FileSecurityError("NON_REGULAR_STORE_FILE",
                            ent.name)
                elif _GEN_RE.match(ent.name):
                    if not ent.is_dir(follow_symlinks=False):
                        raise FileSecurityError("NON_DIR_GENERATION", ent.name)
                elif (
                    _STAGING_RE.match(ent.name)
                    and ent.is_dir(follow_symlinks=False)
                    and ent.stat(follow_symlinks=False).st_uid == my_uid
                ):
                    continue
                elif (
                    _CUR_TMP_RE.match(ent.name)
                    and ent.is_file(follow_symlinks=False)
                    and ent.stat(follow_symlinks=False).st_uid == my_uid
                ):
                    continue
                else:
                    raise FileSecurityError("UNOWNED_STORE_ENTRY", ent.name)

    def current_generation(self) -> Path | None:
        """Handle current generation."""
        assert_no_symlink_ancestors(self.root)
        ptr = self.root / "CURRENT"
        if not ptr.exists():
            return None
        try:
            name = safe_read_bytes(ptr, max_bytes=64).decode("ascii").strip()
        except UnicodeDecodeError as exc:
            raise FileSecurityError("INVALID_CURRENT_POINTER",
                "non-ascii CURRENT") from exc
        if not _GEN_RE.match(name):
            raise FileSecurityError("INVALID_CURRENT_POINTER", repr(name))
        gdir = self.root / name
        assert_no_symlink_ancestors(gdir)
        try:
            st = os.lstat(gdir)
        except OSError as exc:
            raise FileSecurityError("CURRENT_GEN_MISSING", str(gdir)) from exc
        if not stat.S_ISDIR(st.st_mode):
            raise FileSecurityError("CURRENT_GEN_NOT_DIR", str(gdir))
        return gdir

    def commit_generation(self, files: dict[str, bytes], manifest_bytes: bytes,
        *, inject_crash_after: int | None = None) -> tuple[str, Path]:
        """Handle commit generation."""
        assert_no_symlink_ancestors(self.root)
        if self.root.exists() and not stat.S_ISDIR(os.lstat(
            self.root).st_mode):
            raise FileSecurityError("STORE_ROOT_NOT_DIR", str(self.root))
        self.root.mkdir(parents=True, exist_ok=True)
        _fsync_dir(self.root)
        lpath = self.root / ".lock"
        assert_no_symlink_ancestors(lpath)
        lfd = os.open(str(lpath),
            os.O_RDWR | os.O_CREAT | _O_NOFOLLOW | _O_CLOEXEC, 0o644)
        try:
            fcntl.flock(lfd, fcntl.LOCK_EX)
            self._validate_root()
            with os.scandir(self.root) as it:
                nums = [0] + [int(e.name.split("_")[1]) for e in it
                    if _GEN_RE.match(e.name)]
            gen_name = f"gen_{max(nums) + 1:04d}"
            gen_dir, stage_dir = self.root / gen_name, self.root / (
                f".staging_{os.getpid()}_{secrets.token_hex( 8)}"
            )
            os.mkdir(stage_dir, 0o755)
            subdirs: set[Path] = set()
            for idx, rel in enumerate(sorted(files), start=1):
                rp = Path(rel)
                if rp.is_absolute() or ".." in rp.parts or "\x00" in rel:
                    raise FileSecurityError("INVALID_RELATIVE_PATH", rel)
                tgt = stage_dir / rp
                if tgt.parent != stage_dir:
                    tgt.parent.mkdir(parents=True, exist_ok=True)
                    subdirs.add(tgt.parent)
                _write_fsync_new(tgt, files[rel])
                if (
                    inject_crash_after is not None and idx
                    >= inject_crash_after
                ):
                    raise RuntimeError("INJECTED_WRITER_CRASH")
            _write_fsync_new(stage_dir / "publish_manifest.json",
                manifest_bytes)
            for sd in sorted(subdirs):
                _fsync_dir(sd)
            _fsync_dir(stage_dir)
            os.rename(stage_dir, gen_dir)
            _fsync_dir(self.root)
            _atomic_swap(self.root / "CURRENT",
                f"{gen_name}\n".encode("ascii"))
            return gen_name, gen_dir
        finally:
            try:
                fcntl.flock(lfd, fcntl.LOCK_UN)
            finally:
                os.close(lfd)


# ---- Exact Rational McNemar, Certified Outward Interval, Holm, Russo-Zou,
# E-Process ----

@contextmanager
def _dec_ctx() -> Iterator[decimal.Context]:
    """Handle dec ctx."""
    with decimal.localcontext() as ctx:
        ctx.prec, ctx.Emin, ctx.Emax = 50, -999_999_999, 999_999_999
        yield ctx

def _log10_int_ratio(num: int, den: int) -> float:
    """Handle log10 int ratio."""
    s1, s2 = max(0, num.bit_length() - 60), max(0, den.bit_length() - 60)
    return math.log10(num >> s1) - math.log10(den >> s2) + (s1
        - s2) * math.log10(2.0)

def _dec_ln_iv(x: decimal.Decimal) -> tuple[decimal.Decimal, decimal.Decimal]:
    """Handle dec ln iv."""
    with _dec_ctx() as ctx:
        v = x.ln()
        pad = (abs(v) + 1) * _DEC_PAD
        ctx.rounding = decimal.ROUND_FLOOR
        lo = v - pad
        ctx.rounding = decimal.ROUND_CEILING
        hi = v + pad
    return lo, hi

def _dec_exp_iv(x_lo: decimal.Decimal,
    x_hi: decimal.Decimal) -> tuple[decimal.Decimal, decimal.Decimal]:
    """Handle dec exp iv."""
    with _dec_ctx() as ctx:
        lo_r, hi_r = x_lo.exp(), x_hi.exp()
        ctx.rounding = decimal.ROUND_FLOOR
        lo = lo_r * (_D(1) - _DEC_PAD)
        ctx.rounding = decimal.ROUND_CEILING
        hi = min(_D(1), hi_r * (_D(1) + _DEC_PAD))
    return min(lo, hi), hi

def _certified_mcnemar_interval(d: int, k: int) -> dict[str, Any]:
    """Formally outward-rounded [p_lo, p_hi] via Robbins/Stirling 1/(12n+1) <
    R(n) < 1/(12n) + geometric tail.
    """
    with _dec_ctx() as ctx:
        if k == 0:
            dm1 = _D(d - 1)
            ctx.rounding = decimal.ROUND_FLOOR
            log_p_lo = -dm1 * _LN2_HI
            ctx.rounding = decimal.ROUND_CEILING
            log_p_hi = -dm1 * _LN2_LO
        else:
            m = d - k
            dd, dk, dm, half = _D(d), _D(k), _D(m), _D("0.5")
            lnd_lo, lnd_hi = _dec_ln_iv(dd)
            lnk_lo, lnk_hi = _dec_ln_iv(dk)
            lnm_lo, lnm_hi = _dec_ln_iv(dm)
            ctx.rounding = decimal.ROUND_FLOOR
            rd_lo, rk_lo, rm_lo = _D(1) / (12 * d + 1), _D(1) / (12 * k
                + 1), _D(1) / (12 * m + 1)
            pos_lo = (dd + half) * lnd_lo + rd_lo
            neg_lo = (dk + half) * lnk_lo + (dm
                + half) * lnm_lo + _HLN2PI_LO + dd * _LN2_LO + rk_lo + rm_lo
            ctx.rounding = decimal.ROUND_CEILING
            rd_hi, rk_hi, rm_hi = (
                _D(1) / (12 * d), _D(1) / (12 * k), _D(1) / (12 * m)
            )
            pos_hi = (dd + half) * lnd_hi + rd_hi
            neg_hi = (dk + half) * lnk_hi + (dm
                + half) * lnm_hi + _HLN2PI_HI + dd * _LN2_HI + rk_hi + rm_hi
            ctx.rounding = decimal.ROUND_FLOOR
            pmf_lo = pos_lo - neg_hi
            ctx.rounding = decimal.ROUND_CEILING
            pmf_hi = pos_hi - neg_lo

            t_lo = t_hi = s_lo = s_hi = _D(1)
            steps = 0
            for j in range(1, min(k, 2000) + 1):
                steps = j
                nj, dj = _D(k - j + 1), _D(m + j)
                ctx.rounding = decimal.ROUND_FLOOR
                t_lo = (t_lo * nj) / dj
                s_lo += t_lo
                ctx.rounding = decimal.ROUND_CEILING
                t_hi = (t_hi * nj) / dj
                s_hi += t_hi
                if j < k and t_hi < s_lo * _D("1e-30"):
                    break
            if steps < k:
                ctx.rounding = decimal.ROUND_CEILING
                s_hi += (t_hi * _D(k - steps)) / _D(d - 2 * k + 2 * steps + 1)
            lns_lo, _ = _dec_ln_iv(s_lo)
            _, lns_hi = _dec_ln_iv(s_hi)
            ctx.rounding = decimal.ROUND_FLOOR
            log_p_lo = min(_D(0), _LN2_LO + pmf_lo + lns_lo)
            ctx.rounding = decimal.ROUND_CEILING
            log_p_hi = min(_D(0), _LN2_HI + pmf_hi + lns_hi)

        ctx.rounding = decimal.ROUND_FLOOR
        log10_lo = _D(0) if log_p_lo == 0 else (log_p_lo / _LN10_LO)
        ctx.rounding = decimal.ROUND_CEILING
        log10_hi = _D(0) if log_p_hi == 0 else (log_p_hi / _LN10_HI)
        if log10_lo > _D("-900000000"):
            p_lo, p_hi = _dec_exp_iv(log_p_lo, log_p_hi)
            p_lo_s = "1" if p_lo >= 1 else str(p_lo)
            p_hi_s = "1" if (log_p_hi >= 0 or p_hi >= 1) else str(p_hi)
        else:
            p_lo_s = f"10^({log10_lo})"
            p_hi_s = "1" if log10_hi >= 0 else f"10^({log10_hi})"
    return {"kind": "certified_interval",
        "inference_status": "certified_interval", "discordant_events": d,
            "log_p_lo": str(log_p_lo), "log_p_hi": str(log_p_hi),
            "p_lo": p_lo_s, "p_hi": p_hi_s,
            "log10_p_lo": str(log10_lo), "log10_p_hi": str(log10_hi),
            "positive": True}

def mcnemar_tail(pos_flips: int, neg_flips: int, *,
    exact_cap: int = DEFAULT_EXACT_CAP,
    beyond_exact_policy: Literal["certified_interval",
    "unsupported"] = "certified_interval") -> dict[str, Any]:
    """Exact rational two-sided McNemar tail for d <= exact_cap; certified
    outward interval or unsupported above.
    """
    pos_flips, neg_flips = _req_int("pos_flips", pos_flips, lo=0,
        hi=MAX_SAFE_INT), _req_int("neg_flips", neg_flips, lo=0,
        hi=MAX_SAFE_INT)
    exact_cap = _req_int("exact_cap", exact_cap, lo=1, hi=MAX_EXACT_CAP)
    if beyond_exact_policy not in ("certified_interval", "unsupported"):
        raise SchemaError("INVALID_BEYOND_EXACT_POLICY",
            repr(beyond_exact_policy))
    d = pos_flips + neg_flips
    if d > MAX_SAFE_INT:
        raise SchemaError("INT_OUT_OF_RANGE", f"d={d} > {MAX_SAFE_INT}")
    if d == 0 or abs(pos_flips - neg_flips) <= 1:
        return {"kind": "exact_rational", "inference_status": "exact",
            "discordant_events": d, "numerator": "1", "denominator": "1",
            "positive": True, "log10_approx": 0.0}
    k = min(pos_flips, neg_flips)
    if d <= exact_cap:
        term = total = 1
        for i in range(1, k + 1):
            term = (term * (d - i + 1)) // i
            total += term
        raw_num, den = 2 * total, 1 << d
        if raw_num >= den:
            red_num, red_den = 1, 1
        else:
            tz = (raw_num & -raw_num).bit_length() - 1
            red_num, red_den = raw_num >> tz, 1 << (d - tz)
        return {"kind": "exact_rational", "inference_status": "exact",
            "discordant_events": d, "numerator": str(red_num),
            "denominator": str(red_den), "positive": True,
            "log10_approx": round(_log10_int_ratio(red_num, red_den), 6)}
    if beyond_exact_policy == "unsupported":
        return {"kind": "unsupported",
            "inference_status": "unsupported_beyond_exact_bound",
            "discordant_events": d, "exact_cap": exact_cap, "positive": True}
    return _certified_mcnemar_interval(d, k)

def compare_tail_to_rational(tail: dict[str, Any], cutoff: Fraction) -> str:
    """Compare tail against exact rational cutoff with zero binary64 rounding
    (exact <= on ties).
    """
    if not isinstance(tail, dict) or "kind" not in tail:
        raise SchemaError("INVALID_TAIL", repr(tail))
    if not isinstance(cutoff, Fraction):
        raise SchemaError("INVALID_CUTOFF", "cutoff must be Fraction")
    kind = tail["kind"]
    if kind == "unsupported":
        return "unsupported_beyond_exact_bound"
    if cutoff <= 0:
        return "fail_to_reject"
    if cutoff >= 1:
        return "reject"
    if kind == "exact_rational":
        return "reject" if int(tail[
            "numerator"]) * cutoff.denominator <= cutoff.numerator * int(tail[
                "denominator"]) else "fail_to_reject"
    if kind == "certified_interval":
        ln_n_lo, ln_n_hi = _dec_ln_iv(_D(cutoff.numerator))
        ln_d_lo, ln_d_hi = _dec_ln_iv(_D(cutoff.denominator))
        with _dec_ctx() as ctx:
            ctx.rounding = decimal.ROUND_FLOOR
            cut_lo = ln_n_lo - ln_d_hi
            ctx.rounding = decimal.ROUND_CEILING
            cut_hi = ln_n_hi - ln_d_lo
        p_lo, p_hi = _D(tail["log_p_lo"]), _D(tail["log_p_hi"])
        return "reject" if p_hi <= cut_lo else ("fail_to_reject"
            if p_lo > cut_hi else "straddling_interval_inconclusive")
    raise SchemaError("UNKNOWN_TAIL_KIND", str(kind))

def holm_bonferroni_exact(tails_by_arm: dict[str, dict[str, Any]],
    alpha: Fraction, family_size: int) -> dict[str, dict[str, Any]]:
    """Full-family exact step-down Holm-Bonferroni over rational thresholds."""
    if not isinstance(alpha,
        Fraction) or not (Fraction(
            0) < alpha < Fraction(
                1)) or type(family_size) is not int or family_size < max(1,
                len(tails_by_arm)):
        raise SchemaError("INVALID_HOLM_ARGS",
            f"alpha={alpha!r}, m={family_size!r}")
    all_exact = all(t["kind"] in ("exact_rational", "unsupported") for t
        in tails_by_arm.values())
    def _key(item: tuple[str, dict[str, Any]]) -> tuple[int, Any, str]:
        """Handle key."""
        aid, t = item
        if t["kind"] == "unsupported":
            return (1, 0, aid)
        if all_exact:
            return (0, Fraction(int(t["numerator"]), int(t["denominator"])),
                aid)
        if t["kind"] == "exact_rational":
            with _dec_ctx() as ctx:
                ctx.rounding = decimal.ROUND_CEILING
                return (0,
                    _dec_ln_iv(_D(t["numerator"]))[1]
                    - _dec_ln_iv(_D(t["denominator"]))[0], aid)
        return (0, _D(t["log_p_hi"]), aid)
    out, still_rej = {}, True
    for rank, (aid, tail) in enumerate(sorted(tails_by_arm.items(), key=_key)):
        cutoff = alpha / (family_size - rank)
        cmp_res = compare_tail_to_rational(tail, cutoff)
        if still_rej and cmp_res == "reject":
            sig, status = True, "rejected"
        else:
            still_rej, sig, status = False, False, (cmp_res if cmp_res
                != "reject" else "blocked_by_holm_stepdown")
        out[aid] = {"rank": rank, "significant": sig,
            "decision_status": status,
            "cutoff": {"numerator": str(cutoff.numerator),
            "denominator": str(cutoff.denominator)}}
    return out

def russo_zou_expectation_bound(n: int, bits: float | None, *,
    width: int) -> dict[str, Any]:
    """Handle russo zou expectation bound."""
    n = _req_int("n", n, lo=1, hi=MAX_SAFE_INT)
    if type(width) is not int or width not in (1, 2):
        raise SchemaError("INVALID_RZ_WIDTH", repr(width))
    se = 1.0 / math.sqrt(float(n))
    if bits is None:
        return {"bound": None, "width": width, "worst_case_paired_se": se,
            "adaptive_inference_disabled": True,
            "assumptions": "Unbounded release channel disables Russo-Zou "
            "information bound."}
    b = _req_finite("bits", bits, non_neg=True)
    scale = math.sqrt(math.log(
        2.0) / 2.0) if width == 1 else math.sqrt(2.0 * math.log(2.0))
    scope = (
        "verified_common_control_width_1" if width == 1
        else "paired_difference_width_2"
    )
    return {"bound": 0.0 if b == 0.0 else scale * math.sqrt(b / float(n)),
        "width": width, "worst_case_paired_se": se,
        "adaptive_inference_disabled": False,
        "assumptions": f"Expectation screen only ({
            scope}); preserves paired SE 1/sqrt(n)."}

def martingale_bet_evalue(ordered_discordant: list[int], *, alpha: Fraction,
    kelly_fraction: float = 0.5, two_sided_split: bool = True) -> dict[str,
    Any]:
    """Predictable fractional-Kelly e-process with exact Fraction (<=500) or
    certified ROUND_FLOOR Decimal wealth.
    """
    if not isinstance(ordered_discordant, list):
        raise SchemaError("INVALID_EPROCESS_ARGS",
            "ordered_discordant must be list")
    if not isinstance(alpha,
        Fraction) or not (Fraction(0) < alpha < Fraction(1)):
        raise SchemaError("INVALID_EPROCESS_ARGS", f"alpha={alpha!r}")
    kf = _req_finite("kelly_fraction", kelly_fraction)
    if not (0.0 < kf <= 0.5):
        raise SchemaError("INVALID_EPROCESS_ARGS", f"kelly={kf}")
    two_sided_split = _req_bool("two_sided_split", two_sided_split)
    kf_frac = Fraction(kf)
    thresh = (Fraction(
        2) / alpha) if two_sided_split else (Fraction(1) / alpha)
    def _step_factor(idx: int, s_prev: int, x: int) -> Fraction:
        """Handle step factor."""
        _req_bin(f"ordered_discordant[{idx}]", x)
        lam = min(Fraction(19, 10),
            kf_frac * max(Fraction(0),
            Fraction(s_prev + 1, idx + 2) - Fraction(1, 2)) * 4)
        return Fraction(1) + lam * (Fraction(x) - Fraction(1, 2))
    if len(ordered_discordant) <= 500:
        w = max_w = Fraction(1)
        s_prev = 0
        for idx, x in enumerate(ordered_discordant):
            w *= _step_factor(idx, s_prev, x)
            if w > max_w:
                max_w = w
            s_prev += x
        rejects = max_w >= thresh
        log10_final, log10_max = round(_log10_int_ratio(w.numerator,
            w.denominator),
            6), round(_log10_int_ratio(max_w.numerator, max_w.denominator), 6)
    else:
        log_w_lo = max_log_w_lo = _D(0)
        s_prev = 0
        with _dec_ctx() as ctx:
            for idx, x in enumerate(ordered_discordant):
                fac = _step_factor(idx, s_prev, x)
                ln_fn_lo, _ = _dec_ln_iv(_D(fac.numerator))
                _, ln_fd_hi = _dec_ln_iv(_D(fac.denominator))
                ctx.rounding = decimal.ROUND_FLOOR
                log_w_lo += ln_fn_lo - ln_fd_hi
                if log_w_lo > max_log_w_lo:
                    max_log_w_lo = log_w_lo
                s_prev += x
            _, ln_tn_hi = _dec_ln_iv(_D(thresh.numerator))
            ln_td_lo, _ = _dec_ln_iv(_D(thresh.denominator))
            ctx.rounding = decimal.ROUND_CEILING
            log_thresh_hi = ln_tn_hi - ln_td_lo
        rejects = max_log_w_lo >= log_thresh_hi
        log10_final, log10_max = round(float(log_w_lo / _LN10_LO),
            6), round(float(max_log_w_lo / _LN10_LO), 6)
    return {"n_discordant": len(ordered_discordant), "kelly_fraction": kf,
        "two_sided_split": two_sided_split,
            "threshold_fraction": {"numerator": str(thresh.numerator),
            "denominator": str(thresh.denominator)},
            "log10_final_e": log10_final, "max_log10_e": log10_max,
            "rejects_null": bool(rejects)}


# ---- Witness Registry, TrustPolicy, VerifiedHistory & Selector Release
# Channel ----

def admission_digest(study_id: str, family_id: str, attempt_id: str,
    sampling_frame_sha256: str, fresh_draw: bool) -> str:
    """Handle admission digest."""
    return sha256_bytes(canonical_json_bytes(
        {"study_id": study_id, "family_id": family_id,
        "attempt_id": attempt_id,
        "sampling_frame_sha256": sampling_frame_sha256,
        "fresh_draw": fresh_draw}))

def _signing_bytes(kind: str, obj: dict[str, Any]) -> bytes:
    """Handle signing bytes."""
    return f"frm-v0.2:{kind}:{obj[
        'domain']}\n".encode("ascii") + canonical_json_bytes({k: v for k,
        v in obj.items() if k != "signature"})
def receipt_signing_bytes(r: dict[str, Any]) -> bytes:
    """Handle receipt signing bytes."""
    return _signing_bytes("receipt", r)
def checkpoint_signing_bytes(cp: dict[str, Any]) -> bytes:
    """Handle checkpoint signing bytes."""
    return _signing_bytes("checkpoint", cp)

def _validate_receipt(r: Any) -> dict[str, Any]:
    """Validate receipt."""
    d = _req_dict("receipt", r, _K["receipt"])
    if d["schema"] != SCHEMA_RECEIPT or not isinstance(d["event_type"],
        str) or d["event_type"] not in _VALID_EVENTS:
        raise SchemaError("INVALID_RECEIPT", repr(d.get("event_type")))
    for k in ("domain", "study_id", "attempt_id", "signer_id"):
        _req_id(f"receipt.{k}", d[k])
    _req_sha("receipt.subject_sha256", d["subject_sha256"])
    _req_sha("receipt.prev_receipt_sha256", d["prev_receipt_sha256"])
    _req_int("receipt.sequence", d["sequence"], lo=1)
    _req_utc("receipt.witnessed_utc", d["witnessed_utc"])
    if not isinstance(d["signature"], str) or not d["signature"]:
        raise SchemaError("INVALID_SIGNATURE", "empty")
    return d

@dataclass(frozen=True)
class TrustPolicy:
    """External pinned trust keys: stdlib HMAC-SHA256 + pluggable callable
    verifier interface.
    """
    trusted_signers: frozenset[str]
    hmac_keys: dict[str, bytes] = field(default_factory=dict)
    verifiers: dict[str,
        Callable[[bytes, str], bool]] = field(default_factory=dict)
    required_domain: str = DEFAULT_DOMAIN

    def _check_sig(self, signer_id: str, payload: bytes, sig: str) -> bool:
        """Check sig and return validation results."""
        if (
            not isinstance(signer_id, str)
            or signer_id not in self.trusted_signers
            or not isinstance(sig, str)
            or not sig
        ):
            return False
        if signer_id in self.verifiers:
            return bool(self.verifiers[signer_id](payload, sig))
        if signer_id in self.hmac_keys:
            return hmac.compare_digest(hmac.new(self.hmac_keys[signer_id],
                payload, hashlib.sha256).hexdigest(), sig)
        return False

    def verify_receipt(self, r: dict[str, Any]) -> bool:
        """Verify receipt."""
        try:
            _validate_receipt(r)
        except FRMError:
            return False
        return r["domain"] == self.required_domain and self._check_sig(r[
            "signer_id"], receipt_signing_bytes(r), r["signature"])

    def verify_checkpoint(self, cp: dict[str, Any]) -> bool:
        """Verify checkpoint."""
        try:
            _req_dict("checkpoint", cp, _K["cp"])
            if (
                cp["schema"] != SCHEMA_CHECKPOINT or cp["domain"]
                != self.required_domain
            ):
                return False
            _req_id("cp.study_id", cp["study_id"])
            _req_int("cp.latest_sequence", cp["latest_sequence"], lo=1)
            _req_int("cp.receipt_count", cp["receipt_count"], lo=1)
            _req_sha("cp.head_receipt_sha256", cp["head_receipt_sha256"])
            _req_utc("cp.witnessed_utc", cp["witnessed_utc"])
            _req_id("cp.signer_id", cp["signer_id"])
            if not isinstance(cp["attempt_ids"],
                list) or not all(isinstance(a, str) for a
                in cp["attempt_ids"]):
                return False
        except FRMError:
            return False
        return self._check_sig(cp["signer_id"], checkpoint_signing_bytes(cp),
            cp["signature"])

    @classmethod
    def from_json_doc(cls, doc: Any) -> "TrustPolicy":
        """Handle from JSON doc."""
        d = _req_dict("trust_policy", doc,
            frozenset({"trusted_signers", "hmac_keys_hex"}),
            frozenset({"required_domain"}))
        ts, hk = d["trusted_signers"], d["hmac_keys_hex"]
        if not isinstance(ts, list) or not ts:
            raise SchemaError("INVALID_TRUSTED_SIGNERS",
                "must be non-empty list")
        if not isinstance(hk, dict):
            raise SchemaError("INVALID_HMAC_KEYS", "must be dict")
        signers = frozenset(_req_id("signer", s) for s in ts)
        keys: dict[str, bytes] = {}
        for k, v in hk.items():
            sid = _req_id("hmac_key_signer", k)
            if not isinstance(v, str) or not v:
                raise SchemaError("INVALID_HMAC_KEY_HEX", sid)
            try:
                keys[sid] = bytes.fromhex(v)
            except ValueError as exc:
                raise SchemaError("INVALID_HMAC_KEY_HEX",
                    f"{sid}: {exc}") from exc
        dom = _req_id("required_domain",
            d.get("required_domain", DEFAULT_DOMAIN))
        return cls(signers, keys, required_domain=dom)

class Witness(Protocol):
    """Represent witness state and behavior."""
    def admit_attempt(self, study_id: str, family_id: str, attempt_id: str, *,
        sampling_frame_sha256: str, fresh_draw: bool) -> dict[str, Any]:
        """Handle admit attempt."""
        ...
    def record_freeze(self, plan: dict[str, Any], *,
        plan_sha256: str) -> dict[str, Any]:
        """Handle record freeze."""
        ...
    def record_acquisition(self, study_id: str, attempt_id: str, look_id: str,
        acquisition_sha256: str, *, sampling_frame_sha256: str,
        fresh_draw: bool) -> dict[str, Any]:
        """Handle record acquisition."""
        ...
    def record_release(self, study_id: str, attempt_id: str, look_id: str,
        release_sha256: str, *, alphabet_id: str | None = None,
        max_count: int | None = None) -> dict[str, Any]:
        """Handle record release."""
        ...
    def record_publish(self, study_id: str, attempt_id: str,
        manifest_sha256: str) -> dict[str, Any]:
        """Handle record publish."""
        ...
    def checkpoint(self, study_id: str) -> dict[str, Any]:
        """Handle checkpoint."""
        ...
    def receipts_for_study(self, study_id: str) -> list[dict[str, Any]]:
        """Handle receipts for study."""
        ...

def _coerce_releases(releases: Any) -> tuple[dict[str, Any], ...]:
    """Handle coerce releases."""
    if releases is None:
        return ()
    if not isinstance(releases, (list, tuple)):
        raise SchemaError("INVALID_RELEASES_TYPE",
            "releases must be a list of release objects")
    out: list[dict[str, Any]] = []
    for idx, r in enumerate(releases):
        if not isinstance(r, dict):
            raise SchemaError("INVALID_RELEASES_TYPE",
                f"releases[{idx}] must be JSON object")
        out.append(dict(r))
    return tuple(out)

@dataclass(frozen=True)
class VerifiedHistory:
    """Represent verified history state and behavior."""
    trust_scope: Literal["local_integrity_only", "externally_anchored"]
    receipts: tuple[dict[str, Any], ...] = ()
    checkpoint: dict[str, Any] | None = None
    releases: tuple[dict[str, Any], ...] = ()
    registry_complete: bool = False
    @classmethod
    def local_only(cls, *,
        releases: list[dict[str, Any]] | None = None) -> "VerifiedHistory":
        """Handle local only."""
        return cls(TRUST_LOCAL, releases=_coerce_releases(releases))
    @classmethod
    def from_receipts(cls, receipts: list[dict[str, Any]], *,
        trust: TrustPolicy, study_id: str,
        checkpoint: dict[str, Any] | None = None,
        releases: list[dict[str, Any]] | None = None) -> "VerifiedHistory":
        """Handle from receipts."""
        rels = _coerce_releases(releases)
        ok, errs = verify_receipt_chain(receipts, trust=trust,
            study_id=study_id, checkpoint=checkpoint)
        if not ok:
            raise RegistryError("RECEIPT_CHAIN_INVALID", "; ".join(errs))
        return cls(TRUST_ANCHORED, tuple(dict(r) for r in receipts),
            dict(checkpoint) if checkpoint else None, rels,
            checkpoint is not None)

class InMemoryWitness:
    """Append-only external witness registry enforcing monotonic sequence,
    global anti-reuse, and idempotency.
    """
    def __init__(self, *, signer_id: str, hmac_key: bytes | None = None,
        sign_fn: Callable[[bytes], str] | None = None,
        domain: str = DEFAULT_DOMAIN,
        clock: Callable[[], str] | None = None) -> None:
        """Initialize instance state."""
        if (hmac_key is None) == (sign_fn is None):
            raise SchemaError("WITNESS_SIGNER_CONFIG",
                "supply hmac_key or sign_fn")
        self.signer_id = _req_id("signer_id", signer_id)
        self.domain = _req_id("domain", domain)
        self._hmac_key = hmac_key
        self._sign_fn = sign_fn
        self._clock = clock or (lambda: datetime.now(
            timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"))
        self._logs: dict[str, list[dict[str, Any]]] = {}
        self._idem: dict[tuple[Any, ...], dict[str, Any]] = {}
        self._admitted: dict[tuple[str, str], dict[str, Any]] = {}
        self._frozen: dict[tuple[str, str], dict[str, Any]] = {}
        self._acq_looks: dict[tuple[str, str, str], dict[str, Any]] = {}
        self._acq_attempts: set[tuple[str, str]] = set()
        self._fresh_by_study: dict[str, str] = {}
        self._fresh_by_sf: dict[tuple[str, str], str] = {}
        self._acquired_frames: dict[str, tuple[str, str, str]] = {}
        self._reserved_frames: dict[str, tuple[str, str]] = {}
        self._release_counts: dict[tuple[str, str, str, str], int] = {}
        self._published: dict[tuple[str, str], str] = {}

    def _sign(self, payload: bytes) -> str:
        """Handle sign."""
        return self._sign_fn(payload) if self._sign_fn is not None \
            else hmac.new(self._hmac_key
            or b"",
            payload, hashlib.sha256).hexdigest()

    def _append(self, sid: str, aid: str, et: str, subj: str,
        ikey: tuple[Any, ...] | None = None) -> dict[str, Any]:
        """Handle append."""
        log = self._logs.setdefault(sid, [])
        prev_sha = sha256_bytes(canonical_json_bytes(
            log[-1])) if log else _ZERO_SHA
        ts = _req_utc("witnessed_utc", self._clock())
        if log and ts < log[-1]["witnessed_utc"]:
            raise RegistryError("NON_MONOTONIC_WITNESS_CLOCK",
                f"{ts} < {log[-1]['witnessed_utc']}")
        rec = {"schema": SCHEMA_RECEIPT, "domain": self.domain,
            "study_id": sid, "attempt_id": aid, "event_type": et,
               "subject_sha256": subj, "prev_receipt_sha256": prev_sha,
               "sequence": len(log) + 1, "witnessed_utc": ts,
               "signer_id": self.signer_id, "signature": ""}
        rec["signature"] = self._sign(receipt_signing_bytes(rec))
        log.append(rec)
        if ikey is not None:
            self._idem[ikey] = rec
        return dict(rec)

    def admit_attempt(self, study_id: str, family_id: str, attempt_id: str, *,
        sampling_frame_sha256: str, fresh_draw: bool) -> dict[str, Any]:
        """Handle admit attempt."""
        _req_id("study_id", study_id)
        _req_id("family_id", family_id)
        _req_id("attempt_id", attempt_id)
        _req_sha("sampling_frame_sha256", sampling_frame_sha256)
        _req_bool("fresh_draw", fresh_draw)
        subj = admission_digest(study_id, family_id, attempt_id,
            sampling_frame_sha256, fresh_draw)
        ikey = ("ADMIT", study_id, attempt_id, subj)
        if ikey in self._idem:
            return dict(self._idem[ikey])
        if (study_id, attempt_id) in self._admitted:
            raise RegistryError("CONFLICTING_ATTEMPT_ADMISSION", attempt_id)
        if fresh_draw:
            if (prior := self._fresh_by_study.get(
                study_id)) is not None and prior != attempt_id:
                raise RegistryError("DUPLICATE_FRESH_ATTEMPT",
                    f"{study_id}:{prior}")
            if (prior_sf := self._fresh_by_sf.get(
                (study_id, family_id))) is not None and prior_sf != attempt_id:
                raise RegistryError("DUPLICATE_FRESH_ATTEMPT",
                    f"{study_id}/{family_id}:{prior_sf}")
            if (prev := self._acquired_frames.get(
                sampling_frame_sha256)) is not None and prev[:2] != (study_id,
                attempt_id):
                raise RegistryError("REUSED_HOLDOUT", sampling_frame_sha256)
            if (res := self._reserved_frames.get(
                sampling_frame_sha256)) is not None and res != (study_id,
                attempt_id):
                raise RegistryError("REUSED_HOLDOUT", sampling_frame_sha256)
        rec = self._append(study_id, attempt_id, "ADMIT", subj, ikey)
        if fresh_draw:
            self._fresh_by_study[study_id] = attempt_id
            self._fresh_by_sf[(study_id, family_id)] = attempt_id
            self._reserved_frames[sampling_frame_sha256] = (study_id,
                attempt_id)
        self._admitted[(study_id, attempt_id)] = {"family_id": family_id,
            "sampling_frame_sha256": sampling_frame_sha256,
            "fresh_draw": fresh_draw}
        return rec

    def record_freeze(self, plan: dict[str, Any], *,
        plan_sha256: str) -> dict[str, Any]:
        """Handle record freeze."""
        validate_plan(plan)
        _req_sha("plan_sha256", plan_sha256)
        sid, aid = plan["study_id"], plan["attempt_id"]
        ikey = ("FREEZE", sid, aid, plan_sha256)
        if ikey in self._idem:
            return dict(self._idem[ikey])
        if (sid, aid) in self._acq_attempts:
            raise RegistryError("POST_ACQUISITION_FREEZE", aid)
        if (sid, aid) in self._frozen:
            raise RegistryError("CONFLICTING_FREEZE", aid)
        any_fresh = any(lk["fresh_draw"] for lk in plan["looks"])
        sf = plan["design"]["sampling_frame_sha256"]
        if (adm := self._admitted.get((sid, aid))) is not None:
            if adm != {"family_id": plan["family_id"],
                "sampling_frame_sha256": sf, "fresh_draw": any_fresh}:
                raise RegistryError("ADMISSION_FREEZE_MISMATCH",
                    f"plan disagrees with ADMIT for {aid}")
        else:
            self.admit_attempt(sid, plan["family_id"], aid,
                sampling_frame_sha256=sf, fresh_draw=any_fresh)
        rec = self._append(sid, aid, "FREEZE", plan_sha256, ikey)
        self._frozen[(sid, aid)] = {"receipt": rec,
            "sampling_frame_sha256": sf,
            "looks": {lk["look_id"]: lk["fresh_draw"] for lk in plan["looks"]}}
        return rec

    def record_acquisition(self, study_id: str, attempt_id: str, look_id: str,
        acquisition_sha256: str, *, sampling_frame_sha256: str,
        fresh_draw: bool) -> dict[str, Any]:
        """Handle record acquisition."""
        _req_id("study_id", study_id)
        _req_id("attempt_id", attempt_id)
        _req_id("look_id", look_id)
        _req_sha("acquisition_sha256", acquisition_sha256)
        _req_sha("sampling_frame_sha256", sampling_frame_sha256)
        _req_bool("fresh_draw", fresh_draw)
        ikey = ("ACQUIRE", study_id, attempt_id, look_id, acquisition_sha256,
            sampling_frame_sha256, fresh_draw)
        if ikey in self._idem:
            return dict(self._idem[ikey])
        if (frz := self._frozen.get((study_id, attempt_id))) is None:
            raise RegistryError("ACQUIRE_BEFORE_FREEZE", attempt_id)
        if (
            sampling_frame_sha256 != frz["sampling_frame_sha256"] or look_id
            not in frz["looks"] or fresh_draw != frz["looks"][look_id]
        ):
            raise RegistryError("ACQUISITION_PLAN_MISMATCH",
                f"look/frame/fresh_draw disagrees with frozen plan for {
                    attempt_id}")
        if (study_id, attempt_id, look_id) in self._acq_looks:
            raise RegistryError("DUPLICATE_LOOK", look_id)
        if fresh_draw and (prev := self._acquired_frames.get(
            sampling_frame_sha256)) is not None:
            raise RegistryError("REUSED_HOLDOUT",
                f"{sampling_frame_sha256} already acquired by {prev}")
        rec = self._append(study_id, attempt_id, "ACQUIRE", acquisition_sha256,
            ikey)
        self._acquired_frames.setdefault(sampling_frame_sha256,
            (study_id, attempt_id, look_id))
        self._acq_looks[(study_id, attempt_id, look_id)] = rec
        self._acq_attempts.add((study_id, attempt_id))
        return rec

    def record_release(self, study_id: str, attempt_id: str, look_id: str,
        release_sha256: str, *, alphabet_id: str | None = None,
        max_count: int | None = None) -> dict[str, Any]:
        """Handle record release."""
        _req_id("study_id", study_id)
        _req_id("attempt_id", attempt_id)
        _req_id("look_id", look_id)
        _req_sha("release_sha256", release_sha256)
        ikey = ("RELEASE", study_id, attempt_id, look_id, release_sha256)
        if ikey in self._idem:
            return dict(self._idem[ikey])
        if (study_id, attempt_id) not in self._frozen:
            raise RegistryError("RELEASE_BEFORE_FREEZE", attempt_id)
        ckey = (study_id, attempt_id, look_id,
            alphabet_id) if (alphabet_id is not None and max_count
            is not None) else None
        cur = self._release_counts.get(ckey, 0) if ckey is not None else 0
        if ckey is not None and max_count is not None and cur >= max_count:
            raise RegistryError("RELEASE_COUNT_EXCEEDED",
                f"{ckey}: {cur} >= {max_count}")
        rec = self._append(study_id, attempt_id, "RELEASE", release_sha256,
            ikey)
        if ckey is not None:
            self._release_counts[ckey] = cur + 1
        return rec

    def record_publish(self, study_id: str, attempt_id: str,
        manifest_sha256: str) -> dict[str, Any]:
        """Handle record publish."""
        _req_id("study_id", study_id)
        _req_id("attempt_id", attempt_id)
        _req_sha("manifest_sha256", manifest_sha256)
        ikey = ("PUBLISH", study_id, attempt_id, manifest_sha256)
        if ikey in self._idem:
            return dict(self._idem[ikey])
        if (study_id, attempt_id) not in self._acq_attempts:
            raise RegistryError("PUBLISH_BEFORE_ACQUIRE", attempt_id)
        if (prev_m := self._published.get(
            (study_id, attempt_id))) is not None and prev_m != manifest_sha256:
            raise RegistryError("CONFLICTING_OR_EARLY_PUBLISH",
                f"{attempt_id} already published {prev_m}")
        rec = self._append(study_id, attempt_id, "PUBLISH", manifest_sha256,
            ikey)
        self._published[(study_id, attempt_id)] = manifest_sha256
        return rec

    def record_cancel(self, study_id: str, attempt_id: str,
        reason_sha256: str) -> dict[str, Any]:
        """Handle record cancel."""
        return self._append(_req_id("study_id", study_id),
            _req_id("attempt_id", attempt_id), "CANCEL",
            _req_sha("reason_sha256", reason_sha256))

    def record_fail(self, study_id: str, attempt_id: str,
        reason_sha256: str) -> dict[str, Any]:
        """Handle record fail."""
        return self._append(_req_id("study_id", study_id),
            _req_id("attempt_id", attempt_id), "FAIL",
            _req_sha("reason_sha256", reason_sha256))

    def checkpoint(self, study_id: str) -> dict[str, Any]:
        """Handle checkpoint."""
        log = self._logs.get(study_id, [])
        if not log:
            raise RegistryError("EMPTY_STUDY_LOG", study_id)
        cp = {"schema": SCHEMA_CHECKPOINT, "domain": self.domain,
            "study_id": study_id, "latest_sequence": log[-1]["sequence"],
              "receipt_count": len(log),
              "head_receipt_sha256": sha256_bytes(
                  canonical_json_bytes(log[-1])),
              "attempt_ids": sorted({r["attempt_id"] for r in log}),
              "witnessed_utc": log[-1]["witnessed_utc"],
              "signer_id": self.signer_id, "signature": ""}
        cp["signature"] = self._sign(checkpoint_signing_bytes(cp))
        return cp

    def receipts_for_study(self, study_id: str) -> list[dict[str, Any]]:
        """Handle receipts for study."""
        return [dict(r) for r in self._logs.get(study_id, [])]

def verify_receipt_chain(receipts: list[dict[str, Any]], *, trust: TrustPolicy,
    study_id: str, checkpoint: dict[str, Any] | None = None) -> tuple[bool,
    list[str]]:
    """Verify receipt chain."""
    if not isinstance(receipts, list) or not receipts:
        return False, ["WITNESS_RECEIPTS_EMPTY"]
    errs, prev_sha, prev_ts, seen_attempts = [], _ZERO_SHA, "", set()
    for idx, rec in enumerate(receipts, start=1):
        if not trust.verify_receipt(rec):
            errs.append(f"UNTRUSTED_OR_INVALID_RECEIPT_SEQ_{idx}")
            continue
        if rec["study_id"] != study_id:
            errs.append(f"RECEIPT_STUDY_MISMATCH_SEQ_{idx}")
        if rec["sequence"] != idx:
            errs.append(f"NON_CONTIGUOUS_SEQUENCE_AT_{idx}")
        if rec["prev_receipt_sha256"] != prev_sha:
            errs.append(f"BROKEN_HASH_CHAIN_AT_{idx}")
        if prev_ts and rec["witnessed_utc"] < prev_ts:
            errs.append(f"NON_MONOTONIC_TIMESTAMP_AT_{idx}")
        seen_attempts.add(rec["attempt_id"])
        prev_sha, prev_ts = sha256_bytes(canonical_json_bytes(
            rec)), rec["witnessed_utc"]
    if checkpoint is not None:
        if not trust.verify_checkpoint(checkpoint):
            errs.append("INVALID_OR_UNTRUSTED_CHECKPOINT")
        elif (checkpoint["study_id"] != study_id
            or checkpoint["latest_sequence"] != len(receipts)
              or checkpoint["receipt_count"] != len(receipts)
              or checkpoint["head_receipt_sha256"] != prev_sha
              or checkpoint["attempt_ids"] != sorted(seen_attempts)):
            errs.append("CHECKPOINT_COMPLETENESS_MISMATCH")
    return not errs, errs

def _audit_attempt_receipts(
    receipts: tuple[dict[str, Any], ...] | list[dict[str, Any]],
    *, attempt_id: str, expected_admit_sha: str | None, plan_sha: str,
    acq_sha: str,
    manifest_sha: str | None = None, max_acquires: int | None = None,
    fresh_draw: bool = False,
) -> dict[str, Any]:
    """Strict full-attempt witness lifecycle audit (ADMIT -> FREEZE -> ACQUIRE
    -> PUBLISH, releases, cancel/fail).
    """
    admits, freezes, acqs, rels, pubs, errs = [], [], [], [], [], []
    for r in receipts:
        if r["attempt_id"] != attempt_id:
            continue
        et = r["event_type"]
        if et == "ADMIT":
            admits.append(r)
        elif et == "FREEZE":
            freezes.append(r)
        elif et == "ACQUIRE":
            acqs.append(r)
        elif et == "RELEASE":
            rels.append(r)
        elif et == "PUBLISH":
            pubs.append(r)
        elif et in ("CANCEL", "FAIL"):
            errs.append(f"ATTEMPT_CANCELED_OR_FAILED:{et}")
    if len(admits) != 1:
        errs.append("ADMIT_MISSING_OR_DUPLICATE")
    elif (
        expected_admit_sha is not None and admits[0]["subject_sha256"]
        != expected_admit_sha
    ):
        errs.append("ADMIT_SUBJECT_MISMATCH")
    if len(freezes) != 1:
        errs.append("FREEZE_MISSING_OR_DUPLICATE")
    elif freezes[0]["subject_sha256"] != plan_sha:
        errs.append("FREEZE_PLAN_SHA256_MISMATCH")
    admit_s = admits[0]["sequence"] if len(admits) == 1 else None
    freeze_s = freezes[0]["sequence"] if (len(freezes) == 1
        and freezes[0]["subject_sha256"] == plan_sha) else None
    freeze_ok = (admit_s is not None and freeze_s is not None
        and admit_s < freeze_s and "ADMIT_SUBJECT_MISMATCH" not in errs and
        not any(e.startswith("ATTEMPT_CANCELED") for e in errs))
    if (
        admit_s is not None and freeze_s is not None and
        not (admit_s < freeze_s)
    ):
        errs.append("FREEZE_BEFORE_ADMIT")
    if fresh_draw and len(acqs) > 1:
        errs.append("MULTIPLE_ACQUIRE_ON_FRESH_DRAW")
    elif max_acquires is not None and len(acqs) > max_acquires:
        errs.append("EXCESS_ACQUIRE_RECEIPTS")
    matched_acqs = []
    for a in acqs:
        if freeze_s is not None and a["sequence"] < freeze_s:
            errs.append("POST_ACQUISITION_FREEZE_ORDER")
        if a["subject_sha256"] == acq_sha:
            matched_acqs.append(a)
    if len(matched_acqs) > 1:
        errs.append("DUPLICATE_ACQUIRE_RECEIPT")
    matched_acq = matched_acqs[0] if len(matched_acqs) == 1 else None
    acq_blockers = {"POST_ACQUISITION_FREEZE_ORDER",
        "MULTIPLE_ACQUIRE_ON_FRESH_DRAW", "EXCESS_ACQUIRE_RECEIPTS",
        "DUPLICATE_ACQUIRE_RECEIPT"}
    acq_ok = (freeze_ok and matched_acq is not None and freeze_s is not None
        and freeze_s < matched_acq["sequence"] and
        not (set(errs) & acq_blockers))
    latest_acq_s = max((a["sequence"] for a in acqs), default=None)
    if pubs:
        if latest_acq_s is None or any(p["sequence"] <= latest_acq_s for p
            in pubs) or len({p["subject_sha256"] for p in pubs}) > 1:
            errs.append("CONFLICTING_OR_EARLY_PUBLISH")
    pub_ok = (manifest_sha is not None and acq_ok and latest_acq_s is not None
        and "CONFLICTING_OR_EARLY_PUBLISH" not in errs
              and any(p["subject_sha256"] == manifest_sha
              and p["sequence"] > latest_acq_s for p in pubs))
    return {"freeze_ok": freeze_ok, "acq_ok": acq_ok, "pub_ok": pub_ok,
        "matched_acq": matched_acq, "release_receipts": rels, "errors": errs}

def register_study(plan: dict[str, Any], *, registry: Witness,
    plan_bytes: bytes | None = None) -> dict[str, Any]:
    """Handle register study."""
    validate_plan(plan)
    return registry.record_freeze(plan,
        plan_sha256=sha256_bytes(plan_bytes if plan_bytes is not None
        else canonical_json_bytes(plan)))

def format_selector_release(alphabet_id: str, symbol: str,
    allowed_symbols: list[str]) -> bytes:
    """Constant-size, fixed-format selector-readable payload depending ONLY on
    (alphabet_id, symbol).
    """
    width = max(len(s.encode("ascii")) for s in allowed_symbols)
    sb = symbol.encode("ascii")
    return f"FRM_RELEASE_V2|{alphabet_id}|".encode("ascii") + sb \
        + b" " * (width
        - len(sb)) + b"\n"

def record_release(freeze: dict[str, Any], message: dict[str, Any], *,
    registry: Witness, plan: dict[str, Any], slot_index: int = 0,
    selector_dir: Path | None = None, private_dir: Path | None = None,
    private_record: dict[str, Any] | None = None) -> dict[str, Any]:
    """Handle record release."""
    validate_plan(plan)
    _validate_receipt(freeze)
    if freeze["event_type"] != "FREEZE":
        raise RegistryError("INVALID_FREEZE_RECEIPT", "expected FREEZE")
    msg = _req_dict("release", message, _K["release"])
    if msg["schema"] != SCHEMA_RELEASE:
        raise SchemaError("INVALID_RELEASE_SCHEMA", repr(msg["schema"]))
    if (msg["study_id"], msg["attempt_id"]) != (plan["study_id"],
        plan["attempt_id"]):
        raise ProvenanceError("RELEASE_IDENTITY_MISMATCH", "plan mismatch")
    if (freeze["study_id"], freeze["attempt_id"]) != (msg["study_id"],
        msg["attempt_id"]):
        raise ProvenanceError("RELEASE_FREEZE_MISMATCH", "freeze mismatch")
    alphas = plan["release_policy"]["alphabets"]
    lid = _req_id("release.look_id", msg["look_id"])
    aid = _req_id("release.alphabet_id", msg["alphabet_id"])
    if aid not in alphas:
        raise SchemaError("UNKNOWN_RELEASE_ALPHABET", repr(aid))
    max_cnt = sum(s["count"] for s in plan["release_policy"]["schedule"]
        if s["look_id"] == lid and s["alphabet_id"] == aid)
    if max_cnt <= 0:
        raise ProvenanceError("UNSCHEDULED_RELEASE_CHANNEL", f"({lid},{aid})")
    sp = alphas[aid]
    if sp["kind"] == "finite":
        if not isinstance(msg["symbol"],
            str) or msg["symbol"] not in sp["symbols"]:
            raise SchemaError("SYMBOL_NOT_IN_ALPHABET", repr(msg["symbol"]))
        sel_bytes = format_selector_release(aid, msg["symbol"], sp["symbols"])
    else:
        if not isinstance(msg["symbol"], str):
            raise SchemaError("INVALID_RELEASE_SYMBOL", "must be str")
        sel_bytes = canonical_json_bytes({"alphabet_id": aid,
            "symbol": msg["symbol"]}) + b"\n"
    slot_i = _req_int("slot_index", slot_index, lo=0)
    if selector_dir is not None:
        assert_no_symlink_ancestors(selector_dir)
    if private_dir is not None:
        assert_no_symlink_ancestors(private_dir)
    rec = registry.record_release(msg["study_id"], msg["attempt_id"],
        msg["look_id"], sha256_bytes(canonical_json_bytes(msg)),
        alphabet_id=aid, max_count=max_cnt)
    sel_name = f"release_{slot_i:04d}.bin"
    if selector_dir is not None:
        selector_dir.mkdir(parents=True, exist_ok=True)
        _atomic_swap(selector_dir / sel_name, sel_bytes)
    if private_dir is not None and private_record is not None:
        private_dir.mkdir(parents=True, exist_ok=True)
        _atomic_swap(private_dir / f"private_{slot_i:04d}.json",
            canonical_json_bytes(private_record) + b"\n")
    return {"receipt": rec, "selector_filename": sel_name,
        "selector_bytes_len": len(sel_bytes),
        "selector_sha256": sha256_bytes(sel_bytes)}


# ---- Plan Validation, Provenance Digest & Information Accounting ----

def validate_plan(plan: Any) -> dict[str, Any]:
    """Validate plan."""
    p = _req_dict("plan", plan, _K["plan"])
    if p["schema"] != SCHEMA_PLAN:
        raise SchemaError("INVALID_PLAN_SCHEMA", repr(p["schema"]))
    for k in ("study_id", "family_id", "attempt_id"):
        _req_id(f"plan.{k}", p[k])
    ctrl = _req_id("plan.control_id", p["control_id"], arm=True)
    _req_sha("plan.protocol_sha256", p["protocol_sha256"])
    _req_sha("plan.scorer_sha256", p["scorer_sha256"])
    arms = p["arms"]
    if not isinstance(arms, list) or not arms:
        raise SchemaError("INVALID_ARMS", "non-empty list required")
    seen_low: set[str] = set()
    for a in arms:
        aid = _req_id("plan.arm", a, arm=True)
        if aid.lower() == ctrl.lower() or aid.lower() in seen_low:
            raise SchemaError("DUPLICATE_OR_CONTROL_ARM", aid)
        seen_low.add(aid.lower())
    m_sha = p["model_sha256_by_arm"]
    if not isinstance(m_sha, dict) or set(m_sha) != set(arms):
        raise SchemaError("MODEL_SHA_KEYS_MISMATCH", "keys != plan.arms")
    for k, v in m_sha.items():
        _req_sha(f"model_sha256_by_arm[{k}]", v)

    des = _req_dict("plan.design", p["design"], _K["design"], _K["design_opt"])
    if not isinstance(des["unit_kind"], str) or not des["unit_kind"].strip():
        raise SchemaError("INVALID_UNIT_KIND", "empty")
    _req_sha("design.sampling_frame_sha256", des["sampling_frame_sha256"])
    _req_sha("design.acquisition_policy_sha256",
        des["acquisition_policy_sha256"])
    if des["cluster_policy"] not in ("reject_repeats",
        "clustered_exploratory"):
        raise SchemaError("INVALID_CLUSTER_POLICY",
            repr(des["cluster_policy"]))
    if des["weighting"] != "equal":
        raise SchemaError("UNSUPPORTED_WEIGHTING", repr(des["weighting"]))
    _req_bool("design.shared_control", des["shared_control"])
    if "exact_mcnemar_cap" in des:
        _req_int("design.exact_mcnemar_cap", des["exact_mcnemar_cap"], lo=1,
            hi=MAX_EXACT_CAP)
    if "beyond_exact_policy" in des \
        and des["beyond_exact_policy"] not in ("certified_interval",
        "unsupported"):
        raise SchemaError("INVALID_BEYOND_EXACT_POLICY",
            repr(des["beyond_exact_policy"]))
    if "expected_unit_ids" in des:
        eu = des["expected_unit_ids"]
        if not isinstance(eu, list) or not eu:
            raise SchemaError("INVALID_EXPECTED_UNIT_IDS",
                "non-empty unique list")
        clean_eu = [_req_id("expected_unit_id", u) for u in eu]
        if len(set(clean_eu)) != len(clean_eu):
            raise SchemaError("INVALID_EXPECTED_UNIT_IDS",
                "duplicate expected_unit_id")

    cs = _req_dict("plan.confirm_slot", p["confirm_slot"], _K["cs"])
    _req_bool("cs.enabled", cs["enabled"])
    min_u = _req_int("cs.min_independent_units", cs["min_independent_units"],
        lo=1)
    if cs["enabled"] and min_u < MIN_CONFIRM_UNITS:
        raise SchemaError("CONFIRM_MIN_UNITS_TOO_LOW",
            f"{min_u} < {MIN_CONFIRM_UNITS}")
    can = _req_int("cs.max_alpha_num", cs["max_alpha_num"], lo=1)
    cad = _req_int("cs.max_alpha_den", cs["max_alpha_den"], lo=can + 1)
    confirm_alpha = Fraction(can, cad)

    looks = p["looks"]
    if not isinstance(looks, list) or not looks:
        raise SchemaError("INVALID_LOOKS", "non-empty list required")
    seen_l, seen_o, tot_a, fresh_cnt = set(), set(), Fraction(0), 0
    for lk in looks:
        ld = _req_dict("plan.look", lk, _K["look"])
        lid, oi = _req_id("look.look_id",
            ld["look_id"]), _req_int("look.order", ld["order"], lo=1)
        if lid in seen_l or oi in seen_o:
            raise SchemaError("DUPLICATE_LOOK_OR_ORDER", f"{lid}/{oi}")
        seen_l.add(lid)
        seen_o.add(oi)
        if not isinstance(ld["arms"], list) or not ld["arms"]:
            raise SchemaError("INVALID_LOOK_ARMS", lid)
        clean_la = [_req_id(f"look[{lid}].arm", a, arm=True) for a
            in ld["arms"]]
        if len(set(
            clean_la)) != len(clean_la) or not set(clean_la).issubset(set(
                arms)):
            raise SchemaError("INVALID_LOOK_ARMS", lid)
        if ld["method"] not in ("fixed_exact_mcnemar",
            "sequential_martingale_bet"
            ) or ld["peek_policy"] not in ("fixed_end",
            "sequential_witnessed") or ((ld["method"]
            == "fixed_exact_mcnemar") != (ld["peek_policy"] == "fixed_end")):
            raise SchemaError("LOOK_METHOD_PEEK_MISMATCH", lid)
        _req_int("look.expected_n", ld["expected_n"], lo=1, hi=MAX_SAFE_INT)
        if _req_bool("look.fresh_draw", ld["fresh_draw"]):
            fresh_cnt += 1
        an = _req_int("look.alpha_num", ld["alpha_num"], lo=1)
        ad = _req_int("look.alpha_den", ld["alpha_den"], lo=an + 1)
        tot_a += Fraction(an, ad)
    if tot_a >= Fraction(1):
        raise SchemaError("TOTAL_ALPHA_EXCEEDS_ONE", str(tot_a))
    if fresh_cnt > 1:
        raise SchemaError("MULTIPLE_FRESH_DRAW_LOOKS",
            f"found {fresh_cnt} fresh_draw looks")
    if fresh_cnt == 1 and len(looks) > 1:
        raise SchemaError("FRESH_DRAW_MUST_BE_SINGLE_LOOK",
            "fresh_draw plan cannot include additional looks on the same "
            "frame")
    if fresh_cnt == 1 and cs["enabled"] and tot_a > confirm_alpha:
        raise SchemaError("CONFIRM_ALPHA_EXCEEDED",
            f"{tot_a} > {confirm_alpha}")

    rp = _req_dict("plan.release_policy", p["release_policy"], _K["rp"])
    _req_int("rp.extra_selection_choices", rp["extra_selection_choices"], lo=1,
        hi=MAX_SAFE_INT)
    if not isinstance(rp["alphabets"], dict) or not isinstance(rp["schedule"],
        list):
        raise SchemaError("INVALID_RELEASE_POLICY", "bad types")
    for aid, sp in rp["alphabets"].items():
        _req_id("alphabet_id", aid)
        if not isinstance(sp, dict) or sp.get("kind") not in ("finite",
            "unbounded_free_text"):
            raise SchemaError("INVALID_ALPHABET_SPEC", repr(aid))
        if sp["kind"] == "finite":
            _req_dict(f"alphabet[{aid}]", sp, frozenset({"kind", "symbols"}))
            syms = sp["symbols"]
            if not isinstance(syms, list) or not syms:
                raise SchemaError("INVALID_ALPHABET_SYMBOLS", repr(aid))
            cleaned = [_req_symbol(f"alphabet[{aid}][{i}]", s) for i,
                s in enumerate(syms)]
            if len(set(cleaned)) != len(cleaned):
                raise SchemaError("DUPLICATE_ALPHABET_SYMBOLS", repr(aid))
        else:
            _req_dict(f"alphabet[{aid}]", sp, frozenset({"kind"}))
    for se in rp["schedule"]:
        sd = _req_dict("schedule_entry", se,
            frozenset({"look_id", "alphabet_id", "count"}))
        slid, said = _req_id("schedule.look_id",
            sd["look_id"]), _req_id("schedule.alphabet_id", sd["alphabet_id"])
        if slid not in seen_l or said not in rp["alphabets"]:
            raise SchemaError("INVALID_SCHEDULE_REF", str(sd))
        _req_int("schedule.count", sd["count"], lo=1, hi=MAX_RELEASE_COUNT)

    inv = _req_dict("plan.invariants", p["invariants"], _K["inv"])
    for k in ("max_side_effect_drift", "max_null_toggle_diff",
        "min_pos_neg_ratio"):
        _req_finite(f"inv.{k}", inv[k], non_neg=True)
    _req_bool("inv.gate_on_pos_neg_ratio", inv["gate_on_pos_neg_ratio"])
    if not isinstance(inv["extra_invariants"], list):
        raise SchemaError("INVALID_EXTRA_INVARIANTS", "list required")
    seen_m = {"side_effect_drift", "null_toggle_diff"}
    for ex in inv["extra_invariants"]:
        ed = _req_dict("extra_inv", ex, frozenset({"metric_id", "max_abs"}))
        mid = _req_id("extra.metric_id", ed["metric_id"])
        if mid in seen_m:
            raise SchemaError("DUPLICATE_INVARIANT_METRIC", mid)
        seen_m.add(mid)
        _req_finite(f"extra[{mid}].max_abs", ed["max_abs"], non_neg=True)
    return p

def acquisition_digest(batch: dict[str, Any],
    sampling_frame_sha256: str) -> str:
    """Handle acquisition digest."""
    return sha256_bytes(canonical_json_bytes(
        {"study_id": batch["study_id"], "attempt_id": batch["attempt_id"],
        "look_id": batch["look_id"],
        "sampling_frame_sha256": sampling_frame_sha256,
        "pairs": [
            [p["arm_id"], p["unit_id"], p["cluster_id"], p["acquisition_seq"],
            p["control"], p["treated"]] for p in batch["pairs"]]}))

def compute_information_bound(plan: dict[str, Any], look: dict[str, Any],
    extra_releases: tuple[dict[str, Any], ...] = ()) -> tuple[float | None,
    int | str | None]:
    """Log2-native predeclared release accounting (zero exponent DoS; accounts
    for finite extra_releases).
    """
    rp = plan["release_policy"]
    alphas = plan["release_policy"]["alphabets"]
    lk_ord = {lk["look_id"]: lk["order"] for lk in plan["looks"]}
    bits = 0.0
    sched_counts: dict[tuple[str, str], int] = {}
    factors: list[tuple[int, int]] = []
    for entry in rp["schedule"]:
        if lk_ord[entry["look_id"]] > look["order"]:
            continue
        sp = alphas[entry["alphabet_id"]]
        if sp["kind"] == "unbounded_free_text":
            return None, None
        sz, cnt = len(sp["symbols"]), entry["count"]
        bits += cnt * math.log2(sz)
        factors.append((sz, cnt))
        sched_counts[(entry["look_id"],
            entry["alphabet_id"])] = sched_counts.get((entry["look_id"],
            entry["alphabet_id"]), 0) + cnt
    seen_extra: dict[tuple[str, str], int] = {}
    for idx, rel in enumerate(extra_releases):
        msg = _req_dict(f"extra_releases[{idx}]", rel, _K["release"])
        if msg["schema"] != SCHEMA_RELEASE:
            raise SchemaError("INVALID_RELEASE_SCHEMA", repr(msg["schema"]))
        if (msg["study_id"], msg["attempt_id"]) != (plan["study_id"],
            plan["attempt_id"]):
            raise ProvenanceError("RELEASE_IDENTITY_MISMATCH",
                f"extra_releases[{idx}] identity mismatch")
        lid = _req_id(f"extra_releases[{idx}].look_id", msg["look_id"])
        if lid not in lk_ord:
            raise SchemaError("UNKNOWN_LOOK_ID", repr(lid))
        aid = _req_id(f"extra_releases[{idx}].alphabet_id", msg["alphabet_id"])
        if aid not in alphas:
            raise SchemaError("UNKNOWN_RELEASE_ALPHABET", repr(aid))
        sp = alphas[aid]
        if sp["kind"] == "unbounded_free_text":
            return None, None
        if not isinstance(msg["symbol"],
            str) or msg["symbol"] not in sp["symbols"]:
            raise SchemaError("INVALID_RELEASE_SYMBOL",
                f"{msg['symbol']!r} not in {aid}")
        key = (lid, aid)
        seen_extra[key] = seen_extra.get(key, 0) + 1
    for (lid, aid), cnt in seen_extra.items():
        excess = cnt - sched_counts.get((lid, aid), 0)
        if excess > 0:
            sz = len(alphas[aid]["symbols"])
            bits += excess * math.log2(sz)
            factors.append((sz, excess))
    if rp["extra_selection_choices"] > 1:
        bits += math.log2(rp["extra_selection_choices"])
        factors.append((rp["extra_selection_choices"], 1))
    if bits <= 53.0:
        sup_k: int | str = 1
        for sz, cnt in factors:
            sup_k *= sz ** cnt
    else:
        sup_k = f"2^{bits:.6f}"
    return bits, sup_k


# ---- Core Public Evaluator: evaluate_family ----

def evaluate_family(plan: dict[str, Any], batch: dict[str, Any], *,
    history: VerifiedHistory | None = None, plan_bytes: bytes | None = None,
    batch_bytes: bytes | None = None) -> dict[str, Any]:
    """Fail-closed full-family evaluator requiring unit-level paired provenance
    & measured invariants.
    """
    validate_plan(plan)
    b = _req_dict("batch", batch, _K["batch"])
    if b["schema"] != SCHEMA_BATCH:
        raise SchemaError("INVALID_BATCH_SCHEMA", repr(b["schema"]))
    plan_sha = sha256_bytes(plan_bytes if plan_bytes is not None
        else canonical_json_bytes(plan))
    batch_sha = sha256_bytes(batch_bytes if batch_bytes is not None
        else canonical_json_bytes(batch))
    if (b["study_id"], b["attempt_id"]) != (plan["study_id"],
        plan["attempt_id"]):
        raise ProvenanceError("BATCH_IDENTITY_MISMATCH", "identity mismatch")
    if _req_sha("batch.plan_sha256", b["plan_sha256"]) != plan_sha:
        raise ProvenanceError("PLAN_SHA256_MISMATCH", "plan hash mismatch")

    looks = {lk["look_id"]: lk for lk in plan["looks"]}
    batch_lid = _req_id("batch.look_id", b["look_id"])
    if batch_lid not in looks:
        raise SchemaError("UNKNOWN_LOOK_ID", repr(batch_lid))
    look = looks[batch_lid]
    look_arms, look_arm_set = list(look["arms"]), set(look["arms"])

    if _req_sha("batch.scorer_sha256",
        b["scorer_sha256"]) != plan["scorer_sha256"]:
        raise ProvenanceError("SCORER_SHA256_MISMATCH", "scorer mismatch")
    bm = b["model_sha256_by_arm"]
    if not isinstance(bm, dict) or set(bm) != look_arm_set:
        raise ProvenanceError("MODEL_ARTIFACT_ARM_MISMATCH",
            "arm key mismatch")
    for aid in look_arms:
        if (
            _req_sha(f"batch.model[{aid}]", bm[aid])
            != plan["model_sha256_by_arm"][aid]
        ):
            raise ProvenanceError("MODEL_ARTIFACT_SHA256_MISMATCH", aid)
    if b["peek_mode"] != look["peek_policy"]:
        raise ProvenanceError("PEEK_MODE_MISMATCH",
            f"{b['peek_mode']} != {look['peek_policy']}")

    pairs = b["pairs"]
    if not isinstance(pairs, list) or not pairs:
        raise SchemaError("EMPTY_PAIRS", "pairs required")
    exp_units = set(plan[
        "design"][
            "expected_unit_ids"
            ]) if "expected_unit_ids" in plan["design"] else None
    pairs_by_arm: dict[str, list[dict[str, Any]]] = {a: [] for a in look_arms}
    seen_au: set[tuple[str, str]] = set()
    for idx, row in enumerate(pairs):
        pd = _req_dict(f"pairs[{idx}]", row,
            _K["pair"]); aid = _req_id(f"pairs[{idx}].arm_id", pd["arm_id"],
            arm=True)
        if aid not in look_arm_set:
            raise SchemaError("NONMEMBER_ARM", aid)
        uid, cid = _req_id(f"pairs[{idx}].unit_id",
            pd["unit_id"]), _req_id(f"pairs[{idx}].cluster_id",
            pd["cluster_id"])
        if uid.lower() == "unknown" or cid.lower() == "unknown" or (exp_units
            is not None and uid not in exp_units):
            raise ProvenanceError("UNKNOWN_UNIT_ID", f"{uid}/{cid}")
        seq = _req_int(f"pairs[{idx}].acquisition_seq", pd["acquisition_seq"],
            lo=1)
        ctrl, trt = _req_bin(f"pairs[{idx}].control",
            pd["control"]), _req_bin(f"pairs[{idx}].treated", pd["treated"])
        if (aid, uid) in seen_au:
            raise ProvenanceError("DUPLICATE_ARM_UNIT", f"({aid},{uid})")
        seen_au.add((aid, uid))
        pairs_by_arm[aid].append({"arm_id": aid, "unit_id": uid,
            "cluster_id": cid, "acquisition_seq": seq, "control": ctrl,
            "treated": trt})
    for aid in look_arms:
        if len(pairs_by_arm[aid]) != look["expected_n"]:
            raise ProvenanceError("UNIT_COVERAGE_MISMATCH",
                f"{aid}: {len(pairs_by_arm[aid])} != {look['expected_n']}")

    if plan["design"]["shared_control"]:
        ref_ctrl = {p["unit_id"]: p["control"] for p
            in pairs_by_arm[look_arms[0]]}
        for aid in look_arms[1:]:
            if {p["unit_id"]: p["control"] for p
                in pairs_by_arm[aid]} != ref_ctrl:
                raise ProvenanceError("SHARED_CONTROL_PARITY_FAILED", aid)
        rz_width, dep_scope = 1, "width_1_verified_shared_control"
    else:
        rz_width, dep_scope = 2, "width_2_paired_difference"

    if look["method"] == "sequential_martingale_bet":
        for aid in look_arms:
            prev_seq = 0
            for p in pairs_by_arm[aid]:
                if p["acquisition_seq"] <= prev_seq:
                    raise ProvenanceError("OUT_OF_ORDER_ACQUISITION_SEQ",
                        f"{aid}:{p['acquisition_seq']}<={prev_seq}")
                prev_seq = p["acquisition_seq"]

    acq_sha = acquisition_digest(b, plan["design"]["sampling_frame_sha256"])

    # Validate batch.acquisition_receipt strictly even in local mode
    if b["acquisition_receipt"] is not None:
        ar = _validate_receipt(b["acquisition_receipt"])
        if (
            ar["event_type"] != "ACQUIRE" or ar["study_id"]
            != plan["study_id"] or ar["attempt_id"] != plan["attempt_id"]
            or ar["subject_sha256"] != acq_sha
        ):
            raise RegistryError("BATCH_ACQUISITION_RECEIPT_MISMATCH",
                "batch.acquisition_receipt identity/subject mismatch")

    meas_list = b["invariant_measurements"]
    if not isinstance(meas_list, list):
        raise SchemaError("INVALID_MEASUREMENTS", "list required")
    inv_spec = plan["invariants"]
    mandatory = ["side_effect_drift",
        "null_toggle_diff"] + [ex["metric_id"] for ex
        in inv_spec["extra_invariants"]]
    allowed_metrics = frozenset(mandatory)
    meas_map: dict[tuple[str, str], dict[str, Any]] = {}
    for idx, m in enumerate(meas_list):
        md = _req_dict(f"meas[{idx}]", m,
            _K["meas"]); aid = _req_id(f"meas[{idx}].arm_id", md["arm_id"],
            arm=True)
        if aid not in look_arm_set:
            raise SchemaError("NONMEMBER_ARM", aid)
        mid = _req_id(f"meas[{idx}].metric_id", md["metric_id"])
        if mid not in allowed_metrics:
            raise SchemaError("UNDECLARED_INVARIANT_METRIC", repr(mid))
        val, esha = _req_finite(f"meas[{idx}].value",
            md["value"]), _req_sha(f"meas[{idx}].evidence_sha256",
            md["evidence_sha256"])
        if (aid, mid) in meas_map:
            raise ProvenanceError("DUPLICATE_INVARIANT_MEASUREMENT",
                f"({aid},{mid})")
        meas_map[(aid, mid)] = {"value": val, "evidence_sha256": esha}
    for aid in look_arms:
        for mid in mandatory:
            if (aid, mid) not in meas_map:
                raise ProvenanceError("MISSING_MANDATORY_INVARIANT",
                    f"({aid},{mid})")

    hist = history if history is not None else VerifiedHistory.local_only()
    if hist.trust_scope == TRUST_ANCHORED:
        any_fresh = any(lk["fresh_draw"] for lk in plan["looks"])
        exp_admit = admission_digest(plan["study_id"], plan["family_id"],
            plan["attempt_id"], plan["design"]["sampling_frame_sha256"],
            any_fresh)
        audit = _audit_attempt_receipts(hist.receipts,
            attempt_id=plan["attempt_id"], expected_admit_sha=exp_admit,
            plan_sha=plan_sha, acq_sha=acq_sha,
            max_acquires=len(plan["looks"]), fresh_draw=any_fresh)
        if audit["errors"]:
            raise RegistryError(audit["errors"][0], "; ".join(audit["errors"]))
        if not audit["freeze_ok"]:
            raise RegistryError("FREEZE_NOT_WITNESSED",
                "requires ADMIT -> FREEZE")
        if not audit["acq_ok"]:
            raise RegistryError("ACQUISITION_NOT_WITNESSED_AFTER_FREEZE",
                "requires ACQUIRE after FREEZE")
        if b["acquisition_receipt"] is None or not strict_json_equal(b[
            "acquisition_receipt"], audit["matched_acq"]):
            raise RegistryError("BATCH_ACQUISITION_RECEIPT_MISMATCH",
                "batch.acquisition_receipt must match authenticated ACQUIRE "
                "receipt")
        if look["fresh_draw"] and (audit["release_receipts"] or hist.releases):
            raise RegistryError("FRESH_DRAW_CONTAMINATED_BY_RELEASE",
                "fresh draw cannot have prior RELEASE receipts")
        if audit["release_receipts"]:
            rec_counts = Counter(rr["subject_sha256"] for rr
                in audit["release_receipts"])
            known_counts = Counter(sha256_bytes(canonical_json_bytes(r)) for r
                in hist.releases)
            if any(known_counts[sha] < cnt for sha, cnt in rec_counts.items()):
                raise RegistryError("RELEASE_RECEIPT_COUNT_MISMATCH",
                    "hist.releases missing one or more witnessed RELEASE "
                    "receipts")
        trust_scope: Literal["local_integrity_only",
            "externally_anchored"] = TRUST_ANCHORED
        cannot_verify = ["unobserved_pilots_outside_registered_witness_system"]
    else:
        if look["fresh_draw"] and hist.releases:
            raise RegistryError("FRESH_DRAW_CONTAMINATED_BY_RELEASE",
                "fresh draw cannot have prior releases")
        trust_scope, cannot_verify = TRUST_LOCAL, ["freeze_timestamp_not_exter"
            "nally_witnessed",
            "prior_unrecorded_attempts_unknowable"]

    info_bits, support_k = compute_information_bound(plan, look, hist.releases)
    if look["fresh_draw"] and info_bits not in (None, 0.0):
        raise ProvenanceError("FRESH_DRAW_NONZERO_RELEASE_BITS",
            str(info_bits))

    exact_cap, beyond_pol = plan["design"].get("exact_mcnemar_cap",
        DEFAULT_EXACT_CAP), plan["design"].get("beyond_exact_policy",
        "certified_interval")
    alpha_look, m_full = Fraction(look["alpha_num"],
        look["alpha_den"]), len(plan["arms"])
    pre, fixed_tails = {}, {}
    for aid in look_arms:
        ap = pairs_by_arm[aid]
        raw_n, indep_c = len(ap), len({p["cluster_id"] for p in ap})
        pos = sum(1 for p in ap if p["control"] == 0 and p["treated"] == 1)
        neg = sum(1 for p in ap if p["control"] == 1 and p["treated"] == 0)
        delta, invs, fails = (pos
            - neg) / float(raw_n), {mid: meas_map[(aid, mid)] for mid
            in mandatory}, []
        if abs(invs[
            "side_effect_drift"]["value"]) > inv_spec["max_side_effect_drift"]:
            fails.append("SIDE_EFFECT_DRIFT_EXCEEDED")
        if abs(invs[
            "null_toggle_diff"]["value"]) > inv_spec["max_null_toggle_diff"]:
            fails.append("NULL_TOGGLE_DIFF_EXCEEDED")
        for ex in inv_spec["extra_invariants"]:
            if abs(invs[ex["metric_id"]]["value"]) > ex["max_abs"]:
                fails.append(f"EXTRA_INVARIANT_EXCEEDED:{ex['metric_id']}")
        if delta <= 0.0:
            fails.append("NON_POSITIVE_NET_DELTA")
        if (
            inv_spec["gate_on_pos_neg_ratio"] and neg > 0
            and (pos / neg) < inv_spec["min_pos_neg_ratio"]
        ):
            fails.append("POS_NEG_RATIO_BELOW_GATE")
        pre[aid] = {"raw_n": raw_n, "indep_c": indep_c,
            "clustered": indep_c < raw_n, "pos": pos, "neg": neg,
            "delta": delta, "invs": invs, "fails": fails}
        if (
            look["method"] == "fixed_exact_mcnemar" and indep_c == raw_n and
            not fails and info_bits is not None
        ):
            fixed_tails[aid] = mcnemar_tail(pos, neg, exact_cap=exact_cap,
                beyond_exact_policy=beyond_pol)

    holm_map = holm_bonferroni_exact(fixed_tails, alpha_look,
        family_size=m_full) if fixed_tails else {}
    cs, confirm_alpha, arm_results = plan["confirm_slot"], Fraction(plan[
        "confirm_slot"]["max_alpha_num"],
        plan["confirm_slot"]["max_alpha_den"]), {}
    for aid in sorted(look_arms):
        st = pre[aid]
        rz = russo_zou_expectation_bound(st["raw_n"], info_bits,
            width=rz_width)
        reasons, tail_o, holm_o, eproc_o, qa_disp = list(st[
            "fails"]), None, None, None, None
        if st["clustered"]:
            verdict = (
                "REJECTED_CLUSTERED_UNITS" if plan["design"]["cluster_policy"]
                == "reject_repeats" else "EXPLORATORY_CLUSTERED_UNITS"
            )
            bucket, qa_disp = "QA_NON_CONFIRMATORY", verdict
            reasons.append(f"CLUSTER_REPEATS_DETECTED:raw={
                st['raw_n']},clusters={st['indep_c']}")
        elif info_bits is None:
            verdict = qa_disp = "EXPLORATORY_UNBOUNDED_CHANNEL"
            bucket = "QA_NON_CONFIRMATORY"
            reasons.append("UNBOUNDED_RELEASE_CHANNEL_DISABLES_ADAPTIVE_INFERE"
                "NCE")
        elif st["fails"]:
            verdict, bucket = "FAIL_INVARIANT", "CONTEXT_FAILED_1X"
        elif look["method"] == "fixed_exact_mcnemar":
            tail_o, holm_o = fixed_tails[aid], holm_map[aid]
            ds = holm_o["decision_status"]
            if ds in ("unsupported_beyond_exact_bound",
                "straddling_interval_inconclusive"):
                verdict = (
                    "UNSUPPORTED_BEYOND_EXACT_BOUND" if ds
                    == "unsupported_beyond_exact_bound"
                    else "INCONCLUSIVE_STRADDLING_INTERVAL"
                )
                bucket, qa_disp = "QA_NON_CONFIRMATORY", verdict
                reasons.append(ds.upper())
            elif (
                holm_o["significant"] and rz["bound"] is not None
                and st["delta"] >= rz["bound"]
            ):
                can_confirm = (trust_scope == TRUST_ANCHORED
                    and hist.registry_complete and cs["enabled"]
                    and look["fresh_draw"]
                               and len(plan["looks"]) == 1 and m_full == 1
                               and len(look_arms) == 1 and info_bits == 0.0
                               and st["indep_c"]
                               >= cs["min_independent_units"] and alpha_look
                               <= confirm_alpha)
                verdict = "PASS_CONFIRMED_RELEASE" if can_confirm \
                    else ("PASS_SCREEN_ANCHORED"
                    if trust_scope == TRUST_ANCHORED else "PASS_LOCAL_ONLY")
                if verdict == "PASS_LOCAL_ONLY":
                    reasons.append("LOCAL_INTEGRITY_ONLY_CANNOT_CONFIRM_RELEAS"
                        "E")
                bucket = "SURVIVED"
            else:
                verdict, bucket = "IN_THE_FUZZ", "CONTEXT_FAILED_1X"
                if not holm_o["significant"]:
                    reasons.append(f"STAT_GATE_NOT_CLEARED:{ds}")
                if rz["bound"] is None or st["delta"] < rz["bound"]:
                    reasons.append("BELOW_RUSSO_ZOU_EXPECTATION_SCREEN")
        else:
            eproc_o = martingale_bet_evalue([1 if p["treated"] == 1 else 0
                for p in pairs_by_arm[aid] if p["control"] != p["treated"]],
                alpha=alpha_look / m_full)
            if (
                eproc_o["rejects_null"] and rz["bound"] is not None
                and st["delta"] >= rz["bound"]
            ):
                verdict, bucket = ("PASS_SCREEN_ANCHORED" if trust_scope
                    == TRUST_ANCHORED else "PASS_LOCAL_ONLY"), "SURVIVED"
                reasons.append("SEQUENTIAL_LOOK_CANNOT_PROMOTE_TO_CONFIRMED_RE"
                    "LEASE")
            else:
                verdict, bucket = "IN_THE_FUZZ", "CONTEXT_FAILED_1X"
                if not eproc_o["rejects_null"]:
                    reasons.append("SEQUENTIAL_EPROCESS_NOT_CLEARED")
                if rz["bound"] is None or st["delta"] < rz["bound"]:
                    reasons.append("BELOW_RUSSO_ZOU_EXPECTATION_SCREEN")
        arm_results[aid] = {"arm_id": aid, "raw_unit_count": st["raw_n"],
            "independent_cluster_count": st["indep_c"],
            "independent_unit_count": st["indep_c"],
                            "pos_flips": st["pos"], "neg_flips": st["neg"],
                            "net_delta": st["delta"],
                            "inference_method": look["method"],
                            "p_interval_or_fraction": tail_o, "holm": holm_o,
                            "eprocess": eproc_o, "expected_bias_bound": rz,
                            "invariants": st["invs"], "verdict": verdict,
                            "bucket": bucket, "qa_disposition": qa_disp,
                            "reasons": reasons,
                            "certifies_zero_unknowns": False}
    return {"schema": SCHEMA_RESULT, "study_id": plan["study_id"],
        "family_id": plan["family_id"], "attempt_id": plan["attempt_id"],
            "look_id": look["look_id"], "plan_sha256": plan_sha,
            "batch_sha256": batch_sha, "acquisition_sha256": acq_sha,
            "trust_scope": trust_scope,
            "what_cannot_be_verified": cannot_verify,
            "dependence_scope": dep_scope,
            "information_bound_bits": info_bits,
            "transcript_support_size": support_k,
            "alpha_spent": {"numerator": str(alpha_look.numerator),
            "denominator": str(alpha_look.denominator)},
            "full_family_size": m_full, "arms": arm_results,
            "certifies_zero_unknowns": False}


# ---- Bundle Publishing & Multi-Flag Verification ----

def _render_index_md(result: dict[str, Any]) -> bytes:
    """Render index Markdown."""
    lines = [f"# FRM v0.2 Bundle — {
        result['study_id']} / {result['attempt_id']} / {result['look_id']}",
        "",
             f"- **Trust scope:** `{
                 result['trust_scope']}` | **Dependence:** `{
                     result['dependence_scope']}` | **Bits:** `{
                         result['information_bound_bits']}`",
             "- **Certifies zero unknowns:** `false`", "",
             "| Arm | Bucket | Verdict | Raw N | Indep Clusters | Net Delta |",
             "|---|---|---|---:|---:|---:|"]
    for aid in sorted(result["arms"]):
        ar = result["arms"][aid]
        lines.append(f"| `{
            aid}` | `{
                ar['bucket']}` | `{
                    ar['verdict']}` | {
                        ar['raw_unit_count']} | {
                            ar['independent_cluster_count']} | {
                                ar['net_delta']:+.6f} |")
    return ("\n".join(lines) + "\n").encode("utf-8")

def _build_bundle_payloads(result: dict[str, Any]) -> tuple[dict[str, bytes],
    dict[str, Any], bytes]:
    """Build bundle payloads."""
    staged: dict[str,
        bytes] = {"family_result.json": canonical_json_bytes(result) + b"\n"}
    fhashes: dict[str,
        str] = {"family_result.json": sha256_bytes(
            staged["family_result.json"])}
    surv, fail, qa = [], [], []
    for aid in sorted(result["arms"]):
        ar = result["arms"][aid]
        rec: dict[str, Any] = {"arm_id": aid, "study_id": result["study_id"],
            "attempt_id": result["attempt_id"], "look_id": result["look_id"],
            "trust_scope": result["trust_scope"], "evaluation": ar}
        if ar["bucket"] == "SURVIVED":
            rel = f"survived/{aid}.json"
            surv.append(aid)
        elif ar["bucket"] == "QA_NON_CONFIRMATORY":
            rel = f"qa_non_confirmatory/{aid}.json"
            qa.append(aid)
        else:
            rec["mark"], rec["x_count"] = "[x]", 1
            rel = f"context_failed_1x/{aid}.json"
            fail.append(aid)
        staged[rel] = canonical_json_bytes(rec) + b"\n"
        fhashes[rel] = sha256_bytes(staged[rel])
    staged["INDEX.md"] = _render_index_md(result)
    fhashes["INDEX.md"] = sha256_bytes(staged["INDEX.md"])
    manifest = {"schema": SCHEMA_BUNDLE, "study_id": result["study_id"],
        "family_id": result["family_id"], "attempt_id": result["attempt_id"],
                "look_id": result["look_id"],
                "plan_sha256": result["plan_sha256"],
                "batch_sha256": result["batch_sha256"],
                "acquisition_sha256": result["acquisition_sha256"],
                "trust_scope": result["trust_scope"],
                "survived_ids": surv, "context_failed_1x_ids": fail,
                "qa_non_confirmatory_ids": qa,
                "file_sha256": dict(sorted(fhashes.items()))}
    return staged, manifest, canonical_json_bytes(manifest) + b"\n"

def publish_bundle(result: dict[str, Any], *, store: BundleStore,
    registry: Witness | None = None,
    inject_crash_after: int | None = None) -> dict[str, Any]:
    """Handle publish bundle."""
    if (
        not isinstance(result, dict)
        or result.get("schema") != SCHEMA_RESULT
        or result.get("trust_scope") not in (TRUST_LOCAL, TRUST_ANCHORED)
    ):
        raise SchemaError("INVALID_RESULT_FOR_PUBLISH",
            "expected valid frm/family_result/4")
    if registry is not None and result["trust_scope"] != TRUST_ANCHORED:
        raise RegistryError("LOCAL_BUNDLE_CANNOT_ISSUE_PUBLISH_RECEIPT",
            "local_integrity_only result cannot register an external PUBLISH "
            "receipt")
    staged, manifest, m_bytes = _build_bundle_payloads(result)
    gen_name, gen_dir = store.commit_generation(staged, m_bytes,
        inject_crash_after=inject_crash_after)
    m_sha = sha256_bytes(m_bytes)
    pub_rec = registry.record_publish(result["study_id"], result["attempt_id"],
        m_sha) if registry is not None else None
    return {"generation": gen_name, "generation_dir": str(gen_dir),
        "manifest_sha256": m_sha, "manifest": manifest,
        "publish_receipt": pub_rec}

def _scan_inventory(gen_dir: Path, expected: set[str], *,
    expected_uid: int | None = None) -> list[str]:
    """Fail-closed inventory scan executed strictly BEFORE reading any payload
    bytes.
    """
    errs, found, allowed = [], set(), {"survived", "context_failed_1x",
        "qa_non_confirmatory"}
    try:
        with os.scandir(gen_dir) as it:
            root_ents = sorted(it, key=lambda e: e.name)
        for ent in root_ents:
            if ent.is_symlink():
                errs.append(f"SYMLINK_FORBIDDEN:{ent.name}")
            elif ent.is_dir(follow_symlinks=False):
                if ent.name not in allowed:
                    errs.append(f"UNEXPECTED_SUBDIR:{ent.name}")
                    continue
                with os.scandir(ent.path) as sub_it:
                    sub_ents = sorted(sub_it, key=lambda e: e.name)
                for sub in sub_ents:
                    rel = f"{ent.name}/{sub.name}"
                    if sub.is_symlink():
                        errs.append(f"SYMLINK_FORBIDDEN:{rel}")
                    elif not sub.is_file(follow_symlinks=False):
                        errs.append(f"NON_REGULAR_FILE:{rel}")
                    elif (
                        expected_uid is not None
                        and sub.stat(follow_symlinks=False).st_uid
                        != expected_uid
                    ):
                        errs.append(f"UNOWNED_FILE_UID:{rel}")
                    else:
                        found.add(rel)
            elif ent.is_file(follow_symlinks=False):
                if (
                    expected_uid is not None
                    and ent.stat(follow_symlinks=False).st_uid != expected_uid
                ):
                    errs.append(f"UNOWNED_FILE_UID:{ent.name}")
                else:
                    found.add(ent.name)
            else:
                errs.append(f"NON_REGULAR_FILE:{ent.name}")
    except OSError as exc:
        return [f"INVENTORY_SCAN_ERROR:{exc}"]
    if extra := sorted(found - expected):
        errs.append(f"UNOWNED_OR_UNLISTED_FILES:{','.join(extra)}")
    if missing := sorted(expected - found):
        errs.append(f"MISSING_MANIFEST_FILES:{','.join(missing)}")
    return errs

def verify_bundle(
    bundle_dir: Path, prereg_path: Path, *,
    batch_path: Path | None = None,
    receipts: list[dict[str, Any]] | None = None,
    trust: TrustPolicy | None = None, checkpoint: dict[str, Any] | None = None,
    releases: list[dict[str, Any]] | None = None,
    expected_manifest_sha256: str | None = None,
    require: Literal["local", "release"] = "local",
    expected_uid: int | None = None,
) -> dict[str, Any]:
    """Fail-closed verifier returning the exact 11-flag verification struct
    (zero unhandled crashes).
    """
    if require not in ("local", "release"):
        raise SchemaError("INVALID_REQUIRE_MODE", repr(require))
    local_errors: list[str] = []
    pin_errors: list[str] = []
    rel_errors: list[str] = []
    local_ok = recomputed_ok = pin_ok = freeze_ok = acq_ok = pub_ok = \
        reg_ok = False
    manifest_trust_scope: str | None = None
    has_confirmed_verdict = False

    def _out() -> dict[str, Any]:
        """Handle out."""
        all_errors = local_errors + pin_errors + rel_errors
        rel_ok = (local_ok and recomputed_ok and freeze_ok and acq_ok
            and pub_ok and reg_ok
                  and manifest_trust_scope == TRUST_ANCHORED and
                  not all_errors)
        cannot = ([] if freeze_ok
            else ["freeze_timestamp_not_externally_witnessed"]) + ([]
            if reg_ok else ["prior_unrecorded_attempts_unknowable"])
        if rel_ok:
            (
                cannot.append(
                    "unobserved_pilots_outside_registered_witness_system")
            )
        elif manifest_trust_scope == TRUST_ANCHORED or has_confirmed_verdict:
            cannot.append("unverified_anchored_or_confirmed_claim")
        return {"local_bundle_consistent": local_ok,
            "recomputed_from_batch": recomputed_ok,
            "supplied_pin_matches": pin_ok,
                "freeze_witnessed": freeze_ok,
                "acquisition_order_verified": acq_ok,
                "publication_witnessed": pub_ok,
                "registry_complete": reg_ok, "release_verified": rel_ok,
                "trust_scope": TRUST_ANCHORED if rel_ok else TRUST_LOCAL,
                "what_cannot_be_verified": cannot, "errors": all_errors}
    try:
        full_bdir = assert_no_symlink_ancestors(bundle_dir)
        if not full_bdir.exists() or not stat.S_ISDIR(os.lstat(
            full_bdir).st_mode):
            local_errors.append("BUNDLE_DIR_INVALID")
            return _out()
        gen_dir = (
            BundleStore(full_bdir).current_generation()
            if (full_bdir / "CURRENT").exists() else full_bdir
        )
        if gen_dir is None:
            local_errors.append("CURRENT_POINTER_MISSING")
            return _out()
        m_bytes = safe_read_bytes(gen_dir / "publish_manifest.json",
            expected_uid=expected_uid)
        m_sha = sha256_bytes(m_bytes)
        manifest = _req_dict("manifest", strict_json_loads(m_bytes),
            _K["manifest"])
        if manifest["schema"] != SCHEMA_BUNDLE \
            or manifest["trust_scope"] not in (TRUST_LOCAL,
            TRUST_ANCHORED) or not isinstance(manifest["file_sha256"], dict):
            raise SchemaError("INVALID_BUNDLE_MANIFEST",
                repr(manifest.get("schema")))
        manifest_trust_scope = manifest["trust_scope"]
    except (FRMError, OSError) as exc:
        local_errors.append(f"{
            getattr(exc, 'code', 'BUNDLE_IO_ERROR')}:{
                getattr(exc, 'detail', exc)}")
        return _out()

    # Check optional pin strictly (lowercase 64-hex) WITHOUT short-circuiting
    # local_bundle_consistent
    if expected_manifest_sha256 is not None:
        if not isinstance(expected_manifest_sha256,
            str) or not _SHA_RE.match(expected_manifest_sha256):
            pin_errors.append("SUPPLIED_PIN_INVALID_FORMAT")
        elif m_sha == expected_manifest_sha256:
            pin_ok = True
        else:
            pin_errors.append("SUPPLIED_PIN_MISMATCH")

    # Validate required manifest bucket lists & exact required file_sha256 set
    # BEFORE inventory scan
    fmap: dict[str, Any] = manifest["file_sha256"]
    s_ids, f_ids, q_ids = (
        manifest["survived_ids"], manifest["context_failed_1x_ids"],
        manifest["qa_non_confirmatory_ids"]
    )
    buckets_valid = (
        all(isinstance(xs, list)
        and all(isinstance(x, str) and bool(_ARM_RE.match(x)) for x in xs)
        and xs == sorted(set(xs)) for xs in (s_ids, f_ids, q_ids))
        and len(set(s_ids) | set(f_ids) | set(q_ids)) == len(s_ids)
        + len(f_ids) + len(q_ids) and (len(s_ids) + len(f_ids) + len(q_ids))
        >= 1
    )
    if not buckets_valid:
        local_errors.append("INVALID_MANIFEST_BUCKET_LISTS")
        return _out()
    expected_payloads = {"family_result.json",
        "INDEX.md"} | {f"survived/{x}.json" for x
        in s_ids} | {f"context_failed_1x/{x}.json" for x
        in f_ids} | {f"qa_non_confirmatory/{x}.json" for x in q_ids}
    if not ({"family_result.json", "INDEX.md"} <= set(fmap)):
        local_errors.append("MISSING_REQUIRED_BUNDLE_FILE")
        return _out()
    if set(fmap) != expected_payloads:
        local_errors.append("MANIFEST_FILE_SET_MISMATCH")
        return _out()

    # INVENTORY CHECK STRICTLY BEFORE READING ANY PAYLOAD FILE BYTES
    if inv_errs := _scan_inventory(gen_dir,
        set(fmap) | {"publish_manifest.json"}, expected_uid=expected_uid):
        local_errors.extend(inv_errs)
        return _out()

    plan_doc, plan_bytes = None, None
    try:
        plan_bytes = safe_read_bytes(prereg_path)
        plan_doc = validate_plan(strict_json_loads(plan_bytes))
        if sha256_bytes(plan_bytes) != manifest["plan_sha256"]:
            local_errors.append("PLAN_SHA256_MISMATCH")
    except (FRMError, OSError) as exc:
        local_errors.append(f"PLAN_ERROR:{getattr(exc, 'code', exc)}")

    loaded: dict[str, bytes] = {}
    for rel, exp_sha in sorted(fmap.items()):
        try:
            raw = safe_read_bytes(gen_dir / rel, expected_uid=expected_uid)
        except (FRMError, OSError) as exc:
            local_errors.append(f"PAYLOAD_READ_ERROR:{
                rel}:{getattr(exc, 'code', exc)}")
            continue
        if not isinstance(exp_sha, str) or sha256_bytes(raw) != exp_sha:
            local_errors.append(f"SHA256_MISMATCH:{rel}")
        else:
            loaded[rel] = raw

    if not local_errors:
        if "family_result.json" not in loaded or "INDEX.md" not in loaded:
            local_errors.append("MISSING_REQUIRED_BUNDLE_FILE")
        else:
            try:
                s_res = strict_json_loads(loaded["family_result.json"])
                if (
                    not isinstance(s_res, dict)
                    or s_res.get("schema") != SCHEMA_RESULT
                    or s_res.get("certifies_zero_unknowns") is not False
                    or not isinstance(s_res.get("arms"), dict)
                ):
                    local_errors.append("STORED_RESULT_POLICY_VIOLATION")
                else:
                    has_confirmed_verdict = any(isinstance(a, dict)
                        and a.get("verdict") == "PASS_CONFIRMED_RELEASE" for a
                        in s_res["arms"].values())
                    if (
                        s_res.get("trust_scope") == TRUST_LOCAL
                        and has_confirmed_verdict
                    ):
                        local_errors.append("LOCAL_RESULT_SPOOFED_CONFIRMED_RE"
                            "LEASE")
                    if plan_doc is not None:
                        looks_map = {lk["look_id"]: lk for lk
                            in plan_doc["looks"]}
                        lid = s_res.get("look_id")
                        plan_id_ok = (
                            (s_res.get("study_id"), s_res.get("family_id"),
                            s_res.get("attempt_id"))
                            == (plan_doc["study_id"], plan_doc["family_id"],
                            plan_doc["attempt_id"])
                            and (manifest["study_id"], manifest["family_id"],
                            manifest["attempt_id"])
                            == (plan_doc["study_id"], plan_doc["family_id"],
                            plan_doc["attempt_id"])
                            and isinstance(lid, str) and lid in looks_map
                            and manifest["look_id"] == lid
                            and set(s_res["arms"])
                            == set(looks_map[lid]["arms"])
                            and (set(s_ids) | set(f_ids) | set(q_ids))
                            == set(looks_map[lid]["arms"])
                        )
                        if not plan_id_ok:
                            (
                                local_errors.append(
                                    "PLAN_RESULT_IDENTITY_MISMATCH")
                            )
                    exp_staged, exp_man, _ = _build_bundle_payloads(s_res)
                    if not strict_json_equal(exp_man, manifest):
                        local_errors.append("STORED_MANIFEST_SELF_CONSISTENCY_"
                            "MISMATCH")
                    for rel, exp_b in exp_staged.items():
                        if loaded.get(rel) != exp_b:
                            local_errors.append(f"STORED_PAYLOAD_MISMATCH:{
                                rel}")
            except (FRMError, KeyError, TypeError, ValueError) as exc:
                local_errors.append(f"STORED_RESULT_ERROR:{
                    getattr(exc, 'code', type(exc).__name__)}")
    local_ok = not local_errors

    coerced_rels: tuple[dict[str, Any], ...] = ()
    try:
        coerced_rels = _coerce_releases(releases)
    except FRMError as exc:
        rel_errors.append(f"{exc.code}:{exc.detail}")

    verified_hist: VerifiedHistory | None = None
    if receipts is not None or trust is not None or checkpoint is not None:
        if receipts is None or trust is None:
            rel_errors.append("INCOMPLETE_WITNESS_INPUTS")
        else:
            c_ok, c_errs = verify_receipt_chain(receipts, trust=trust,
                study_id=manifest["study_id"], checkpoint=checkpoint)
            if not c_ok:
                rel_errors.extend(c_errs)
            else:
                reg_ok = checkpoint is not None
                any_f = any(lk["fresh_draw"] for lk
                    in plan_doc["looks"]) if plan_doc is not None else False
                exp_admit = (admission_digest(plan_doc["study_id"],
                    plan_doc["family_id"], plan_doc["attempt_id"],
                    plan_doc["design"]["sampling_frame_sha256"], any_f)
                             if plan_doc is not None else None)
                audit = _audit_attempt_receipts(receipts,
                    attempt_id=manifest["attempt_id"],
                    expected_admit_sha=exp_admit,
                    plan_sha=manifest["plan_sha256"],
                    acq_sha=manifest["acquisition_sha256"], manifest_sha=m_sha,
                    max_acquires=(len(plan_doc["looks"]) if plan_doc
                    is not None else None), fresh_draw=any_f)
                freeze_ok, pub_ok = audit["freeze_ok"], audit["pub_ok"]
                for e in audit["errors"]:
                    if e not in rel_errors:
                        rel_errors.append(e)
                if audit["acq_ok"]:
                    verified_hist = VerifiedHistory(TRUST_ANCHORED,
                        tuple(receipts), checkpoint, coerced_rels,
                        registry_complete=reg_ok)
                if require == "release":
                    if (
                        not freeze_ok and "FREEZE_NOT_WITNESSED"
                        not in rel_errors
                    ):
                        rel_errors.append("FREEZE_NOT_WITNESSED")
                    if (
                        not audit["acq_ok"]
                        and "ACQUISITION_ORDER_NOT_WITNESSED" not in rel_errors
                    ):
                        rel_errors.append("ACQUISITION_ORDER_NOT_WITNESSED")
                    if not pub_ok:
                        rel_errors.append("PUBLICATION_NOT_WITNESSED")
                    if not reg_ok:
                        rel_errors.append("REGISTRY_CHECKPOINT_MISSING")
    elif require == "release":
        rel_errors.append("MISSING_WITNESS_RECEIPTS_AND_TRUST")

    if (
        batch_path is not None and plan_doc is not None and plan_bytes
        is not None
    ):
        try:
            batch_b = safe_read_bytes(batch_path)
            if sha256_bytes(batch_b) != manifest["batch_sha256"]:
                rel_errors.append("BATCH_SHA256_MISMATCH")
            else:
                re_h = verified_hist if (manifest_trust_scope
                    == TRUST_ANCHORED and verified_hist
                    is not None) else VerifiedHistory(TRUST_LOCAL,
                    releases=coerced_rels)
                re_res = evaluate_family(plan_doc, strict_json_loads(batch_b),
                    history=re_h, plan_bytes=plan_bytes, batch_bytes=batch_b)
                if strict_json_equal(_build_bundle_payloads(re_res)[1],
                    manifest):
                    recomputed_ok = True
                    if (
                        verified_hist is not None
                        and re_res["acquisition_sha256"]
                        == manifest["acquisition_sha256"]
                    ):
                        acq_ok = True
                else:
                    rel_errors.append("BATCH_RECOMPUTATION_MISMATCH")
        except (FRMError, OSError) as exc:
            rel_errors.append(f"BATCH_REPLAY_ERROR:{
                getattr(exc, 'code', exc)}")
    elif require == "release":
        rel_errors.append("MISSING_BATCH_FOR_RELEASE_REPLAY")
    if require == "release" and manifest_trust_scope != TRUST_ANCHORED:
        rel_errors.append("LOCAL_BUNDLE_CANNOT_PASS_RELEASE_VERIFICATION")
    return _out()


# ---- Legacy Descriptive Calculator, Read-Only v0.1 Inspector & CLI ----

def legacy_describe(n: int, pos_flips: int, neg_flips: int, *,
    bits_leaked: float = 0.0, shared_control: bool = False,
    exact_cap: int = DEFAULT_EXACT_CAP,
    beyond_exact_policy: Literal["certified_interval",
    "unsupported"] = "certified_interval") -> dict[str, Any]:
    """Summary-count-only descriptive calculator (CANNOT emit inferential
    confirmation).
    """
    n = _req_int("n", n, lo=1, hi=MAX_SAFE_INT)
    pos_flips, neg_flips = _req_int("pos_flips", pos_flips, lo=0,
        hi=MAX_SAFE_INT), _req_int("neg_flips", neg_flips, lo=0,
        hi=MAX_SAFE_INT)
    if pos_flips + neg_flips > n:
        raise SchemaError("FLIPS_EXCEED_N", f"{pos_flips}+{neg_flips} > {n}")
    return {"mode": "descriptive_only", "verdict": "DESCRIPTIVE_ONLY",
        "inferential_confirmation_allowed": False, "trust_scope": TRUST_LOCAL,
            "what_cannot_be_verified": ["unit_level_provenance_absent",
            "freeze_timestamp_not_externally_witnessed",
            "prior_unrecorded_attempts_unknowable"],
            "n": n, "pos_flips": pos_flips, "neg_flips": neg_flips,
            "net_delta": (pos_flips - neg_flips) / float(n),
            "p_interval_or_fraction": mcnemar_tail(pos_flips, neg_flips,
            exact_cap=exact_cap, beyond_exact_policy=beyond_exact_policy),
            "expected_bias_bound": russo_zou_expectation_bound(n,
            _req_finite("bits_leaked", bits_leaked, non_neg=True),
            width=1 if _req_bool("shared_control", shared_control) else 2),
            "certifies_zero_unknowns": False}

def inspect_legacy_v01_bundle(bundle_dir: Path, prereg_path: Path) -> dict[str,
    Any]:
    """Handle inspect legacy v01 bundle."""
    m_b, p_b = (
        safe_read_bytes(bundle_dir / "publish_manifest.json"),
        safe_read_bytes(prereg_path)
    )
    man, pre = strict_json_loads(m_b), strict_json_loads(p_b)
    if not isinstance(man, dict) or not isinstance(pre, dict):
        raise SchemaError("INVALID_LEGACY_JSON",
            "manifest and prereg must be JSON objects")
    return {"mode": "descriptive_only",
        "inferential_confirmation_allowed": False, "trust_scope": TRUST_LOCAL,
        "legacy_schema": man.get("schema"),
            "prereg_schema": pre.get("schema"),
            "prereg_sha256_matches": man.get("prereg_sha256")
            == sha256_bytes(p_b),
            "manifest_sha256": sha256_bytes(m_b),
            "total_candidates": man.get("total_candidates"),
            "certifies_zero_unknowns": False}

def _load_witness_args(r_p: Path | None, t_p: Path | None, c_p: Path | None,
    rel_p: Path | None = None) -> tuple[Any, Any, Any, Any]:
    """Load and validate witness args."""
    if (r_p is not None or t_p is not None or c_p is not None) and not (r_p
        is not None and t_p is not None):
        raise SchemaError("INCOMPLETE_WITNESS_CLI_ARGS",
            "Supply both --receipts and --trust together")
    rels_raw = strict_json_loads(safe_read_bytes(rel_p)) if rel_p else None
    rels = list(_coerce_releases(rels_raw)) if rel_p is not None else None
    return (strict_json_loads(safe_read_bytes(r_p)) if r_p else None,
            TrustPolicy.from_json_doc(strict_json_loads(safe_read_bytes(t_p)))
            if t_p else None,
            strict_json_loads(safe_read_bytes(c_p)) if c_p else None, rels)

def main(argv: list[str] | None = None) -> int:
    """Run the CLI entrypoint and return an exit code."""
    ap = argparse.ArgumentParser(description="FRM Ratchet v0.2 — "
        "Deterministic Fail-Closed Evaluator & Verifier")
    sub = ap.add_subparsers(dest="cmd", required=True)
    for name, need_store in (("evaluate-family", False),
        ("publish-bundle", True)):
        sp = sub.add_parser(name)
        sp.add_argument("--plan", type=Path, required=True)
        sp.add_argument("--batch", type=Path, required=True)
        if need_store:
            sp.add_argument("--store-dir", type=Path, required=True)
        for opt in ("--receipts", "--trust", "--checkpoint", "--releases"):
            sp.add_argument(opt, type=Path, default=None)
    pv = sub.add_parser("verify-bundle")
    pv.add_argument("--bundle-dir", type=Path, required=True)
    pv.add_argument("--plan", type=Path, required=True)
    for opt in ("--batch", "--receipts", "--trust", "--checkpoint",
        "--releases"):
        pv.add_argument(opt, type=Path, default=None)
    pv.add_argument("--expected-manifest-sha256", type=str, default=None)
    pv.add_argument("--require", choices=["local", "release"], default="local")
    pl = sub.add_parser("legacy-describe")
    for opt in ("--n", "--pos-flips", "--neg-flips"):
        pl.add_argument(opt, type=int, default=None)
    pl.add_argument("--bits-leaked", type=float, default=0.0)
    pl.add_argument("--shared-control", action="store_true")
    pl.add_argument("--exact-cap", type=int, default=DEFAULT_EXACT_CAP)
    pl.add_argument("--beyond-exact-policy",
        choices=["certified_interval", "unsupported"],
        default="certified_interval")
    pl.add_argument("--legacy-bundle-dir", type=Path, default=None)
    pl.add_argument("--legacy-prereg", type=Path, default=None)

    args = ap.parse_args(argv)
    try:
        if args.cmd in ("evaluate-family", "publish-bundle"):
            pb, bb = safe_read_bytes(args.plan), safe_read_bytes(args.batch)
            p_doc = validate_plan(strict_json_loads(pb))
            b_doc = strict_json_loads(bb)
            recs, trust, cp, rels = _load_witness_args(args.receipts,
                args.trust, args.checkpoint, args.releases)
            hist = VerifiedHistory.from_receipts(recs, trust=trust,
                study_id=p_doc["study_id"], checkpoint=cp,
                releases=rels) if (recs is not None or trust
                is not None) else VerifiedHistory.local_only(releases=rels)
            res = evaluate_family(p_doc, b_doc, history=hist, plan_bytes=pb,
                batch_bytes=bb)
            out = publish_bundle(res,
                store=BundleStore(
                    args.store_dir)) if args.cmd == "publish-bundle" else res
        elif args.cmd == "verify-bundle":
            recs, trust, cp, rels = _load_witness_args(args.receipts,
                args.trust, args.checkpoint, args.releases)
            out = verify_bundle(args.bundle_dir, args.plan,
                batch_path=args.batch, receipts=recs, trust=trust,
                checkpoint=cp, releases=rels,
                expected_manifest_sha256=args.expected_manifest_sha256,
                require=args.require)
            print(json.dumps(out, indent=2, sort_keys=True, allow_nan=False))
            if args.require == "release":
                return 0 if out["release_verified"] else 1
            return 0 if (out["local_bundle_consistent"]
                and (args.expected_manifest_sha256 is None
                or out["supplied_pin_matches"])
                and (args.batch is None
                or out["recomputed_from_batch"])) else 1
        elif args.legacy_bundle_dir and args.legacy_prereg:
            out = inspect_legacy_v01_bundle(args.legacy_bundle_dir,
                args.legacy_prereg)
        elif (
            args.n is not None and args.pos_flips is not None
            and args.neg_flips is not None
        ):
            out = legacy_describe(args.n, args.pos_flips, args.neg_flips,
                bits_leaked=args.bits_leaked,
                shared_control=args.shared_control, exact_cap=args.exact_cap,
                beyond_exact_policy=args.beyond_exact_policy)
        else:
            raise SchemaError("LEGACY_ARGS_REQUIRED",
                "supply --n/--pos-flips/--neg-flips or --legacy-bundle-dir/"
                "--legacy-prereg")
        print(json.dumps(out, indent=2, sort_keys=True, allow_nan=False))
        return 0
    except FRMError as exc:
        print(json.dumps(exc.to_record(), indent=2, sort_keys=True,
            allow_nan=False))
        return 2

if __name__ == "__main__":
    raise SystemExit(main())
