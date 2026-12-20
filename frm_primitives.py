#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""FRM Primitives Ratchet & Typed N-Gram Composer (pure Python 3.10+ stdlib).

Maintains a compact, zero-sprawl, append-only hash-chained ledger of verified
surviving primitives across eight fixed domains plus typed N-gram compositions.
Zero third-party dependencies, zero network I/O, fail-closed RFC 8259 parsing.
"""
from __future__ import annotations

import sys

sys.dont_write_bytecode = True

import argparse
from datetime import datetime
import hashlib
import json
import math
import os
from pathlib import Path
import re
import stat
import tempfile
from typing import Any, Mapping, Sequence
import unicodedata

SCHEMA_VERSION = "frm_primitives_schema/v1"
REPORT_SCHEMA = "frm_primitives_report/v1"
TOPO_FRAGMENT_SCHEMA = "atlas_topological_map_fragment/v1"
DEFAULT_CREATED_UTC = "2026-12-15T08:00:00Z"

EXIT_PASS = 0
EXIT_FAIL = 2

MAX_JSON_DEPTH = 64
MAX_PRIMITIVES_FILES = 12
INDEX_MAX_WORDS = 400
HEX64_RE = re.compile(r"^[0-9a-f]{64}\Z")
ISO_UTC_RE = re.compile(r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:"
    r"[0-9]{2}Z\Z")

# Non-LF line breaks, combining/invisible Unicode categories, and blank fillers
# rejected fail-closed.
_FORBIDDEN_LINEBREAKS = frozenset("\r\x0b\x0c\x1c\x1d\x1e\x85\u2028\u2029")
_FORBIDDEN_UNI_CATEGORIES = frozenset(("Cc", "Cf", "Cs", "Co", "Cn", "Zl",
    "Zp", "Mn", "Mc", "Me"))
_FORBIDDEN_INVISIBLE_FILLERS = frozenset({
    0x115F,  # Hangul Choseong Filler
    0x1160,  # Hangul Jungseong Filler
    0x17B4,  # Khmer Vowel Inherent Aq
    0x17B5,  # Khmer Vowel Inherent Aa
    0x180B,  # Mongolian Free Variation Selector One
    0x180C,  # Mongolian Free Variation Selector Two
    0x180D,  # Mongolian Free Variation Selector Three
    0x180E,  # Mongolian Vowel Separator
    0x180F,  # Mongolian Free Variation Selector Four
    0x2800,  # Braille Pattern Blank
    0x3164,  # Hangul Filler
    0xFFA0,  # Halfwidth Hangul Filler
})

# Placeholders forbidden in hooks and evidence/verification receipts.
_PLACEHOLDER_TOKENS = frozenset({
    "tbd",
    "todo",
    "na",
    "n/a",
    "none",
    "null",
    "nil",
    "fixme",
    "xxx",
    "placeholder",
    "pending",
    "unknown",
    "wip",
    "stub",
    "empty",
    "pass",
})
_PLACEHOLDER_PREFIX_RE = re.compile(
    r"^(?:tbd|todo|fixme|placeholder|wip|n/a|none|null|pending|unknown|stub|"
    r"empty)(?:$|[\s:;,\-./()\[\]])",
    re.IGNORECASE,
)

# Constructed dynamically so leak patterns never embed literal restricted
# paths.
_LEAK_RULES: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("UNIX_HOME_PATH", re.compile("/" + "home/")),
    ("MACOS_USER_PATH", re.compile("/" + "Users/")),
    ("WINDOWS_USER_PATH", re.compile(r"[A-Za-z]:\\" + "Users" + r"\\")),
    ("BLIND_VAULT_TOKEN",
    re.compile("blind" + r"[-_]" + "alley", re.IGNORECASE)),
    ("BLIND_DIR_REF", re.compile("results/" + "blind_", re.IGNORECASE)),
    ("ACTIVE_BLIND_DIGEST_REF",
    re.compile("fat_middle_6fields|fat_middle_formal_atlas", re.IGNORECASE)),
    ("RAW_GPU_UUID",
    re.compile(r"GPU-[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-")),
)

DOMAIN_ORDER: tuple[str, ...] = (
    "statistics_testing",
    "logic_reasoning",
    "verification_shrinking",
    "topology_geometry",
    "linguistics_semantics",
    "systems_indexing",
    "ml_inference_eval",
    "audit_hygiene",
)

HARD_DOMAIN_CODES: dict[str, str] = {
    "statistics_testing": "STAT",
    "logic_reasoning": "LOG",
    "verification_shrinking": "VER",
    "topology_geometry": "TOPO",
    "linguistics_semantics": "LING",
    "systems_indexing": "SYS",
    "ml_inference_eval": "ML",
    "audit_hygiene": "AUD",
}

CANONICAL_ALLOWED_PATHS: frozenset[str] = frozenset({
    "INDEX.md",
    "SCHEMA.json",
    "ngrams/composed_ngrams.jsonl",
    *(f"domains/{dom}.jsonl" for dom in DOMAIN_ORDER),
})

HARD_CAPS: dict[str, int] = {
    "name_max_chars": 72,
    "why_useful_max_lines": 3,
    "why_useful_max_chars": 280,
    "agent_hook_max_chars": 220,
    "centaur_hook_max_chars": 220,
    "evidence_ref_max_chars": 220,
    "verification_receipt_max_chars": 220,
    "topo_anchors_min": 1,
    "topo_anchors_max": 3,
    "max_json_depth": MAX_JSON_DEPTH,
}

HARD_PRIMITIVE_KEYS: frozenset[str] = frozenset({
    "id",
    "domain",
    "name",
    "why_useful",
    "agent_hook",
    "centaur_hook",
    "io_types",
    "survival_status",
    "evidence_ref",
    "first_seen_phase",
    "topo_anchors",
    "prev_sha256",
    "record_sha256",
})

HARD_NGRAM_KEYS: frozenset[str] = frozenset({
    "id",
    "k",
    "sequence",
    "name",
    "why_useful",
    "agent_hook",
    "centaur_hook",
    "io_types",
    "survival_status",
    "verification_receipt",
    "topo_anchors",
    "prev_sha256",
    "record_sha256",
})

# Domain defaults for topological map fragment export (all values from
# schema_v1.json).
_DOMAIN_TOPO_META: dict[str, dict[str, str]] = {
    "statistics_testing": {
        "state_space_object": "point_set",
        "conley_role": "isolating_neighborhood",
        "filtration_stability": "invariant",
        "fat_middle_stage": "discriminate",
        "perturbation_invariance": "exact",
        "determinism": "exact_deterministic",
        "compute_tier": "cpu_sub_ms",
    },
    "logic_reasoning": {
        "state_space_object": "proof_tree",
        "conley_role": "invariant_core",
        "filtration_stability": "invariant",
        "fat_middle_stage": "operationalize_gate",
        "perturbation_invariance": "exact",
        "determinism": "exact_deterministic",
        "compute_tier": "cpu_sub_ms",
    },
    "verification_shrinking": {
        "state_space_object": "partial_order_lattice",
        "conley_role": "exit_set",
        "filtration_stability": "invariant",
        "fat_middle_stage": "break",
        "perturbation_invariance": "exact",
        "determinism": "exact_deterministic",
        "compute_tier": "cpu_ms_to_s",
    },
    "topology_geometry": {
        "state_space_object": "simplicial_complex",
        "conley_role": "invariant_core",
        "filtration_stability": "lipschitz",
        "fat_middle_stage": "separate",
        "perturbation_invariance": "bounded_collar",
        "determinism": "exact_deterministic",
        "compute_tier": "cpu_ms_to_s",
    },
    "linguistics_semantics": {
        "state_space_object": "fiber_bundle_sheaf",
        "conley_role": "quotient_collapse",
        "filtration_stability": "lipschitz",
        "fat_middle_stage": "separate",
        "perturbation_invariance": "bounded_collar",
        "determinism": "exact_deterministic",
        "compute_tier": "cpu_ms_to_s",
    },
    "systems_indexing": {
        "state_space_object": "partial_order_lattice",
        "conley_role": "attractor_fixed_point",
        "filtration_stability": "invariant",
        "fat_middle_stage": "operationalize_gate",
        "perturbation_invariance": "exact",
        "determinism": "exact_deterministic",
        "compute_tier": "cpu_sub_ms",
    },
    "ml_inference_eval": {
        "state_space_object": "dynamical_flow",
        "conley_role": "boundary_collar",
        "filtration_stability": "lipschitz",
        "fat_middle_stage": "discriminate",
        "perturbation_invariance": "bounded_collar",
        "determinism": "exact_deterministic",
        "compute_tier": "cpu_ms_to_s",
    },
    "audit_hygiene": {
        "state_space_object": "directed_graph",
        "conley_role": "isolating_neighborhood",
        "filtration_stability": "invariant",
        "fat_middle_stage": "operationalize_gate",
        "perturbation_invariance": "exact",
        "determinism": "exact_deterministic",
        "compute_tier": "cpu_ms_to_s",
    },
}


class PrimitivesError(ValueError):
    """Fail-closed domain or integrity violation."""

    def __init__(self, code: str, message: str,
        location: str = "primitives") -> None:
        """Initialize instance state."""
        super().__init__(message)
        self.code = code
        self.message = message
        self.location = location

    def to_dict(self) -> dict[str, str]:
        """Serialize object to a plain dictionary."""
        return {"code": self.code, "location": self.location,
            "message": self.message}


# --- Strict RFC 8259 JSON, Symlink/Hardlink-Safe I/O, Unicode & Leak Scanning
# ---


def _is_strict_int(val: Any) -> bool:
    """Return whether is strict int."""
    return type(val) is int


def _check_json_depth(text: str, max_depth: int = MAX_JSON_DEPTH) -> None:
    """Check JSON depth and return validation results."""
    depth = 0
    in_str = False
    esc = False
    for ch in text:
        if in_str:
            if esc:
                esc = False
            elif ch == "\\":
                esc = True
            elif ch == '"':
                in_str = False
            continue
        if ch == '"':
            in_str = True
        elif ch in "{[":
            depth += 1
            if depth > max_depth:
                raise PrimitivesError("JSON_DEPTH_EXCEEDED",
                    f"JSON nesting depth exceeds {max_depth}.")
        elif ch in "}]":
            depth = max(0, depth - 1)


def loads_strict_json(text: str, *, location: str = "json") -> Any:
    """Load and validate strict JSON."""
    if "\x00" in text:
        raise PrimitivesError("NUL_BYTE_FORBIDDEN",
            "NUL byte found in JSON input.", location)
    _check_json_depth(text, MAX_JSON_DEPTH)

    def _reject_const(tok: str) -> Any:
        """Reject const."""
        raise PrimitivesError("NON_FINITE_JSON",
            f"Non-finite JSON constant {tok!r}.", location)

    def _strict_float(tok: str) -> float:
        """Handle strict float."""
        val = float(tok)
        if not math.isfinite(val):
            raise PrimitivesError("NON_FINITE_JSON",
                f"Non-finite float {tok!r}.", location)
        return val

    def _no_dups(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        """Handle no dups."""
        out: dict[str, Any] = {}
        for k, v in pairs:
            if k in out:
                raise PrimitivesError("DUPLICATE_JSON_KEY",
                    f"Duplicate JSON key {k!r}.", location)
            out[k] = v
        return out

    try:
        parsed = json.loads(
            text,
            parse_constant=_reject_const,
            parse_float=_strict_float,
            object_pairs_hook=_no_dups,
        )
    except PrimitivesError:
        raise
    except (json.JSONDecodeError, ValueError, RecursionError) as exc:
        raise PrimitivesError("INVALID_JSON", f"Invalid JSON: {exc}",
            location) from exc

    stack: list[Any] = [parsed]
    while stack:
        cur = stack.pop()
        if isinstance(cur, str):
            if "\x00" in cur or any(0xD800 <= ord(c) <= 0xDFFF for c in cur):
                raise PrimitivesError("INVALID_UNICODE",
                    "NUL or lone UTF-16 surrogate in JSON string.", location)
        elif isinstance(cur, list):
            stack.extend(cur)
        elif isinstance(cur, dict):
            for k, v in cur.items():
                stack.extend((k, v))
    return parsed


def canonical_json_bytes(obj: Any) -> bytes:
    """Handle canonical JSON bytes."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"),
        ensure_ascii=True, allow_nan=False).encode("utf-8")


def compute_record_sha256(record: Mapping[str, Any]) -> str:
    """Compute record SHA-256."""
    payload = {k: v for k, v in record.items() if k != "record_sha256"}
    return hashlib.sha256(canonical_json_bytes(payload)).hexdigest()


def _check_clean_unicode(val: str, *, allow_lf: bool,
    location: str) -> list[dict[str, str]]:
    """Reject C0/C1 controls, non-LF linebreaks, BiDi/Cf/Mn/Mc/Me invisibles,
    fillers, non-ASCII spaces, NFKC homoglyphs.
    """
    for ch in val:
        if ch == "\n" and allow_lf:
            continue
        code = ord(ch)
        cat = unicodedata.category(ch)
        if ch in _FORBIDDEN_LINEBREAKS or (ch == "\n" and not allow_lf):
            return [{
                "code": "FORBIDDEN_CONTROL_OR_LINEBREAK",
                "location": location,
                "message": f"Forbidden line-break or control character U+{
                    code:04X}.",
            }]
        if cat in ("Cf", "Mn", "Mc",
            "Me") or code in _FORBIDDEN_INVISIBLE_FILLERS or (cat == "Zs"
            and ch != " "):
            return [{
                "code": "FORBIDDEN_INVISIBLE_UNICODE",
                "location": location,
                "message":
                    (
                        "Forbidden invisible/combining/non-ASCII-space "
                        f"Unicode character U+{ code:04X} ({cat})."
                    ),
            }]
        if (
            code < 0x20 or 0x7F <= code <= 0x9F or cat
            in _FORBIDDEN_UNI_CATEGORIES
        ):
            return [{
                "code": "FORBIDDEN_CONTROL_OR_LINEBREAK",
                "location": location,
                "message": f"Forbidden control/unassigned Unicode character U+{
                    code:04X} ({cat}).",
            }]
    if unicodedata.normalize("NFKC", val) != val:
        return [{
            "code": "FORBIDDEN_COMPATIBILITY_UNICODE",
            "location": location,
            "message": "Non-NFKC compatibility or fullwidth Unicode "
            "homoglyphs are forbidden.",
        }]
    return []


def _check_clean_unicode_obj(obj: Any, *, allow_lf_keys: frozenset[str],
    location: str) -> list[dict[str, str]]:
    """Check clean unicode obj and return validation results."""
    viols: list[dict[str, str]] = []
    stack: list[tuple[str, Any, bool]] = [(location, obj, False)]
    while stack:
        loc, cur, allow_lf = stack.pop()
        if isinstance(cur, str):
            viols.extend(_check_clean_unicode(cur, allow_lf=allow_lf,
                location=loc))
        elif isinstance(cur, list):
            for idx, item in enumerate(cur):
                stack.append((f"{loc}[{idx}]", item, False))
        elif isinstance(cur, dict):
            for k, v in cur.items():
                stack.append((f"{loc}.{k}", k, False))
                stack.append((f"{loc}.{k}", v, k in allow_lf_keys))
    return viols


def _strip_invisible_for_leak_scan(text: str) -> str:
    """Defense-in-depth strip of format, combining, control, and blank-filler
    chars before leak matching.
    """
    out: list[str] = []
    for ch in text:
        if ch == "\n":
            out.append(ch)
            continue
        cat = unicodedata.category(ch)
        if cat in ("Cf", "Zl", "Zp", "Cc", "Mn", "Mc",
            "Me") or ord(ch) in _FORBIDDEN_INVISIBLE_FILLERS:
            continue
        out.append(ch)
    return "".join(out)


def scan_leaks_text(text: str, *, location: str) -> list[dict[str, str]]:
    """Scan leaks text."""
    found: list[dict[str, str]] = []
    seen_codes: set[str] = set()
    stripped = _strip_invisible_for_leak_scan(text)
    nfkc_raw = unicodedata.normalize("NFKC", text)
    nfkc_stripped = _strip_invisible_for_leak_scan(unicodedata.normalize(
        "NFKC", stripped))
    views = (text, stripped, nfkc_raw, nfkc_stripped)
    for code, pat in _LEAK_RULES:
        if any(pat.search(v) for v in views):
            if code not in seen_codes:
                seen_codes.add(code)
                found.append({"code": f"LEAK_{code}", "location": location,
                    "message": f"Forbidden pattern ({code}) detected."})
    return found


def scan_leaks_obj(obj: Any, *, location: str) -> list[dict[str, str]]:
    """Scan leaks obj."""
    viols: list[dict[str, str]] = []
    stack: list[tuple[str, Any]] = [(location, obj)]
    while stack:
        loc, cur = stack.pop()
        if isinstance(cur, str):
            viols.extend(scan_leaks_text(cur, location=loc))
        elif isinstance(cur, list):
            for idx, item in enumerate(cur):
                stack.append((f"{loc}[{idx}]", item))
        elif isinstance(cur, dict):
            for k, v in cur.items():
                stack.append((f"{loc}.{k}", k))
                stack.append((f"{loc}.{k}", v))
    return viols


def _walk_open_dir_nofollow(path: Path, *, location: str,
    allow_missing_tail: bool = False) -> tuple[int | None, list[str]]:
    """Walk every path component with O_DIRECTORY|O_NOFOLLOW from '/' or cwd.

    Returns (dir_fd, remaining_missing_parts). Rejects '..' segments and any
    symlink component.

    """
    dir_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os,
        "O_NOFOLLOW", 0)
    raw_parts = path.parts
    if any(p == ".." for p in raw_parts):
        raise PrimitivesError("PATH_TRAVERSAL_FORBIDDEN",
            f"Parent traversal '..' forbidden in {location}.", location)
    if path.is_absolute():
        start = "/"
        comps = [p for p in raw_parts[1:] if p not in ("", ".")]
    else:
        start = "."
        comps = [p for p in raw_parts if p not in ("", ".")]

    try:
        cur_fd = os.open(start, dir_flags)
    except OSError as exc:
        raise PrimitivesError("FILE_OPEN_ERROR",
            f"Failed to open base directory for {location}: {exc}",
            location) from exc

    for idx, comp in enumerate(comps):
        try:
            nxt_fd = os.open(comp, dir_flags, dir_fd=cur_fd)
        except FileNotFoundError as exc:
            if allow_missing_tail:
                return cur_fd, comps[idx:]
            os.close(cur_fd)
            raise PrimitivesError("FILE_OPEN_ERROR",
                f"Missing directory component in {location}: {exc}",
                location) from exc
        except OSError as exc:
            os.close(cur_fd)
            raise PrimitivesError("SYMLINK_OR_DIR_ERROR",
                f"Symlink or non-directory component rejected in {
                    location}: {exc}", location) from exc
        os.close(cur_fd)
        cur_fd = nxt_fd
    return cur_fd, []


def _read_regular_file_from_dirfd(dir_fd: int, leaf_name: str, *,
    location: str) -> str:
    """Read regular file from directory FD."""
    file_flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os,
        "O_NONBLOCK", 0)
    try:
        file_fd = os.open(leaf_name, file_flags, dir_fd=dir_fd)
    except OSError as exc:
        raise PrimitivesError("FILE_OPEN_ERROR",
            f"Failed symlink-safe open for {location}: {exc}",
            location) from exc
    try:
        st = os.fstat(file_fd)
        if not stat.S_ISREG(st.st_mode):
            raise PrimitivesError("NON_REGULAR_FILE",
                f"Path is not a regular file: {location}", location)
        if st.st_nlink != 1:
            raise PrimitivesError("HARDLINK_FORBIDDEN",
                f"Hardlinked file (st_nlink={
                    st.st_nlink}) forbidden: {location}", location)
        chunks: list[bytes] = []
        while True:
            buf = os.read(file_fd, 65536)
            if not buf:
                break
            chunks.append(buf)
        raw = b"".join(chunks)
    finally:
        os.close(file_fd)
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise PrimitivesError("INVALID_UTF8",
            f"Invalid UTF-8 in {location}: {exc}", location) from exc


def _open_nofollow_read(root: Path, rel_path: str) -> str:
    """Open regular file under root walking every component with O_NOFOLLOW +
    st_nlink==1.
    """
    parts = Path(rel_path).parts
    if not parts or any(p in ("", ".", "..") for p in parts):
        raise PrimitivesError("INVALID_RELPATH",
            f"Unsafe relative path {rel_path!r}.", rel_path)
    dir_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os,
        "O_NOFOLLOW", 0)
    try:
        cur_fd = os.open(str(root), dir_flags)
    except OSError as exc:
        raise PrimitivesError("FILE_OPEN_ERROR",
            f"Failed symlink-safe open for root: {exc}", rel_path) from exc
    try:
        for comp in parts[:-1]:
            nxt_fd = os.open(comp, dir_flags, dir_fd=cur_fd)
            os.close(cur_fd)
            cur_fd = nxt_fd
        return _read_regular_file_from_dirfd(cur_fd, parts[-1],
            location=rel_path)
    except PrimitivesError:
        raise
    except OSError as exc:
        raise PrimitivesError("FILE_OPEN_ERROR",
            f"Failed symlink-safe open for {rel_path}: {exc}",
            rel_path) from exc
    finally:
        os.close(cur_fd)


def _open_input_path_nofollow_read(path: Path, *, location: str) -> str:
    """Open external --record-json path rejecting symlinks on ANY ancestor
    component + hardlinks.
    """
    if not path.name or path.name in (".", ".."):
        raise PrimitivesError("INVALID_RECORD_INPUT",
            f"Invalid record path: {location}", location)
    parent = path.parent
    dir_fd, _ = _walk_open_dir_nofollow(parent, location=location,
        allow_missing_tail=False)
    assert dir_fd is not None
    try:
        return _read_regular_file_from_dirfd(dir_fd, path.name,
            location=location)
    finally:
        os.close(dir_fd)


def _prepare_safe_output_path(path: Path, *, location: str) -> None:
    """Reject symlinked ancestor directories or symlink/hardlink target before
    writing.
    """
    if not path.name or path.name in (".", ".."):
        raise PrimitivesError("INVALID_OUT_PATH",
            f"Invalid output path: {location}", location)
    parent = path.parent
    dir_fd, missing = _walk_open_dir_nofollow(parent, location=location,
        allow_missing_tail=True)
    assert dir_fd is not None
    dir_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os,
        "O_NOFOLLOW", 0)
    cur_fd = dir_fd
    try:
        for comp in missing:
            os.mkdir(comp, 0o775, dir_fd=cur_fd)
            nxt_fd = os.open(comp, dir_flags, dir_fd=cur_fd)
            os.close(cur_fd)
            cur_fd = nxt_fd
        try:
            st = os.lstat(path.name, dir_fd=cur_fd)
        except FileNotFoundError:
            st = None
        if st is not None:
            if stat.S_ISLNK(st.st_mode):
                raise PrimitivesError("SYMLINK_FORBIDDEN",
                    f"Output target is a symlink: {location}", location)
            if not stat.S_ISREG(st.st_mode):
                raise PrimitivesError("NON_REGULAR_FILE",
                    f"Output target is not a regular file: {location}",
                    location)
            if st.st_nlink != 1:
                raise PrimitivesError("HARDLINK_FORBIDDEN",
                    f"Output target is hardlinked (st_nlink={
                        st.st_nlink}): {location}", location)
    except PrimitivesError:
        raise
    except OSError as exc:
        raise PrimitivesError("FILE_WRITE_ERROR",
            f"Failed preparing output path {location}: {exc}",
            location) from exc
    finally:
        try:
            os.close(cur_fd)
        except OSError:
            pass


def _atomic_write_text(path: Path, text: str) -> None:
    """Perform atomic write text."""
    _prepare_safe_output_path(path, location=path.name)
    try:
        fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp",
            dir=str(path.parent))
    except OSError as exc:
        raise PrimitivesError("FILE_WRITE_ERROR",
            f"Failed creating temporary file for {path.name}: {exc}",
            path.name) from exc
    try:
        os.chmod(fd, 0o664)
        data = text.encode("utf-8")
        view = memoryview(data)
        written = 0
        while written < len(data):
            written += os.write(fd, view[written:])
        os.fsync(fd)
    except OSError as exc:
        os.close(fd)
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise PrimitivesError("FILE_WRITE_ERROR",
            f"Failed writing temporary file for {path.name}: {exc}",
            path.name) from exc
    except BaseException:
        os.close(fd)
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise
    os.close(fd)
    try:
        os.replace(tmp_name, path)
    except OSError as exc:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise PrimitivesError("FILE_WRITE_ERROR",
            f"Failed replacing {path.name}: {exc}", path.name) from exc
    try:
        dfd = os.open(str(path.parent),
            os.O_RDONLY | getattr(os, "O_DIRECTORY", 0)
            | getattr(os, "O_NOFOLLOW", 0))
        try:
            os.fsync(dfd)
        finally:
            os.close(dfd)
    except OSError:
        pass


def count_words_all_three(text: str) -> dict[str, int]:
    """Compute wc -w, \\b\\w+\\b, and non-punctuation token counts."""
    toks = text.split()
    wc_w = len(toks)
    regex_w = len(re.findall(r"\b\w+\b", text))
    non_punct = sum(1 for t in toks if any(ch.isalnum() for ch in t))
    return {"wc_w": wc_w, "regex_w": regex_w, "non_punct": non_punct}


def _norm_name(name: str) -> str:
    """Normalize name."""
    return re.sub(r"\s+", " ", name.strip()).lower()


# --- Schema & Anti-Sprawl Inspection ---


def _primitives_dir(root: Path) -> Path:
    """Handle primitives dir."""
    return root / "primitives"


def load_schema(root: Path) -> dict[str, Any]:
    """Load and validate schema."""
    pdir = _primitives_dir(root)
    try:
        st_pdir = os.lstat(pdir)
    except OSError as exc:
        raise PrimitivesError("MISSING_PRIMITIVES_DIR",
            f"Missing primitives/ directory: {exc}", "primitives") from exc
    if stat.S_ISLNK(st_pdir.st_mode) or not stat.S_ISDIR(st_pdir.st_mode):
        raise PrimitivesError("MISSING_PRIMITIVES_DIR",
            "Missing or symlinked primitives/ directory.", "primitives")

    text = _open_nofollow_read(pdir, "SCHEMA.json")
    leaks = scan_leaks_text(text, location="primitives/SCHEMA.json")
    if leaks:
        raise PrimitivesError(leaks[0]["code"], leaks[0]["message"],
            leaks[0]["location"])
    data = loads_strict_json(text, location="primitives/SCHEMA.json")
    if not isinstance(data, dict) or data.get("schema") != SCHEMA_VERSION:
        raise PrimitivesError("INVALID_SCHEMA",
            f"SCHEMA.json must have schema={SCHEMA_VERSION!r}.",
            "primitives/SCHEMA.json")
    uni_viols = _check_clean_unicode_obj(data, allow_lf_keys=frozenset(),
        location="primitives/SCHEMA.json")
    if uni_viols:
        raise PrimitivesError(uni_viols[0]["code"], uni_viols[0]["message"],
            uni_viols[0]["location"])
    dec_leaks = scan_leaks_obj(data, location="primitives/SCHEMA.json")
    if dec_leaks:
        raise PrimitivesError(dec_leaks[0]["code"], dec_leaks[0]["message"],
            dec_leaks[0]["location"])
    if data.get("certifies_zero_unknowns") is not False:
        raise PrimitivesError("SCHEMA_EPISTEMIC_ERROR",
            "SCHEMA.json must declare certifies_zero_unknowns=false.",
            "primitives/SCHEMA.json")

    # Hardcoded non-weakening ceilings: editing SCHEMA.json cannot relax
    # anti-sprawl or caps.
    anti = data.get("anti_sprawl")
    if not isinstance(anti, dict):
        raise PrimitivesError("SCHEMA_CEILING_VIOLATION",
            "SCHEMA.json missing anti_sprawl section.",
            "primitives/SCHEMA.json")
    max_f = anti.get("max_files_in_primitives_dir")
    if not _is_strict_int(max_f) or not (len(CANONICAL_ALLOWED_PATHS) <= max_f
        <= MAX_PRIMITIVES_FILES):
        raise PrimitivesError("SCHEMA_CEILING_VIOLATION",
            f"max_files_in_primitives_dir must be {
                len(CANONICAL_ALLOWED_PATHS)}..{MAX_PRIMITIVES_FILES}.",
                "primitives/SCHEMA.json")
    max_w = anti.get("index_max_words_all_counters")
    if not _is_strict_int(max_w) or not (1 <= max_w <= INDEX_MAX_WORDS):
        raise PrimitivesError("SCHEMA_CEILING_VIOLATION",
            f"index_max_words_all_counters must be 1..{INDEX_MAX_WORDS}.",
            "primitives/SCHEMA.json")
    if anti.get("forbid_per_primitive_markdown") is not True:
        raise PrimitivesError("SCHEMA_CEILING_VIOLATION",
            "forbid_per_primitive_markdown must be true.",
            "primitives/SCHEMA.json")
    allowed_paths = anti.get("allowed_relative_paths")
    if (
        not isinstance(allowed_paths, list)
        or not all(isinstance(x, str) for x in allowed_paths)
        or len(allowed_paths) != len(CANONICAL_ALLOWED_PATHS)
        or set(allowed_paths) != CANONICAL_ALLOWED_PATHS
    ):
        raise PrimitivesError("SCHEMA_CEILING_VIOLATION",
            "allowed_relative_paths must equal the exact 11 canonical paths.",
            "primitives/SCHEMA.json")

    domains = data.get("domains")
    if not isinstance(domains,
        dict) or set(domains.keys()) != set(DOMAIN_ORDER):
        raise PrimitivesError("INVALID_SCHEMA_DOMAINS",
            "SCHEMA.json must define exactly the 8 fixed domains.",
            "primitives/SCHEMA.json")
    for dom in DOMAIN_ORDER:
        dmeta = domains[dom]
        if (
            not isinstance(dmeta, dict)
            or dmeta.get("code") != HARD_DOMAIN_CODES[dom]
            or dmeta.get("file") != f"domains/{dom}.jsonl"
        ):
            raise PrimitivesError("SCHEMA_CEILING_VIOLATION",
                f"Domain {dom!r} code/file modified in SCHEMA.json.",
                "primitives/SCHEMA.json")

    caps = data.get("record_caps")
    if not isinstance(caps, dict):
        raise PrimitivesError("SCHEMA_CEILING_VIOLATION",
            "SCHEMA.json missing record_caps.", "primitives/SCHEMA.json")
    for k, ceiling in HARD_CAPS.items():
        v = caps.get(k)
        if not _is_strict_int(v) or v < 1 or v > ceiling:
            raise PrimitivesError("SCHEMA_CEILING_VIOLATION",
                f"record_caps.{k}={v!r} violates hard ceiling 1..{ceiling}.",
                "primitives/SCHEMA.json")
    if caps["topo_anchors_min"] > caps["topo_anchors_max"]:
        raise PrimitivesError("SCHEMA_CEILING_VIOLATION",
            "topo_anchors_min > topo_anchors_max.", "primitives/SCHEMA.json")

    if data.get("allowed_survival_status") != ["SURVIVED_VERIFIED"]:
        raise PrimitivesError("SCHEMA_CEILING_VIOLATION",
            "allowed_survival_status must equal ['SURVIVED_VERIFIED'].",
            "primitives/SCHEMA.json")
    for list_field in ("allowed_first_seen_phases", "io_type_vocabulary",
        "canonical_cross_domain_anchors"):
        lv = data.get(list_field)
        if not isinstance(lv,
            list) or not lv or not all(isinstance(x, str) and x.strip() == x
            and x for x in lv) or len(set(lv)) != len(lv):
            raise PrimitivesError("SCHEMA_CEILING_VIOLATION",
                f"Invalid {list_field} in SCHEMA.json.",
                "primitives/SCHEMA.json")

    pk = data.get("primitive_required_keys")
    nk = data.get("ngram_required_keys")
    if (
        not isinstance(pk, list)
        or not all(isinstance(x, str) for x in pk)
        or set(pk) != HARD_PRIMITIVE_KEYS
        or len(pk) != len(HARD_PRIMITIVE_KEYS)
    ):
        raise PrimitivesError("SCHEMA_CEILING_VIOLATION",
            "primitive_required_keys modified in SCHEMA.json.",
            "primitives/SCHEMA.json")
    if (
        not isinstance(nk, list)
        or not all(isinstance(x, str) for x in nk)
        or set(nk) != HARD_NGRAM_KEYS
        or len(nk) != len(HARD_NGRAM_KEYS)
    ):
        raise PrimitivesError("SCHEMA_CEILING_VIOLATION",
            "ngram_required_keys modified in SCHEMA.json.",
            "primitives/SCHEMA.json")

    return data


def _check_anti_sprawl(root: Path,
    schema: Mapping[str, Any]) -> tuple[list[dict[str, str]], int]:
    """Enforce hard file count <= 12, zero symlinks, zero hardlinks, zero
    per-primitive .md.
    """
    pdir = _primitives_dir(root)
    viols: list[dict[str, str]] = []
    max_files = min(int(schema["anti_sprawl"]["max_files_in_primitives_dir"]),
        MAX_PRIMITIVES_FILES)
    allowed = set(CANONICAL_ALLOWED_PATHS)
    found_files: set[str] = set()

    def _walk(cur: Path, rel_prefix: str) -> None:
        """Handle walk."""
        try:
            entries = sorted(os.scandir(cur), key=lambda e: e.name)
        except OSError as exc:
            viols.append({"code": "DIR_SCAN_ERROR",
                "location": rel_prefix or "primitives", "message": str(exc)})
            return
        for entry in entries:
            rel = f"{rel_prefix}/{entry.name}" if rel_prefix else entry.name
            try:
                st = os.lstat(entry.path)
            except OSError as exc:
                viols.append({"code": "LSTAT_ERROR",
                    "location": f"primitives/{rel}", "message": str(exc)})
                continue
            if stat.S_ISLNK(st.st_mode):
                viols.append({"code": "SYMLINK_FORBIDDEN",
                    "location": f"primitives/{rel}",
                    "message": "Symlinks are forbidden inside primitives/."})
                continue
            if stat.S_ISDIR(st.st_mode):
                if entry.name == "__pycache__" or entry.name.startswith("."):
                    viols.append({"code": "FORBIDDEN_DIRECTORY",
                        "location": f"primitives/{rel}",
                        "message": f"Forbidden directory {rel!r}."})
                    continue
                if rel not in {"domains", "ngrams"}:
                    viols.append({"code": "UNEXPECTED_DIRECTORY",
                        "location": f"primitives/{rel}",
                        "message": f"Unexpected subdirectory {
                            rel!r} violates anti-sprawl layout."})
                    continue
                _walk(Path(entry.path), rel)
            elif stat.S_ISREG(st.st_mode):
                found_files.add(rel)
                if st.st_nlink != 1:
                    viols.append({"code": "HARDLINK_FORBIDDEN",
                        "location": f"primitives/{rel}",
                        "message": f"Hardlinked file (st_nlink={
                            st.st_nlink}) forbidden inside primitives/."})
                if rel.lower().endswith(".md") and rel != "INDEX.md":
                    viols.append({"code": "PER_PRIMITIVE_MARKDOWN_FORBIDDEN",
                        "location": f"primitives/{rel}",
                        "message": "Per-primitive or extra Markdown files are "
                        "forbidden under primitives/."})
                elif rel not in allowed:
                    viols.append({"code": "UNEXPECTED_FILE",
                        "location": f"primitives/{rel}",
                        "message": f"Unexpected file {
                            rel!r} violates zero-sprawl allowlist."})
            else:
                viols.append({"code": "SPECIAL_FILE_FORBIDDEN",
                    "location": f"primitives/{rel}",
                    "message": "Non-regular special file forbidden."})

    _walk(pdir, "")
    if len(found_files) > max_files:
        viols.append({"code": "ANTI_SPRAWL_FILE_CAP_EXCEEDED",
            "location": "primitives",
            "message": f"Found {
                len(found_files)} files in primitives/, exceeds hard cap {
                    max_files}."})
    for req in sorted(allowed):
        if req not in found_files:
            viols.append({"code": "MISSING_REQUIRED_FILE",
                "location": f"primitives/{req}",
                "message": f"Required file primitives/{req} is missing."})
    return viols, len(found_files)


def _enforce_anti_sprawl(root: Path, schema: Mapping[str, Any], *,
    allow_missing_index: bool = False) -> None:
    """Handle enforce anti sprawl."""
    sprawl_viols, _ = _check_anti_sprawl(root, schema)
    if allow_missing_index:
        sprawl_viols = [
            v for v in sprawl_viols
            if
            not (v["code"] == "MISSING_REQUIRED_FILE" and v["location"]
            == "primitives/INDEX.md")
        ]
    if sprawl_viols:
        raise PrimitivesError(sprawl_viols[0]["code"],
            sprawl_viols[0]["message"], sprawl_viols[0]["location"])


# --- JSONL Loading & Record Validation ---


def _load_jsonl_records(pdir: Path,
    rel_path: str) -> tuple[list[dict[str, Any]], list[dict[str, str]]]:
    """Load and validate JSONL records."""
    viols: list[dict[str, str]] = []
    try:
        text = _open_nofollow_read(pdir, rel_path)
    except PrimitivesError as exc:
        return [], [exc.to_dict()]
    if "\r" in text:
        viols.append({"code": "CR_FORBIDDEN",
            "location": f"primitives/{rel_path}",
            "message": "CR line endings forbidden in JSONL."})
    if "\u2028" in text or "\u2029" in text:
        viols.append({"code": "UNICODE_LINE_SEP_FORBIDDEN",
            "location": f"primitives/{rel_path}",
            "message": "U+2028/U+2029 forbidden in JSONL."})
    if text == "":
        return [], viols
    if not text.endswith("\n"):
        viols.append({"code": "MISSING_TRAILING_LF",
            "location": f"primitives/{rel_path}",
            "message": "Non-empty JSONL must end with LF."})
    records: list[dict[str, Any]] = []
    raw_lines = (
        text.split("\n")[:-1] if text.endswith("\n") else text.split("\n")
    )
    for idx, line in enumerate(raw_lines, 1):
        loc = f"primitives/{rel_path}:{idx}"
        if not line.strip():
            viols.append({"code": "BLANK_JSONL_LINE", "location": loc,
                "message": "Blank line forbidden in append-only JSONL."})
            continue
        try:
            obj = loads_strict_json(line, location=loc)
        except PrimitivesError as exc:
            viols.append(exc.to_dict())
            continue
        if not isinstance(obj, dict):
            viols.append({"code": "NON_OBJECT_RECORD", "location": loc,
                "message": "JSONL line must be a JSON object."})
            continue
        expected_line = canonical_json_bytes(obj).decode("ascii")
        if line != expected_line:
            viols.append({
                "code": "NON_CANONICAL_JSONL_LINE",
                "location": loc,
                "message": "JSONL line is not byte-identical to canonical "
                "ASCII sorted-key JSON.",
            })
        records.append(obj)
    return records, viols


def _is_placeholder_text(val: str) -> bool:
    """Return whether is placeholder text."""
    norm = re.sub(r"\s+", " ", val.strip()).lower()
    alnum = re.sub(r"[^a-z0-9]+", "", norm)
    non_space = re.sub(r"\s+", "", val)
    if norm in _PLACEHOLDER_TOKENS or alnum in _PLACEHOLDER_TOKENS:
        return True
    if _PLACEHOLDER_PREFIX_RE.match(norm):
        return True
    if len(alnum) < 4 or len(non_space) < 5:
        return True
    return False


def _validate_why_useful(val: Any, *, max_lines: int, max_chars: int,
    location: str) -> list[dict[str, str]]:
    """Validate why useful."""
    viols: list[dict[str, str]] = []
    if not isinstance(val, str) or not val.strip():
        return [{"code": "INVALID_WHY_USEFUL", "location": location,
            "message": "why_useful must be a non-empty string."}]
    viols.extend(_check_clean_unicode(val, allow_lf=True, location=location))
    if val != val.strip():
        viols.append({"code": "WHITESPACE_PADDING_FORBIDDEN",
            "location": location,
            "message": "why_useful forbids leading or trailing whitespace."})
    lines = val.split("\n")
    if any(ln != ln.strip() for ln in lines):
        viols.append({"code": "WHITESPACE_PADDING_FORBIDDEN",
            "location": location,
            "message": "why_useful lines forbid leading or trailing "
            "whitespace."})
    if any(not ln.strip() for ln in lines):
        viols.append({"code": "WHY_USEFUL_BLANK_LINE", "location": location,
            "message": "why_useful cannot contain blank lines."})
    if val.splitlines() != lines:
        viols.append({"code": "FORBIDDEN_CONTROL_OR_LINEBREAK",
            "location": location,
            "message": "why_useful contains non-LF line breaks."})
    if len(lines) > max_lines or len(val.splitlines()) > max_lines:
        viols.append({"code": "WHY_USEFUL_LINES_EXCEEDED",
            "location": location,
            "message": f"why_useful has {
                max(len(lines), len(val.splitlines()))} lines (max {
                    max_lines})."})
    if len(val) > max_chars:
        viols.append({"code": "WHY_USEFUL_CHARS_EXCEEDED",
            "location": location,
            "message": f"why_useful has {len(val)} chars (max {max_chars})."})
    if _is_placeholder_text(val):
        viols.append({"code": "PLACEHOLDER_VALUE_FORBIDDEN",
            "location": location,
            "message": "why_useful cannot be a placeholder or trivial stub."})
    return viols


def _validate_single_line_str(
    val: Any,
    *,
    field: str,
    max_chars: int,
    location: str,
    reject_placeholder: bool = False,
) -> list[dict[str, str]]:
    """Validate single line str."""
    if not isinstance(val, str) or not val.strip():
        return [{"code": f"MISSING_OR_EMPTY_{field.upper()}",
            "location": location,
            "message": f"{field} must be a non-empty string."}]
    viols: list[dict[str, str]] = []
    if "\n" in val or "\r" in val:
        viols.append({"code": f"MULTILINE_{field.upper()}_FORBIDDEN",
            "location": location,
            "message": f"{field} must be a single line."})
    viols.extend(_check_clean_unicode(val, allow_lf=False, location=location))
    if val != val.strip():
        viols.append({"code": "WHITESPACE_PADDING_FORBIDDEN",
            "location": location,
            "message": f"{field} forbids leading or trailing whitespace."})
    if len(val) > max_chars:
        viols.append({"code": f"{field.upper()}_CHARS_EXCEEDED",
            "location": location,
            "message": f"{field} length {len(val)} exceeds max {max_chars}."})
    if reject_placeholder and _is_placeholder_text(val):
        viols.append({"code": "PLACEHOLDER_VALUE_FORBIDDEN",
            "location": location,
            "message": (
                f"{ field} cannot be a placeholder or stub (< 5 non-space / "
                "< 4 alnum chars)."
            )})
    return viols


def _validate_io_types(val: Any, *, vocab: set[str],
    location: str) -> list[dict[str, str]]:
    """Validate I/O types."""
    if not isinstance(val, dict) or set(val.keys()) != {"in", "out"}:
        return [{"code": "INVALID_IO_TYPES", "location": location,
            "message": "io_types must be {'in': tag, 'out': tag}."}]
    viols: list[dict[str, str]] = []
    for k in ("in", "out"):
        tag = val.get(k)
        if not isinstance(tag, str) or tag not in vocab:
            viols.append({"code": "UNKNOWN_IO_TYPE_TAG",
                "location": f"{location}.io_types.{k}",
                "message": f"Unknown io_types.{k} tag {tag!r}."})
    return viols


def _validate_topo_anchors(val: Any, *, allowed: set[str], min_n: int,
    max_n: int, location: str) -> list[dict[str, str]]:
    """Validate topological anchors."""
    if not isinstance(val, list) or not (min_n <= len(val) <= max_n):
        return [{"code": "INVALID_TOPO_ANCHORS", "location": location,
            "message": f"topo_anchors must be a list of {
                min_n}..{max_n} anchors."}]
    viols: list[dict[str, str]] = []
    seen: set[str] = set()
    for a in val:
        if not isinstance(a, str) or a not in allowed:
            viols.append({"code": "UNKNOWN_TOPO_ANCHOR", "location": location,
                "message": f"Unknown topo_anchor {a!r}."})
        elif a in seen:
            viols.append({"code": "DUPLICATE_TOPO_ANCHOR",
                "location": location,
                "message": f"Duplicate topo_anchor {a!r}."})
        else:
            seen.add(a)
    return viols


def validate_primitive_record(
    rec: Mapping[str, Any],
    *,
    schema: Mapping[str, Any],
    expected_domain: str,
    expected_seq: int,
    expected_prev_sha: str,
    location: str,
) -> list[dict[str, str]]:
    """Validate primitive record."""
    viols: list[dict[str, str]] = []
    req_keys = set(HARD_PRIMITIVE_KEYS)
    rec_keys = set(rec.keys())
    missing = sorted(req_keys - rec_keys)
    extra = sorted(rec_keys - req_keys)
    if missing:
        viols.append({"code": "MISSING_REQUIRED_KEYS", "location": location,
            "message": f"Missing keys: {missing}"})
    if extra:
        viols.append({"code": "UNKNOWN_KEYS_FORBIDDEN", "location": location,
            "message": f"Unknown keys: {extra}"})
    if missing:
        return viols

    caps = schema["record_caps"]
    code = HARD_DOMAIN_CODES[expected_domain]
    expected_id = f"PRM-{code}-{expected_seq:03d}"
    if rec.get("id") != expected_id:
        viols.append({"code": "NON_MONOTONIC_ID", "location": location,
            "message": f"Expected id {expected_id!r}, got {rec.get('id')!r}."})
    if rec.get("domain") != expected_domain:
        viols.append({"code": "DOMAIN_MISMATCH", "location": location,
            "message": f"Expected domain {
                expected_domain!r}, got {rec.get('domain')!r}."})

    viols.extend(_validate_single_line_str(rec.get("name"), field="name",
        max_chars=min(int(caps["name_max_chars"]),
        HARD_CAPS["name_max_chars"]), location=location,
        reject_placeholder=True))
    viols.extend(_validate_why_useful(rec.get("why_useful"),
        max_lines=min(int(caps["why_useful_max_lines"]),
        HARD_CAPS["why_useful_max_lines"]),
        max_chars=min(int(caps["why_useful_max_chars"]),
        HARD_CAPS["why_useful_max_chars"]), location=location))
    viols.extend(_validate_single_line_str(rec.get("agent_hook"),
        field="agent_hook",
        max_chars=min(int(caps["agent_hook_max_chars"]),
        HARD_CAPS["agent_hook_max_chars"]), location=location,
        reject_placeholder=True))
    viols.extend(_validate_single_line_str(rec.get("centaur_hook"),
        field="centaur_hook",
        max_chars=min(int(caps["centaur_hook_max_chars"]),
        HARD_CAPS["centaur_hook_max_chars"]), location=location,
        reject_placeholder=True))
    viols.extend(_validate_single_line_str(rec.get("evidence_ref"),
        field="evidence_ref",
        max_chars=min(int(caps["evidence_ref_max_chars"]),
        HARD_CAPS["evidence_ref_max_chars"]), location=location,
        reject_placeholder=True))
    viols.extend(_validate_io_types(rec.get("io_types"),
        vocab=set(schema["io_type_vocabulary"]), location=location))

    if rec.get("survival_status") != "SURVIVED_VERIFIED":
        viols.append({"code": "INVALID_SURVIVAL_STATUS", "location": location,
            "message": f"survival_status must be SURVIVED_VERIFIED, got {
                rec.get('survival_status')!r}."})
    fsp = rec.get("first_seen_phase")
    if not isinstance(fsp,
        str) or fsp not in set(schema["allowed_first_seen_phases"]):
        viols.append({"code": "INVALID_FIRST_SEEN_PHASE", "location": location,
            "message": f"Unknown first_seen_phase {fsp!r}."})
    viols.extend(_validate_topo_anchors(
        rec.get("topo_anchors"),
        allowed=set(schema["canonical_cross_domain_anchors"]),
        min_n=max(int(caps["topo_anchors_min"]), 1),
        max_n=min(int(caps["topo_anchors_max"]),
        HARD_CAPS["topo_anchors_max"]),
        location=location,
    ))

    if rec.get("prev_sha256") != expected_prev_sha:
        viols.append({"code": "HASH_CHAIN_PREV_MISMATCH", "location": location,
            "message": f"Expected prev_sha256={
                expected_prev_sha!r}, got {rec.get('prev_sha256')!r}."})
    exp_sha = compute_record_sha256(rec)
    obs_sha = rec.get("record_sha256")
    if not isinstance(obs_sha,
        str) or not HEX64_RE.match(obs_sha) or obs_sha != exp_sha:
        viols.append({"code": "HASH_CHAIN_RECORD_MISMATCH",
            "location": location,
            "message": f"record_sha256 mismatch (expected {
                exp_sha}, got {obs_sha!r})."})

    viols.extend(_check_clean_unicode_obj(rec,
        allow_lf_keys=frozenset({"why_useful"}), location=location))
    viols.extend(scan_leaks_obj(rec, location=location))
    return viols


def _extract_valid_io_types(rec: Mapping[str, Any]) -> tuple[str, str] | None:
    """Extract valid I/O types."""
    io = rec.get("io_types")
    if isinstance(io, dict) and isinstance(io.get("in"),
        str) and isinstance(io.get("out"), str):
        return io["in"], io["out"]
    return None


def validate_ngram_record(
    rec: Mapping[str, Any],
    *,
    schema: Mapping[str, Any],
    primitives_by_id: Mapping[str, Mapping[str, Any]],
    expected_seq: int,
    expected_prev_sha: str,
    location: str,
) -> list[dict[str, str]]:
    """Validate N-gram record."""
    viols: list[dict[str, str]] = []
    # Check unknown primitive IDs before key-presence bailout so error code is
    # exact.
    seq_pre = rec.get("sequence")
    if isinstance(seq_pre, list) and all(isinstance(x, str) for x in seq_pre):
        missing_pids_pre = [pid for pid in seq_pre if pid
            not in primitives_by_id]
        if missing_pids_pre:
            viols.append({"code": "UNKNOWN_PRIMITIVE_IN_NGRAM",
                "location": location,
                "message": f"Unknown primitive IDs: {missing_pids_pre}"})

    req_keys = set(HARD_NGRAM_KEYS)
    rec_keys = set(rec.keys())
    missing = sorted(req_keys - rec_keys)
    extra = sorted(rec_keys - req_keys)
    if missing:
        viols.append({"code": "MISSING_REQUIRED_KEYS", "location": location,
            "message": f"Missing keys: {missing}"})
    if extra:
        viols.append({"code": "UNKNOWN_KEYS_FORBIDDEN", "location": location,
            "message": f"Unknown keys: {extra}"})
    if missing:
        return viols

    caps = schema["record_caps"]
    expected_id = f"NGRAM-{expected_seq:03d}"
    if rec.get("id") != expected_id:
        viols.append({"code": "NON_MONOTONIC_NGRAM_ID", "location": location,
            "message": f"Expected id {expected_id!r}, got {rec.get('id')!r}."})

    k = rec.get("k")
    seq = rec.get("sequence")
    if type(k) is not int or k not in (2, 3):
        viols.append({"code": "INVALID_NGRAM_K", "location": location,
            "message": f"N-gram k must be integer 2 or 3, got {k!r}."})
    if not isinstance(seq, list) or not all(isinstance(x, str) for x in seq):
        viols.append({"code": "INVALID_NGRAM_SEQUENCE", "location": location,
            "message": "sequence must be a list of primitive IDs."})
    else:
        if type(k) is int and len(seq) != k:
            viols.append({"code": "NGRAM_LENGTH_MISMATCH",
                "location": location,
                "message": f"len(sequence)={len(seq)} != k={k}."})
        if len(set(seq)) != len(seq):
            viols.append({"code": "NGRAM_REPEATED_PRIMITIVE",
                "location": location,
                "message": "sequence cannot repeat a primitive ID."})
        missing_pids = [pid for pid in seq if pid not in primitives_by_id]
        if not missing_pids and len(seq) >= 2:
            bad_io_pids = [pid for pid in seq
                if _extract_valid_io_types(primitives_by_id[pid]) is None]
            if bad_io_pids:
                viols.append({
                    "code": "REFERENCED_PRIMITIVE_INVALID_IO_TYPES",
                    "location": location,
                    "message":
                        (
                            "Referenced primitives have missing or "
                            f"malformed io_types: { bad_io_pids}"
                        ),
                })
            else:
                for idx in range(len(seq) - 1):
                    l_io = _extract_valid_io_types(primitives_by_id[seq[idx]])
                    r_io = _extract_valid_io_types(primitives_by_id[
                        seq[idx + 1]])
                    assert l_io is not None and r_io is not None
                    l_out, r_in = l_io[1], r_io[0]
                    if l_out != r_in:
                        viols.append({
                            "code": "NGRAM_TYPE_SEAM_MISMATCH",
                            "location": location,
                            "message": f"Incompatible seam {
                                seq[idx]}.out ({
                                    l_out}) != {seq[idx + 1]}.in ({r_in}).",
                        })
                first_io = _extract_valid_io_types(primitives_by_id[seq[0]])
                last_io = _extract_valid_io_types(primitives_by_id[seq[-1]])
                assert first_io is not None and last_io is not None
                exp_io = {"in": first_io[0], "out": last_io[1]}
                if rec.get("io_types") != exp_io:
                    viols.append({"code": "NGRAM_IO_TYPES_MISMATCH",
                        "location": location,
                        "message": f"Expected io_types={
                            exp_io}, got {rec.get('io_types')!r}."})

    viols.extend(_validate_single_line_str(rec.get("name"), field="name",
        max_chars=min(int(caps["name_max_chars"]),
        HARD_CAPS["name_max_chars"]), location=location,
        reject_placeholder=True))
    viols.extend(_validate_why_useful(rec.get("why_useful"),
        max_lines=min(int(caps["why_useful_max_lines"]),
        HARD_CAPS["why_useful_max_lines"]),
        max_chars=min(int(caps["why_useful_max_chars"]),
        HARD_CAPS["why_useful_max_chars"]), location=location))
    viols.extend(_validate_single_line_str(rec.get("agent_hook"),
        field="agent_hook",
        max_chars=min(int(caps["agent_hook_max_chars"]),
        HARD_CAPS["agent_hook_max_chars"]), location=location,
        reject_placeholder=True))
    viols.extend(_validate_single_line_str(rec.get("centaur_hook"),
        field="centaur_hook",
        max_chars=min(int(caps["centaur_hook_max_chars"]),
        HARD_CAPS["centaur_hook_max_chars"]), location=location,
        reject_placeholder=True))
    viols.extend(_validate_single_line_str(rec.get("verification_receipt"),
        field="verification_receipt",
        max_chars=min(int(caps["verification_receipt_max_chars"]),
        HARD_CAPS["verification_receipt_max_chars"]), location=location,
        reject_placeholder=True))
    viols.extend(_validate_io_types(rec.get("io_types"),
        vocab=set(schema["io_type_vocabulary"]), location=location))

    if rec.get("survival_status") != "SURVIVED_VERIFIED":
        viols.append({"code": "INVALID_SURVIVAL_STATUS", "location": location,
            "message": f"survival_status must be SURVIVED_VERIFIED, got {
                rec.get('survival_status')!r}."})
    viols.extend(_validate_topo_anchors(
        rec.get("topo_anchors"),
        allowed=set(schema["canonical_cross_domain_anchors"]),
        min_n=max(int(caps["topo_anchors_min"]), 1),
        max_n=min(int(caps["topo_anchors_max"]),
        HARD_CAPS["topo_anchors_max"]),
        location=location,
    ))

    if rec.get("prev_sha256") != expected_prev_sha:
        viols.append({"code": "HASH_CHAIN_PREV_MISMATCH", "location": location,
            "message": f"Expected prev_sha256={
                expected_prev_sha!r}, got {rec.get('prev_sha256')!r}."})
    exp_sha = compute_record_sha256(rec)
    obs_sha = rec.get("record_sha256")
    if not isinstance(obs_sha,
        str) or not HEX64_RE.match(obs_sha) or obs_sha != exp_sha:
        viols.append({"code": "HASH_CHAIN_RECORD_MISMATCH",
            "location": location,
            "message": f"record_sha256 mismatch (expected {
                exp_sha}, got {obs_sha!r})."})

    viols.extend(_check_clean_unicode_obj(rec,
        allow_lf_keys=frozenset({"why_useful"}), location=location))
    viols.extend(scan_leaks_obj(rec, location=location))
    return viols


def load_ratchet_state(root: Path) -> tuple[dict[str, Any],
    dict[str, list[dict[str, Any]]], list[dict[str, Any]],
    list[dict[str, str]]]:
    """Load and validate ratchet state."""
    schema = load_schema(root)
    pdir = _primitives_dir(root)
    viols: list[dict[str, str]] = []
    by_domain: dict[str, list[dict[str, Any]]] = {}
    prims_by_id: dict[str, dict[str, Any]] = {}
    seen_names: dict[str, str] = {}

    for dom in DOMAIN_ORDER:
        rel = f"domains/{dom}.jsonl"
        recs, rviols = _load_jsonl_records(pdir, rel)
        viols.extend(rviols)
        by_domain[dom] = recs
        prev_sha = "GENESIS"
        for idx, rec in enumerate(recs, 1):
            loc = f"primitives/{rel}:{idx}"
            viols.extend(validate_primitive_record(
                rec,
                schema=schema,
                expected_domain=dom,
                expected_seq=idx,
                expected_prev_sha=prev_sha,
                location=loc,
            ))
            pid = rec.get("id")
            if isinstance(pid, str):
                if pid in prims_by_id:
                    viols.append({"code": "DUPLICATE_PRIMITIVE_ID",
                        "location": loc,
                        "message": f"Duplicate primitive ID {pid!r}."})
                else:
                    prims_by_id[pid] = rec
            nm = rec.get("name")
            if isinstance(nm, str) and nm.strip():
                nn = _norm_name(nm)
                if nn in seen_names:
                    viols.append({"code": "DUPLICATE_PRIMITIVE_NAME",
                        "location": loc,
                        "message": f"Duplicate primitive name {
                            nm!r} (already in {seen_names[nn]})."})
                else:
                    seen_names[nn] = str(pid)
            if isinstance(rec.get("record_sha256"), str):
                prev_sha = rec["record_sha256"]

    ngrams, nviols = _load_jsonl_records(pdir, "ngrams/composed_ngrams.jsonl")
    viols.extend(nviols)
    prev_ng_sha = "GENESIS"
    seen_seqs: dict[tuple[str, ...], str] = {}
    seen_ng_names: dict[str, str] = {}
    for idx, rec in enumerate(ngrams, 1):
        loc = f"primitives/ngrams/composed_ngrams.jsonl:{idx}"
        viols.extend(validate_ngram_record(
            rec,
            schema=schema,
            primitives_by_id=prims_by_id,
            expected_seq=idx,
            expected_prev_sha=prev_ng_sha,
            location=loc,
        ))
        seq = rec.get("sequence")
        if isinstance(seq, list) and all(isinstance(x, str) for x in seq):
            key = tuple(seq)
            if key in seen_seqs:
                viols.append({"code": "DUPLICATE_NGRAM_SEQUENCE",
                    "location": loc,
                    "message": f"Duplicate N-gram sequence {
                        list(key)} (already in {seen_seqs[key]})."})
            else:
                seen_seqs[key] = str(rec.get("id"))
        nm = rec.get("name")
        if isinstance(nm, str) and nm.strip():
            nn = _norm_name(nm)
            if nn in seen_ng_names:
                viols.append({"code": "DUPLICATE_NGRAM_NAME", "location": loc,
                    "message": f"Duplicate N-gram name {
                        nm!r} (already in {seen_ng_names[nn]})."})
            else:
                seen_ng_names[nn] = str(rec.get("id"))
        if isinstance(rec.get("record_sha256"), str):
            prev_ng_sha = rec["record_sha256"]

    return schema, by_domain, ngrams, viols


# --- N-Gram Candidate Enumeration ---


def enumerate_ngram_candidates(
    by_domain: Mapping[str, Sequence[Mapping[str, Any]]],
    ngrams: Sequence[Mapping[str, Any]],
    *,
    k: int = 2,
    domain: str | None = None,
    in_type: str | None = None,
    out_type: str | None = None,
) -> list[dict[str, Any]]:
    """Handle enumerate N-gram candidates."""
    if k not in (2, 3):
        raise PrimitivesError("INVALID_K", f"--k must be 2 or 3, got {k!r}.")
    all_prims: list[Mapping[str, Any]] = []
    for dom in DOMAIN_ORDER:
        all_prims.extend(by_domain.get(dom, ()))
    all_prims.sort(key=lambda p: str(p["id"]))

    by_in: dict[str, list[Mapping[str, Any]]] = {}
    for p in all_prims:
        io = _extract_valid_io_types(p)
        if io is None:
            raise PrimitivesError("REFERENCED_PRIMITIVE_INVALID_IO_TYPES",
                f"Primitive {
                    p.get('id')!r} has missing or malformed io_types.")
        by_in.setdefault(io[0], []).append(p)

    existing: set[tuple[str, ...]] = {
        tuple(ng["sequence"]) for ng in ngrams
        if isinstance(ng.get("sequence"), list)
    }

    out: list[dict[str, Any]] = []
    if k == 2:
        for a in all_prims:
            if in_type is not None and a["io_types"]["in"] != in_type:
                continue
            for b in by_in.get(a["io_types"]["out"], ()):
                if b["id"] == a["id"]:
                    continue
                if out_type is not None and b["io_types"]["out"] != out_type:
                    continue
                if domain is not None and domain not in (a["domain"],
                    b["domain"]):
                    continue
                seq = (a["id"], b["id"])
                if seq in existing:
                    continue
                out.append({
                    "k": 2,
                    "sequence": list(seq),
                    "names": [a["name"], b["name"]],
                    "domains": [a["domain"], b["domain"]],
                    "seam_types": [a["io_types"]["in"], a["io_types"]["out"],
                    b["io_types"]["out"]],
                    "io_types": {"in": a["io_types"]["in"],
                    "out": b["io_types"]["out"]},
                })
    else:
        for a in all_prims:
            if in_type is not None and a["io_types"]["in"] != in_type:
                continue
            for b in by_in.get(a["io_types"]["out"], ()):
                if b["id"] == a["id"]:
                    continue
                for c in by_in.get(b["io_types"]["out"], ()):
                    if c["id"] in (a["id"], b["id"]):
                        continue
                    if (
                        out_type is not None and c["io_types"]["out"]
                        != out_type
                    ):
                        continue
                    if domain is not None and domain not in (a["domain"],
                        b["domain"], c["domain"]):
                        continue
                    seq = (a["id"], b["id"], c["id"])
                    if seq in existing:
                        continue
                    out.append({
                        "k": 3,
                        "sequence": list(seq),
                        "names": [a["name"], b["name"], c["name"]],
                        "domains": [a["domain"], b["domain"], c["domain"]],
                        "seam_types": [a["io_types"]["in"],
                        a["io_types"]["out"], b["io_types"]["out"],
                        c["io_types"]["out"]],
                        "io_types": {"in": a["io_types"]["in"],
                        "out": c["io_types"]["out"]},
                    })
    out.sort(key=lambda item: tuple(item["sequence"]))
    return out


# --- Auto-Generated Compact INDEX.md (<= 400 words, 3/2/1 Clean-Markdown) ---


def build_index_markdown(
    schema: Mapping[str, Any],
    by_domain: Mapping[str, Sequence[Mapping[str, Any]]],
    ngrams: Sequence[Mapping[str, Any]],
) -> str:
    """Build index markdown."""
    total_prims = sum(len(by_domain.get(d, ())) for d in DOMAIN_ORDER)
    k2_count = sum(1 for ng in ngrams if ng.get("k") == 2)
    k3_count = sum(1 for ng in ngrams if ng.get("k") == 3)
    cand2_count = len(enumerate_ngram_candidates(by_domain, ngrams, k=2))
    cand3_count = len(enumerate_ngram_candidates(by_domain, ngrams, k=3))

    rows = []
    for dom in DOMAIN_ORDER:
        meta = schema["domains"][dom]
        cnt = len(by_domain.get(dom, ()))
        rows.append(f"| `{
            dom}` | `{
                meta['code']}` | `{cnt}` | [{meta['code']}]({meta['file']}) |")
    table_block = "\n".join(rows)

    md = (
        "# FRM Primitives Ratchet Index\n\n"
        "## Executive Summary\n\n"
        "### Categories\n\n"
        "- Eight append-only hash-chained domain ledgers with typed contracts "
        "and paired agent/centaur hooks\n"
        "- Typed N-gram composition ratchet in [composed_ngrams.jsonl](ngrams/"
        "composed_ngrams.jsonl)\n\n"
        "### Facts\n\n"
        f"- Verified surviving primitives total `{ total_prims}` across "
            "`8` domains governed by [SCHEMA.json](SCHEMA.json)\n"
        f"- Verified N-grams total `{
            len(ngrams)}` (`{k2_count}` 2-grams and `{k3_count}` 3-grams)\n"
        f"- Untried type-compatible candidates total `{
            cand2_count}` 2-grams and `{
                cand3_count}` 3-grams within `11` allowed files\n\n"
        "**Backing Sources:** [SCHEMA.json](SCHEMA.json), "
        "[composed_ngrams.jsonl](ngrams/composed_ngrams.jsonl), "
        "[frm_primitives.py](../frm_primitives.py), [README.md](../README.md)"
        "\n\n"
        "## Domain Counts\n\n"
        "| Domain | Code | Count | Ledger |\n"
        "|---|---|---|---|\n"
        f"{table_block}\n\n"
        "## Quick CLI Queries\n\n"
        "```bash\n"
        "python3 -B frm_primitives.py validate --root .\n"
        "python3 -B frm_primitives.py query --domain topology_geometry\n"
        "python3 -B frm_primitives.py ngram-candidates --k 2\n"
        "```\n\n"
        "## What We Cannot Say\n\n"
        "This generated index tracks ledger counts and deterministic type "
        "seams only; it cannot establish unseen "
        "domain transfer, external dataset validity, or unrecorded failures "
        "outside cited evidence receipts.\n\n"
        "- `certifies_zero_unknowns: false`\n"
    )
    return md


def render_index(root: Path) -> dict[str, Any]:
    """Render index."""
    schema, by_domain, ngrams, viols = load_ratchet_state(root)
    _enforce_anti_sprawl(root, schema, allow_missing_index=True)
    if viols:
        raise PrimitivesError("RATCHET_INVALID",
            f"Cannot render INDEX.md while ratchet has {
                len(viols)} violations.")
    md = build_index_markdown(schema, by_domain, ngrams)
    leaks = scan_leaks_text(md, location="primitives/INDEX.md")
    if leaks:
        raise PrimitivesError(leaks[0]["code"], leaks[0]["message"],
            leaks[0]["location"])
    counts = count_words_all_three(md)
    cap = min(int(schema["anti_sprawl"]["index_max_words_all_counters"]),
        INDEX_MAX_WORDS)
    for k_name, w_val in counts.items():
        if w_val > cap:
            raise PrimitivesError("INDEX_WORD_CAP_EXCEEDED",
                f"Generated INDEX.md {k_name}={w_val} > {cap}.",
                "primitives/INDEX.md")
    idx_path = _primitives_dir(root) / "INDEX.md"
    _atomic_write_text(idx_path, md)
    return {
        "schema": REPORT_SCHEMA,
        "command": "render-index",
        "passed": True,
        "index_path": "primitives/INDEX.md",
        "sha256": hashlib.sha256(md.encode("utf-8")).hexdigest(),
        "word_counts": counts,
        "max_words_cap": cap,
        "certifies_zero_unknowns": False,
    }


# --- Full Validation ---


def validate_ratchet(root: Path) -> dict[str, Any]:
    """Validate ratchet."""
    viols: list[dict[str, str]] = []
    try:
        schema = load_schema(root)
    except PrimitivesError as exc:
        return {
            "schema": REPORT_SCHEMA,
            "command": "validate",
            "verdict": "FAIL",
            "passed": False,
            "exit_code": EXIT_FAIL,
            "violations": [exc.to_dict()],
            "certifies_zero_unknowns": False,
        }

    sprawl_viols, file_count = _check_anti_sprawl(root, schema)
    viols.extend(sprawl_viols)

    _, by_domain, ngrams, state_viols = load_ratchet_state(root)
    viols.extend(state_viols)

    pdir = _primitives_dir(root)
    idx_counts = {"wc_w": 0, "regex_w": 0, "non_punct": 0}
    try:
        idx_text = _open_nofollow_read(pdir, "INDEX.md")
        idx_counts = count_words_all_three(idx_text)
        cap = min(int(schema["anti_sprawl"]["index_max_words_all_counters"]),
            INDEX_MAX_WORDS)
        for k_name, w_val in idx_counts.items():
            if w_val > cap:
                viols.append({"code": "INDEX_WORD_CAP_EXCEEDED",
                    "location": "primitives/INDEX.md",
                    "message": f"INDEX.md {
                        k_name}={w_val} exceeds cap {cap}."})
        if "certifies_zero_unknowns: false" not in idx_text:
            viols.append({"code": "INDEX_MISSING_EPISTEMIC_FLAG",
                "location": "primitives/INDEX.md",
                "message": "INDEX.md missing certifies_zero_unknowns: false."})
        viols.extend(_check_clean_unicode(idx_text, allow_lf=True,
            location="primitives/INDEX.md"))
        viols.extend(scan_leaks_text(idx_text, location="primitives/INDEX.md"))
        if not state_viols:
            expected_idx = build_index_markdown(schema, by_domain, ngrams)
            if idx_text != expected_idx:
                viols.append({"code": "INDEX_OUT_OF_SYNC",
                    "location": "primitives/INDEX.md",
                    "message": "INDEX.md differs from deterministic "
                    "render-index output."})
    except PrimitivesError as exc:
        viols.append(exc.to_dict())

    domain_counts = {dom: len(by_domain.get(dom, ())) for dom in DOMAIN_ORDER}
    total_prims = sum(domain_counts.values())
    passed = len(viols) == 0
    return {
        "schema": REPORT_SCHEMA,
        "command": "validate",
        "verdict": "PASS" if passed else "FAIL",
        "passed": passed,
        "exit_code": EXIT_PASS if passed else EXIT_FAIL,
        "primitives_file_count": file_count,
        "max_primitives_files": min(
            int(schema["anti_sprawl"]["max_files_in_primitives_dir"]),
            MAX_PRIMITIVES_FILES),
        "total_primitives": total_prims,
        "domain_counts": domain_counts,
        "total_verified_ngrams": len(ngrams),
        "index_word_counts": idx_counts,
        "violations": viols,
        "certifies_zero_unknowns": False,
    }


# --- Monotonic Append Commands ---


def _read_record_input(spec: str) -> dict[str, Any]:
    """Read record input."""
    if spec == "-":
        try:
            raw_bytes = sys.stdin.buffer.read()
        except OSError as exc:
            raise PrimitivesError("STDIN_READ_ERROR",
                f"Failed reading stdin: {exc}", "<stdin>") from exc
        try:
            raw = raw_bytes.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise PrimitivesError("INVALID_UTF8",
                f"Invalid UTF-8 on stdin: {exc}", "<stdin>") from exc
        loc = "<stdin>"
    else:
        p = Path(spec)
        raw = _open_input_path_nofollow_read(p,
            location=p.name or "record_json")
        loc = p.name
    obj = loads_strict_json(raw, location=loc)
    if not isinstance(obj, dict):
        raise PrimitivesError("NON_OBJECT_RECORD",
            "Input record must be a JSON object.", loc)
    return obj


def append_primitive(root: Path, *, domain: str,
    record: Mapping[str, Any]) -> dict[str, Any]:
    """Handle append primitive."""
    schema, by_domain, ngrams, existing_viols = load_ratchet_state(root)
    _enforce_anti_sprawl(root, schema, allow_missing_index=True)
    if existing_viols:
        raise PrimitivesError("EXISTING_RATCHET_INVALID",
            f"Existing ratchet has {
                len(existing_viols)} violations; refusing append.")
    if domain not in schema["domains"]:
        raise PrimitivesError("UNKNOWN_DOMAIN",
            f"Unknown domain {domain!r}; must be one of {list(DOMAIN_ORDER)}.")
    if "domain" in record and record["domain"] != domain:
        raise PrimitivesError("DOMAIN_MISMATCH",
            f"Record domain {record['domain']!r} != --domain {domain!r}.")

    existing = by_domain[domain]
    next_seq = len(existing) + 1
    code = HARD_DOMAIN_CODES[domain]
    next_id = f"PRM-{code}-{next_seq:03d}"
    prev_sha = existing[-1]["record_sha256"] if existing else "GENESIS"

    cand = dict(record)
    cand.setdefault("id", next_id)
    cand.setdefault("domain", domain)
    cand.setdefault("prev_sha256", prev_sha)
    if "record_sha256" not in cand:
        cand["record_sha256"] = compute_record_sha256(cand)

    viols = validate_primitive_record(
        cand,
        schema=schema,
        expected_domain=domain,
        expected_seq=next_seq,
        expected_prev_sha=prev_sha,
        location="append_record",
    )
    if viols:
        raise PrimitivesError(viols[0]["code"], viols[0]["message"],
            viols[0]["location"])

    # Duplicate checks across all domains
    cand_norm = _norm_name(cand["name"])
    for dom in DOMAIN_ORDER:
        for old in by_domain[dom]:
            if old["id"] == cand["id"]:
                raise PrimitivesError("DUPLICATE_PRIMITIVE_ID",
                    f"Duplicate primitive ID {cand['id']!r}.")
            if _norm_name(old["name"]) == cand_norm:
                raise PrimitivesError("DUPLICATE_PRIMITIVE_NAME",
                    f"Duplicate primitive name {
                        cand['name']!r} (matches {old['id']}).")

    rel = f"domains/{domain}.jsonl"
    target = _primitives_dir(root) / rel
    orig_body = "".join(canonical_json_bytes(r).decode("ascii") + "\n" for r
        in existing)
    updated_rows = list(existing) + [cand]
    body = "".join(canonical_json_bytes(r).decode("ascii") + "\n" for r
        in updated_rows)
    _atomic_write_text(target, body)
    try:
        idx_res = render_index(root)
    except BaseException:
        try:
            _atomic_write_text(target, orig_body)
        except BaseException:
            pass
        raise
    return {
        "schema": REPORT_SCHEMA,
        "command": "append",
        "passed": True,
        "domain": domain,
        "appended_id": cand["id"],
        "prev_sha256": cand["prev_sha256"],
        "record_sha256": cand["record_sha256"],
        "index_sha256": idx_res["sha256"],
        "index_word_counts": idx_res["word_counts"],
        "certifies_zero_unknowns": False,
    }


def append_ngram(root: Path, *, record: Mapping[str, Any]) -> dict[str, Any]:
    """Handle append N-gram."""
    schema, by_domain, ngrams, existing_viols = load_ratchet_state(root)
    _enforce_anti_sprawl(root, schema, allow_missing_index=True)
    if existing_viols:
        raise PrimitivesError("EXISTING_RATCHET_INVALID",
            f"Existing ratchet has {
                len(existing_viols)} violations; refusing append.")
    prims_by_id = {p["id"]: p for dom in DOMAIN_ORDER for p in by_domain[dom]}
    next_seq = len(ngrams) + 1
    next_id = f"NGRAM-{next_seq:03d}"
    prev_sha = ngrams[-1]["record_sha256"] if ngrams else "GENESIS"

    cand = dict(record)
    cand.setdefault("id", next_id)
    seq = cand.get("sequence")
    if isinstance(seq, list) and all(isinstance(x, str) for x in seq):
        missing_pids = [pid for pid in seq if pid not in prims_by_id]
        if missing_pids:
            raise PrimitivesError("UNKNOWN_PRIMITIVE_IN_NGRAM",
                f"Unknown primitive IDs: {missing_pids}", "append_ngram")
        cand.setdefault("k", len(seq))
        if seq and "io_types" not in cand:
            first_io = _extract_valid_io_types(prims_by_id[seq[0]])
            last_io = _extract_valid_io_types(prims_by_id[seq[-1]])
            if first_io is None or last_io is None:
                raise PrimitivesError("REFERENCED_PRIMITIVE_INVALID_IO_TYPES",
                    "Referenced primitive has missing or malformed io_types.",
                    "append_ngram")
            cand["io_types"] = {"in": first_io[0], "out": last_io[1]}
    cand.setdefault("prev_sha256", prev_sha)
    if "record_sha256" not in cand:
        cand["record_sha256"] = compute_record_sha256(cand)

    viols = validate_ngram_record(
        cand,
        schema=schema,
        primitives_by_id=prims_by_id,
        expected_seq=next_seq,
        expected_prev_sha=prev_sha,
        location="append_ngram",
    )
    if viols:
        raise PrimitivesError(viols[0]["code"], viols[0]["message"],
            viols[0]["location"])

    cand_seq = tuple(cand["sequence"])
    cand_norm = _norm_name(cand["name"])
    for old in ngrams:
        if tuple(old["sequence"]) == cand_seq:
            raise PrimitivesError("DUPLICATE_NGRAM_SEQUENCE",
                f"Duplicate N-gram sequence {
                    list(cand_seq)} (already in {old['id']}).")
        if _norm_name(old["name"]) == cand_norm:
            raise PrimitivesError("DUPLICATE_NGRAM_NAME",
                f"Duplicate N-gram name {
                    cand['name']!r} (already in {old['id']}).")

    target = _primitives_dir(root) / "ngrams/composed_ngrams.jsonl"
    orig_body = "".join(canonical_json_bytes(r).decode("ascii") + "\n" for r
        in ngrams)
    updated_rows = list(ngrams) + [cand]
    body = "".join(canonical_json_bytes(r).decode("ascii") + "\n" for r
        in updated_rows)
    _atomic_write_text(target, body)
    try:
        idx_res = render_index(root)
    except BaseException:
        try:
            _atomic_write_text(target, orig_body)
        except BaseException:
            pass
        raise
    return {
        "schema": REPORT_SCHEMA,
        "command": "append-ngram",
        "passed": True,
        "appended_id": cand["id"],
        "sequence": cand["sequence"],
        "prev_sha256": cand["prev_sha256"],
        "record_sha256": cand["record_sha256"],
        "index_sha256": idx_res["sha256"],
        "index_word_counts": idx_res["word_counts"],
        "certifies_zero_unknowns": False,
    }


# --- Query ---


def _validate_filter_args(
    schema: Mapping[str, Any],
    *,
    domain: str | None = None,
    anchor: str | None = None,
    in_type: str | None = None,
    out_type: str | None = None,
) -> None:
    """Validate filter args."""
    if domain is not None and domain not in schema["domains"]:
        raise PrimitivesError("UNKNOWN_DOMAIN", f"Unknown domain {domain!r}.",
            "cli")
    if anchor is not None and anchor not in set(schema[
        "canonical_cross_domain_anchors"]):
        raise PrimitivesError("UNKNOWN_TOPO_ANCHOR",
            f"Unknown --anchor {anchor!r}.", "cli")
    vocab = set(schema["io_type_vocabulary"])
    if in_type is not None and in_type not in vocab:
        raise PrimitivesError("UNKNOWN_IO_TYPE_TAG",
            f"Unknown --in-type {in_type!r}.", "cli")
    if out_type is not None and out_type not in vocab:
        raise PrimitivesError("UNKNOWN_IO_TYPE_TAG",
            f"Unknown --out-type {out_type!r}.", "cli")


def query_primitives(
    root: Path,
    *,
    domain: str | None = None,
    anchor: str | None = None,
    in_type: str | None = None,
    out_type: str | None = None,
    text: str | None = None,
    include_ngrams: bool = False,
) -> dict[str, Any]:
    """Handle query primitives."""
    schema, by_domain, ngrams, viols = load_ratchet_state(root)
    _enforce_anti_sprawl(root, schema, allow_missing_index=False)
    if viols:
        raise PrimitivesError("RATCHET_INVALID",
            f"Ratchet failed validation ({len(viols)} violations).")
    _validate_filter_args(schema, domain=domain, anchor=anchor,
        in_type=in_type, out_type=out_type)
    needle = text.lower() if text else None

    matches: list[dict[str, Any]] = []
    domains_to_scan = [domain] if domain else list(DOMAIN_ORDER)
    for dom in domains_to_scan:
        for p in by_domain[dom]:
            if anchor and anchor not in p["topo_anchors"]:
                continue
            if in_type and p["io_types"]["in"] != in_type:
                continue
            if out_type and p["io_types"]["out"] != out_type:
                continue
            if needle:
                hay = " ".join([p["id"], p["name"], p["why_useful"],
                    p["agent_hook"], p["centaur_hook"],
                    p["evidence_ref"]]).lower()
                if needle not in hay:
                    continue
            matches.append({
                "id": p["id"],
                "domain": p["domain"],
                "name": p["name"],
                "io_types": p["io_types"],
                "why_useful": p["why_useful"],
                "agent_hook": p["agent_hook"],
                "centaur_hook": p["centaur_hook"],
                "evidence_ref": p["evidence_ref"],
                "first_seen_phase": p["first_seen_phase"],
                "topo_anchors": p["topo_anchors"],
            })

    ngram_matches: list[dict[str, Any]] = []
    if include_ngrams:
        for ng in ngrams:
            if anchor and anchor not in ng["topo_anchors"]:
                continue
            if in_type and ng["io_types"]["in"] != in_type:
                continue
            if out_type and ng["io_types"]["out"] != out_type:
                continue
            if needle:
                hay = " ".join([ng["id"], ng["name"], ng["why_useful"],
                    ng["agent_hook"], ng["centaur_hook"],
                    ng["verification_receipt"],
                    " ".join(ng["sequence"])]).lower()
                if needle not in hay:
                    continue
            ngram_matches.append({
                "id": ng["id"],
                "k": ng["k"],
                "sequence": ng["sequence"],
                "name": ng["name"],
                "io_types": ng["io_types"],
                "why_useful": ng["why_useful"],
                "agent_hook": ng["agent_hook"],
                "centaur_hook": ng["centaur_hook"],
                "verification_receipt": ng["verification_receipt"],
                "topo_anchors": ng["topo_anchors"],
            })

    res: dict[str, Any] = {
        "schema": REPORT_SCHEMA,
        "command": "query",
        "passed": True,
        "match_count": len(matches),
        "matches": matches,
        "certifies_zero_unknowns": False,
    }
    if include_ngrams:
        res["ngram_match_count"] = len(ngram_matches)
        res["ngram_matches"] = ngram_matches
    return res


# --- Topological Primitives Map Fragment Exporter (schema_v1.json) ---


def _validate_iso_utc(ts: str) -> None:
    """Validate ISO UTC."""
    if not isinstance(ts, str) or not ISO_UTC_RE.match(ts):
        raise PrimitivesError("INVALID_TIMESTAMP",
            f"created_utc must match YYYY-MM-DDTHH:MM:SSZ, got {ts!r}.", "cli")
    try:
        datetime.strptime(ts, "%Y-%m-%dT%H:%M:%SZ")
    except ValueError as exc:
        raise PrimitivesError("INVALID_TIMESTAMP",
            f"Invalid calendar UTC timestamp {ts!r}: {exc}", "cli") from exc


def export_topo_fragment(
    root: Path,
    *,
    out_path: Path,
    created_utc: str = DEFAULT_CREATED_UTC,
) -> dict[str, Any]:
    """Handle export topological fragment."""
    _validate_iso_utc(created_utc)
    schema = load_schema(root)
    _enforce_anti_sprawl(root, schema, allow_missing_index=False)
    val_report = validate_ratchet(root)
    if not val_report["passed"]:
        raise PrimitivesError("RATCHET_INVALID",
            f"Cannot export topo fragment while validate fails ({
                len(val_report['violations'])} violations).")
    _, by_domain, ngrams, _ = load_ratchet_state(root)

    citation_index: dict[str, str] = {}
    citations: list[dict[str, str]] = []

    def _intern_citation(ref: str, kind: str) -> str:
        """Handle intern citation."""
        if ref not in citation_index:
            cid = f"CIT-{len(citations) + 1:03d}"
            citation_index[ref] = cid
            citations.append({
                "citation_id": cid,
                "kind": kind,
                "reference": ref,
                "verification_status": "live_local_sealed_or_repo_verified",
            })
        return citation_index[ref]

    open_tools_spec = [
        ("FRM-TOOL-01", "frm_ratchet.py", "Apache-2.0",
        "frm-tools/frm_ratchet.py",
        ["ANCHOR:FRM:STAGE4_DISCRIMINATE",
        "ANCHOR:VL:MONOTONIC_COMMIT_OR_KEEP"]),
        ("FRM-TOOL-02", "frm_experiment_gate.py", "Apache-2.0",
        "frm-tools/frm_experiment_gate.py",
        ["ANCHOR:FRM:STAGE2_BREAK", "ANCHOR:FRM:STAGE6_OPERATIONALIZE"]),
        ("FRM-TOOL-03", "frm_review_budget.py", "Apache-2.0",
        "frm-tools/frm_review_budget.py",
        ["ANCHOR:FRM:STAGE6_OPERATIONALIZE", "ANCHOR:UN:RHETORIC_ABSTENTION"]),
        ("FRM-TOOL-04", "frm_primitives.py", "Apache-2.0",
        "frm-tools/frm_primitives.py",
        ["ANCHOR:TOPOLOGY:GALOIS_LATTICE",
        "ANCHOR:VL:MONOTONIC_COMMIT_OR_KEEP"]),
        ("FRM-TOOL-05", "atlas-audit-hygiene", "MIT",
        "atlas-audit-hygiene/atlas_audit_hygiene/cli.py",
        ["ANCHOR:FRM:STAGE2_BREAK", "ANCHOR:FRM:STAGE6_OPERATIONALIZE"]),
    ]

    nodes: list[dict[str, Any]] = []
    edges_map: dict[tuple[str, str, str], dict[str, Any]] = {}
    edge_order: list[tuple[str, str, str]] = []
    prim_to_node: dict[str, str] = {}

    def _add_edge(source: str, target: str, relation: str, rationale: str,
        cid: str) -> None:
        """Handle add edge."""
        key = (source, target, relation)
        if key not in edges_map:
            edge_order.append(key)
            edges_map[key] = {
                "source": source,
                "target": target,
                "relation": relation,
                "rationales": [rationale],
                "citation_ids": [cid],
            }
        else:
            ent = edges_map[key]
            if rationale not in ent["rationales"]:
                ent["rationales"].append(rationale)
            if cid not in ent["citation_ids"]:
                ent["citation_ids"].append(cid)

    for tid, tname, spdx, tref, tanchors in open_tools_spec:
        cid = _intern_citation(tref, "open_tool_source")
        nodes.append({
            "node_id": tid,
            "kind": "open_tool",
            "name": tname,
            "spdx_license": spdx,
            "license_tier": "permissive_open",
            "state_space_object": "directed_graph",
            "conley_role": "isolating_neighborhood",
            "filtration_stability": "invariant",
            "fat_middle_stage": "operationalize_gate",
            "perturbation_invariance": "exact",
            "determinism": "exact_deterministic",
            "compute_tier": "cpu_ms_to_s",
            "cross_domain_anchors": tanchors,
            "citation_ids": [cid],
            "summary": f"Zero-dependency pure-stdlib verification tool ({
                spdx}).",
        })

    prim_counter = 0
    for dom in DOMAIN_ORDER:
        dmeta = _DOMAIN_TOPO_META[dom]
        for p in by_domain[dom]:
            prim_counter += 1
            nid = f"FRM-PRIM-{prim_counter:03d}"
            prim_to_node[p["id"]] = nid
            cid = _intern_citation(p["evidence_ref"],
                "unblinded_evidence_or_tool")
            nodes.append({
                "node_id": nid,
                "kind": "hard_steel_primitive",
                "primitive_id": p["id"],
                "domain": p["domain"],
                "name": p["name"],
                "io_types": p["io_types"],
                "first_seen_phase": p["first_seen_phase"],
                "state_space_object": dmeta["state_space_object"],
                "conley_role": dmeta["conley_role"],
                "filtration_stability": dmeta["filtration_stability"],
                "fat_middle_stage": dmeta["fat_middle_stage"],
                "perturbation_invariance": dmeta["perturbation_invariance"],
                "determinism": dmeta["determinism"],
                "compute_tier": dmeta["compute_tier"],
                "cross_domain_anchors": list(p["topo_anchors"]),
                "citation_ids": [cid],
                "summary": p["why_useful"],
            })
            hook_and_ref = f"{p['agent_hook']} {p['evidence_ref']}"
            for tid, tname, _, _, _ in open_tools_spec:
                if tname in hook_and_ref or (tname == "atlas-audit-hygiene"
                    and "atlas_audit_hygiene" in hook_and_ref):
                    _add_edge(tid, nid, "IMPLEMENTS",
                        (
                            f"{ tname} implements deterministic execution "
                            f"hook for { p['id']}."
                        ),
                            cid)

    for idx, ng in enumerate(ngrams, 1):
        sid = f"FRM-SEAM-{idx:03d}"
        cid = _intern_citation(ng["verification_receipt"],
            "ngram_verification_receipt")
        nodes.append({
            "node_id": sid,
            "kind": "seam",
            "ngram_id": ng["id"],
            "sequence": list(ng["sequence"]),
            "name": ng["name"],
            "io_types": ng["io_types"],
            "state_space_object": "directed_graph",
            "conley_role": "connecting_orbit",
            "filtration_stability": "invariant",
            "fat_middle_stage": "operationalize_gate",
            "perturbation_invariance": "exact",
            "determinism": "exact_deterministic",
            "compute_tier": "cpu_ms_to_s",
            "cross_domain_anchors": list(ng["topo_anchors"]),
            "citation_ids": [cid],
            "summary": ng["why_useful"],
        })
        for pid in ng["sequence"]:
            _add_edge(sid, prim_to_node[pid], "REQUIRES",
                f"Verified {
                    ng['k']}-gram {
                        ng['id']} composes surviving primitive {pid}.", cid)
        for pos in range(len(ng["sequence"]) - 1):
            a_pid = ng["sequence"][pos]
            b_pid = ng["sequence"][pos + 1]
            _add_edge(prim_to_node[a_pid], prim_to_node[b_pid], "REFINES",
                f"Typed seam in {ng['id']}: {a_pid}.out feeds {b_pid}.in.",
                cid)

    edges: list[dict[str, Any]] = []
    for key in edge_order:
        ent = edges_map[key]
        edges.append({
            "source": ent["source"],
            "target": ent["target"],
            "relation": ent["relation"],
            "rationale": "; ".join(ent["rationales"]),
            "citation_ids": sorted(ent["citation_ids"]),
        })

    nodes_by_kind: dict[str, int] = {}
    for n in nodes:
        nodes_by_kind[n["kind"]] = nodes_by_kind.get(n["kind"], 0) + 1
    edges_by_rel: dict[str, int] = {}
    for e in edges:
        edges_by_rel[e["relation"]] = edges_by_rel.get(e["relation"], 0) + 1

    fragment = {
        "schema": TOPO_FRAGMENT_SCHEMA,
        "fragment_id": "frm_primitives_ratchet_t0_backfill",
        "source_digest_pack": "frm-tools/primitives",
        "domain": "frm_primitives_ratchet_cross_domain",
        "created_utc": created_utc,
        "certifies_zero_unknowns": False,
        "blind_isolation": {
            "unblinded_sealed_sources_only": True,
            "blind_vault_contact": False,
            "sibling_fragments_read": False,
        },
        "reconciled_counts": {
            "domains": len(DOMAIN_ORDER),
            "primitives": prim_counter,
            "verified_ngrams": len(ngrams),
            "nodes_total": len(nodes),
            "nodes_by_kind": nodes_by_kind,
            "edges_total": len(edges),
            "edges_by_relation": edges_by_rel,
            "citations_total": len(citations),
        },
        "nodes": nodes,
        "edges": edges,
        "citations": citations,
    }

    leaks = scan_leaks_obj(fragment, location=str(out_path.name))
    if leaks:
        raise PrimitivesError(leaks[0]["code"], leaks[0]["message"],
            leaks[0]["location"])

    serialized = json.dumps(fragment, indent=2, sort_keys=False,
        ensure_ascii=True, allow_nan=False) + "\n"
    _atomic_write_text(out_path, serialized)
    return {
        "schema": REPORT_SCHEMA,
        "command": "export-topo-fragment",
        "passed": True,
        "fragment_id": fragment["fragment_id"],
        "out_name": out_path.name,
        "sha256": hashlib.sha256(serialized.encode("utf-8")).hexdigest(),
        "reconciled_counts": fragment["reconciled_counts"],
        "certifies_zero_unknowns": False,
    }


# --- CLI Entry Point ---


def _emit(payload: Mapping[str, Any]) -> None:
    """Handle emit."""
    print(json.dumps(payload, indent=2, ensure_ascii=True, allow_nan=False))


def _resolve_root_nofollow(raw_root: str) -> Path:
    """Resolve root O_NOFOLLOW."""
    p = Path(raw_root)
    if p == Path("."):
        return Path.cwd()
    dfd, _ = _walk_open_dir_nofollow(p, location="root",
        allow_missing_tail=False)
    assert dfd is not None
    os.close(dfd)
    return p.resolve()


def build_parser() -> argparse.ArgumentParser:
    """Build parser."""
    parser = argparse.ArgumentParser(
        prog="frm_primitives.py",
        description="Deterministic append-only FRM Primitives Ratchet & Typed "
        "N-Gram Composer.",
    )
    sub = parser.add_subparsers(dest="command")

    p_val = sub.add_parser("validate",
        help="Fail-closed validation of schema, hash chains, caps, seams, and "
        "anti-sprawl.")
    p_val.add_argument("--root", default=".",
        help="FRM Tools workspace root containing primitives/.")

    p_app = sub.add_parser("append",
        help="Monotonically append one SURVIVED_VERIFIED primitive and "
        "re-render INDEX.md.")
    p_app.add_argument("--root", default=".", help="FRM Tools workspace root.")
    p_app.add_argument("--domain", required=True, choices=list(DOMAIN_ORDER),
        help="Target domain ledger.")
    p_app.add_argument("--record-json", required=True,
        help="JSON file path or '-' for stdin.")

    p_q = sub.add_parser("query",
        help="Query surviving primitives (and optional verified N-grams).")
    p_q.add_argument("--root", default=".", help="FRM Tools workspace root.")
    p_q.add_argument("--domain", choices=list(DOMAIN_ORDER))
    p_q.add_argument("--anchor")
    p_q.add_argument("--in-type")
    p_q.add_argument("--out-type")
    p_q.add_argument("--text")
    p_q.add_argument("--include-ngrams", action="store_true")
    p_q.add_argument("--format", choices=["json", "text"], default="json")

    p_cand = sub.add_parser("ngram-candidates",
        help="Enumerate untried type-compatible 2-gram or 3-gram candidates.")
    p_cand.add_argument("--root", default=".",
        help="FRM Tools workspace root.")
    p_cand.add_argument("--k", type=int, default=2, choices=[2, 3])
    p_cand.add_argument("--domain", choices=list(DOMAIN_ORDER))
    p_cand.add_argument("--in-type")
    p_cand.add_argument("--out-type")
    p_cand.add_argument("--limit", type=int, default=50,
        help="Max candidates returned (0 for all).")

    p_ang = sub.add_parser("append-ngram",
        help="Ratchet one verified typed N-gram composition and re-render "
        "INDEX.md.")
    p_ang.add_argument("--root", default=".", help="FRM Tools workspace root.")
    p_ang.add_argument("--record-json", required=True,
        help="JSON file path or '-' for stdin.")

    p_idx = sub.add_parser("render-index",
        help="Deterministically regenerate compact primitives/INDEX.md (<= "
        "400 words).")
    p_idx.add_argument("--root", default=".", help="FRM Tools workspace root.")

    p_exp = sub.add_parser("export-topo-fragment",
        help="Export schema_v1 topological map fragment JSON.")
    p_exp.add_argument("--root", default=".", help="FRM Tools workspace root.")
    p_exp.add_argument("--out", required=True,
        help="Destination fragment JSON path.")
    p_exp.add_argument("--created-utc", default=DEFAULT_CREATED_UTC,
        help="Deterministic UTC timestamp (YYYY-MM-DDTHH:MM:SSZ).")

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """Run the CLI entrypoint and return an exit code."""
    parser = build_parser()
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        code = exc.code if isinstance(exc.code, int) else EXIT_FAIL
        return EXIT_PASS if code == 0 else EXIT_FAIL

    if not args.command:
        _emit({
            "schema": REPORT_SCHEMA,
            "command": None,
            "passed": False,
            "exit_code": EXIT_FAIL,
            "violations": [
                {"code": "MISSING_SUBCOMMAND", "location": "cli",
                "message": "Specify a subcommand (--help for usage)."}],
            "certifies_zero_unknowns": False,
        })
        return EXIT_FAIL

    try:
        root = _resolve_root_nofollow(args.root)
        if args.command == "validate":
            rep = validate_ratchet(root)
            _emit(rep)
            return EXIT_PASS if rep["passed"] else EXIT_FAIL
        if args.command == "append":
            rec = _read_record_input(args.record_json)
            rep = append_primitive(root, domain=args.domain, record=rec)
            _emit(rep)
            return EXIT_PASS
        if args.command == "query":
            rep = query_primitives(
                root,
                domain=args.domain,
                anchor=args.anchor,
                in_type=args.in_type,
                out_type=args.out_type,
                text=args.text,
                include_ngrams=args.include_ngrams,
            )
            if args.format == "text":
                for m in rep["matches"]:
                    print(f"{
                        m['id']} [{
                            m['domain']}] {
                                m['name']} ({
                                    m['io_types']['in']} -> {
                                        m['io_types']['out']})")
                    print(f"  why: {m['why_useful'].replace(chr(10), ' / ')}")
                    print(f"  agent:   {m['agent_hook']}")
                    print(f"  centaur: {m['centaur_hook']}")
                if rep.get("ngram_matches"):
                    for ng in rep["ngram_matches"]:
                        print(f"{
                            ng['id']} [k={
                                ng['k']}] {
                                    ng['name']} ({
                                        ' -> '.join(ng['sequence'])})")
                        print(f"  why: {
                            ng['why_useful'].replace(chr(10), ' / ')}")
                        print(f"  agent:   {ng['agent_hook']}")
                        print(f"  centaur: {ng['centaur_hook']}")
            else:
                _emit(rep)
            return EXIT_PASS
        if args.command == "ngram-candidates":
            if args.limit < 0:
                raise PrimitivesError("INVALID_LIMIT",
                    f"--limit must be >= 0, got {args.limit}.", "cli")
            schema, by_domain, ngrams, viols = load_ratchet_state(root)
            _enforce_anti_sprawl(root, schema, allow_missing_index=False)
            if viols:
                raise PrimitivesError("RATCHET_INVALID",
                    f"Ratchet failed validation ({len(viols)} violations).")
            _validate_filter_args(schema, domain=args.domain,
                in_type=args.in_type, out_type=args.out_type)
            cands = enumerate_ngram_candidates(
                by_domain,
                ngrams,
                k=args.k,
                domain=args.domain,
                in_type=args.in_type,
                out_type=args.out_type,
            )
            shown = cands if args.limit <= 0 else cands[: args.limit]
            _emit({
                "schema": REPORT_SCHEMA,
                "command": "ngram-candidates",
                "passed": True,
                "k": args.k,
                "total_candidates": len(cands),
                "returned_candidates": len(shown),
                "candidates": shown,
                "certifies_zero_unknowns": False,
            })
            return EXIT_PASS
        if args.command == "append-ngram":
            rec = _read_record_input(args.record_json)
            rep = append_ngram(root, record=rec)
            _emit(rep)
            return EXIT_PASS
        if args.command == "render-index":
            rep = render_index(root)
            _emit(rep)
            return EXIT_PASS
        if args.command == "export-topo-fragment":
            rep = export_topo_fragment(root, out_path=Path(args.out),
                created_utc=args.created_utc)
            _emit(rep)
            return EXIT_PASS
        raise PrimitivesError("UNKNOWN_SUBCOMMAND",
            f"Unknown subcommand {args.command!r}.")
    except PrimitivesError as exc:
        _emit({
            "schema": REPORT_SCHEMA,
            "command": args.command,
            "passed": False,
            "exit_code": EXIT_FAIL,
            "violations": [exc.to_dict()],
            "certifies_zero_unknowns": False,
        })
        return EXIT_FAIL


if __name__ == "__main__":
    raise SystemExit(main())
