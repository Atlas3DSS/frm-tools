"""Layer 0 Atomic: SHA-256 digest, strict RFC 8259 JSON, manifest check, hygiene scan, and word counts.

Pure stdlib, deterministic, zero hidden side effects.
Restricted path and slang patterns are assembled dynamically so this module
contains zero literal restricted tokens.
"""
from __future__ import annotations

import hashlib
import json
import math
import os
import re
import stat
from pathlib import Path
from typing import Any

HEX64_RE = re.compile(r"\A[0-9a-f]{64}\Z")
MAX_JSON_DEPTH = 64
_O_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_O_NONBLOCK = getattr(os, "O_NONBLOCK", 0)

_AXIOM0_START = "<!-- ATLAS-AXIOM0-NO-CLAUDE-BLOCK -->"
_AXIOM0_END = "<!-- /ATLAS-AXIOM0-NO-CLAUDE-BLOCK -->"

# Assembled dynamically so no literal restricted strings appear in source.
_HYGIENE_RULES: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("UNIX_HOME_PATH", re.compile("/" + "home/")),
    ("MOUNT_PATH", re.compile("/" + "mnt/")),
    ("MACOS_USER_PATH", re.compile("/" + "Users/")),
    ("WINDOWS_USER_PATH", re.compile(r"[A-Za-z]:\\" + "Users" + r"\\")),
    ("DIAL_SLANG_F", re.compile(r"\b" + "Freak" + "azoid" + r"\b", re.I)),
    ("DIAL_SLANG_V", re.compile(r"\b" + "V" + "ik" + r"\b")),
    ("DIAL_SLANG_M", re.compile(r"\b" + "M" + "urp" + r"\b")),
    ("BLIND_VAULT_TOKEN", re.compile("blind" + r"[-_]" + "alley", re.I)),
    ("RAW_GPU_UUID", re.compile(r"GPU-[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-")),
)
_DASH_RE = re.compile("[\u2013\u2014]")
_SHA256_LINE_RE = re.compile(r"\A([0-9a-f]{64})  (.+)\Z")


def sha256_bytes(data: bytes) -> str:
    """Return lowercase 64-hex SHA-256 digest of bytes."""
    if not isinstance(data, (bytes, bytearray, memoryview)):
        raise ValueError(f"data must be bytes-like, got {type(data).__name__}")
    return hashlib.sha256(bytes(data)).hexdigest()


def sha256_file(path: str | os.PathLike[str]) -> str:
    """Compute SHA-256 digest of a regular file using O_NOFOLLOW (rejects symlinks and '..')."""
    p = Path(path)
    raw_str = str(p)
    if "\x00" in raw_str or ".." in p.parts:
        raise ValueError(f"Unsafe file path: {raw_str!r}")
    full = p if p.is_absolute() else (Path.cwd() / p)
    cur = Path(full.anchor) if full.anchor else Path(".")
    for part in (full.parts[1:] if full.anchor else full.parts):
        if part in ("", "."):
            continue
        cur = cur / part
        st = os.lstat(cur)
        if stat.S_ISLNK(st.st_mode):
            raise ValueError(f"Symlink forbidden: {cur}")
    fd = os.open(str(full), os.O_RDONLY | _O_NOFOLLOW | _O_NONBLOCK)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"Not a regular file: {full}")
        h = hashlib.sha256()
        with os.fdopen(fd, "rb") as fh:
            fd = -1
            while chunk := fh.read(65536):
                h.update(chunk)
        return h.hexdigest()
    finally:
        if fd >= 0:
            os.close(fd)


def canonical_json_bytes(obj: Any) -> bytes:
    """Serialize obj to canonical sorted-key ASCII RFC 8259 JSON bytes."""
    return json.dumps(
        obj,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
        allow_nan=False,
    ).encode("utf-8")


def loads_strict_json(text: str, *, max_depth: int = MAX_JSON_DEPTH) -> Any:
    """Parse strict RFC 8259 JSON rejecting NaN/Inf, duplicate keys, NULs, surrogates, and deep nesting."""
    if not isinstance(text, str):
        raise ValueError(f"text must be str, got {type(text).__name__}")
    if type(max_depth) is not int or max_depth < 1:
        raise ValueError(f"max_depth must be int >= 1, got {max_depth!r}")
    if "\x00" in text:
        raise ValueError("NUL_BYTE_FORBIDDEN")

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
                raise ValueError(f"JSON_DEPTH_EXCEEDED:{max_depth}")
        elif ch in "}]":
            depth = max(0, depth - 1)

    def _reject_const(tok: str) -> Any:
        raise ValueError(f"NON_FINITE_JSON:{tok!r}")

    def _strict_float(tok: str) -> float:
        val = float(tok)
        if not math.isfinite(val):
            raise ValueError(f"NON_FINITE_JSON:{tok!r}")
        return val

    def _no_dups(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        out: dict[str, Any] = {}
        for k, v in pairs:
            if k in out:
                raise ValueError(f"DUPLICATE_JSON_KEY:{k!r}")
            out[k] = v
        return out

    parsed = json.loads(
        text,
        parse_constant=_reject_const,
        parse_float=_strict_float,
        object_pairs_hook=_no_dups,
    )
    stack: list[Any] = [parsed]
    while stack:
        cur = stack.pop()
        if isinstance(cur, str):
            if "\x00" in cur or any(0xD800 <= ord(c) <= 0xDFFF for c in cur):
                raise ValueError("INVALID_UNICODE_SURROGATE")
        elif isinstance(cur, list):
            stack.extend(cur)
        elif isinstance(cur, dict):
            for k, v in cur.items():
                stack.extend((k, v))
    return parsed


def parse_sha256sums_line(line: str) -> tuple[str, str]:
    """Parse one standard 'sha256  relpath' line from SHA256SUMS.txt."""
    if not isinstance(line, str):
        raise ValueError("line must be str")
    m = _SHA256_LINE_RE.match(line.rstrip("\n"))
    if not m:
        raise ValueError(f"Malformed SHA256SUMS line: {line!r}")
    return m.group(1), m.group(2)


def verify_sha256_digest(expected_hex: str, actual_hex: str) -> bool:
    """Validate both digests are lowercase 64-hex and equal."""
    if not isinstance(expected_hex, str) or not HEX64_RE.match(expected_hex):
        raise ValueError(f"Invalid expected SHA-256 hex: {expected_hex!r}")
    if not isinstance(actual_hex, str) or not HEX64_RE.match(actual_hex):
        raise ValueError(f"Invalid actual SHA-256 hex: {actual_hex!r}")
    return expected_hex == actual_hex


def verify_hash_chain_step(
    record: dict[str, Any],
    *,
    expected_prev_sha256: str,
    prev_key: str = "prev_sha256",
    hash_key: str = "record_sha256",
) -> dict[str, Any]:
    """Verify a single hash-chain link: prev link matches and SHA-256 of payload equals hash_key."""
    if not isinstance(record, dict):
        raise ValueError("record must be dict")
    obs_prev = record.get(prev_key)
    obs_hash = record.get(hash_key)
    payload = {k: v for k, v in record.items() if k != hash_key}
    computed = sha256_bytes(canonical_json_bytes(payload))
    prev_ok = obs_prev == expected_prev_sha256
    hash_ok = isinstance(obs_hash, str) and bool(HEX64_RE.match(obs_hash)) and obs_hash == computed
    return {
        "valid": bool(prev_ok and hash_ok),
        "prev_ok": prev_ok,
        "hash_ok": hash_ok,
        "computed_sha256": computed,
        "observed_sha256": obs_hash,
    }


def _strip_axiom0_blocks(text: str) -> str:
    out_lines: list[str] = []
    in_block = False
    for ln in text.splitlines():
        if ln.strip() == _AXIOM0_START:
            in_block = True
            continue
        if ln.strip() == _AXIOM0_END:
            in_block = False
            continue
        if not in_block:
            out_lines.append(ln)
    return "\n".join(out_lines)


def scan_hygiene_text(
    text: str,
    *,
    forbid_typographic_dashes: bool = True,
    allow_axiom0_block: bool = True,
) -> list[dict[str, Any]]:
    """Scan text for path leaks, dial slang, blind tokens, GPU UUIDs, and typographic dashes."""
    if not isinstance(text, str):
        raise ValueError(f"text must be str, got {type(text).__name__}")
    findings: list[dict[str, Any]] = []
    for line_no, line in enumerate(text.splitlines(), start=1):
        for code, pat in _HYGIENE_RULES:
            if pat.search(line):
                findings.append({"code": code, "line": line_no})
    if forbid_typographic_dashes:
        dash_text = _strip_axiom0_blocks(text) if allow_axiom0_block else text
        for line_no, line in enumerate(dash_text.splitlines(), start=1):
            if _DASH_RE.search(line):
                findings.append({"code": "TYPOGRAPHIC_DASH_FORBIDDEN", "line": line_no})
    return findings


def count_words_strict(text: str) -> dict[str, int]:
    """Compute wc_w, regex_w, and non_punct word counts deterministically."""
    if not isinstance(text, str):
        raise ValueError(f"text must be str, got {type(text).__name__}")
    toks = text.split()
    return {
        "wc_w": len(toks),
        "regex_w": len(re.findall(r"\b\w+\b", text)),
        "non_punct": sum(1 for t in toks if any(ch.isalnum() for ch in t)),
    }


__all__ = [
    "HEX64_RE",
    "MAX_JSON_DEPTH",
    "canonical_json_bytes",
    "count_words_strict",
    "loads_strict_json",
    "parse_sha256sums_line",
    "scan_hygiene_text",
    "sha256_bytes",
    "sha256_file",
    "verify_hash_chain_step",
    "verify_sha256_digest",
]
