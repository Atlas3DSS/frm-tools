"""Layer 1 Functional: Attention-budget document review and SHA256SUMS manifest integrity check.

Strictly composed from Layer 0 atomics: belnap, integrity, quotient.
"""
from __future__ import annotations

import math
from pathlib import Path
from typing import Any

from frm_tools.atomics.belnap import belnap_classify, belnap_label
from frm_tools.atomics.integrity import (
    count_words_strict,
    parse_sha256sums_line,
    scan_hygiene_text,
    sha256_file,
    verify_sha256_digest,
)
from frm_tools.atomics.quotient import stratum_split


def evaluate_review_document(
    text: str,
    *,
    max_words: int,
    require_caveat: bool = True,
    allow_axiom0_block: bool = True,
) -> dict[str, Any]:
    """Evaluate a Markdown document for word budget, hygiene, epistemic caveat, and Belnap state."""
    if type(max_words) is not int or max_words < 1:
        raise ValueError(f"max_words must be int >= 1, got {max_words!r}")
    if type(require_caveat) is not bool:
        raise ValueError("require_caveat must be strict bool")

    counts = count_words_strict(text)
    hygiene_findings = scan_hygiene_text(
        text,
        forbid_typographic_dashes=True,
        allow_axiom0_block=allow_axiom0_block,
    )
    has_czu_false = "certifies_zero_unknowns: false" in text.lower()
    has_czu_true = "certifies_zero_unknowns: true" in text.lower()
    word_ok = counts["wc_w"] <= max_words
    caveat_ok = (not require_caveat) or (has_czu_false and not has_czu_true)

    violations: list[dict[str, Any]] = []
    if not word_ok:
        violations.append({
            "code": "WORD_BUDGET_EXCEEDED",
            "wc_w": counts["wc_w"],
            "max_words": max_words,
        })
    if has_czu_true:
        violations.append({"code": "CERTIFIES_ZERO_UNKNOWNS_TRUE"})
    if require_caveat and not has_czu_false:
        violations.append({"code": "MISSING_CERTIFIES_ZERO_UNKNOWNS_FALSE"})
    violations.extend(hygiene_findings)

    has_support = counts["wc_w"] > 0 and word_ok and caveat_ok
    has_refutation = len(violations) > 0
    bcode = belnap_classify(has_support, has_refutation)
    bits_proxy = math.log2(max(1, counts["wc_w"]))
    stratum = stratum_split([bits_proxy])

    return {
        "schema": "frm_review_budget_functional/v1",
        "passed": len(violations) == 0,
        "belnap": bcode,
        "belnap_label": belnap_label(bcode),
        "word_counts": counts,
        "max_words": max_words,
        "stratum": stratum,
        "caveat": {
            "required": require_caveat,
            "certifies_zero_unknowns_false_present": has_czu_false,
            "certifies_zero_unknowns_true_detected": has_czu_true,
        },
        "violations": violations,
        "certifies_zero_unknowns": False,
    }


def evaluate_manifest_integrity(
    root: str | Path,
    *,
    manifest_relpath: str = "SHA256SUMS.txt",
) -> dict[str, Any]:
    """Verify every line of a SHA256SUMS.txt manifest strictly via Layer 0 integrity atomics."""
    base = Path(root)
    manifest_path = base / manifest_relpath
    if not manifest_path.is_file():
        raise ValueError(f"Manifest file not found: {manifest_path}")

    lines = [
        ln for ln in manifest_path.read_text(encoding="utf-8").splitlines() if ln.strip()
    ]
    checked = 0
    mismatches: list[dict[str, Any]] = []
    for idx, line in enumerate(lines, start=1):
        try:
            exp_hex, rel = parse_sha256sums_line(line)
        except ValueError as exc:
            mismatches.append({"line": idx, "code": "MALFORMED_LINE", "detail": str(exc)})
            continue
        target = base / rel
        try:
            act_hex = sha256_file(target)
        except (OSError, ValueError) as exc:
            mismatches.append({"line": idx, "path": rel, "code": "READ_ERROR", "detail": str(exc)})
            continue
        checked += 1
        if not verify_sha256_digest(exp_hex, act_hex):
            mismatches.append({
                "line": idx,
                "path": rel,
                "code": "SHA256_MISMATCH",
                "expected": exp_hex,
                "actual": act_hex,
            })

    bcode = belnap_classify(checked > 0 and not mismatches, bool(mismatches))
    return {
        "schema": "frm_manifest_integrity/v1",
        "passed": len(mismatches) == 0 and checked > 0,
        "belnap": bcode,
        "belnap_label": belnap_label(bcode),
        "entries_total": len(lines),
        "entries_checked": checked,
        "mismatches": mismatches,
        "certifies_zero_unknowns": False,
    }


__all__ = [
    "evaluate_manifest_integrity",
    "evaluate_review_document",
]
