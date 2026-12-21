"""Layer 1 Functional: 4-valued Belnap epistemic ledger verifier and auditor vote reconciler.

Strictly composed from Layer 0 atomics: belnap, holes, integrity.
"""
from __future__ import annotations

from collections.abc import Mapping, Sequence
from typing import Any

from frm_tools.atomics.belnap import (
    BELNAP_BOTH,
    BELNAP_FALSE,
    BELNAP_NONE,
    BELNAP_TRUE,
    belnap_is_complete,
    belnap_is_consistent,
    belnap_join,
    belnap_label,
    belnap_meet,
    belnap_validate,
)
from frm_tools.atomics.holes import classify_hole
from frm_tools.atomics.integrity import verify_hash_chain_step


def reconcile_auditor_votes(votes: Sequence[str]) -> dict[str, Any]:
    """Aggregate independent auditor Belnap votes via knowledge join and consensus meet."""
    if isinstance(votes, (str, bytes)) or not votes:
        raise ValueError("votes must be a non-empty sequence of Belnap codes")
    norm = [belnap_validate(v) for v in votes]
    merged = BELNAP_NONE
    consensus = BELNAP_BOTH
    for code in norm:
        merged = belnap_join(merged, code)
        consensus = belnap_meet(consensus, code)
    return {
        "vote_count": len(norm),
        "votes": norm,
        "knowledge_join": merged,
        "knowledge_join_label": belnap_label(merged),
        "knowledge_meet": consensus,
        "knowledge_meet_label": belnap_label(consensus),
        "is_consistent": belnap_is_consistent(merged),
        "is_complete": belnap_is_complete(merged),
        "certifies_zero_unknowns": False,
    }


def verify_belnap_ledger(
    entries: Sequence[Mapping[str, Any]],
    *,
    require_hash_chain: bool = False,
    genesis_hash: str = "GENESIS",
) -> dict[str, Any]:
    """Verify a Belnap epistemic ledger, optional hash chain, and classify open/contradictory holes."""
    if isinstance(entries, (str, bytes)):
        raise ValueError("entries must be a sequence of ledger entry mappings")
    counts = {BELNAP_TRUE: 0, BELNAP_FALSE: 0, BELNAP_NONE: 0, BELNAP_BOTH: 0}
    violations: list[dict[str, Any]] = []
    hole_classifications: list[dict[str, Any]] = []
    prev_sha = genesis_hash

    for idx, raw in enumerate(entries, start=1):
        if not isinstance(raw, Mapping):
            violations.append({"code": "INVALID_ENTRY", "index": idx})
            continue
        claim_id = str(raw.get("claim_id", f"claim_{idx}"))
        try:
            code = belnap_validate(str(raw.get("belnap", "")))
        except ValueError:
            violations.append({"code": "INVALID_BELNAP_CODE", "claim_id": claim_id, "index": idx})
            continue

        counts[code] += 1

        if require_hash_chain:
            step = verify_hash_chain_step(dict(raw), expected_prev_sha256=prev_sha)
            if not step["valid"]:
                violations.append({
                    "code": "HASH_CHAIN_BROKEN",
                    "claim_id": claim_id,
                    "index": idx,
                    "prev_ok": step["prev_ok"],
                    "hash_ok": step["hash_ok"],
                })
            if isinstance(raw.get("record_sha256"), str):
                prev_sha = raw["record_sha256"]

        if not belnap_is_complete(code) or not belnap_is_consistent(code):
            diag = raw.get("diagnostics")
            if isinstance(diag, Mapping):
                hcls = classify_hole(
                    policy_defect_rate=float(diag.get("policy_defect_rate", 0.0)),
                    overconstraint_rate=float(diag.get("overconstraint_rate", 0.0)),
                    auditor_coverage=float(diag.get("auditor_coverage", 1.0)),
                    auditor_redundancy=float(diag.get("auditor_redundancy", 0.0)),
                )
            else:
                hcls = classify_hole(
                    policy_defect_rate=0.5 if code == BELNAP_NONE else 0.35,
                    overconstraint_rate=0.35 if code == BELNAP_BOTH else 0.0,
                    auditor_coverage=0.5 if code == BELNAP_NONE else 0.8,
                    auditor_redundancy=0.0,
                )
            hole_classifications.append({
                "claim_id": claim_id,
                "belnap": code,
                "label": belnap_label(code),
                "classification": hcls,
            })

    passed = len(violations) == 0
    return {
        "schema": "frm_belnap_ledger_report/v1",
        "passed": passed,
        "total_entries": len(entries),
        "counts": {
            "verified_10": counts[BELNAP_TRUE],
            "falsified_01": counts[BELNAP_FALSE],
            "holes_00": counts[BELNAP_NONE],
            "tensions_11": counts[BELNAP_BOTH],
        },
        "consistent": counts[BELNAP_BOTH] == 0,
        "complete": counts[BELNAP_NONE] == 0,
        "hole_classifications": hole_classifications,
        "violations": violations,
        "certifies_zero_unknowns": False,
    }


__all__ = [
    "reconcile_auditor_votes",
    "verify_belnap_ledger",
]
