"""Layer 0 Atomic: 4-valued Belnap epistemic logic ([10]/[01]/[00]/[11]).

Pure stdlib, deterministic, zero side effects.

Encoding (2-bit string "(support_bit)(refutation_bit)"):
  - "10" (TRUE): verified support, no refutation
  - "01" (FALSE): refutation, no verified support
  - "00" (NEITHER): open hole / missing evidence
  - "11" (BOTH): contradiction / irreducible tension
"""
from __future__ import annotations

BELNAP_NONE = "00"
BELNAP_FALSE = "01"
BELNAP_TRUE = "10"
BELNAP_BOTH = "11"

BELNAP_VALUES: frozenset[str] = frozenset({
    BELNAP_NONE,
    BELNAP_FALSE,
    BELNAP_TRUE,
    BELNAP_BOTH,
})

_LABELS: dict[str, str] = {
    BELNAP_TRUE: "VERIFIED",
    BELNAP_FALSE: "FALSIFIED",
    BELNAP_NONE: "HOLE_UNKNOWN",
    BELNAP_BOTH: "CONTRADICTION_TENSION",
}


def belnap_validate(code: str) -> str:
    """Validate and normalize a 2-bit Belnap code ('10' or '[10]' -> '10')."""
    if not isinstance(code, str):
        raise ValueError(f"Belnap code must be str, got {type(code).__name__}")
    raw = code.strip()
    if len(raw) == 4 and raw.startswith("[") and raw.endswith("]"):
        raw = raw[1:3]
    if raw not in BELNAP_VALUES:
        raise ValueError(f"Invalid Belnap code {code!r}; expected one of 00, 01, 10, 11")
    return raw


def belnap_bits(code: str) -> tuple[int, int]:
    """Return (support_bit, refutation_bit) in {0, 1}^2 for a Belnap code."""
    c = belnap_validate(code)
    return int(c[0]), int(c[1])


def belnap_classify(has_support: bool, has_refutation: bool) -> str:
    """Map strict booleans (has_support, has_refutation) to a Belnap code."""
    if type(has_support) is not bool or type(has_refutation) is not bool:
        raise ValueError("has_support and has_refutation must be strict bool")
    return f"{int(has_support)}{int(has_refutation)}"


def belnap_join(a: str, b: str) -> str:
    """Knowledge-order join (information merge): bitwise OR of (support, refutation)."""
    sa, ra = belnap_bits(a)
    sb, rb = belnap_bits(b)
    return f"{sa | sb}{ra | rb}"


def belnap_meet(a: str, b: str) -> str:
    """Knowledge-order meet (consensus core): bitwise AND of (support, refutation)."""
    sa, ra = belnap_bits(a)
    sb, rb = belnap_bits(b)
    return f"{sa & sb}{ra & rb}"


def belnap_truth_join(a: str, b: str) -> str:
    """Truth-order join (disjunction): (sa | sb, ra & rb)."""
    sa, ra = belnap_bits(a)
    sb, rb = belnap_bits(b)
    return f"{sa | sb}{ra & rb}"


def belnap_truth_meet(a: str, b: str) -> str:
    """Truth-order meet (conjunction): (sa & sb, ra | rb)."""
    sa, ra = belnap_bits(a)
    sb, rb = belnap_bits(b)
    return f"{sa & sb}{ra | rb}"


def belnap_negate(a: str) -> str:
    """Truth negation: swaps support and refutation bits (10 <-> 01; 00, 11 fixed)."""
    s, r = belnap_bits(a)
    return f"{r}{s}"


def belnap_conflate(a: str) -> str:
    """Knowledge conflation: swaps 00 <-> 11 while leaving 10 and 01 fixed."""
    s, r = belnap_bits(a)
    return f"{1 - r}{1 - s}"


def belnap_is_consistent(a: str) -> bool:
    """Return True iff code is not contradictory ('11')."""
    return belnap_validate(a) != BELNAP_BOTH


def belnap_is_complete(a: str) -> bool:
    """Return True iff code is not an open hole ('00')."""
    return belnap_validate(a) != BELNAP_NONE


def belnap_label(a: str) -> str:
    """Return canonical declarative label for a Belnap code."""
    return _LABELS[belnap_validate(a)]


__all__ = [
    "BELNAP_BOTH",
    "BELNAP_FALSE",
    "BELNAP_NONE",
    "BELNAP_TRUE",
    "BELNAP_VALUES",
    "belnap_bits",
    "belnap_classify",
    "belnap_conflate",
    "belnap_is_complete",
    "belnap_is_consistent",
    "belnap_join",
    "belnap_label",
    "belnap_meet",
    "belnap_negate",
    "belnap_truth_join",
    "belnap_truth_meet",
    "belnap_validate",
]
