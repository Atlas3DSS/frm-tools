"""Layer 0 Atomic: Fuzz-bounded 5-option hole classifier.

Pure stdlib, deterministic, zero side effects.

Five canonical hole remediation options inside the epistemic fuzz band:
  - MORE_POLICY:    underspecified invariant / missing cap or contract
  - LESS_POLICY:    over-constrained or contradictory policy causing false blocks
  - MORE_AUDITORS:  blind spot / insufficient independent verification coverage
  - FEWER_AUDITORS: redundant/noisy auditor overhead without information gain
  - COMBO:          coupled policy + auditor deficit requiring joint adjustment
"""
from __future__ import annotations

import math
from typing import Any

HOLE_MORE_POLICY = "MORE_POLICY"
HOLE_LESS_POLICY = "LESS_POLICY"
HOLE_MORE_AUDITORS = "MORE_AUDITORS"
HOLE_FEWER_AUDITORS = "FEWER_AUDITORS"
HOLE_COMBO = "COMBO"

HOLE_OPTIONS: tuple[str, ...] = (
    HOLE_MORE_POLICY,
    HOLE_LESS_POLICY,
    HOLE_MORE_AUDITORS,
    HOLE_FEWER_AUDITORS,
    HOLE_COMBO,
)


def _req_unit(val: Any, name: str) -> float:
    if isinstance(val, bool) or not isinstance(val, (int, float)):
        raise ValueError(f"{name} must be finite float in [0, 1], got {val!r}")
    f = float(val)
    if not math.isfinite(f) or not (0.0 <= f <= 1.0):
        raise ValueError(f"{name} must be finite in [0, 1], got {val!r}")
    return f


def _req_finite(val: Any, name: str) -> float:
    if isinstance(val, bool) or not isinstance(val, (int, float)):
        raise ValueError(f"{name} must be finite float, got {val!r}")
    f = float(val)
    if not math.isfinite(f):
        raise ValueError(f"{name} must be finite, got {val!r}")
    return f


def is_in_fuzz_band(value: float, lower: float, upper: float) -> bool:
    """Return True iff lower <= value <= upper (inclusive fuzz band)."""
    v = _req_finite(value, "value")
    lo = _req_finite(lower, "lower")
    hi = _req_finite(upper, "upper")
    if hi < lo:
        raise ValueError(f"upper ({hi}) must be >= lower ({lo})")
    return lo <= v <= hi


def classify_hole(
    *,
    policy_defect_rate: float,
    overconstraint_rate: float,
    auditor_coverage: float,
    auditor_redundancy: float,
    threshold: float = 0.25,
) -> dict[str, Any]:
    """Deterministically map fuzz-band diagnostic rates to one of 5 canonical hole options.

    Signals (all in [0, 1]):
      - policy_defect_rate:  fraction of uncovered/ambiguous cases -> MORE_POLICY
      - overconstraint_rate: fraction of valid cases falsely blocked -> LESS_POLICY
      - auditor_coverage:    independent check coverage (deficit = 1 - coverage) -> MORE_AUDITORS
      - auditor_redundancy:  duplicate/non-informative auditor overlap -> FEWER_AUDITORS
    """
    p_def = _req_unit(policy_defect_rate, "policy_defect_rate")
    p_ovr = _req_unit(overconstraint_rate, "overconstraint_rate")
    a_cov = _req_unit(auditor_coverage, "auditor_coverage")
    a_red = _req_unit(auditor_redundancy, "auditor_redundancy")
    thr = _req_unit(threshold, "threshold")
    if thr <= 0.0:
        raise ValueError(f"threshold must be in (0, 1], got {thr}")

    a_gap = 1.0 - a_cov
    scores = {
        HOLE_MORE_POLICY: p_def,
        HOLE_LESS_POLICY: p_ovr,
        HOLE_MORE_AUDITORS: a_gap,
        HOLE_FEWER_AUDITORS: a_red,
    }

    more_p = p_def >= thr
    less_p = p_ovr >= thr
    more_a = a_gap >= thr
    fewer_a = a_red >= thr

    policy_active = more_p or less_p
    auditor_active = more_a or fewer_a

    if (policy_active and auditor_active) or (more_p and less_p) or (more_a and fewer_a):
        option = HOLE_COMBO
        reason = "MULTIPLE_CONCURRENT_AXES_ACTIVE"
    elif more_p:
        option = HOLE_MORE_POLICY
        reason = "POLICY_DEFECT_ABOVE_THRESHOLD"
    elif less_p:
        option = HOLE_LESS_POLICY
        reason = "OVERCONSTRAINT_ABOVE_THRESHOLD"
    elif more_a:
        option = HOLE_MORE_AUDITORS
        reason = "AUDITOR_COVERAGE_GAP_ABOVE_THRESHOLD"
    elif fewer_a:
        option = HOLE_FEWER_AUDITORS
        reason = "AUDITOR_REDUNDANCY_ABOVE_THRESHOLD"
    else:
        max_val = max(scores.values())
        tied = [k for k, v in scores.items() if v == max_val]
        if len(tied) > 1:
            option = HOLE_COMBO
            reason = "SUBTHRESHOLD_TIE_ACROSS_AXES"
        else:
            option = tied[0]
            reason = "DOMINANT_SUBTHRESHOLD_SIGNAL"

    return {
        "option": option,
        "reason": reason,
        "threshold": thr,
        "signals": {
            "more_policy": round(p_def, 6),
            "less_policy": round(p_ovr, 6),
            "more_auditors": round(a_gap, 6),
            "fewer_auditors": round(a_red, 6),
        },
        "active_axes": {
            "policy": policy_active,
            "auditors": auditor_active,
        },
    }


__all__ = [
    "HOLE_COMBO",
    "HOLE_FEWER_AUDITORS",
    "HOLE_LESS_POLICY",
    "HOLE_MORE_AUDITORS",
    "HOLE_MORE_POLICY",
    "HOLE_OPTIONS",
    "classify_hole",
    "is_in_fuzz_band",
]
