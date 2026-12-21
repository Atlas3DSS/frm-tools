"""Layer 1 Functional: Sequential Wald SPRT, Kelly e-process, and exact McNemar-Holm family screen.

Strictly composed from Layer 0 atomics: wald, statistics.
"""
from __future__ import annotations

from collections.abc import Mapping, Sequence
from fractions import Fraction
from typing import Any

from frm_tools.atomics.statistics import (
    exact_mcnemar_fraction,
    holm_step_cutoff,
    russo_zou_floor,
)
from frm_tools.atomics.wald import (
    SPRT_CONTINUE,
    kelly_bet_factor,
    llr_bernoulli,
    sprt_decision,
    sprt_thresholds,
)


def run_wald_sprt(
    observations: Sequence[int],
    *,
    p0: float,
    p1: float,
    alpha: float = 0.05,
    beta: float = 0.05,
) -> dict[str, Any]:
    """Execute sequential Wald SPRT over binary observations using Layer 0 wald atomics."""
    if isinstance(observations, (str, bytes)):
        raise ValueError("observations must be a sequence of binary ints")
    bounds = sprt_thresholds(alpha, beta)
    lo = bounds["log_lower_B"]
    hi = bounds["log_upper_A"]

    cum_llr = 0.0
    decision = SPRT_CONTINUE
    stopped_at: int | None = None
    trace: list[dict[str, Any]] = []

    for step, x in enumerate(observations, start=1):
        inc = llr_bernoulli(x, p0, p1)
        cum_llr += inc
        decision = sprt_decision(cum_llr, lo, hi)
        trace.append({
            "step": step,
            "x": x,
            "step_llr": round(inc, 8),
            "cumulative_llr": round(cum_llr, 8),
            "decision": decision,
        })
        if decision != SPRT_CONTINUE:
            stopped_at = step
            break

    return {
        "schema": "frm_wald_sprt/v1",
        "decision": decision,
        "stopped_at": stopped_at,
        "observations_used": len(trace),
        "cumulative_llr": cum_llr,
        "bounds": bounds,
        "trace": trace,
        "certifies_zero_unknowns": False,
    }


def run_kelly_eprocess(
    ordered_discordant: Sequence[int],
    *,
    alpha: Fraction = Fraction(1, 20),
    kelly_fraction: float = 0.5,
    two_sided_split: bool = True,
) -> dict[str, Any]:
    """Compose Layer 0 kelly_bet_factor into an exact rational predictable e-process."""
    if isinstance(ordered_discordant, (str, bytes)):
        raise ValueError("ordered_discordant must be a sequence of binary ints")
    if not isinstance(alpha, Fraction) or not (Fraction(0) < alpha < Fraction(1)):
        raise ValueError(f"alpha must be Fraction in (0, 1), got {alpha!r}")
    if type(two_sided_split) is not bool:
        raise ValueError("two_sided_split must be strict bool")

    threshold = (Fraction(2) / alpha) if two_sided_split else (Fraction(1) / alpha)
    wealth = Fraction(1)
    max_wealth = Fraction(1)
    prior_s = 0
    for idx, x in enumerate(ordered_discordant):
        fac = kelly_bet_factor(idx, prior_s, x, kelly_fraction=kelly_fraction)
        wealth *= fac
        if wealth > max_wealth:
            max_wealth = wealth
        prior_s += x

    return {
        "schema": "frm_kelly_eprocess/v1",
        "n_discordant": len(ordered_discordant),
        "kelly_fraction": kelly_fraction,
        "two_sided_split": two_sided_split,
        "threshold": f"{threshold.numerator}/{threshold.denominator}",
        "final_wealth": float(wealth),
        "max_wealth": float(max_wealth),
        "rejects_null": bool(max_wealth >= threshold),
        "certifies_zero_unknowns": False,
    }


def evaluate_mcnemar_holm_family(
    arm_counts: Mapping[str, Mapping[str, int]],
    *,
    alpha: Fraction = Fraction(1, 20),
    family_size: int | None = None,
    info_budget: float = 0.0,
    width: int = 1,
    units: str = "bits",
) -> dict[str, Any]:
    """Compose exact McNemar, Holm step-down, and Russo-Zou floor across an arm family."""
    if not isinstance(arm_counts, Mapping) or not arm_counts:
        raise ValueError("arm_counts must be a non-empty mapping of arm_id -> {n, pos, neg}")
    m = family_size if family_size is not None else len(arm_counts)
    if type(m) is not int or m < len(arm_counts):
        raise ValueError(f"family_size ({m}) must be int >= len(arm_counts) ({len(arm_counts)})")

    rows: list[dict[str, Any]] = []
    for arm_id in sorted(arm_counts):
        spec = arm_counts[arm_id]
        n = spec["n"]
        pos = spec["pos"]
        neg = spec["neg"]
        if type(n) is not int or n < 1 or pos + neg > n:
            raise ValueError(f"Invalid counts for arm {arm_id!r}: {spec!r}")
        p_frac = exact_mcnemar_fraction(pos, neg)
        rz = russo_zou_floor(n, info_budget, width=width, units=units)
        delta = (pos - neg) / float(n)
        rows.append({
            "arm_id": arm_id,
            "n": n,
            "pos": pos,
            "neg": neg,
            "delta": delta,
            "p_frac": p_frac,
            "russo_zou_floor": rz,
            "russo_zou_cleared": delta >= rz and delta > 0.0,
        })

    rows.sort(key=lambda r: (r["p_frac"], r["arm_id"]))
    still_rejecting = True
    arms_out: dict[str, dict[str, Any]] = {}
    for rank, row in enumerate(rows):
        cutoff = holm_step_cutoff(alpha, m, rank)
        holm_sig = still_rejecting and (row["p_frac"] <= cutoff)
        if not holm_sig:
            still_rejecting = False
        arms_out[row["arm_id"]] = {
            "rank": rank,
            "n": row["n"],
            "pos": row["pos"],
            "neg": row["neg"],
            "delta": row["delta"],
            "p_exact": f"{row['p_frac'].numerator}/{row['p_frac'].denominator}",
            "p_value": float(row["p_frac"]),
            "holm_cutoff": f"{cutoff.numerator}/{cutoff.denominator}",
            "holm_significant": holm_sig,
            "russo_zou_floor": row["russo_zou_floor"],
            "russo_zou_cleared": row["russo_zou_cleared"],
            "survived": bool(holm_sig and row["russo_zou_cleared"]),
        }

    return {
        "schema": "frm_mcnemar_holm_family/v1",
        "family_size": m,
        "alpha": f"{alpha.numerator}/{alpha.denominator}",
        "info_budget": info_budget,
        "units": units,
        "width": width,
        "arms": arms_out,
        "certifies_zero_unknowns": False,
    }


__all__ = [
    "evaluate_mcnemar_holm_family",
    "run_kelly_eprocess",
    "run_wald_sprt",
]
