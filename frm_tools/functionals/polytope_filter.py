"""Layer 1 Functional: H-to-V nogood polytope filter and Chebyshev margin ranking.

Strictly composed from Layer 0 atomics: polytope, simplex.
"""
from __future__ import annotations

from collections.abc import Mapping, Sequence
from fractions import Fraction
from typing import Any

from frm_tools.atomics.polytope import evaluate_halfspace
from frm_tools.atomics.simplex import check_simplex_conservation


def filter_nogood_polytope(
    candidates: Sequence[Sequence[int | float | Fraction]],
    halfspaces: Sequence[Mapping[str, Any]],
    *,
    require_simplex: bool = False,
    simplex_exact_sum: bool = False,
) -> dict[str, Any]:
    """Filter candidate points against an H-representation of nogood half-space cuts a . x <= b.

    Each halfspace mapping requires keys:
      - 'a': normal vector sequence
      - 'b': scalar upper bound
      - optional 'cut_id': string identifier
    """
    if isinstance(candidates, (str, bytes)):
        raise ValueError("candidates must be a sequence of numeric vectors")
    if isinstance(halfspaces, (str, bytes)):
        raise ValueError("halfspaces must be a sequence of half-space specs")

    surviving: list[dict[str, Any]] = []
    eliminated: list[dict[str, Any]] = []

    for c_idx, point in enumerate(candidates):
        violated_cuts: list[str] = []
        margins: list[float] = []
        simplex_res: dict[str, Any] | None = None

        if require_simplex:
            simplex_res = check_simplex_conservation(
                [float(v) for v in point],
                exact_sum=simplex_exact_sum,
            )
            if not simplex_res["conserved"]:
                violated_cuts.append("SIMPLEX_CONSERVATION")

        for h_idx, hs in enumerate(halfspaces):
            if not isinstance(hs, Mapping) or "a" not in hs or "b" not in hs:
                raise ValueError(f"halfspaces[{h_idx}] must be mapping with 'a' and 'b'")
            cut_id = str(hs.get("cut_id", f"cut_{h_idx}"))
            ev = evaluate_halfspace(hs["a"], hs["b"], point)
            margins.append(ev["chebyshev_margin"])
            if not ev["feasible"]:
                violated_cuts.append(cut_id)

        min_margin = min(margins) if margins else 0.0
        entry = {
            "candidate_index": c_idx,
            "point": [float(v) for v in point],
            "feasible": len(violated_cuts) == 0,
            "min_chebyshev_margin": min_margin,
            "violated_cuts": violated_cuts,
        }
        if simplex_res is not None:
            entry["simplex"] = simplex_res

        if entry["feasible"]:
            surviving.append(entry)
        else:
            eliminated.append(entry)

    return {
        "schema": "frm_polytope_filter/v1",
        "total_candidates": len(candidates),
        "halfspace_count": len(halfspaces),
        "surviving_count": len(surviving),
        "eliminated_count": len(eliminated),
        "surviving": surviving,
        "eliminated": eliminated,
        "certifies_zero_unknowns": False,
    }


def chebyshev_center_rank(
    candidates: Sequence[Sequence[int | float | Fraction]],
    halfspaces: Sequence[Mapping[str, Any]],
    *,
    require_simplex: bool = False,
) -> list[dict[str, Any]]:
    """Rank surviving feasible candidates descending by minimum Chebyshev margin."""
    res = filter_nogood_polytope(candidates, halfspaces, require_simplex=require_simplex)
    ranked = sorted(
        res["surviving"],
        key=lambda r: (-r["min_chebyshev_margin"], r["candidate_index"]),
    )
    return ranked


__all__ = [
    "chebyshev_center_rank",
    "filter_nogood_polytope",
]
