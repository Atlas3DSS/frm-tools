"""Layer 0 Atomic: Quotient projections, kernel equivalence ker(Pi), collision defect, and bit-stratum split.

Pure stdlib, deterministic, zero side effects.
"""
from __future__ import annotations

import math
from collections import Counter
from collections.abc import Callable, Hashable, Mapping, Sequence
from typing import Any


def _require_finite_nonneg(val: Any, name: str) -> float:
    if isinstance(val, bool) or not isinstance(val, (int, float)):
        raise ValueError(f"{name} must be finite non-negative number, got {val!r}")
    f = float(val)
    if not math.isfinite(f) or f < 0.0:
        raise ValueError(f"{name} must be finite >= 0, got {val!r}")
    return f


def quotient_project(
    items: Sequence[Any],
    projection_fn: Callable[[Any], Hashable],
) -> dict[Any, list[int]]:
    """Partition item indices 0..n-1 into fibers keyed by projection_fn(item)."""
    if isinstance(items, (str, bytes)):
        raise ValueError("items must be a non-string sequence")
    if not callable(projection_fn):
        raise ValueError("projection_fn must be callable")
    fibers: dict[Any, list[int]] = {}
    for idx, item in enumerate(items):
        key = projection_fn(item)
        fibers.setdefault(key, []).append(idx)
    return fibers


def kernel_equivalence(projected_keys: Sequence[Hashable]) -> dict[Any, list[int]]:
    """Compute exact kernel equivalence classes ker(Pi) from projected keys."""
    if isinstance(projected_keys, (str, bytes)):
        raise ValueError("projected_keys must be a non-string sequence")
    fibers: dict[Any, list[int]] = {}
    for idx, key in enumerate(projected_keys):
        fibers.setdefault(key, []).append(idx)
    return fibers


def collision_defect(
    projected_keys: Sequence[Hashable],
    labels: Sequence[Hashable],
) -> dict[str, Any]:
    """Compute exact kernel collision defect: same-fiber pairs that disagree on label.

    For fiber F with |F| = m and label counts c_y:
      - same_fiber_pairs(F) = m * (m - 1) // 2
      - concordant_pairs(F) = sum(c_y * (c_y - 1) // 2)
      - discordant_pairs(F) = same_fiber_pairs(F) - concordant_pairs(F)
    """
    if isinstance(projected_keys, (str, bytes)) or isinstance(labels, (str, bytes)):
        raise ValueError("projected_keys and labels must be non-string sequences")
    if len(projected_keys) != len(labels):
        raise ValueError(
            f"Length mismatch: projected_keys={len(projected_keys)} vs labels={len(labels)}"
        )
    fibers = kernel_equivalence(projected_keys)
    same_fiber_pairs = 0
    discordant_pairs = 0
    colliding_fibers: list[Any] = []
    for key, idxs in fibers.items():
        m = len(idxs)
        if m < 2:
            continue
        f_pairs = m * (m - 1) // 2
        same_fiber_pairs += f_pairs
        counts = Counter(labels[i] for i in idxs)
        concordant = sum(c * (c - 1) // 2 for c in counts.values())
        disc = f_pairs - concordant
        if disc > 0:
            discordant_pairs += disc
            colliding_fibers.append(key)
    defect_rate = (discordant_pairs / same_fiber_pairs) if same_fiber_pairs > 0 else 0.0
    return {
        "n_items": len(projected_keys),
        "n_fibers": len(fibers),
        "same_fiber_pairs": same_fiber_pairs,
        "discordant_pairs": discordant_pairs,
        "collision_defect_rate": defect_rate,
        "colliding_fiber_count": len(colliding_fibers),
        "colliding_fibers": colliding_fibers,
        "is_label_consistent": discordant_pairs == 0,
    }


def stratum_split(
    bit_values: Sequence[int | float],
    *,
    low_max: float = 4.0,
    high_max: float = 8.0,
) -> dict[str, Any]:
    """Split bit-depth values into 0-4 bit, 4-8 bit, and >8 bit strata.

    Strata:
      - stratum_0_4:   0 <= b <= low_max
      - stratum_4_8:   low_max < b <= high_max
      - stratum_over_8: b > high_max
    """
    if isinstance(bit_values, (str, bytes)):
        raise ValueError("bit_values must be a sequence of numbers")
    lo = _require_finite_nonneg(low_max, "low_max")
    hi = _require_finite_nonneg(high_max, "high_max")
    if hi <= lo:
        raise ValueError(f"high_max ({hi}) must be strictly greater than low_max ({lo})")

    s04: list[int] = []
    s48: list[int] = []
    sover: list[int] = []
    for idx, raw in enumerate(bit_values):
        b = _require_finite_nonneg(raw, f"bit_values[{idx}]")
        if b <= lo:
            s04.append(idx)
        elif b <= hi:
            s48.append(idx)
        else:
            sover.append(idx)

    total = len(bit_values)
    return {
        "total": total,
        "low_max_bits": lo,
        "high_max_bits": hi,
        "stratum_0_4": s04,
        "stratum_4_8": s48,
        "stratum_over_8": sover,
        "counts": {
            "stratum_0_4": len(s04),
            "stratum_4_8": len(s48),
            "stratum_over_8": len(sover),
        },
        "fractions": {
            "stratum_0_4": (len(s04) / total) if total else 0.0,
            "stratum_4_8": (len(s48) / total) if total else 0.0,
            "stratum_over_8": (len(sover) / total) if total else 0.0,
        },
    }


def fiber_entropy_bits(fibers: Mapping[Any, Sequence[Any]]) -> float:
    """Compute exact Shannon entropy H(Pi) in bits of a quotient fiber partition."""
    if not isinstance(fibers, Mapping):
        raise ValueError("fibers must be a mapping from fiber key to member sequence")
    sizes = [len(v) for v in fibers.values()]
    total = sum(sizes)
    if total == 0:
        return 0.0
    h = 0.0
    for sz in sizes:
        if sz > 0:
            p = sz / total
            h -= p * math.log2(p)
    return 0.0 if h == 0.0 else h


__all__ = [
    "collision_defect",
    "fiber_entropy_bits",
    "kernel_equivalence",
    "quotient_project",
    "stratum_split",
]
