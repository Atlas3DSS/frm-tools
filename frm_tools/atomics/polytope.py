"""Layer 0 Atomic: Single half-space nogood cut evaluation, feasibility bit, and Chebyshev margin.

Pure stdlib, deterministic, zero side effects.
Half-space convention: a . x <= b is feasible (slack = b - a . x >= 0).
"""
from __future__ import annotations

import math
from collections.abc import Sequence
from fractions import Fraction
from typing import Any


def _to_fraction(val: Any, label: str) -> Fraction:
    if isinstance(val, bool):
        raise ValueError(f"{label} must not be bool")
    if isinstance(val, Fraction):
        return val
    if isinstance(val, int):
        return Fraction(val)
    if isinstance(val, float):
        if not math.isfinite(val):
            raise ValueError(f"{label} must be finite, got {val!r}")
        return Fraction(val)
    raise ValueError(f"{label} must be int, float, or Fraction, got {type(val).__name__}")


def _to_frac_vec(vec: Any, name: str) -> list[Fraction]:
    if isinstance(vec, (str, bytes)) or not isinstance(vec, Sequence) or len(vec) == 0:
        raise ValueError(f"{name} must be a non-empty numeric sequence")
    return [_to_fraction(v, f"{name}[{i}]") for i, v in enumerate(vec)]


def dot_exact(a: Sequence[int | float | Fraction], x: Sequence[int | float | Fraction]) -> Fraction:
    """Compute exact rational inner product a . x."""
    fa = _to_frac_vec(a, "a")
    fx = _to_frac_vec(x, "x")
    if len(fa) != len(fx):
        raise ValueError(f"Dimension mismatch: len(a)={len(fa)} != len(x)={len(fx)}")
    return sum((ai * xi for ai, xi in zip(fa, fx)), Fraction(0))


def l2_norm(a: Sequence[int | float | Fraction]) -> float:
    """Compute scale-safe Euclidean L2 norm ||a||_2."""
    fa = _to_frac_vec(a, "a")
    return math.hypot(*(float(v) for v in fa))


def feasibility_bit(
    a: Sequence[int | float | Fraction],
    b: int | float | Fraction,
    x: Sequence[int | float | Fraction],
) -> int:
    """Return 1 iff x satisfies the half-space cut a . x <= b, else 0."""
    rhs = _to_fraction(b, "b")
    return 1 if dot_exact(a, x) <= rhs else 0


def chebyshev_margin(
    a: Sequence[int | float | Fraction],
    b: int | float | Fraction,
    x: Sequence[int | float | Fraction],
) -> float:
    """Signed Euclidean distance (b - a . x) / ||a||_2 to the cut boundary.

    Positive strictly inside, 0.0 on the boundary, negative when violated.
    Raises ValueError if ||a||_2 == 0.
    """
    rhs = _to_fraction(b, "b")
    norm_a = l2_norm(a)
    if norm_a == 0.0:
        raise ValueError("Half-space normal vector a must be non-zero")
    slack = rhs - dot_exact(a, x)
    return float(slack) / norm_a


def evaluate_halfspace(
    a: Sequence[int | float | Fraction],
    b: int | float | Fraction,
    x: Sequence[int | float | Fraction],
) -> dict[str, Any]:
    """Evaluate single half-space nogood cut a . x <= b with exact slack and Chebyshev margin."""
    rhs = _to_fraction(b, "b")
    dot_val = dot_exact(a, x)
    slack = rhs - dot_val
    norm_a = l2_norm(a)
    if norm_a == 0.0:
        raise ValueError("Half-space normal vector a must be non-zero")
    feasible = slack >= 0
    margin = float(slack) / norm_a
    return {
        "feasible": feasible,
        "feasibility_bit": 1 if feasible else 0,
        "dot_value": float(dot_val),
        "rhs": float(rhs),
        "slack": float(slack),
        "slack_exact": f"{slack.numerator}/{slack.denominator}",
        "norm_a": norm_a,
        "chebyshev_margin": margin,
    }


__all__ = [
    "chebyshev_margin",
    "dot_exact",
    "evaluate_halfspace",
    "feasibility_bit",
    "l2_norm",
]
