"""Layer 0 Atomic: Simplex projection, sum(w) <= 1 norm conservation, and L2 spherical blend check.

Pure stdlib, deterministic, zero side effects.
"""
from __future__ import annotations

import math
from collections.abc import Sequence
from typing import Any


def _to_float_vec(vec: Any, name: str) -> list[float]:
    if isinstance(vec, (str, bytes)) or not isinstance(vec, Sequence) or len(vec) == 0:
        raise ValueError(f"{name} must be a non-empty numeric sequence")
    out: list[float] = []
    for i, v in enumerate(vec):
        if isinstance(v, bool) or not isinstance(v, (int, float)):
            raise ValueError(f"{name}[{i}] must be int or float, got {type(v).__name__}")
        f = float(v)
        if not math.isfinite(f):
            raise ValueError(f"{name}[{i}] must be finite, got {v!r}")
        out.append(f)
    return out


def _req_finite_float(val: Any, name: str) -> float:
    if isinstance(val, bool) or not isinstance(val, (int, float)):
        raise ValueError(f"{name} must be finite number, got {val!r}")
    f = float(val)
    if not math.isfinite(f):
        raise ValueError(f"{name} must be finite, got {val!r}")
    return f


def check_simplex_conservation(
    weights: Sequence[int | float],
    *,
    radius: float = 1.0,
    exact_sum: bool = False,
    tol: float = 1e-12,
) -> dict[str, Any]:
    """Verify non-negativity w_i >= 0 and simplex norm conservation sum(w) <= radius."""
    ws = _to_float_vec(weights, "weights")
    rad = _req_finite_float(radius, "radius")
    eps = _req_finite_float(tol, "tol")
    if rad <= 0.0:
        raise ValueError(f"radius must be > 0, got {rad}")
    if eps < 0.0:
        raise ValueError(f"tol must be >= 0, got {eps}")
    if type(exact_sum) is not bool:
        raise ValueError("exact_sum must be strict bool")

    total = math.fsum(ws)
    min_w = min(ws)
    nonneg_ok = min_w >= -eps
    sum_ok = (abs(total - rad) <= eps) if exact_sum else (total <= rad + eps)
    return {
        "conserved": bool(nonneg_ok and sum_ok),
        "nonnegative": bool(nonneg_ok),
        "sum_within_bound": bool(sum_ok),
        "weight_sum": total,
        "radius": rad,
        "slack": rad - total,
        "min_weight": min_w,
        "exact_sum": exact_sum,
    }


def project_simplex(
    values: Sequence[int | float],
    *,
    radius: float = 1.0,
    exact_sum: bool = False,
) -> list[float]:
    """Euclidean projection onto {w >= 0 : sum(w) <= radius} (or == radius if exact_sum=True).

    Uses Duchi et al. (2008) O(n log n) exact projection onto the scaled probability simplex.
    """
    vs = _to_float_vec(values, "values")
    rad = _req_finite_float(radius, "radius")
    if rad <= 0.0:
        raise ValueError(f"radius must be > 0, got {rad}")
    if type(exact_sum) is not bool:
        raise ValueError("exact_sum must be strict bool")

    clamped = [v if v > 0.0 else 0.0 for v in vs]
    if not exact_sum and math.fsum(clamped) <= rad:
        return clamped

    u = sorted(vs, reverse=True)
    cssv = 0.0
    rho = -1
    theta = 0.0
    for idx, ui in enumerate(u, start=1):
        cssv += ui
        cand = (cssv - rad) / idx
        if ui - cand > 0.0:
            rho = idx
            theta = cand
    if rho < 0:
        return [rad / len(vs)] * len(vs)
    return [v - theta if v - theta > 0.0 else 0.0 for v in vs]


def check_l2_norm_conservation(
    vec: Sequence[int | float],
    *,
    target_norm: float = 1.0,
    tol: float = 1e-9,
) -> dict[str, Any]:
    """Check whether ||vec||_2 is conserved within tol of target_norm."""
    vs = _to_float_vec(vec, "vec")
    tgt = _req_finite_float(target_norm, "target_norm")
    eps = _req_finite_float(tol, "tol")
    if tgt < 0.0 or eps < 0.0:
        raise ValueError("target_norm and tol must be >= 0")
    norm = math.hypot(*vs)
    drift = abs(norm - tgt)
    return {
        "conserved": bool(drift <= eps),
        "l2_norm": norm,
        "target_norm": tgt,
        "drift": drift,
        "tol": eps,
    }


def l2_spherical_blend(
    u: Sequence[int | float],
    v: Sequence[int | float],
    t: float,
) -> list[float]:
    """Geodesic SLERP on the unit L2 sphere between u and v at fraction t in [0, 1].

    Normalizes both inputs to unit L2 norm first; fails closed on zero-norm or antipodal pairs.
    """
    fu = _to_float_vec(u, "u")
    fv = _to_float_vec(v, "v")
    if len(fu) != len(fv):
        raise ValueError(f"Dimension mismatch: len(u)={len(fu)} != len(v)={len(fv)}")
    tf = _req_finite_float(t, "t")
    if not (0.0 <= tf <= 1.0):
        raise ValueError(f"Blend parameter t must be in [0, 1], got {tf}")

    nu = math.hypot(*fu)
    nv = math.hypot(*fv)
    if nu == 0.0 or nv == 0.0:
        raise ValueError("Cannot spherically blend zero-norm vector")
    eu = [x / nu for x in fu]
    ev = [y / nv for y in fv]
    dot = max(-1.0, min(1.0, math.fsum(a * b for a, b in zip(eu, ev))))

    if dot <= -1.0 + 1e-12:
        raise ValueError("Antipodal vectors have non-unique spherical geodesic")
    if dot >= 1.0 - 1e-12:
        lin = [(1.0 - tf) * a + tf * b for a, b in zip(eu, ev)]
        nl = math.hypot(*lin)
        return [c / nl for c in lin]

    omega = math.acos(dot)
    sin_omega = math.sin(omega)
    w0 = math.sin((1.0 - tf) * omega) / sin_omega
    w1 = math.sin(tf * omega) / sin_omega
    blended = [w0 * a + w1 * b for a, b in zip(eu, ev)]
    nb = math.hypot(*blended)
    return [c / nb for c in blended]


__all__ = [
    "check_l2_norm_conservation",
    "check_simplex_conservation",
    "l2_spherical_blend",
    "project_simplex",
]
