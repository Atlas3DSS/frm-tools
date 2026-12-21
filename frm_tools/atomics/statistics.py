"""Layer 0 Atomic: Exact McNemar tail, Holm step threshold, Russo-Zou floor, AUROC, Pearson, Jaccard.

Pure stdlib, deterministic, zero side effects.
Extracts the pure mathematical primitives previously embedded inside frm_ratchet.py
and frm_experiment_gate.py, exposing explicit bits-vs-nats units for Russo-Zou.
"""
from __future__ import annotations

import math
import re
from collections.abc import Sequence
from fractions import Fraction
from typing import Any

_TOKEN_RE = re.compile(r"\w+|[+\-*/=<>^%]")


def _req_int(val: Any, name: str, *, lo: int | None = None) -> int:
    if type(val) is not int:
        raise ValueError(f"{name} must be strict int, got {val!r}")
    if lo is not None and val < lo:
        raise ValueError(f"{name} must be >= {lo}, got {val}")
    return val


def _req_finite(val: Any, name: str, *, non_neg: bool = False) -> float:
    if isinstance(val, bool) or not isinstance(val, (int, float)):
        raise ValueError(f"{name} must be finite number, got {val!r}")
    f = float(val)
    if not math.isfinite(f) or (non_neg and f < 0.0):
        raise ValueError(f"{name} must be finite{' >= 0' if non_neg else ''}, got {val!r}")
    return f


def exact_mcnemar_fraction(pos_flips: int, neg_flips: int, *, exact_cap: int = 10_000) -> Fraction:
    """Exact rational two-sided McNemar p-value for discordant count d = pos + neg <= exact_cap."""
    pos = _req_int(pos_flips, "pos_flips", lo=0)
    neg = _req_int(neg_flips, "neg_flips", lo=0)
    cap = _req_int(exact_cap, "exact_cap", lo=1)
    d = pos + neg
    if d > cap:
        raise ValueError(f"Discordant count d={d} exceeds exact_cap={cap}")
    if d == 0 or abs(pos - neg) <= 1:
        return Fraction(1, 1)
    k = min(pos, neg)
    term = total = 1
    for i in range(1, k + 1):
        term = (term * (d - i + 1)) // i
        total += term
    raw_num = 2 * total
    den = 1 << d
    if raw_num >= den:
        return Fraction(1, 1)
    return Fraction(raw_num, den)


def holm_step_cutoff(alpha: Fraction, family_size: int, rank: int) -> Fraction:
    """Exact rational Holm-Bonferroni threshold alpha / (family_size - rank) at 0-based rank."""
    if not isinstance(alpha, Fraction) or not (Fraction(0) < alpha < Fraction(1)):
        raise ValueError(f"alpha must be Fraction in (0, 1), got {alpha!r}")
    m = _req_int(family_size, "family_size", lo=1)
    r = _req_int(rank, "rank", lo=0)
    if r >= m:
        raise ValueError(f"rank ({r}) must be < family_size ({m})")
    return alpha / (m - r)


def russo_zou_floor(
    n: int,
    info_budget: float,
    *,
    width: int = 1,
    units: str = "bits",
) -> float:
    """Russo-Zou mutual-information expectation bias screen sqrt(2 * sigma^2 * I_nats / n).

    Explicitly separates bits vs nats to resolve the t=0 discrepancy between
    frm_ratchet.py (bits * ln(2)) and frm_experiment_gate.py (nats without ln(2)).
      - width=1 (verified shared control, bounded in [0, 1]): sigma = 1/2
      - width=2 (paired difference in [-1, 1]):               sigma = 1
    """
    ni = _req_int(n, "n", lo=1)
    ib = _req_finite(info_budget, "info_budget", non_neg=True)
    if type(width) is not int or width not in (1, 2):
        raise ValueError(f"width must be 1 or 2, got {width!r}")
    if units not in ("bits", "nats"):
        raise ValueError(f"units must be 'bits' or 'nats', got {units!r}")
    if ib == 0.0:
        return 0.0
    nats = ib * math.log(2.0) if units == "bits" else ib
    sigma = 0.5 if width == 1 else 1.0
    return sigma * math.sqrt(2.0 * nats / float(ni))


def exact_auroc(labels: Sequence[int], scores: Sequence[int | float]) -> float | None:
    """Exact tie-aware Mann-Whitney U AUROC (returns None if single class)."""
    if len(labels) != len(scores) or not labels:
        raise ValueError("labels and scores must be non-empty sequences of equal length")
    y = [_req_int(v, f"labels[{i}]", lo=0) for i, v in enumerate(labels)]
    if any(v not in (0, 1) for v in y):
        raise ValueError("labels must be binary 0/1 ints")
    s = [_req_finite(v, f"scores[{i}]") for i, v in enumerate(scores)]
    n_pos = sum(y)
    n_neg = len(y) - n_pos
    if n_pos == 0 or n_neg == 0:
        return None
    pairs = sorted(zip(s, y), key=lambda p: p[0])
    rank_sum = 0.0
    i = 0
    while i < len(pairs):
        j = i + 1
        while j < len(pairs) and pairs[j][0] == pairs[i][0]:
            j += 1
        avg_rank = (i + 1 + j) / 2.0
        rank_sum += sum(pairs[k][1] for k in range(i, j)) * avg_rank
        i = j
    return (rank_sum - n_pos * (n_pos + 1) / 2.0) / (n_pos * n_neg)


def exact_pearson(
    xs: Sequence[int | float | Fraction],
    ys: Sequence[int | float | Fraction],
) -> float:
    """Scale-invariant exact rational-centered Pearson correlation (zero overflow/underflow)."""
    if len(xs) != len(ys):
        raise ValueError("xs and ys must have equal length")
    n = len(xs)
    if n < 2:
        return 0.0

    def _to_f(v: Any, name: str) -> Fraction:
        if isinstance(v, bool):
            raise ValueError(f"{name} must not be bool")
        if isinstance(v, Fraction):
            return v
        if isinstance(v, int):
            return Fraction(v)
        if isinstance(v, float) and math.isfinite(v):
            return Fraction(v)
        raise ValueError(f"{name} must be finite number, got {v!r}")

    fx = [_to_f(v, f"xs[{i}]") for i, v in enumerate(xs)]
    fy = [_to_f(v, f"ys[{i}]") for i, v in enumerate(ys)]
    mx = sum(fx, Fraction(0)) / n
    my = sum(fy, Fraction(0)) / n
    dx = [v - mx for v in fx]
    dy = [v - my for v in fy]
    sx = max(abs(v) for v in dx)
    sy = max(abs(v) for v in dy)
    if sx == 0 or sy == 0:
        return 0.0
    ux = [v / sx for v in dx]
    uy = [v / sy for v in dy]
    num = float(sum(a * b for a, b in zip(ux, uy)))
    den = math.sqrt(float(sum(a * a for a in ux)) * float(sum(b * b for b in uy)))
    return max(-1.0, min(1.0, num / den))


def jaccard_ngrams(text_a: str, text_b: str, *, n: int = 5) -> float:
    """Exact token n-gram Jaccard similarity (falls back to 1-gram token sets when shorter than n)."""
    if not isinstance(text_a, str) or not isinstance(text_b, str):
        raise ValueError("text_a and text_b must be str")
    ni = _req_int(n, "n", lo=1)
    ta = _TOKEN_RE.findall(text_a.casefold())
    tb = _TOKEN_RE.findall(text_b.casefold())
    if not ta and not tb:
        return 1.0
    if not ta or not tb:
        return 0.0
    if len(ta) >= ni and len(tb) >= ni:
        sa = {tuple(ta[i : i + ni]) for i in range(len(ta) - ni + 1)}
        sb = {tuple(tb[i : i + ni]) for i in range(len(tb) - ni + 1)}
    else:
        sa = {(t,) for t in ta}
        sb = {(t,) for t in tb}
    inter = len(sa & sb)
    union = len(sa | sb)
    return inter / union if union else 0.0


__all__ = [
    "exact_auroc",
    "exact_mcnemar_fraction",
    "exact_pearson",
    "holm_step_cutoff",
    "jaccard_ngrams",
    "russo_zou_floor",
]
