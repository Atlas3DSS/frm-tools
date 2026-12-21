"""Layer 0 Atomic: Exact single-step log-likelihood ratio, Wald SPRT boundary test, and Kelly bet factor.

Pure stdlib, deterministic, zero side effects.
"""
from __future__ import annotations

import math
from fractions import Fraction
from typing import Any

SPRT_ACCEPT_H1 = "ACCEPT_H1"
SPRT_ACCEPT_H0 = "ACCEPT_H0"
SPRT_CONTINUE = "CONTINUE"


def _req_prob(val: Any, name: str, *, strict_open: bool = True) -> float:
    if isinstance(val, bool) or not isinstance(val, (int, float)):
        raise ValueError(f"{name} must be finite float, got {val!r}")
    f = float(val)
    if not math.isfinite(f):
        raise ValueError(f"{name} must be finite, got {val!r}")
    if strict_open:
        if not (0.0 < f < 1.0):
            raise ValueError(f"{name} must be in (0, 1), got {f}")
    else:
        if not (0.0 <= f <= 1.0):
            raise ValueError(f"{name} must be in [0, 1], got {f}")
    return f


def _req_finite(val: Any, name: str) -> float:
    if isinstance(val, bool) or not isinstance(val, (int, float)):
        raise ValueError(f"{name} must be finite number, got {val!r}")
    f = float(val)
    if not math.isfinite(f):
        raise ValueError(f"{name} must be finite, got {val!r}")
    return f


def llr_bernoulli(x: int, p0: float, p1: float) -> float:
    """Exact single-step log-likelihood ratio log(P(x|p1) / P(x|p0)) in nats for x in {0, 1}."""
    if type(x) is not int or x not in (0, 1):
        raise ValueError(f"x must be binary int 0 or 1, got {x!r}")
    fp0 = _req_prob(p0, "p0", strict_open=True)
    fp1 = _req_prob(p1, "p1", strict_open=True)
    if x == 1:
        return math.log(fp1) - math.log(fp0)
    return math.log(1.0 - fp1) - math.log(1.0 - fp0)


def llr_gaussian_mean(x: float, mu0: float, mu1: float, sigma: float) -> float:
    """Exact single-step Gaussian LLR log(N(x|mu1, sigma^2) / N(x|mu0, sigma^2)) in nats."""
    fx = _req_finite(x, "x")
    fmu0 = _req_finite(mu0, "mu0")
    fmu1 = _req_finite(mu1, "mu1")
    fsig = _req_finite(sigma, "sigma")
    if fsig <= 0.0:
        raise ValueError(f"sigma must be > 0, got {fsig}")
    return ((fmu1 - fmu0) / (fsig * fsig)) * (fx - 0.5 * (fmu0 + fmu1))


def sprt_thresholds(alpha: float, beta: float) -> dict[str, float]:
    """Compute exact Wald SPRT log-boundaries log_A = log((1-beta)/alpha) and log_B = log(beta/(1-alpha))."""
    fa = _req_prob(alpha, "alpha", strict_open=True)
    fb = _req_prob(beta, "beta", strict_open=True)
    if fa + fb >= 1.0:
        raise ValueError(f"alpha + beta must be < 1.0 for non-degenerate SPRT (got {fa + fb})")
    upper = (1.0 - fb) / fa
    lower = fb / (1.0 - fa)
    return {
        "alpha": fa,
        "beta": fb,
        "upper_ratio_A": upper,
        "lower_ratio_B": lower,
        "log_upper_A": math.log(upper),
        "log_lower_B": math.log(lower),
    }


def sprt_decision(cumulative_llr: float, log_lower_b: float, log_upper_a: float) -> str:
    """Single-step Wald SPRT boundary test against [log_lower_b, log_upper_a]."""
    llr = _req_finite(cumulative_llr, "cumulative_llr")
    lo = _req_finite(log_lower_b, "log_lower_b")
    hi = _req_finite(log_upper_a, "log_upper_a")
    if hi <= lo:
        raise ValueError(f"log_upper_a ({hi}) must be > log_lower_b ({lo})")
    if llr >= hi:
        return SPRT_ACCEPT_H1
    if llr <= lo:
        return SPRT_ACCEPT_H0
    return SPRT_CONTINUE


def kelly_bet_factor(
    step_index: int,
    prior_successes: int,
    outcome: int,
    *,
    kelly_fraction: float = 0.5,
) -> Fraction:
    """Exact single-step predictable fractional-Kelly martingale multiplier.

    Matches frm_ratchet.martingale_bet_evalue step factor:
      lam = min(19/10, kelly_fraction * max(0, (s_prev + 1)/(idx + 2) - 1/2) * 4)
      factor = 1 + lam * (outcome - 1/2)
    """
    if type(step_index) is not int or step_index < 0:
        raise ValueError(f"step_index must be int >= 0, got {step_index!r}")
    if type(prior_successes) is not int or not (0 <= prior_successes <= step_index):
        raise ValueError(
            f"prior_successes must be int in [0, {step_index}], got {prior_successes!r}"
        )
    if type(outcome) is not int or outcome not in (0, 1):
        raise ValueError(f"outcome must be binary int 0 or 1, got {outcome!r}")
    kf = _req_finite(kelly_fraction, "kelly_fraction")
    if not (0.0 < kf <= 0.5):
        raise ValueError(f"kelly_fraction must be in (0, 0.5], got {kf}")
    kf_frac = Fraction(kf)
    edge = max(Fraction(0), Fraction(prior_successes + 1, step_index + 2) - Fraction(1, 2))
    lam = min(Fraction(19, 10), kf_frac * edge * 4)
    return Fraction(1) + lam * (Fraction(outcome) - Fraction(1, 2))


__all__ = [
    "SPRT_ACCEPT_H0",
    "SPRT_ACCEPT_H1",
    "SPRT_CONTINUE",
    "kelly_bet_factor",
    "llr_bernoulli",
    "llr_gaussian_mean",
    "sprt_decision",
    "sprt_thresholds",
]
