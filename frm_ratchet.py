#!/usr/bin/env python3
"""FRM Tools — Falsifiable Research Methodology: Finite-Sample Falsification Ratchet & Two-Bucket Publisher.

Domain-agnostic, zero-dependency Python 3.10+ toolkit for iterative empirical testing under
finite sample and attention budgets:
  - Exact two-sided discrete binomial McNemar p-value on paired discordant outcomes (McNemar 1947),
    exact rational arithmetic up to 2,000 discordant pairs, cancellation-free Stirling/KL log-space
    recurrence in O(1) memory for 2,001..10^7, and O(1) continuity-corrected normal tail above 10^7.
  - Exact conservative 3-fold Union-Bound alpha-spending (`FOLD_ALPHA_BUDGET = {1: 0.001, 2: 0.014,
    3: 0.035}`, sum = 0.050) combined with step-down Holm-Bonferroni (Holm 1979) across the full
    pre-registered candidate family `m_total` (fixed-schedule arms only; optionally-stopped peek arms
    never enter fixed-schedule Holm step-down).
  - Russo-Zou mutual-information adaptive bias floor (Russo & Zou 2020) using paired-difference
    range width W = 2.0 (D_i in {-1, 0, +1}, floor = sqrt(2 * ln(2)) * sqrt(b / n)) by default,
    with opt-in `shared_fixed_control=True` (W = 1.0, floor = sqrt(ln(2) / 2) * sqrt(b / n))
    strictly when all arms compare against one fixed baseline on the same fixed dataset. Worst-case
    paired sampling SE is always 1.0 / sqrt(n).
  - Log-space directional predictable fractional-Kelly (<= 0.5 f*) betting e-process for anytime-valid
    unscheduled peeking (Ville 1939; Kelly 1956; Shafer 2021; Waudby-Smith & Ramdas 2024).
  - Blind SHA-256 pre-registration lock (`prereg`), atomic symlink-safe zero-discretion two-bucket
    publishing (`publish` -> `survived/` vs `context_failed_1x/` stamped `[x]` `1x`), and fail-closed
    full-bundle verification (`verify-bundle`).
"""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
from fractions import Fraction
import hashlib
import json
import math
import os
from pathlib import Path
import re
import secrets
from typing import Any


# Exact Union-Bound conservative OBF-shaped 3-fold alpha budget:
# 0.001 + 0.014 + 0.035 = 0.050 EXACTLY.
# Guarantees two-sided FWER <= 0.050 for ANY m_total >= 1 arms, ANY sample sizes n_1, n_2, n_3,
# and ANY fold dependence (cumulative, overlapping, or disjoint).
FOLD_ALPHA_BUDGET = {1: 0.001, 2: 0.014, 3: 0.035}
FRESH_DRAW_ALPHA = 0.05

CONTEXT_FAILED_1X_NOTE = (
    "Failed or remained inside the uncertainty floor in this specific tested context (1x). "
    "This does not prove universal impossibility: a different context or decomposed factor "
    "may succeed (De Morgan: not(A and B) = not(A) or not(B)), which cannot be known from here."
)
SURVIVED_SCOPE_NOTE = (
    "Cleared all hard invariants, exact step-down alpha-spending/Holm (or anytime e-process), "
    "and Russo-Zou floor in this tested context."
)

_CANDIDATE_ID_RE = re.compile(r"\A[A-Za-z0-9][A-Za-z0-9_-]{0,63}\Z")
_SHA256_HEX_RE = re.compile(r"\A[0-9a-f]{64}\Z")
_UTC_ISO_RE = re.compile(r"\A\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z\Z")
_ALLOWED_BATCH_KEYS = frozenset({"fold", "fresh_draw", "shared_fixed_control", "candidates"})
_ALLOWED_CANDIDATE_KEYS = frozenset({
    "id", "context", "n", "pos_flips", "neg_flips", "fold", "bits_leaked",
    "side_effect_drift", "max_side_effect_drift", "null_toggle_diff",
    "min_pos_neg_ratio", "unscheduled_peek", "unscheduled_outcomes",
})
_EXPECTED_PREREG_KEYS = frozenset({
    "schema", "frozen_utc", "title", "control_baseline", "max_side_effect_drift",
    "max_folds", "zero_discretion_publish", "failed_bucket_mark", "pass_criterion",
    "fail_criterion", "arms", "pre_registered_mechanistic_strata", "artifact_sha256_pins",
})
_MIN_SAFE_PROB = 1e-12
_MAX_SAFE_INT = 10**15
_O_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)


def _reject_non_rfc_json_constant(token: str) -> Any:
    raise ValueError(f"Non-standard JSON constant forbidden: {token!r}.")


def _reject_duplicate_json_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for k, v in pairs:
        if k in out:
            raise ValueError(f"Duplicate JSON object key forbidden: {k!r}.")
        out[k] = v
    return out


def _strict_json_loads(raw_text: str) -> Any:
    return json.loads(
        raw_text,
        parse_constant=_reject_non_rfc_json_constant,
        object_pairs_hook=_reject_duplicate_json_keys,
    )


def _strict_json_equal(a: Any, b: Any) -> bool:
    """Deep JSON equality enforcing exact Python types (prevents True == 1 / False == 0 confusion)."""
    if type(a) is not type(b):
        return False
    if isinstance(a, dict):
        if a.keys() != b.keys():
            return False
        return all(_strict_json_equal(a[k], b[k]) for k in a)
    if isinstance(a, list):
        if len(a) != len(b):
            return False
        return all(_strict_json_equal(x, y) for x, y in zip(a, b))
    if isinstance(a, float):
        return a == b and math.copysign(1.0, a) == math.copysign(1.0, b)
    return a == b


def _require_finite(name: str, val: Any) -> float:
    if isinstance(val, bool) or not isinstance(val, (int, float)):
        raise ValueError(f"{name} must be a finite number (not bool/str), got {val!r}.")
    try:
        fval = float(val)
    except OverflowError as exc:
        raise ValueError(f"{name} overflows float64: {val!r}.") from exc
    if not math.isfinite(fval):
        raise ValueError(f"{name} must be finite, got {val!r}.")
    return 0.0 if fval == 0.0 else fval


def _require_int(name: str, val: Any, *, max_abs: int = _MAX_SAFE_INT) -> int:
    if isinstance(val, bool) or not isinstance(val, int):
        raise ValueError(f"{name} must be an integer, got {val!r}.")
    if abs(val) > max_abs:
        raise ValueError(f"{name} ({val}) exceeds supported safe integer cap {max_abs}.")
    return val


def _require_bool(name: str, val: Any) -> bool:
    if not isinstance(val, bool):
        raise ValueError(f"{name} must be a strict boolean (True/False), got {val!r}.")
    return val


def _require_nonempty_str(name: str, val: Any) -> str:
    if not isinstance(val, str) or not val.strip():
        raise ValueError(f"{name} must be a non-empty string.")
    return val.strip()


def _safe_candidate_id(raw_id: Any) -> str:
    if not isinstance(raw_id, str) or not _CANDIDATE_ID_RE.match(raw_id):
        raise ValueError(
            f"Invalid candidate id {raw_id!r}: must match ^[A-Za-z0-9][A-Za-z0-9_-]{{0,63}}$."
        )
    return raw_id


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _escape_md_cell(text: Any) -> str:
    s = str(text)
    s = s.replace("\r", " ").replace("\n", " ")
    for old, new in (
        ("\\", "\\\\"),
        ("|", "\\|"),
        ("<", "&lt;"),
        (">", "&gt;"),
        ("`", "\\`"),
        ("[", "\\["),
        ("]", "\\]"),
        ("(", "\\("),
        (")", "\\)"),
    ):
        s = s.replace(old, new)
    return s.strip()


def _log_binom_half_pmf(n_d: int, k: int) -> float:
    """Cancellation-free log(C(n_d, k) * 2^(-n_d)) using exact KL deviance + Stirling series."""
    if k == 0 or k == n_d:
        return -n_d * math.log(2.0)
    if k < 50 or (n_d - k) < 50:
        return math.lgamma(n_d + 1) - math.lgamma(k + 1) - math.lgamma(n_d - k + 1) - n_d * math.log(2.0)
    u = (n_d - 2 * k) / n_d
    if abs(u) < 1e-4:
        u2 = u * u
        kl = u2 * (0.5 + u2 * (1.0 / 12.0 + u2 * (1.0 / 30.0 + u2 / 56.0)))
    else:
        p = k / n_d
        q = (n_d - k) / n_d
        kl = p * math.log1p(-u) + q * math.log1p(u)

    def _stirling_rem(x: float) -> float:
        inv = 1.0 / x
        return inv * (1.0 / 12.0 - (inv * inv) / 360.0)

    p = k / n_d
    q = (n_d - k) / n_d
    stirling_term = -0.5 * math.log(2.0 * math.pi * n_d * p * q)
    rem = _stirling_rem(float(n_d)) - _stirling_rem(float(k)) - _stirling_rem(float(n_d - k))
    return -n_d * kl + stirling_term + rem


def exact_mcnemar_p(pos_flips: int, neg_flips: int) -> float:
    """Exact discrete two-sided binomial McNemar p-value (McNemar 1947).

    Uses exact rational arithmetic (Fraction) for n_d <= 2000, cancellation-free Stirling/KL
    log-space recurrence in O(1) memory for 2000 < n_d <= 10^7, and O(1) continuity-corrected
    normal tail for 10^7 < n_d <= 10^15.
    """
    pos_flips = _require_int("pos_flips", pos_flips)
    neg_flips = _require_int("neg_flips", neg_flips)
    if pos_flips < 0 or neg_flips < 0:
        raise ValueError("Flip counts must be non-negative.")
    n_d = pos_flips + neg_flips
    if n_d > _MAX_SAFE_INT:
        raise ValueError(f"Discordant count n_d={n_d} exceeds supported safe integer cap {_MAX_SAFE_INT}.")
    if n_d == 0 or abs(pos_flips - neg_flips) <= 1:
        return 1.0

    k = min(pos_flips, neg_flips)
    if n_d <= 2000:
        num = sum(math.comb(n_d, i) for i in range(k + 1))
        return min(1.0, float(Fraction(2 * num, 1 << n_d)))

    if n_d > 10**7:
        z = (abs(pos_flips - neg_flips) - 1.0) / math.sqrt(float(n_d))
        if z <= 0.0:
            return 1.0
        return min(1.0, math.erfc(z / math.sqrt(2.0)))

    log_pk = _log_binom_half_pmf(n_d, k)
    if math.log(2.0) + log_pk + math.log(n_d) < -750.0:
        return 0.0

    ratio = 1.0
    ratio_sum = 1.0
    for i in range(k, 0, -1):
        ratio *= i / (n_d - i + 1)
        ratio_sum += ratio
        if ratio < 1e-18 * ratio_sum:
            break

    log_p = math.log(2.0) + log_pk + math.log(ratio_sum)
    if log_p >= 0.0:
        return 1.0
    if log_p < -745.1332191019412:
        return 0.0
    return min(1.0, math.exp(log_p))


def russo_zou_bias_floor(
    n: int,
    bits_leaked: float,
    *,
    shared_fixed_control: bool = False,
) -> float:
    """Russo-Zou upper bound on expected adaptive selection bias (Russo & Zou 2020).

    - Default (`shared_fixed_control=False`): paired differences D_i = X_treat - X_ctrl in {-1, 0, +1}
      have range width W = 2.0 -> Hoeffding sigma^2 = 1/n -> floor = sqrt(2 * ln(2)) * sqrt(b / n).
    - Opt-in (`shared_fixed_control=True`): valid ONLY when all candidate arms share one strictly
      fixed control on the same fixed dataset (independent of arm selection), so expected control
      error cancels and adaptive range is [0, 1] (W = 1.0) -> floor = sqrt(ln(2) / 2) * sqrt(b / n).
    """
    n = _require_int("n", n)
    b = _require_finite("bits_leaked", bits_leaked)
    shared = _require_bool("shared_fixed_control", shared_fixed_control)
    if n <= 0:
        raise ValueError("n must be positive.")
    if b < 0.0:
        raise ValueError("bits_leaked must be non-negative.")
    if b == 0.0:
        return 0.0
    # Compute sqrt(b / n) first to avoid intermediate float64 overflow at large b (e.g. 1e308)
    scale = math.sqrt(math.log(2.0) / 2.0) if shared else math.sqrt(2.0 * math.log(2.0))
    return scale * math.sqrt(b / float(n))


def holm_bonferroni(
    pvals: dict[str, float],
    alpha: float = 0.05,
    *,
    family_size: int | None = None,
) -> dict[str, dict[str, Any]]:
    """Exact step-down Holm-Bonferroni FWER control (Holm 1979) with optional fixed family_size >= len(pvals)."""
    alpha = _require_finite("alpha", alpha)
    if not (0.0 < alpha < 1.0):
        raise ValueError("alpha must lie strictly in (0, 1).")
    if not isinstance(pvals, dict):
        raise ValueError("pvals must be a dict.")

    if family_size is not None:
        m = _require_int("family_size", family_size)
        if m < len(pvals) or m < 0:
            raise ValueError(f"family_size ({m}) must be >= len(pvals) ({len(pvals)}) and non-negative.")
    else:
        m = len(pvals)

    if not pvals:
        return {}

    validated: list[tuple[str, float]] = []
    seen_keys: set[str] = set()
    for name, pv in pvals.items():
        if not isinstance(name, str) or not name:
            raise ValueError(f"pvals key must be a non-empty string, got {name!r}.")
        if name in seen_keys:
            raise ValueError(f"Duplicate pvals key: {name!r}.")
        seen_keys.add(name)
        fpv = _require_finite(f"pvals[{name!r}]", pv)
        if not (0.0 <= fpv <= 1.0):
            raise ValueError(f"p-value for {name!r} must lie in [0, 1], got {pv!r}.")
        validated.append((name, fpv))

    ordered = sorted(validated, key=lambda kv: (kv[1], kv[0]))
    out: dict[str, dict[str, Any]] = {}
    still_rejecting = True
    for rank, (name, pv) in enumerate(ordered):
        thresh = alpha / (m - rank)
        sig = still_rejecting and (pv <= thresh)
        if not sig:
            still_rejecting = False
        out[name] = {
            "p_exact": pv,
            "holm_cutoff": thresh,
            "significant": bool(sig),
        }
    return out


def fractional_kelly_betting_evalue(
    outcomes: list[int],
    null_p0: float = 0.5,
    kelly_fraction: float = 0.5,
    *,
    alpha: float = 0.05,
    two_sided_split: bool = True,
) -> dict[str, Any]:
    """Log-space directional predictable fractional-Kelly (<= 0.5 f*) betting e-process under H0: E[X] <= p0.

    - Strictly predictable (F_{t-1}-measurable) Laplace-smoothed edge estimate `p_hat` betting on
      the upper tail `E[X] > null_p0`.
    - Computed in log-space so arbitrarily long streaks never overflow float64 or JSON.
    - Default `two_sided_split=True` applies a conservative Bonferroni half-split (`alpha / 2`,
      requiring `E_t >= 2 / alpha`, i.e., 40.0 at `alpha = 0.05`) so the directional upper-tail bet
      stays FWER-aligned with two-sided paired testing.
    """
    null_p0 = _require_finite("null_p0", null_p0)
    kelly_fraction = _require_finite("kelly_fraction", kelly_fraction)
    alpha = _require_finite("alpha", alpha)
    two_sided_split = _require_bool("two_sided_split", two_sided_split)
    if not (_MIN_SAFE_PROB <= null_p0 <= 1.0 - _MIN_SAFE_PROB):
        raise ValueError(f"null_p0 must lie in [{_MIN_SAFE_PROB}, {1.0 - _MIN_SAFE_PROB}].")
    if not (0.0 < kelly_fraction <= 0.5):
        raise ValueError("kelly_fraction must lie in (0, 0.5] for finite-sample ruin protection.")
    if not (_MIN_SAFE_PROB <= alpha < 1.0):
        raise ValueError(f"alpha must lie in [{_MIN_SAFE_PROB}, 1.0).")
    if not isinstance(outcomes, list):
        raise ValueError("outcomes must be a list of strict integers 0 or 1.")

    log_wealth = 0.0
    max_log_wealth = 0.0
    s_prev = 0
    for t, x in enumerate(outcomes):
        if isinstance(x, bool) or not isinstance(x, int) or x not in (0, 1):
            raise ValueError(f"outcomes[{t}] must be strict integer 0 or 1, got {x!r}.")
        p_hat = (s_prev + 2.0 * null_p0) / (t + 2.0)
        edge = max(0.0, p_hat - null_p0)
        f_star = edge / (null_p0 * (1.0 - null_p0))
        lam = min(0.95 / null_p0, kelly_fraction * f_star)
        step_delta = lam * (x - null_p0)
        log_wealth += math.log1p(step_delta)
        if log_wealth > max_log_wealth:
            max_log_wealth = log_wealth
        s_prev += x

    threshold_e = (2.0 / alpha) if two_sided_split else (1.0 / alpha)
    log_threshold = math.log(threshold_e)
    rejects = max_log_wealth >= log_threshold
    ln10 = math.log(10.0)
    log10_final = round(log_wealth / ln10, 6)
    log10_max = round(max_log_wealth / ln10, 6)

    def _safe_exp(lv: float) -> float | None:
        return math.exp(lv) if lv <= 690.0 else None

    return {
        "n": len(outcomes),
        "alpha": alpha,
        "two_sided_split": two_sided_split,
        "direction": "upper_tail_E_X_gt_p0",
        "rejection_e_threshold": threshold_e,
        "log10_final_e": 0.0 if log10_final == 0.0 else log10_final,
        "max_log10_e": 0.0 if log10_max == 0.0 else log10_max,
        "final_e_value": _safe_exp(log_wealth),
        "max_e_value": _safe_exp(max_log_wealth),
        "rejects_null": bool(rejects),
        "kelly_fraction": kelly_fraction,
    }


def evaluate_ratchet(
    n: int,
    pos_flips: int,
    neg_flips: int,
    *,
    fold: int = 1,
    m_total_arms: int = 1,
    bits_leaked: float | None = None,
    shared_fixed_control: bool = False,
    fresh_draw: bool = False,
    side_effect_drift: float = 0.0,
    max_side_effect_drift: float = 0.05,
    null_toggle_diff: float = 0.0,
    min_pos_neg_ratio: float = 1.5,
    unscheduled_peek: bool = False,
    unscheduled_outcomes: list[int] | None = None,
    holm_cutoff_override: float | None = None,
    holm_sig_override: bool | None = None,
) -> dict[str, Any]:
    """Evaluate a bounded paired binary test against all FRM finite-sample and invariant gates.

    - `PASS_CONFIRMED` requires `fresh_draw=True`, `bits_charged == 0.0`, `m_total_arms == 1`, `n >= 500`,
      `unscheduled_peek=False`, and passing all hard invariants + exact McNemar at `FRESH_DRAW_ALPHA = 0.05`.
    - Adaptive folds (`fresh_draw=False`) can at most earn `PASS_SCREEN` (never `PASS_CONFIRMED`), using
      exact Union-Bound alpha budget `FOLD_ALPHA_BUDGET[fold]` + Holm-Bonferroni over `m_total_arms`
      and the Russo-Zou bias floor.
    - Worst-case paired sampling SE is always `1.0 / sqrt(n)` regardless of `shared_fixed_control`.
    """
    n = _require_int("n", n)
    pos_flips = _require_int("pos_flips", pos_flips)
    neg_flips = _require_int("neg_flips", neg_flips)
    fold = _require_int("fold", fold)
    m_total_arms = _require_int("m_total_arms", m_total_arms)
    shared = _require_bool("shared_fixed_control", shared_fixed_control)
    fresh = _require_bool("fresh_draw", fresh_draw)
    unscheduled = _require_bool("unscheduled_peek", unscheduled_peek)
    side_effect_drift = _require_finite("side_effect_drift", side_effect_drift)
    max_side_effect_drift = _require_finite("max_side_effect_drift", max_side_effect_drift)
    null_toggle_diff = _require_finite("null_toggle_diff", null_toggle_diff)
    min_ratio = _require_finite("min_pos_neg_ratio", min_pos_neg_ratio)

    if fold not in (1, 2, 3):
        raise ValueError("Hard fold cap violated: fold must be in {1, 2, 3}.")
    if n <= 0:
        raise ValueError("n must be positive.")
    if pos_flips < 0 or neg_flips < 0:
        raise ValueError("Flip counts must be non-negative.")
    if pos_flips + neg_flips > n:
        raise ValueError(f"Discordant flips ({pos_flips} + {neg_flips}) cannot exceed n ({n}).")
    if m_total_arms < 1:
        raise ValueError("m_total_arms must be >= 1.")
    if max_side_effect_drift < 0.0:
        raise ValueError("max_side_effect_drift must be non-negative.")
    if min_ratio < 0.0:
        raise ValueError("min_pos_neg_ratio must be non-negative.")
    if (not unscheduled) and (unscheduled_outcomes is not None):
        raise ValueError("unscheduled_outcomes may only be supplied when unscheduled_peek=True.")

    if fresh:
        if m_total_arms != 1:
            raise ValueError("0-bit fresh_draw confirmation requires m_total_arms == 1.")
        if bits_leaked is not None and _require_finite("bits_leaked", bits_leaked) != 0.0:
            raise ValueError("0-bit fresh_draw confirmation requires bits_leaked == 0.0.")
        b = 0.0
    else:
        min_bits = float(fold) + math.log2(m_total_arms)
        if bits_leaked is None:
            b = min_bits
        else:
            req_b = _require_finite("bits_leaked", bits_leaked)
            if req_b < 0.0:
                raise ValueError("bits_leaked must be non-negative.")
            if req_b < min_bits:
                raise ValueError(
                    f"bits_leaked ({req_b}) cannot be lower than minimum fold+arm leakage ({min_bits:.4f}) "
                    "unless fresh_draw=True."
                )
            b = req_b

    delta = (pos_flips - neg_flips) / float(n)
    p_exact = exact_mcnemar_p(pos_flips, neg_flips)
    base_alpha = FRESH_DRAW_ALPHA if fresh else FOLD_ALPHA_BUDGET[fold]
    per_arm_bonf_alpha = base_alpha / float(m_total_arms)

    if unscheduled:
        if holm_cutoff_override is not None or holm_sig_override is not None:
            raise ValueError("Fixed-schedule Holm overrides are forbidden when unscheduled_peek=True.")
        alpha_cutoff = per_arm_bonf_alpha
        clears_p = False
    else:
        if holm_cutoff_override is not None:
            alpha_cutoff = _require_finite("holm_cutoff_override", holm_cutoff_override)
            if not (0.0 < alpha_cutoff <= base_alpha + 1e-15):
                raise ValueError(f"holm_cutoff_override ({alpha_cutoff}) must lie in (0, {base_alpha}].")
        else:
            alpha_cutoff = per_arm_bonf_alpha

        if holm_sig_override is not None:
            clears_p = _require_bool("holm_sig_override", holm_sig_override)
            if clears_p and p_exact > alpha_cutoff:
                raise ValueError(
                    f"Inconsistent holm_sig_override=True when exact_mcnemar_p ({p_exact}) > alpha_cutoff ({alpha_cutoff})."
                )
        else:
            clears_p = p_exact <= alpha_cutoff

    rz_floor = russo_zou_bias_floor(n, b, shared_fixed_control=shared)
    worst_paired_se = 1.0 / math.sqrt(float(n))
    n_discordant = pos_flips + neg_flips

    hard_fails: list[str] = []
    warnings: list[str] = []
    if abs(side_effect_drift) > max_side_effect_drift:
        hard_fails.append(f"TWO_SIDED_INVARIANT_DRIFT: |drift|={abs(side_effect_drift):.6f} > {max_side_effect_drift:.6f}")
    if abs(null_toggle_diff) > 0.0:
        hard_fails.append(f"NULL_TOGGLE_NOT_EXACT: diff={null_toggle_diff}")
    if delta <= 0.0:
        hard_fails.append(f"NON_POSITIVE_NET_DELTA: pos_flips={pos_flips} <= neg_flips={neg_flips} (delta={delta:+.6f})")
    if neg_flips > 0 and min_ratio > 0.0 and (pos_flips / neg_flips) < min_ratio:
        warnings.append(
            f"HIGH_NEGATIVE_FLIP_RATIO: pos/neg={pos_flips / neg_flips:.3f} < {min_ratio:.3f} "
            f"(pos_flips={pos_flips}, neg_flips={neg_flips})"
        )
    if n < 500:
        warnings.append(
            f"SMALL_N_TYPE_M_WARNING: n={n} < 500 (worst paired SE={worst_paired_se:.4f}); discount observed magnitude "
            "against Type-M exaggeration until confirmed on a 0-bit fresh draw n>=500 (Gelman & Carlin 2014)."
        )
    if n_discordant < 500:
        warnings.append(
            f"SMALL_EVENT_COUNT_WARNING: discordant_events={n_discordant} < 500; early-stopped or small-event "
            "effect magnitudes can be substantially inflated (Bassler et al. 2010)."
        )

    bet_summary: dict[str, Any] | None = None
    if unscheduled:
        if unscheduled_outcomes is not None:
            bet_summary = fractional_kelly_betting_evalue(
                unscheduled_outcomes,
                null_p0=0.5,
                kelly_fraction=0.5,
                alpha=alpha_cutoff,
                two_sided_split=True,
            )
            if sum(unscheduled_outcomes) != pos_flips or (len(unscheduled_outcomes) - sum(unscheduled_outcomes)) != neg_flips:
                raise ValueError(
                    "unscheduled_outcomes discordant counts must match pos_flips (1s) and neg_flips (0s)."
                )
            clears_stat = bool(bet_summary["rejects_null"])
        else:
            clears_stat = False
            warnings.append(
                "UNSCHEDULED_PEEK_WITHOUT_EPROCESS: fixed-schedule alpha cutoffs are invalid under unscheduled "
                "peeking; supply sequential discordant `unscheduled_outcomes` for fractional-Kelly e-process."
            )
    else:
        clears_stat = clears_p

    clears_rz = delta >= rz_floor
    if hard_fails:
        verdict = "FAIL"
    elif clears_stat and clears_rz:
        if fresh and n >= 500 and b == 0.0 and m_total_arms == 1 and not unscheduled:
            verdict = "PASS_CONFIRMED"
        else:
            verdict = "PASS_SCREEN"
            if fresh and n < 500:
                warnings.append("FRESH_DRAW_BELOW_500: requires n >= 500 to promote from PASS_SCREEN to PASS_CONFIRMED.")
            if fresh and unscheduled:
                warnings.append("FRESH_DRAW_UNSCHEDULED_PEEK_DOWNGRADE: unscheduled_peek=True prevents promotion to PASS_CONFIRMED.")
    else:
        verdict = "IN_THE_FUZZ"

    bucket = "SURVIVED" if verdict in ("PASS_SCREEN", "PASS_CONFIRMED") else "CONTEXT_FAILED_1X"
    return {
        "verdict": verdict,
        "bucket": bucket,
        "mark": "" if bucket == "SURVIVED" else "[x]",
        "x_count": 0 if bucket == "SURVIVED" else 1,
        "n": n,
        "fold": fold,
        "fresh_draw": fresh,
        "shared_fixed_control": shared,
        "m_total_arms": m_total_arms,
        "pos_flips": pos_flips,
        "neg_flips": neg_flips,
        "discordant_events": n_discordant,
        "net_delta": delta,
        "exact_mcnemar_p": p_exact,
        "alpha_cutoff": alpha_cutoff,
        "clears_stat_gate": clears_stat,
        "bits_charged": b,
        "russo_zou_bias_floor": rz_floor,
        "clears_russo_zou_floor": clears_rz,
        "worst_case_paired_se": worst_paired_se,
        "side_effect_drift": side_effect_drift,
        "max_side_effect_drift": max_side_effect_drift,
        "null_toggle_diff": null_toggle_diff,
        "min_pos_neg_ratio": min_ratio,
        "unscheduled_peek": unscheduled,
        "unscheduled_eprocess": bet_summary,
        "hard_fails": hard_fails,
        "warnings": warnings,
    }


def _atomic_write_bytes(target: Path, payload: bytes) -> None:
    """TOCTOU-safe, symlink-refusing atomic file write that cleans up on any error."""
    if target.is_symlink():
        raise ValueError(f"Refusing to write through symlink: {target}")
    if target.exists() and not target.is_file():
        raise ValueError(f"Refusing to overwrite non-regular path: {target}")
    tmp = target.parent / f".{target.name}.tmp.{os.getpid()}.{secrets.token_hex(8)}"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | _O_NOFOLLOW, 0o644)
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(payload)
            fh.flush()
        os.chmod(tmp, 0o644)
        os.replace(tmp, target)
    except Exception:
        try:
            tmp.unlink(missing_ok=True)
        except OSError:
            pass
        raise


def _validate_prereg(prereg_doc: Any) -> dict[str, Any]:
    """Strictly validate full 13-key prereg schema and locked policy fields (publish_bundle and verify_bundle)."""
    if not isinstance(prereg_doc, dict) or prereg_doc.get("schema") != "frm_tools_prereg/v3":
        raise ValueError("prereg file must be a JSON object with schema 'frm_tools_prereg/v3'.")
    if set(prereg_doc.keys()) != _EXPECTED_PREREG_KEYS:
        missing = sorted(_EXPECTED_PREREG_KEYS - set(prereg_doc.keys()))
        extra = sorted(set(prereg_doc.keys()) - _EXPECTED_PREREG_KEYS)
        raise ValueError(f"prereg keys mismatch (missing={missing}, unexpected={extra}).")
    frozen_utc = prereg_doc.get("frozen_utc")
    if not isinstance(frozen_utc, str) or not _UTC_ISO_RE.match(frozen_utc):
        raise ValueError(f"prereg.frozen_utc must match YYYY-MM-DDTHH:MM:SSZ, got {frozen_utc!r}.")
    try:
        datetime.strptime(frozen_utc, "%Y-%m-%dT%H:%M:%SZ")
    except ValueError as exc:
        raise ValueError(f"prereg.frozen_utc is not a valid calendar UTC timestamp: {frozen_utc!r}.") from exc
    clean_title = _require_nonempty_str("prereg.title", prereg_doc.get("title"))
    clean_control = _safe_candidate_id(prereg_doc.get("control_baseline"))
    locked_max_drift = _require_finite("prereg.max_side_effect_drift", prereg_doc.get("max_side_effect_drift"))
    if locked_max_drift < 0.0:
        raise ValueError("prereg.max_side_effect_drift must be non-negative.")
    if prereg_doc.get("zero_discretion_publish") is not True:
        raise ValueError("prereg.zero_discretion_publish must be strictly True.")
    if type(prereg_doc.get("max_folds")) is not int or prereg_doc.get("max_folds") != 3:
        raise ValueError("prereg.max_folds must be integer 3.")
    if prereg_doc.get("failed_bucket_mark") != "[x]":
        raise ValueError("prereg.failed_bucket_mark must be '[x]'.")
    _require_nonempty_str("prereg.pass_criterion", prereg_doc.get("pass_criterion"))
    _require_nonempty_str("prereg.fail_criterion", prereg_doc.get("fail_criterion"))
    strata = prereg_doc.get("pre_registered_mechanistic_strata")
    if not isinstance(strata, list):
        raise ValueError("prereg.pre_registered_mechanistic_strata must be a list.")
    for idx, s in enumerate(strata):
        _require_nonempty_str(f"prereg.pre_registered_mechanistic_strata[{idx}]", s)
    pins = prereg_doc.get("artifact_sha256_pins")
    if not isinstance(pins, dict):
        raise ValueError("prereg.artifact_sha256_pins must be a dict.")
    for pk, pv in pins.items():
        if not isinstance(pk, str) or not pk.strip():
            raise ValueError(f"prereg.artifact_sha256_pins key must be a non-empty string, got {pk!r}.")
        if not isinstance(pv, str) or not _SHA256_HEX_RE.match(pv):
            raise ValueError(f"prereg.artifact_sha256_pins[{pk!r}] must be a 64-hex lowercase SHA-256 digest.")

    prereg_arms = prereg_doc.get("arms")
    if not isinstance(prereg_arms, list) or not prereg_arms:
        raise ValueError("prereg 'arms' must be a non-empty list of valid candidate ids.")
    clean_arms: list[str] = []
    seen_lower: set[str] = set()
    for a in prereg_arms:
        cid = _safe_candidate_id(a)
        low = cid.lower()
        if low == clean_control.lower():
            raise ValueError(f"prereg arm {cid!r} collides with control_baseline {clean_control!r}.")
        if low in seen_lower:
            raise ValueError(f"prereg 'arms' contains duplicate or case-colliding id: {cid!r}.")
        seen_lower.add(low)
        clean_arms.append(cid)

    return {
        "title": clean_title,
        "control_baseline": clean_control,
        "max_side_effect_drift": locked_max_drift,
        "arms": clean_arms,
    }


def create_prereg(
    out_path: Path,
    title: str,
    pass_criterion: str,
    fail_criterion: str,
    arms: list[str],
    strata: list[str],
    artifact_paths: list[Path],
    *,
    control_baseline: str = "arm0_control",
    max_side_effect_drift: float = 0.05,
) -> dict[str, Any]:
    """Freeze a SHA-256-sealed blind pre-registration record before running tests."""
    clean_title = _require_nonempty_str("title", title)
    clean_pass = _require_nonempty_str("pass_criterion", pass_criterion)
    clean_fail = _require_nonempty_str("fail_criterion", fail_criterion)
    clean_control = _safe_candidate_id(control_baseline)
    locked_max_drift = _require_finite("max_side_effect_drift", max_side_effect_drift)
    if locked_max_drift < 0.0:
        raise ValueError("max_side_effect_drift must be non-negative.")
    if not isinstance(arms, list) or not arms:
        raise ValueError("arms must be a non-empty list of pre-registered candidate ids (excluding control_baseline).")
    if not isinstance(strata, list):
        raise ValueError("strata must be a list of strings.")

    clean_arms: list[str] = []
    seen_lower: set[str] = set()
    for a in arms:
        cid = _safe_candidate_id(a)
        low = cid.lower()
        if low == clean_control.lower():
            raise ValueError(
                f"Candidate arm {cid!r} duplicates control_baseline {clean_control!r}; "
                "register control separately via control_baseline so it is not scored against itself."
            )
        if low in seen_lower:
            raise ValueError(f"Duplicate or case-colliding arm id: {cid!r}.")
        seen_lower.add(low)
        clean_arms.append(cid)

    clean_strata = [_require_nonempty_str("stratum", s) for s in strata]
    pins: dict[str, str] = {}
    for p in artifact_paths:
        if not p.exists():
            raise FileNotFoundError(f"Pre-reg artifact not found: {p}")
        if p.is_symlink() or not p.is_file():
            raise ValueError(f"Pre-reg artifact must be a regular non-symlink file: {p}")
        key = p.name
        if key in pins:
            raise ValueError(f"Duplicate pinned artifact basename: {key!r}")
        pins[key] = _sha256_bytes(p.read_bytes())

    doc = {
        "schema": "frm_tools_prereg/v3",
        "frozen_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "title": clean_title,
        "control_baseline": clean_control,
        "max_side_effect_drift": locked_max_drift,
        "max_folds": 3,
        "zero_discretion_publish": True,
        "failed_bucket_mark": "[x]",
        "pass_criterion": clean_pass,
        "fail_criterion": clean_fail,
        "arms": clean_arms,
        "pre_registered_mechanistic_strata": clean_strata,
        "artifact_sha256_pins": pins,
    }
    if out_path.is_symlink():
        raise ValueError(f"Refusing to overwrite symlink out_path: {out_path}")
    if out_path.exists() and not out_path.is_file():
        raise ValueError(f"Refusing to overwrite non-regular out_path: {out_path}")
    out_path.parent.mkdir(parents=True, exist_ok=True)
    _atomic_write_bytes(out_path, (json.dumps(doc, indent=2, sort_keys=True, allow_nan=False) + "\n").encode("utf-8"))
    return doc


def _render_index_markdown(
    *,
    prereg_title: str,
    control_baseline: str,
    locked_max_drift: float,
    batch_fold: int,
    fresh_draw: bool,
    shared_fixed_control: bool,
    m_total: int,
    survived_rows: list[dict[str, Any]],
    failed_1x_rows: list[dict[str, Any]],
) -> bytes:
    """Deterministically render INDEX.md from verified records (used by both publish and verify)."""
    safe_title = _escape_md_cell(prereg_title)
    idx_lines = [
        f"# Publish Bundle — {safe_title}",
        "",
        "- **Policy:** Zero-discretion deterministic routing (`no_human_veto = true`).",
        f"- **Control baseline:** `{control_baseline}` · **Locked max side-effect drift:** `{locked_max_drift}`.",
        f"- **Fold / Mode:** `fold={batch_fold}`, `fresh_draw={str(fresh_draw).lower()}`, `shared_fixed_control={str(shared_fixed_control).lower()}`.",
        f"- **Total pre-registered candidate arms evaluated:** `{m_total}` (`{len(survived_rows)}` survived, `{len(failed_1x_rows)}` marked `[x]` `1x` in this context).",
        "",
        "## Survived (`survived/`)",
        "",
    ]
    if survived_rows:
        idx_lines.append("| ID | Verdict | Net Delta | Stat Evidence | Side-Effect Drift | Context |")
        idx_lines.append("|---|---|---:|---|---:|---|")
        for r in survived_rows:
            ev = r["evaluation"]
            stat_col = "e-process (unscheduled peek)" if ev["unscheduled_peek"] else f"p={ev['exact_mcnemar_p']:.6g}"
            idx_lines.append(
                f"| `{r['id']}` | `{ev['verdict']}` | `{ev['net_delta']:+.6f}` | `{stat_col}` | `{ev['side_effect_drift']:+.6f}` | {_escape_md_cell(r['context'])} |"
            )
    else:
        idx_lines.append("_None survived in this tested context._")

    idx_lines += [
        "",
        "## Failed / In-The-Fuzz in This Context — Marked `[x]` (`context_failed_1x/`)",
        "",
        f"> {CONTEXT_FAILED_1X_NOTE}",
        "",
    ]
    if failed_1x_rows:
        idx_lines.append("| Mark | ID | Verdict | Net Delta | Stat Evidence | Side-Effect Drift | Context |")
        idx_lines.append("|---|---|---|---:|---|---:|---|")
        for r in failed_1x_rows:
            ev = r["evaluation"]
            stat_col = "e-process (unscheduled peek)" if ev["unscheduled_peek"] else f"p={ev['exact_mcnemar_p']:.6g}"
            idx_lines.append(
                f"| `[x]` (`1x`) | `{r['id']}` | `{ev['verdict']}` | `{ev['net_delta']:+.6f}` | `{stat_col}` | `{ev['side_effect_drift']:+.6f}` | {_escape_md_cell(r['context'])} |"
            )
    else:
        idx_lines.append("_None._")
    idx_lines.append("")
    return "\n".join(idx_lines).encode("utf-8")


def _compute_bundle_artifacts(
    prereg_doc: dict[str, Any],
    prereg_bytes: bytes,
    batch_doc: dict[str, Any],
    batch_bytes: bytes,
) -> tuple[dict[str, bytes], dict[str, Any]]:
    """Pure in-memory deterministic computation of all bundle files and manifest (zero disk writes)."""
    pre_info = _validate_prereg(prereg_doc)
    prereg_arm_set = set(pre_info["arms"])
    locked_max_drift = pre_info["max_side_effect_drift"]

    if not isinstance(batch_doc, dict):
        raise ValueError("batch file must be a JSON object.")
    unknown_batch_keys = sorted(set(batch_doc.keys()) - _ALLOWED_BATCH_KEYS)
    if unknown_batch_keys:
        raise ValueError(f"Unknown key(s) in batch JSON (fail-closed against typos): {unknown_batch_keys}.")
    if "fold" not in batch_doc:
        raise ValueError("batch JSON must explicitly specify 'fold' (1, 2, or 3).")

    fresh_draw = _require_bool("batch.fresh_draw", batch_doc.get("fresh_draw", False))
    shared_fixed_control = _require_bool("batch.shared_fixed_control", batch_doc.get("shared_fixed_control", False))
    batch_fold = _require_int("batch.fold", batch_doc["fold"])
    if batch_fold not in (1, 2, 3):
        raise ValueError("batch.fold must be in {1, 2, 3}.")
    if fresh_draw and len(prereg_arm_set) != 1:
        raise ValueError("0-bit fresh_draw batch requires exactly 1 pre-registered confirmation arm.")

    candidates = batch_doc.get("candidates")
    if not isinstance(candidates, list) or not candidates:
        raise ValueError("Batch JSON must contain a non-empty 'candidates' list.")

    seen_ids: set[str] = set()
    parsed: list[dict[str, Any]] = []
    fixed_p_map: dict[str, float] = {}
    for idx, row in enumerate(candidates):
        if not isinstance(row, dict):
            raise ValueError(f"candidates[{idx}] must be a JSON object.")
        unknown_cand_keys = sorted(set(row.keys()) - _ALLOWED_CANDIDATE_KEYS)
        if unknown_cand_keys:
            raise ValueError(
                f"Unknown key(s) in candidates[{idx}] (fail-closed against typos): {unknown_cand_keys}."
            )
        for req_k in ("id", "n", "pos_flips", "neg_flips"):
            if req_k not in row:
                raise ValueError(f"candidates[{idx}] missing required field {req_k!r}.")
        cid = _safe_candidate_id(row["id"])
        if cid in seen_ids:
            raise ValueError(f"Duplicate candidate id in batch: {cid!r}")
        seen_ids.add(cid)
        if "fold" in row and _require_int(f"candidates[{idx}].fold", row["fold"]) != batch_fold:
            raise ValueError(
                f"Candidate {cid!r} fold ({row['fold']}) disagrees with batch.fold ({batch_fold}); "
                "all candidates in a batch must share one fold to prevent fold-splitting multiplicity evasion."
            )
        cand_max_drift = locked_max_drift
        if "max_side_effect_drift" in row:
            cand_max_drift = _require_finite(f"candidates[{idx}].max_side_effect_drift", row["max_side_effect_drift"])
            if cand_max_drift < 0.0:
                raise ValueError(f"Candidate {cid!r} max_side_effect_drift must be non-negative.")
            if cand_max_drift > locked_max_drift:
                raise ValueError(
                    f"Candidate {cid!r} cannot relax pre-registered max_side_effect_drift "
                    f"({cand_max_drift} > {locked_max_drift})."
                )
        cand_drift = _require_finite(f"candidates[{idx}].side_effect_drift", row.get("side_effect_drift", 0.0))
        cand_toggle = _require_finite(f"candidates[{idx}].null_toggle_diff", row.get("null_toggle_diff", 0.0))
        integrity_failed = (abs(cand_drift) > cand_max_drift) or (abs(cand_toggle) > 0.0)
        is_peek = _require_bool(f"candidates[{idx}].unscheduled_peek", row.get("unscheduled_peek", False))
        # Neither unscheduled-peek arms nor integrity-failed arms may enter Holm step-down
        if (not is_peek) and (not integrity_failed):
            fixed_p_map[cid] = exact_mcnemar_p(row["pos_flips"], row["neg_flips"])
        parsed.append({
            **row,
            "id": cid,
            "unscheduled_peek": is_peek,
            "_integrity_failed": integrity_failed,
            "_cand_max_drift": cand_max_drift,
        })

    if seen_ids != prereg_arm_set:
        missing = sorted(prereg_arm_set - seen_ids)
        extra = sorted(seen_ids - prereg_arm_set)
        raise ValueError(
            f"Batch candidate IDs must match pre-registered arms exactly (missing={missing}, unregistered={extra})."
        )

    m_total = len(prereg_arm_set)
    base_alpha = FRESH_DRAW_ALPHA if fresh_draw else FOLD_ALPHA_BUDGET[batch_fold]
    holm_res = holm_bonferroni(fixed_p_map, alpha=base_alpha, family_size=m_total)

    survived_rows: list[dict[str, Any]] = []
    failed_1x_rows: list[dict[str, Any]] = []
    staged_files: dict[str, bytes] = {}
    file_hashes: dict[str, str] = {}

    for row in sorted(parsed, key=lambda r: r["id"]):
        cid = row["id"]
        is_peek = row["unscheduled_peek"]
        req_bits = row.get("bits_leaked")
        if fresh_draw:
            charged_bits = 0.0 if req_bits is None else _require_finite("bits_leaked", req_bits)
        else:
            min_bits = float(batch_fold) + math.log2(m_total)
            if req_bits is None:
                charged_bits = min_bits
            else:
                rb = _require_finite("bits_leaked", req_bits)
                if rb < 0.0:
                    raise ValueError(f"Candidate {cid!r} bits_leaked must be non-negative, got {rb}.")
                if rb < min_bits:
                    raise ValueError(
                        f"Candidate {cid!r} bits_leaked ({rb}) is below mandatory fold+arm floor ({min_bits:.4f})."
                    )
                charged_bits = rb

        cand_max_drift = row["_cand_max_drift"]
        integrity_failed = row["_integrity_failed"]
        if is_peek:
            h_cutoff = None
            h_sig = None
        elif integrity_failed:
            h_cutoff = base_alpha / float(m_total)
            h_sig = False
        else:
            h_info = holm_res[cid]
            h_cutoff = h_info["holm_cutoff"]
            h_sig = h_info["significant"]

        eval_res = evaluate_ratchet(
            n=row["n"],
            pos_flips=row["pos_flips"],
            neg_flips=row["neg_flips"],
            fold=batch_fold,
            m_total_arms=m_total,
            bits_leaked=charged_bits,
            shared_fixed_control=shared_fixed_control,
            fresh_draw=fresh_draw,
            side_effect_drift=row.get("side_effect_drift", 0.0),
            max_side_effect_drift=cand_max_drift,
            null_toggle_diff=row.get("null_toggle_diff", 0.0),
            min_pos_neg_ratio=row.get("min_pos_neg_ratio", 1.5),
            unscheduled_peek=is_peek,
            unscheduled_outcomes=row.get("unscheduled_outcomes"),
            holm_cutoff_override=h_cutoff,
            holm_sig_override=h_sig,
        )

        ctx_str = _require_nonempty_str("context", row.get("context", "unspecified_local_context"))
        record: dict[str, Any] = {
            "id": cid,
            "control_baseline": pre_info["control_baseline"],
            "context": ctx_str,
            "prereg_title": pre_info["title"],
            "evaluation": eval_res,
        }
        if is_peek and row.get("unscheduled_outcomes") is not None:
            record["unscheduled_outcomes"] = list(row["unscheduled_outcomes"])
        if eval_res["bucket"] == "SURVIVED":
            record["scope_note"] = SURVIVED_SCOPE_NOTE
            rel = f"survived/{cid}.json"
            survived_rows.append(record)
        else:
            record["mark"] = "[x]"
            record["x_count"] = 1
            record["scope_note"] = CONTEXT_FAILED_1X_NOTE
            rel = f"context_failed_1x/{cid}.json"
            failed_1x_rows.append(record)

        payload = (json.dumps(record, indent=2, sort_keys=True, allow_nan=False) + "\n").encode("utf-8")
        staged_files[rel] = payload
        file_hashes[rel] = _sha256_bytes(payload)

    assert len(survived_rows) + len(failed_1x_rows) == m_total, "Zero file-drawer drop invariant violated."

    index_bytes = _render_index_markdown(
        prereg_title=pre_info["title"],
        control_baseline=pre_info["control_baseline"],
        locked_max_drift=locked_max_drift,
        batch_fold=batch_fold,
        fresh_draw=fresh_draw,
        shared_fixed_control=shared_fixed_control,
        m_total=m_total,
        survived_rows=survived_rows,
        failed_1x_rows=failed_1x_rows,
    )
    staged_files["INDEX.md"] = index_bytes
    file_hashes["INDEX.md"] = _sha256_bytes(index_bytes)

    manifest = {
        "schema": "frm_tools_publish_manifest/v3",
        "no_human_veto": True,
        "prereg_title": pre_info["title"],
        "control_baseline": pre_info["control_baseline"],
        "max_side_effect_drift": locked_max_drift,
        "prereg_sha256": _sha256_bytes(prereg_bytes),
        "input_batch_sha256": _sha256_bytes(batch_bytes),
        "fold": batch_fold,
        "fresh_draw": fresh_draw,
        "shared_fixed_control": shared_fixed_control,
        "total_candidates": m_total,
        "survived_ids": [r["id"] for r in survived_rows],
        "context_failed_1x_ids": [r["id"] for r in failed_1x_rows],
        "file_sha256": dict(sorted(file_hashes.items())),
    }
    return staged_files, manifest


def publish_bundle(
    prereg_path: Path,
    batch_path: Path,
    out_dir: Path,
) -> dict[str, Any]:
    """Deterministically route ALL pre-registered candidate arms into public SURVIVED and 1x buckets.

    Validates 100% of inputs, builds all payloads in memory, and inspects ALL target paths for
    symlinks/non-regular types/unexpected subdirectories BEFORE mutating or unlinking a single file.
    """
    if not prereg_path.exists() or prereg_path.is_symlink() or not prereg_path.is_file():
        raise FileNotFoundError(f"Frozen pre-registration regular file not found: {prereg_path}")
    if not batch_path.exists() or batch_path.is_symlink() or not batch_path.is_file():
        raise FileNotFoundError(f"Batch results regular file not found: {batch_path}")

    prereg_bytes = prereg_path.read_bytes()
    batch_bytes = batch_path.read_bytes()
    prereg_doc = _strict_json_loads(prereg_bytes.decode("utf-8"))
    batch_doc = _strict_json_loads(batch_bytes.decode("utf-8"))

    staged_files, manifest = _compute_bundle_artifacts(prereg_doc, prereg_bytes, batch_doc, batch_bytes)
    manifest_bytes = (json.dumps(manifest, indent=2, sort_keys=True, allow_nan=False) + "\n").encode("utf-8")

    # Pre-flight filesystem safety check BEFORE mutating or unlinking anything
    allowed_root = {"INDEX.md", "publish_manifest.json", "survived", "context_failed_1x"}
    if out_dir.is_symlink():
        raise ValueError(f"Refusing to publish into symlink out_dir: {out_dir}")
    if out_dir.exists():
        if not out_dir.is_dir():
            raise ValueError(f"out_dir exists and is not a directory: {out_dir}")
        for entry in out_dir.iterdir():
            if entry.is_symlink():
                raise ValueError(f"Refusing to publish into directory with symlink: {entry}")
            if entry.name not in allowed_root:
                raise ValueError(f"Refusing to publish into dirty out_dir containing unlisted entry: {entry.name!r}")
    for static_name in ("INDEX.md", "publish_manifest.json"):
        sp = out_dir / static_name
        if sp.is_symlink():
            raise ValueError(f"Refusing to overwrite symlink: {sp}")
        if sp.exists() and not sp.is_file():
            raise ValueError(f"Refusing to overwrite non-regular path: {sp}")

    survived_dir = out_dir / "survived"
    failed_dir = out_dir / "context_failed_1x"
    to_unlink: list[Path] = []
    for bdir in (survived_dir, failed_dir):
        if bdir.is_symlink():
            raise ValueError(f"Refusing to publish into symlink bucket directory: {bdir}")
        if bdir.exists():
            if not bdir.is_dir():
                raise ValueError(f"Bucket path exists and is not a directory: {bdir}")
            for child in bdir.iterdir():
                if child.is_symlink():
                    raise ValueError(f"Refusing to follow or remove symlink inside bucket: {child}")
                if child.is_dir():
                    raise ValueError(f"Unexpected subdirectory inside bucket directory: {child}")
                if not child.is_file():
                    raise ValueError(f"Refusing to overwrite or unlink non-regular file inside bucket: {child}")
                if child.suffix != ".json" or not _CANDIDATE_ID_RE.fullmatch(child.stem):
                    raise ValueError(f"Refusing to delete unlisted non-candidate file inside bucket: {child.name!r}")
                to_unlink.append(child)

    # All pre-flight checks passed: write atomically first, then remove stale regular files
    survived_dir.mkdir(parents=True, exist_ok=True)
    failed_dir.mkdir(parents=True, exist_ok=True)
    new_paths = {out_dir / rel for rel in staged_files}

    for rel, payload in staged_files.items():
        _atomic_write_bytes(out_dir / rel, payload)
    _atomic_write_bytes(out_dir / "publish_manifest.json", manifest_bytes)
    for stale in to_unlink:
        if stale not in new_paths:
            stale.unlink()

    return {**manifest, "manifest_sha256": _sha256_bytes(manifest_bytes)}


def verify_bundle(
    bundle_dir: Path,
    prereg_path: Path,
    *,
    batch_path: Path | None = None,
    expected_manifest_sha256: str | None = None,
) -> dict[str, Any]:
    """Fail-closed verifier checking pre-registration parity, Holm/ratchet consistency, and zero file-drawer drops.

    Threat-model note: local SHA-256 + full bundle recomputation catches accidental omissions,
    post-publish deletions, unregistered arms, multiplicity evasion, and record/INDEX spoofing.
    Against an adversary with full local write access, supply an externally anchored
    `expected_manifest_sha256` (and frozen `prereg_path` / `batch_path`).
    """
    errors: list[str] = []
    manifest_sha256: str | None = None
    prereg_doc: dict[str, Any] | None = None
    prereg_bytes: bytes | None = None
    pre_info: dict[str, Any] | None = None

    try:
        if bundle_dir.is_symlink():
            return {"verified": False, "errors": ["BUNDLE_DIR_SYMLINK_FORBIDDEN"]}
        bundle_root = bundle_dir.resolve(strict=True)
        if not bundle_root.is_dir():
            return {"verified": False, "errors": ["BUNDLE_DIR_NOT_A_DIRECTORY"]}
    except (OSError, ValueError, UnicodeError) as exc:
        return {"verified": False, "errors": [f"BUNDLE_DIR_INVALID: {exc}"]}

    manifest_path = bundle_root / "publish_manifest.json"
    try:
        if not manifest_path.exists() or manifest_path.is_symlink() or not manifest_path.is_file():
            return {"verified": False, "errors": ["MANIFEST_MISSING_OR_NOT_REGULAR_FILE"]}
        manifest_bytes = manifest_path.read_bytes()
        manifest_sha256 = _sha256_bytes(manifest_bytes)
        manifest = _strict_json_loads(manifest_bytes.decode("utf-8"))
    except Exception as exc:
        return {"verified": False, "errors": [f"MANIFEST_PARSE_ERROR: {exc}"]}

    if not isinstance(manifest, dict) or manifest.get("schema") != "frm_tools_publish_manifest/v3":
        return {"verified": False, "errors": ["MANIFEST_INVALID_SCHEMA"]}

    expected_manifest_keys = {
        "schema", "no_human_veto", "prereg_title", "control_baseline", "max_side_effect_drift",
        "prereg_sha256", "input_batch_sha256", "fold", "fresh_draw", "shared_fixed_control",
        "total_candidates", "survived_ids", "context_failed_1x_ids", "file_sha256",
    }
    if set(manifest.keys()) != expected_manifest_keys:
        errors.append("MANIFEST_UNEXPECTED_OR_MISSING_KEYS")

    for sha_k in ("prereg_sha256", "input_batch_sha256"):
        sv = manifest.get(sha_k)
        if not isinstance(sv, str) or not _SHA256_HEX_RE.match(sv):
            errors.append(f"INVALID_MANIFEST_{sha_k.upper()}")

    if expected_manifest_sha256 is not None:
        if not isinstance(expected_manifest_sha256, str) or manifest_sha256 != expected_manifest_sha256.lower():
            errors.append("MANIFEST_EXTERNAL_ANCHOR_MISMATCH")

    if manifest.get("no_human_veto") is not True:
        errors.append("NO_HUMAN_VETO_FLAG_NOT_TRUE")

    # Strict type validation on manifest scalar fields
    total_candidates = manifest.get("total_candidates")
    if type(total_candidates) is not int or total_candidates < 1:
        errors.append("INVALID_TOTAL_CANDIDATES_TYPE_OR_VALUE")
        total_candidates_out: int | None = None
    else:
        total_candidates_out = total_candidates

    m_fold = manifest.get("fold")
    if type(m_fold) is not int or m_fold not in (1, 2, 3):
        errors.append("INVALID_MANIFEST_FOLD")
        m_fold = None
    m_fresh = manifest.get("fresh_draw")
    if not isinstance(m_fresh, bool):
        errors.append("INVALID_MANIFEST_FRESH_DRAW_TYPE")
        m_fresh = None
    m_shared = manifest.get("shared_fixed_control")
    if not isinstance(m_shared, bool):
        errors.append("INVALID_MANIFEST_SHARED_CONTROL_TYPE")
        m_shared = None
    if m_fresh is True and total_candidates_out is not None and total_candidates_out != 1:
        errors.append("FRESH_DRAW_REQUIRES_SINGLE_CANDIDATE")

    # 1. Verify frozen pre-registration file & manifest metadata parity
    try:
        prereg_ok = prereg_path.exists() and (not prereg_path.is_symlink()) and prereg_path.is_file()
    except (OSError, ValueError, UnicodeError) as exc:
        prereg_ok = False
        errors.append(f"PREREG_ACCESS_ERROR: {exc}")
    if not prereg_ok:
        if not any(e.startswith("PREREG_ACCESS_ERROR") for e in errors):
            errors.append("PREREG_MISSING_OR_NOT_REGULAR_FILE")
    else:
        try:
            prereg_bytes = prereg_path.read_bytes()
            prereg_doc = _strict_json_loads(prereg_bytes.decode("utf-8"))
            if _sha256_bytes(prereg_bytes) != manifest.get("prereg_sha256"):
                errors.append("PREREG_SHA256_MISMATCH")
            pre_info = _validate_prereg(prereg_doc)
            if manifest.get("prereg_title") != pre_info["title"]:
                errors.append("MANIFEST_PREREG_TITLE_MISMATCH")
            if manifest.get("control_baseline") != pre_info["control_baseline"]:
                errors.append("MANIFEST_CONTROL_BASELINE_MISMATCH")
            if not _strict_json_equal(manifest.get("max_side_effect_drift"), pre_info["max_side_effect_drift"]):
                errors.append("MANIFEST_MAX_DRIFT_MISMATCH")
        except Exception as exc:
            errors.append(f"PREREG_INVALID: {exc}")

    # 2. Verify bucket ID lists
    survived_ids = manifest.get("survived_ids")
    failed_ids = manifest.get("context_failed_1x_ids")
    if (
        not isinstance(survived_ids, list)
        or not isinstance(failed_ids, list)
        or not all(isinstance(x, str) and _CANDIDATE_ID_RE.match(x) for x in survived_ids)
        or not all(isinstance(x, str) and _CANDIDATE_ID_RE.match(x) for x in failed_ids)
    ):
        errors.append("INVALID_BUCKET_ID_LISTS")
        survived_ids = []
        failed_ids = []

    if len(set(survived_ids)) != len(survived_ids):
        errors.append("DUPLICATE_SURVIVED_IDS")
    if survived_ids != sorted(survived_ids):
        errors.append("UNSORTED_SURVIVED_IDS")
    if len(set(failed_ids)) != len(failed_ids):
        errors.append("DUPLICATE_CONTEXT_FAILED_1X_IDS")
    if failed_ids != sorted(failed_ids):
        errors.append("UNSORTED_CONTEXT_FAILED_1X_IDS")
    if set(survived_ids) & set(failed_ids):
        errors.append("OVERLAPPING_BUCKET_IDS")
    if total_candidates_out is not None and (len(survived_ids) + len(failed_ids) != total_candidates_out):
        errors.append("CANDIDATE_COUNT_MISMATCH_POSSIBLE_FILE_DRAWER_DROP")

    if pre_info is not None:
        expected_arms = set(pre_info["arms"])
        actual_arms = set(survived_ids) | set(failed_ids)
        if actual_arms != expected_arms:
            errors.append(
                f"PREREG_ARM_PARITY_MISMATCH: missing={sorted(expected_arms - actual_arms)}, "
                f"extra={sorted(actual_arms - expected_arms)}"
            )

    # 3. Verify exact expected file set, SHA-256 digests, and load all records
    file_hashes = manifest.get("file_sha256")
    if not isinstance(file_hashes, dict):
        errors.append("INVALID_FILE_SHA256_MAP")
        file_hashes = {}

    expected_rels = (
        {"INDEX.md"}
        | {f"survived/{cid}.json" for cid in survived_ids}
        | {f"context_failed_1x/{cid}.json" for cid in failed_ids}
    )
    if set(file_hashes.keys()) != expected_rels:
        errors.append(
            f"MANIFEST_FILE_SET_MISMATCH: missing={sorted(expected_rels - set(file_hashes.keys()))}, "
            f"unexpected={sorted(set(file_hashes.keys()) - expected_rels)}"
        )

    loaded_records: dict[str, tuple[str, dict[str, Any]]] = {}
    actual_index_bytes: bytes | None = None
    for rel, expected_sha in file_hashes.items():
        if not isinstance(rel, str) or "\x00" in rel:
            errors.append(f"PATH_TRAVERSAL_REJECTED: {rel!r}")
            continue
        try:
            rel.encode("utf-8", errors="strict")
        except UnicodeEncodeError:
            errors.append(f"INVALID_UNICODE_PATH: {rel!r}")
            continue
        if Path(rel).is_absolute() or ".." in Path(rel).parts:
            errors.append(f"PATH_TRAVERSAL_REJECTED: {rel!r}")
            continue
        fp = bundle_root / rel
        try:
            if fp.is_symlink():
                errors.append(f"SYMLINK_FORBIDDEN: {rel}")
                continue
            resolved = fp.resolve(strict=True)
            if not resolved.is_relative_to(bundle_root) or not resolved.is_file():
                errors.append(f"OUT_OF_ROOT_OR_NOT_FILE: {rel}")
                continue
            raw_bytes = resolved.read_bytes()
        except (OSError, ValueError, UnicodeError) as exc:
            errors.append(f"FILE_ACCESS_ERROR:{rel}:{exc}")
            continue
        if _sha256_bytes(raw_bytes) != expected_sha:
            errors.append(f"SHA256_MISMATCH: {rel}")
            continue
        if rel == "INDEX.md":
            actual_index_bytes = raw_bytes
        elif rel.endswith(".json") and (rel.startswith("survived/") or rel.startswith("context_failed_1x/")):
            try:
                doc = _strict_json_loads(raw_bytes.decode("utf-8"))
                loaded_records[rel] = (Path(rel).stem, doc)
            except Exception as exc:
                errors.append(f"RECORD_PARSE_ERROR:{rel}:{exc}")

    # 4. Cross-record Holm recomputation, full field-by-field self-consistency, and INDEX.md verification
    if (
        pre_info is not None
        and total_candidates_out is not None
        and m_fold is not None
        and m_fresh is not None
        and m_shared is not None
        and len(loaded_records) == total_candidates_out
    ):
        base_alpha = FRESH_DRAW_ALPHA if m_fresh else FOLD_ALPHA_BUDGET[m_fold]
        fixed_p_map: dict[str, float] = {}
        valid_struct_records: dict[str, tuple[str, dict[str, Any]]] = {}
        for rel, (expected_cid, doc) in loaded_records.items():
            if not isinstance(doc, dict) or doc.get("id") != expected_cid:
                errors.append(f"RECORD_ID_MISMATCH: {rel}")
                continue
            if not isinstance(doc.get("context"), str) or not doc["context"].strip() or doc["context"] != doc["context"].strip():
                errors.append(f"RECORD_INVALID_CONTEXT: {rel}")
                continue
            if doc.get("control_baseline") != pre_info["control_baseline"]:
                errors.append(f"RECORD_CONTROL_BASELINE_MISMATCH: {rel}")
            if doc.get("prereg_title") != pre_info["title"]:
                errors.append(f"RECORD_PREREG_TITLE_MISMATCH: {rel}")
            ev = doc.get("evaluation")
            if not isinstance(ev, dict):
                errors.append(f"RECORD_MISSING_EVALUATION: {rel}")
                continue
            if not isinstance(ev.get("unscheduled_peek"), bool):
                errors.append(f"RECORD_INVALID_UNSCHEDULED_PEEK_TYPE: {rel}")
                continue
            # Validate exact top-level record keys and scope_note
            base_keys = {"id", "control_baseline", "context", "prereg_title", "evaluation", "scope_note"}
            if "unscheduled_outcomes" in doc:
                if not ev["unscheduled_peek"] or not isinstance(doc["unscheduled_outcomes"], list):
                    errors.append(f"RECORD_UNEXPECTED_OR_INVALID_UNSCHEDULED_OUTCOMES: {rel}")
                    continue
                base_keys.add("unscheduled_outcomes")
            if rel.startswith("survived/"):
                expected_doc_keys = base_keys
                if doc.get("scope_note") != SURVIVED_SCOPE_NOTE:
                    errors.append(f"RECORD_SCOPE_NOTE_MISMATCH: {rel}")
            else:
                expected_doc_keys = base_keys | {"mark", "x_count"}
                if doc.get("scope_note") != CONTEXT_FAILED_1X_NOTE:
                    errors.append(f"RECORD_SCOPE_NOTE_MISMATCH: {rel}")
            if set(doc.keys()) != expected_doc_keys:
                errors.append(f"RECORD_UNEXPECTED_OR_MISSING_KEYS: {rel}")
                continue
            # Enforce exact parameter parity against manifest (blocks per-record parameter forgery)
            if (
                type(ev.get("fold")) is not int
                or ev.get("fold") != m_fold
                or type(ev.get("m_total_arms")) is not int
                or ev.get("m_total_arms") != total_candidates_out
                or ev.get("fresh_draw") is not m_fresh
                or ev.get("shared_fixed_control") is not m_shared
            ):
                errors.append(f"RECORD_MANIFEST_PARAM_MISMATCH: {rel}")
                continue
            valid_struct_records[rel] = (expected_cid, doc)
            if not ev["unscheduled_peek"]:
                try:
                    c_drift = _require_finite("side_effect_drift", ev["side_effect_drift"])
                    c_max = _require_finite("max_side_effect_drift", ev["max_side_effect_drift"])
                    c_tog = _require_finite("null_toggle_diff", ev["null_toggle_diff"])
                    if abs(c_drift) <= c_max and abs(c_tog) == 0.0:
                        fixed_p_map[expected_cid] = exact_mcnemar_p(ev["pos_flips"], ev["neg_flips"])
                except Exception as exc:
                    errors.append(f"RECORD_MCNEMAR_ERROR:{rel}:{exc}")

        recomputed_holm = holm_bonferroni(fixed_p_map, alpha=base_alpha, family_size=total_candidates_out)
        verified_survived_rows: list[dict[str, Any]] = []
        verified_failed_rows: list[dict[str, Any]] = []

        for rel in sorted(valid_struct_records.keys()):
            expected_cid, doc = valid_struct_records[rel]
            ev = doc["evaluation"]
            try:
                if ev["max_side_effect_drift"] > pre_info["max_side_effect_drift"]:
                    errors.append(f"RELAXED_MAX_DRIFT_IN_RECORD: {rel}")

                if ev["unscheduled_peek"]:
                    # Recompute exact e-process and evaluation from persisted sequential outcomes (or None)
                    recheck = evaluate_ratchet(
                        n=ev["n"],
                        pos_flips=ev["pos_flips"],
                        neg_flips=ev["neg_flips"],
                        fold=m_fold,
                        m_total_arms=total_candidates_out,
                        bits_leaked=ev["bits_charged"],
                        shared_fixed_control=m_shared,
                        fresh_draw=m_fresh,
                        side_effect_drift=ev["side_effect_drift"],
                        max_side_effect_drift=ev["max_side_effect_drift"],
                        null_toggle_diff=ev["null_toggle_diff"],
                        min_pos_neg_ratio=ev["min_pos_neg_ratio"],
                        unscheduled_peek=True,
                        unscheduled_outcomes=doc.get("unscheduled_outcomes"),
                    )
                    if not _strict_json_equal(recheck, ev):
                        errors.append(f"RECORD_EVALUATION_MISMATCH: {rel}")
                else:
                    if expected_cid in recomputed_holm:
                        h_info = recomputed_holm[expected_cid]
                        h_cut = h_info["holm_cutoff"]
                        h_sig = h_info["significant"]
                    else:
                        h_cut = base_alpha / float(total_candidates_out)
                        h_sig = False
                    recheck = evaluate_ratchet(
                        n=ev["n"],
                        pos_flips=ev["pos_flips"],
                        neg_flips=ev["neg_flips"],
                        fold=m_fold,
                        m_total_arms=total_candidates_out,
                        bits_leaked=ev["bits_charged"],
                        shared_fixed_control=m_shared,
                        fresh_draw=m_fresh,
                        side_effect_drift=ev["side_effect_drift"],
                        max_side_effect_drift=ev["max_side_effect_drift"],
                        null_toggle_diff=ev["null_toggle_diff"],
                        min_pos_neg_ratio=ev["min_pos_neg_ratio"],
                        unscheduled_peek=False,
                        holm_cutoff_override=h_cut,
                        holm_sig_override=h_sig,
                    )
                    if not _strict_json_equal(recheck, ev):
                        errors.append(f"RECORD_EVALUATION_MISMATCH: {rel}")

                if rel.startswith("survived/"):
                    if ev.get("bucket") != "SURVIVED" or ev.get("verdict") not in ("PASS_SCREEN", "PASS_CONFIRMED"):
                        errors.append(f"SPOOFED_SURVIVED_RECORD: {rel}")
                    verified_survived_rows.append(doc)
                else:
                    if (
                        doc.get("mark") != "[x]"
                        or type(doc.get("x_count")) is not int
                        or doc.get("x_count") != 1
                        or ev.get("bucket") != "CONTEXT_FAILED_1X"
                        or ev.get("verdict") not in ("FAIL", "IN_THE_FUZZ")
                    ):
                        errors.append(f"SPOOFED_OR_UNMARKED_1X_RECORD: {rel}")
                    verified_failed_rows.append(doc)
            except Exception as exc:
                errors.append(f"RECORD_VALIDATION_ERROR:{rel}:{exc}")

        if actual_index_bytes is not None and not errors:
            try:
                expected_index_bytes = _render_index_markdown(
                    prereg_title=pre_info["title"],
                    control_baseline=pre_info["control_baseline"],
                    locked_max_drift=pre_info["max_side_effect_drift"],
                    batch_fold=m_fold,
                    fresh_draw=m_fresh,
                    shared_fixed_control=m_shared,
                    m_total=total_candidates_out,
                    survived_rows=sorted(verified_survived_rows, key=lambda r: r["id"]),
                    failed_1x_rows=sorted(verified_failed_rows, key=lambda r: r["id"]),
                )
                if actual_index_bytes != expected_index_bytes:
                    errors.append("INDEX_MD_CONTENT_MISMATCH")
            except Exception as exc:
                errors.append(f"INDEX_MD_RENDER_ERROR: {exc}")

    # 5. Fail-closed directory scan (explicit os.scandir — NEVER Path.rglob, which silently swallows PermissionError!)
    allowed_root_entries = {"publish_manifest.json", "INDEX.md", "survived", "context_failed_1x"}
    try:
        with os.scandir(bundle_root) as it_root:
            root_entries = sorted(it_root, key=lambda e: e.name)
        for root_entry in root_entries:
            if root_entry.is_symlink():
                errors.append(f"SYMLINK_IN_BUNDLE_ROOT: {root_entry.name}")
            elif root_entry.name not in allowed_root_entries:
                errors.append(f"UNLISTED_ROOT_ENTRY: {root_entry.name}")
    except (OSError, ValueError, UnicodeError) as exc:
        errors.append(f"BUNDLE_ROOT_SCAN_ERROR: {exc}")

    for bucket in ("survived", "context_failed_1x"):
        bdir = bundle_root / bucket
        try:
            if bdir.is_symlink() or not bdir.is_dir():
                errors.append(f"MISSING_OR_INVALID_BUCKET_DIR: {bucket}")
                continue
            with os.scandir(bdir) as it_bucket:
                bucket_entries = sorted(it_bucket, key=lambda e: e.name)
            for entry in bucket_entries:
                rel = f"{bucket}/{entry.name}"
                if entry.is_symlink():
                    errors.append(f"SYMLINK_IN_BUCKET: {rel}")
                elif entry.is_dir(follow_symlinks=False):
                    errors.append(f"UNEXPECTED_SUBDIR_IN_BUCKET: {rel}")
                elif not entry.is_file(follow_symlinks=False):
                    errors.append(f"NON_REGULAR_FILE_IN_BUCKET: {rel}")
                elif rel not in file_hashes:
                    errors.append(f"UNLISTED_BUCKET_FILE: {rel}")
        except (OSError, ValueError, UnicodeError) as exc:
            errors.append(f"BUCKET_SCAN_ERROR:{bucket}:{exc}")

    # 6. Optional full deterministic recomputation from raw batch JSON with strict JSON type equality
    recomputed_verified = False
    if batch_path is not None:
        try:
            batch_ok = batch_path.exists() and (not batch_path.is_symlink()) and batch_path.is_file()
        except (OSError, ValueError, UnicodeError) as exc:
            batch_ok = False
            errors.append(f"BATCH_ACCESS_ERROR: {exc}")
        if not batch_ok:
            if not any(e.startswith("BATCH_ACCESS_ERROR") for e in errors):
                errors.append("BATCH_FILE_MISSING_OR_NOT_REGULAR_FILE")
        elif prereg_doc is not None and prereg_bytes is not None:
            try:
                batch_bytes = batch_path.read_bytes()
                if _sha256_bytes(batch_bytes) != manifest.get("input_batch_sha256"):
                    errors.append("BATCH_SHA256_MISMATCH")
                batch_doc = _strict_json_loads(batch_bytes.decode("utf-8"))
                _, recomputed_manifest = _compute_bundle_artifacts(prereg_doc, prereg_bytes, batch_doc, batch_bytes)
                if not _strict_json_equal(recomputed_manifest, manifest):
                    errors.append("DETERMINISTIC_RECOMPUTATION_MISMATCH")
                else:
                    recomputed_verified = True
            except Exception as exc:
                errors.append(f"BATCH_RECOMPUTE_ERROR: {exc}")

    return {
        "verified": len(errors) == 0,
        "manifest_sha256": manifest_sha256,
        "recomputed_from_batch": recomputed_verified,
        "total_candidates": total_candidates_out,
        "survived_count": len(survived_ids),
        "context_failed_1x_count": len(failed_ids),
        "errors": errors,
    }


def _parse_binary_csv(raw: str) -> list[int]:
    if not raw or not raw.strip():
        return []
    parts = raw.split(",")
    out: list[int] = []
    for idx, tok in enumerate(parts):
        s = tok.strip()
        if s not in ("0", "1"):
            raise ValueError(f"Invalid binary token at position {idx}: {tok!r} (expected '0' or '1').")
        out.append(int(s))
    return out


def _parse_nonempty_csv(name: str, raw: str, *, allow_empty: bool = False) -> list[str]:
    if not raw.strip():
        if allow_empty:
            return []
        raise ValueError(f"{name} must not be empty.")
    out: list[str] = []
    for idx, tok in enumerate(raw.split(",")):
        s = tok.strip()
        if not s:
            raise ValueError(f"{name} contains an empty token at position {idx}: {raw!r}.")
        out.append(s)
    return out


def main() -> int:
    ap = argparse.ArgumentParser(description="FRM Tools — Falsifiable Research Methodology Ratchet & Publisher")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p_lint = sub.add_parser("lint", help="Evaluate paired outcomes against exact McNemar + alpha-spending/Holm + Russo-Zou")
    p_lint.add_argument("--n", type=int, required=True, help="Total paired evaluation sample size")
    p_lint.add_argument("--pos-flips", type=int, required=True, help="Items improved (control wrong -> treatment right)")
    p_lint.add_argument("--neg-flips", type=int, required=True, help="Items degraded (control right -> treatment wrong)")
    p_lint.add_argument("--fold", type=int, default=1, choices=[1, 2, 3], help="Adaptive screening fold (1, 2, or 3)")
    p_lint.add_argument(
        "--m-total-arms", type=int, default=1,
        help="Full pre-registered candidate arm family size (never shrink when pruning losing arms)",
    )
    p_lint.add_argument("--bits-leaked", type=float, default=None, help="Explicit adaptive bits leaked (>= fold + log2(m))")
    p_lint.add_argument("--shared-fixed-control", action="store_true", help="Opt in to W=1.0 Russo-Zou floor (shared fixed baseline only)")
    p_lint.add_argument("--fresh-draw", action="store_true", help="0-bit single-arm confirmation draw (requires n>=500 for PASS_CONFIRMED)")
    p_lint.add_argument("--side-effect-drift", type=float, default=0.0, help="Observed secondary invariant drift")
    p_lint.add_argument("--max-drift", type=float, default=0.05, help="Maximum allowed |side_effect_drift|")
    p_lint.add_argument("--null-toggle-diff", type=float, default=0.0, help="Max absolute output diff with mechanism toggled off")
    p_lint.add_argument("--unscheduled-peek", action="store_true", help="Mark as optionally stopped / unscheduled peek")
    p_lint.add_argument("--unscheduled-outcomes", type=str, default=None, help="Sequential comma-separated 0/1 discordant flips")

    p_bet = sub.add_parser("bet", help="Evaluate log-space directional predictable fractional-Kelly e-process (H0: E[X] <= p0)")
    p_bet.add_argument("--outcomes", type=str, required=True, help="Comma-separated strict 0/1 outcomes in observation order")
    p_bet.add_argument("--null-p0", type=float, default=0.5, help="Null upper bound E[X] <= p0")
    p_bet.add_argument("--kelly-fraction", type=float, default=0.5, help="Fractional Kelly cap in (0, 0.5]")
    p_bet.add_argument("--alpha", type=float, default=0.05, help="Target error rate")
    p_bet.add_argument(
        "--no-two-sided-split", action="store_true",
        help="Use 1/alpha threshold instead of conservative two-sided split 2/alpha for this upper-tail bet",
    )

    p_pre = sub.add_parser("prereg", help="Write a SHA-256-sealed blind pre-registration JSON")
    p_pre.add_argument("--out", type=Path, required=True)
    p_pre.add_argument("--title", type=str, required=True)
    p_pre.add_argument("--control-baseline", type=str, default="arm0_control", help="Control baseline identifier (excluded from candidate arms)")
    p_pre.add_argument("--max-drift", type=float, default=0.05, help="Locked maximum |side_effect_drift|")
    p_pre.add_argument("--pass-criterion", type=str, required=True)
    p_pre.add_argument("--fail-criterion", type=str, required=True)
    p_pre.add_argument("--arms", type=str, default="arm1_candidate_a,arm2_candidate_b", help="Comma-separated pre-registered candidate arm ids")
    p_pre.add_argument("--strata", type=str, default="", help="Optional comma-separated pre-registered mechanistic strata")
    p_pre.add_argument("--pin", type=Path, action="append", default=[], help="Regular file to pin by SHA-256")

    p_pub = sub.add_parser(
        "publish",
        help="Deterministically route ALL pre-registered candidate arms into survived/ and context_failed_1x/ ([x])",
    )
    p_pub.add_argument("--prereg", type=Path, required=True, help="Frozen prereg.json from `prereg`")
    p_pub.add_argument("--batch", type=Path, required=True, help="JSON file with {'fold': 1|2|3, 'candidates': [...]}")
    p_pub.add_argument("--out-dir", type=Path, required=True, help="Output publish bundle directory")

    p_ver = sub.add_parser("verify-bundle", help="Verify SHA-256 integrity, arm parity, and zero file-drawer drops")
    p_ver.add_argument("--bundle-dir", type=Path, required=True)
    p_ver.add_argument("--prereg", type=Path, required=True)
    p_ver.add_argument("--batch", type=Path, default=None, help="Optional raw batch JSON for full deterministic recomputation")
    p_ver.add_argument("--expected-manifest-sha256", type=str, default=None, help="Optional externally anchored manifest SHA-256")

    args = ap.parse_args()
    if args.cmd == "lint":
        u_seq = _parse_binary_csv(args.unscheduled_outcomes) if args.unscheduled_outcomes is not None else None
        res = evaluate_ratchet(
            n=args.n, pos_flips=args.pos_flips, neg_flips=args.neg_flips,
            fold=args.fold, m_total_arms=args.m_total_arms, bits_leaked=args.bits_leaked,
            shared_fixed_control=args.shared_fixed_control, fresh_draw=args.fresh_draw,
            side_effect_drift=args.side_effect_drift, max_side_effect_drift=args.max_drift,
            null_toggle_diff=args.null_toggle_diff, unscheduled_peek=args.unscheduled_peek,
            unscheduled_outcomes=u_seq,
        )
    elif args.cmd == "bet":
        seq = _parse_binary_csv(args.outcomes)
        res = fractional_kelly_betting_evalue(
            seq, null_p0=args.null_p0, kelly_fraction=args.kelly_fraction,
            alpha=args.alpha, two_sided_split=(not args.no_two_sided_split),
        )
    elif args.cmd == "prereg":
        res = create_prereg(
            out_path=args.out, title=args.title, pass_criterion=args.pass_criterion, fail_criterion=args.fail_criterion,
            arms=_parse_nonempty_csv("arms", args.arms),
            strata=_parse_nonempty_csv("strata", args.strata, allow_empty=True),
            artifact_paths=args.pin,
            control_baseline=args.control_baseline,
            max_side_effect_drift=args.max_drift,
        )
    elif args.cmd == "publish":
        res = publish_bundle(prereg_path=args.prereg, batch_path=args.batch, out_dir=args.out_dir)
    else:
        res = verify_bundle(
            bundle_dir=args.bundle_dir, prereg_path=args.prereg,
            batch_path=args.batch, expected_manifest_sha256=args.expected_manifest_sha256,
        )
        print(json.dumps(res, indent=2, sort_keys=True, allow_nan=False))
        return 0 if res["verified"] else 1
    print(json.dumps(res, indent=2, sort_keys=True, allow_nan=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
