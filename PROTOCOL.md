# PROTOCOL.md — 5-Gate Blind Protocol for Falsifiable Research Methodology (FRM)

A domain-agnostic checklist for preserving researcher attention while blocking confirmation bias, adaptive overfitting, file-drawer suppression, and small-sample magnitude illusions.

---

## Gate 0 · Pre-Flight Claim Check (4 Binary Questions Before Running Experiments)
- [ ] **Identifiable:** Does a concrete observable distinguish the claim from its null?
- [ ] **Bounded / decidable:** Is the test domain finite so both pass and fail criteria can fire?
- [ ] **Blind cross-domain literature pull:** Run independent blind literature reviews translating core concepts into outside disciplines (e.g., clinical trials, industrial QC, control theory, intelligence analysis, statistics, information theory) — each translation step blind to the prior step — to surface already-disproved assumptions *before* testing.
- [ ] **Dual non-substitutable budget check:** Fits within **both** experimental/compute budget (`C_exp <= B_exp`) **and** human audit capacity (`C_human <= B_human`).

## Gate 1 · Freeze While Blind (`0` Peeking, Adversarial Audit Before Go-Live)
- [ ] Run `python3 frm_ratchet.py prereg ...` **before** touching test data, pinning script/protocol SHA-256 digests, `control_baseline`, locked `max_side_effect_drift`, explicit `pass_criterion` and `fail_criterion`, the exact list of pre-registered candidate arms (excluding the control baseline), and any pre-registered mechanistic strata. Anchor `prereg.json`'s SHA-256 externally (e.g., git commit or immutable log).
- [ ] Enforce three-way role separation: **`Author != Auditor != Reviewer`**, mutually blind under a default-reject posture before publication.
- [ ] Keep the principal investigator / analyst **blind to intermediate metrics** while test batches execute; interrupt only on operational faults or full batch completion.

## Gate 2 · Finite-Sample Statistical Ratchet (`K <= 3` Folds)
- [ ] Run `python3 frm_ratchet.py lint` (or `publish` across a full pre-registered batch) over paired binary outcomes:
  - Exact two-sided discrete binomial McNemar `p` (`McNemar 1947`): exact rational arithmetic up to 2,000 discordant pairs, cancellation-free Stirling/KL log-space recurrence in `O(1)` memory for `2,001..10^7`, and `O(1)` continuity-corrected normal tail for `10^7 < n_d <= 10^15`.
  - Exact conservative 3-fold Union-Bound alpha budget (`FOLD_ALPHA_BUDGET = {1: 0.001, 2: 0.014, 3: 0.035}`, summing to `0.050`) combined with step-down **Holm-Bonferroni** (`Holm 1979`) across the full pre-registered candidate arm family `m_total` (fixed-schedule arms only; optionally-stopped and integrity-failed arms never enter fixed-schedule Holm step-down).
  - **Russo-Zou adaptive bias floor** (`Russo & Zou 2020`): defaults to paired-difference range width `W = 2.0` (`D_i in {-1, 0, +1}`, floor `sqrt(2 * b * ln 2 / n)`); opt in to `shared_fixed_control=True` (`W = 1.0`, `sqrt(b * ln 2 / (2n))`) strictly when all candidate arms share one fixed control on the same fixed sample. Under `<= 1`-bit binary feedback per fold (`Blum & Hardt 2015`), `b = fold + log2(m_total)` is the budgeted mutual-information cap enforced as the minimum charged floor; inspecting continuous holdout metrics leaks additional bits and requires passing a higher explicit `--bits-leaked`. Worst-case paired sampling SE is always `1.0 / sqrt(n)`.
- [ ] If unscheduled peeking occurs, fixed-schedule alpha cutoffs are invalid: supply the sequential discordant `0/1` flip stream to the log-space directional predictable **fractional-Kelly (`<= 0.5 f*`) betting `e`-process** (`Ville 1939`; `Kelly 1956`; `Shafer 2021`; `Waudby-Smith & Ramdas 2024`; conservative two-sided-split threshold `E_t >= 2 / alpha_arm`).
- [ ] Check observation dependence / clustering (shared templates, subjects, or batches) before treating `n` as i.i.d.

## Gate 3 · Both Error Poles, Hard Invariants & Legal Factor Decomposition
- [ ] Report **both error poles**: false positives (under-rejection) **and** `neg_flips` (over-rejection degrading valid baseline cases).
- [ ] Enforce locked two-sided secondary invariant bounds (`|side_effect_drift| <= max_side_effect_drift`, catching both regressions and evaluation leakage) and exact null-toggle equivalence (`null_toggle_diff == 0.0`); record all invariant values explicitly in published outputs.
- [ ] **Pre-registered factor decomposition (De Morgan rule: `not(A and B) = not(A) or not(B)`):** Splitting a failed test to isolate a candidate working factor is permitted **only** along a pre-registered mechanistic factor (never post-hoc subgroup shopping), and the isolated factor re-enters at **Fold 1** with zero carry-over credit.

## Gate 4 · Zero-Discretion Two-Bucket Publishing (`SURVIVED` vs `[x]` `1x`) & `0`-Bit Fresh-Draw Confirmation
- [ ] **Zero-discretion publishing (`python3 frm_ratchet.py publish` + `verify-bundle`):** Once a frozen pre-registered batch finishes, zero post-hoc cherry-picking occurs:
  - **`survived/`:** Candidates clearing all hard invariants, exact step-down alpha-spending/Holm (or anytime `e`-process), and the Russo-Zou floor go public cleanly.
  - **`context_failed_1x/` (marked `[x]` / `1x`):** Every candidate that fails or stays inside the uncertainty floor **still goes public** in a separate bucket stamped `[x]` (`1x`) with its exact local context — acknowledging that failing in *one* local context does not prove universal impossibility (`not(A and B) = not(A) or not(B)`), eliminating file-drawer bias (`Rosenthal 1979`), and pinning both buckets + `INDEX.md` in one SHA-256 `publish_manifest.json`. Anchor `manifest_sha256` externally to prevent silent local rewrites.
- [ ] Discount small-`n` (`n < 500`) and small-discordant-event (`pos_flips + neg_flips < 500`) screening magnitudes against Winner's Curse / Type-M exaggeration (`Bassler et al. 2010`; `Gelman & Carlin 2014`).
- [ ] Promote from `PASS_SCREEN` to `PASS_CONFIRMED` **only** via a single-shot **`0`-bit fresh draw (`--fresh-draw`, `m_total_arms == 1`, `bits_charged == 0.0`, `n >= 500`)** (`Recht et al. 2019`) paired with a minimal counterfactual perturbation check ablating the claimed mechanism while holding everything else fixed -> **CONFIRM** or **RETIRE**.
