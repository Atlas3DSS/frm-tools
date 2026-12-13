# FRM Tools — Falsifiable Research Methodology Toolkit

Domain-agnostic, zero-dependency Python 3.10+ tools and protocols for iterative **Probable, Verifiable, Falsifiable (PVF)** experiments under finite sample and attention budgets — usable across science, engineering, clinical screening, A/B testing, forecasting, software systems, ML, or fieldwork.

**Why this exists:** Sequential biostatistics, adaptive data analysis, betting martingales, and metascience already provide exact finite-sample bounds against the common ways iterative experiments fool themselves — but practitioners outside those subfields rarely remember every check under cognitive load. **FRM Tools** operationalizes those bounds deterministically and enforces **zero-discretion two-bucket publishing** so non-surviving results are never quietly dropped into a file drawer.

---

## What Survived Blind Pre-Release Audits (and What Went to `[x]` `1x`)

Before going live, every candidate module — including all 8 modules from [`Atlas3DSS/centaur-toolkit`](https://github.com/Atlas3DSS/centaur-toolkit) and our own initial pre-release drafts of `frm_ratchet.py` — went through independent, mutually blind adversarial audits (`Author != Auditor != Reviewer`) under a default-reject posture across four gates: domain-agnostic scope, mathematical/edge-case soundness, zero-dependency fail-closed hygiene, and empirical honesty.

- **Surviving toolkit (in repo root):**
  1. [`frm_ratchet.py`](frm_ratchet.py): exact discrete McNemar test, conservative 3-fold Union-Bound alpha-spending + step-down Holm-Bonferroni, paired Russo-Zou bias floor, log-space directional predictable fractional-Kelly (`<= 0.5 f*`) betting `e`-process, blind SHA-256 `prereg`, atomic symlink-safe zero-discretion `publish`, and fail-closed `verify-bundle`.
  2. [`PROTOCOL.md`](PROTOCOL.md): 5-Gate Blind Research Protocol.
  3. [`examples/sample_batch.json`](examples/sample_batch.json): ready-to-run paired batch example.
- **Failed in this domain-agnostic context — publicly archived in [`context_failed_1x/`](context_failed_1x/) (marked `[x]` `1x`):**
  - All 8 modules from `Atlas3DSS/centaur-toolkit` (`audit_hygiene`, `circuit_breaker`, `pke_costing_gate`, `radar_wrapper`, `scalpel_4cut`, `seal_prereg`, `standard_candle_energy`, `verified_ledger_core`) plus our own pre-release `frm_ratchet_v0_1_draft`. None were hidden or deleted; each carries its exact blind-audit failure gates and a De Morgan context note stating what alternate context it might still serve. `Atlas3DSS/centaur-toolkit` remains public (marked superseded, not hidden) as an open historical starting point.

---

## Zero-Discretion Two-Bucket Publishing (`survived/` vs `context_failed_1x/`)

Once a pre-registration is frozen and `frm_ratchet.py publish` runs on a completed batch, zero post-hoc cherry-picking occurs:
- **`survived/`:** Pre-registered candidate arms clearing all locked hard invariants, exact step-down alpha-spending/Holm (or anytime `e`-process), and the Russo-Zou floor go public cleanly.
- **`context_failed_1x/` (marked `[x]` / `1x`):** Every non-surviving candidate **still goes public** in a separate bucket stamped `[x]` (`1x`) with its exact local context — acknowledging that failing in one tested context does not prove universal impossibility (`not(A and B) = not(A) or not(B)`), eliminating file-drawer bias (`Rosenthal 1979`).
- **Fail-closed verification (`verify-bundle`):** Verifies pre-registered candidate arm parity (`survived ∪ context_failed_1x == prereg.arms`), locked drift bounds, mathematical self-consistency of every record, strict JSON types, absence of symlinks/unlisted files, optional full deterministic recomputation (`--batch`), and an externally anchored `--expected-manifest-sha256`.

---

## Quick Start (Python 3.10+, Zero External Dependencies)

Every command below runs verbatim from the repository root:

```sh
# 1. Freeze a SHA-256-sealed blind pre-registration (control_baseline is tracked separately from candidate arms)
python3 frm_ratchet.py prereg \
  --out /tmp/frm_demo_prereg.json \
  --title "Treatment vs Control Demo" \
  --control-baseline arm0_control \
  --max-drift 0.05 \
  --pass-criterion "Clears exact alpha-spending/Holm + Russo-Zou floor with |side_effect_drift| <= 0.05" \
  --fail-criterion "Non-positive delta or invariant drift > 0.05" \
  --arms arm1_candidate_a,arm2_candidate_b \
  --strata high_info,low_info \
  --pin frm_ratchet.py

# 2. Grade a single paired finite-sample outcome (default paired [-1, 1] width W=2.0)
python3 frm_ratchet.py lint --n 200 --pos-flips 45 --neg-flips 2 --fold 2 --m-total-arms 2 --side-effect-drift 0.01

# 3. Grade a 0-bit single-arm fresh-draw confirmation (n >= 500 required for PASS_CONFIRMED)
python3 frm_ratchet.py lint --n 600 --pos-flips 60 --neg-flips 10 --fresh-draw

# 4. Deterministically publish the bundled sample batch into survived/ + context_failed_1x/ ([x]) and verify it
python3 frm_ratchet.py publish \
  --prereg /tmp/frm_demo_prereg.json \
  --batch examples/sample_batch.json \
  --out-dir /tmp/frm_demo_bundle

python3 frm_ratchet.py verify-bundle \
  --bundle-dir /tmp/frm_demo_bundle \
  --prereg /tmp/frm_demo_prereg.json \
  --batch examples/sample_batch.json

# 5. For unscheduled peeking only: directional log-space fractional-Kelly (<= 0.5 f*) e-process
python3 frm_ratchet.py bet --outcomes 1,1,1,0,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1 --null-p0 0.5

# 6. Run unit tests & checksum verification
python3 -m unittest discover -p 'test_*.py'
sha256sum -c SHA256SUMS.txt
```

---

## Explicit Statistical & Threat-Model Scope

1. **Exact discrete McNemar (`McNemar 1947`):** Exact rational arithmetic (`Fraction`) up to 2,000 discordant pairs, cancellation-free Stirling/KL log-space recurrence in `O(1)` memory for `2,001..10^7`, and `O(1)` continuity-corrected normal tail above `10^7` (up to `10^15`); avoids asymptotic Gaussian shortcuts at small and medium `n`.
2. **Exact conservative 3-fold alpha-spending (`FOLD_ALPHA_BUDGET = {1: 0.001, 2: 0.014, 3: 0.035}`, sum `= 0.050`):** Combined with step-down Holm-Bonferroni (`Holm 1979`) over the full pre-registered candidate family `m_total` (fixed-schedule arms only; optionally-stopped arms never enter Holm step-down), controlling `FWER <= 0.050` under arbitrary sample-size spacing, overlapping or disjoint folds, and arbitrary inter-arm correlation.
3. **Paired-difference Russo-Zou floor (`Russo & Zou 2020`):** Defaults to paired-difference range width `W = 2.0` (`sqrt(2 * b * ln 2 / n)`). Opt in to `--shared-fixed-control` (`W = 1.0`, `sqrt(b * ln 2 / (2n))`) strictly when every candidate arm compares against one fixed control on the same fixed dataset. Worst-case paired sampling SE is always `1.0 / sqrt(n)`. Assumes i.i.d. observations and `<= 1`-bit binary feedback per fold (`Blum & Hardt 2015`); inspect continuous holdout metrics -> pass a higher explicit `--bits-leaked`.
4. **Anytime-valid unscheduled peeking (`Ville 1939`; `Kelly 1956`; `Shafer 2021`; `Waudby-Smith & Ramdas 2024`):** Uses a directional upper-tail (`H0: E[X] <= p0`) strictly predictable fractional-Kelly (`<= 0.5 f*`) log-space betting `e`-process with default conservative two-sided-split threshold `E_t >= 2 / alpha`.
5. **Local vs adversarial tamper threat model:** Local SHA-256 verification detects accidental omissions, post-publish deletions, unregistered arms, and record/bucket spoofing. Against an adversary with full local write access, anchor `prereg.json`'s SHA-256 and `publish_manifest.json`'s `manifest_sha256` externally (e.g., git commit or append-only transparency log) and pass `--expected-manifest-sha256` to `verify-bundle`.

---

## Foundational Credits

- McNemar (*Psychometrika*, 1947) · Holm (*Scand. J. Stat.*, 1979) · O'Brien & Fleming (*Biometrics*, 1979) · Lan & DeMets (*Biometrika*, 1983)
- Russo & Zou (*IEEE TIT*, 2020) · Blum & Hardt (*The Ladder*, ICML 2015)
- Ville (*Étude critique de la notion de collectif*, 1939) · Kelly (*BSTJ*, 1956) · Shafer (*JRSS-A*, 2021) · Ramdas et al. (*Stat. Sci.*, 2023) · Waudby-Smith & Ramdas (*JRSS-B*, 2024)
- Rosenthal (*Psych. Bull.*, 1979) · Bassler et al. (*JAMA*, 2010) · Gelman & Loken (2013) · Gelman & Carlin (*Perspect. Psychol. Sci.*, 2014) · Recht et al. (ICML 2019)
- Platt (*Strong Inference*, *Science*, 1964) · Heuer (*Analysis of Competing Hypotheses*, 1999)

License: Apache-2.0 (`LICENSE`).
