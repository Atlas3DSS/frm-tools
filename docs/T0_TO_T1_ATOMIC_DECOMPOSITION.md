# FRM Tools t=0 to t=1 Blind Atomic Decomposition

Baseline anchor: `Atlas3DSS/frm-tools` `main@7584f4a` (`t=0`, preserved unmodified on `main`; `t=1` refactored on branch `refactor/t1-true-atomics`).

## Summary Measurements

| Metric | t=0 (`frm_*.py`) | t=1 Layer 0 (`frm_tools/atomics/`) | t=1 Layer 1 (`frm_tools/functionals/`) |
|---|---:|---:|---:|
| Modules | 4 | 8 | 6 |
| Public exported callables | 46 | 48 | 13 |
| Total top-level `def`s | 208 | 60 | 15 |
| Functions > 100 LOC | 20 | 0 | 0 |
| `0-4` bit stratum (`<= 16` LOC) | 99 | 42 | 2 |
| `4-8` bit stratum (`17..256` LOC) | 105 | 18 | 13 |
| `>8` bit stratum (`> 256` LOC) | 4 | 0 | 0 |
| Layer import-purity violations | n/a | 0 | 0 |

Applying FRM recursively and blindly to `frm-tools` exposed two structural findings:

1. `t=0` stacks unrelated primitives inside monolithic modules (`10,105` LOC across 4 files, 4 functions exceeding 256 LOC: `evaluate_family` at 341 LOC, `verify_bundle` at 298 LOC, `check_markdown_review` at 272 LOC, and `check_json_data` at 266 LOC).
2. `t=0` duplicates 5 core roles across 14 implementations (`strict_json`, `mcnemar`, `russo_zou`, `nofollow_read`, `word_count`) with 14/15 (`0.9333`) discordant behavioral pairs, including a concrete units discrepancy in Russo-Zou bounds: `frm_ratchet.py` converts `bits` to nats via `ln(2)`, whereas `frm_experiment_gate.py` applies `sigma * sqrt(2 * bits / n)` without `ln(2)` (treating the argument as nats).

## 1. Exact t=0 to t=1 Factorization Table

| t=0 Dense Functional | t=0 LOC | Extracted Layer-0 Atomics (`frm_tools.atomics`) | Composed Layer-1 Functional (`frm_tools.functionals`) |
|---|---:|---|---|
| `frm_ratchet.evaluate_family` | 341 | `statistics.exact_mcnemar_fraction`, `statistics.holm_step_cutoff`, `statistics.russo_zou_floor`, `wald.kelly_bet_factor`, `belnap.belnap_classify`, `integrity.sha256_bytes` | `sequential_test.evaluate_mcnemar_holm_family`, `sequential_test.run_kelly_eprocess` |
| `frm_ratchet.verify_bundle` | 298 | `integrity.sha256_file`, `integrity.verify_sha256_digest`, `integrity.loads_strict_json`, `integrity.verify_hash_chain_step`, `belnap.belnap_classify` | `review_budget.evaluate_manifest_integrity`, `belnap_ledger.verify_belnap_ledger` |
| `frm_ratchet.martingale_bet_evalue` | 53 | `wald.kelly_bet_factor`, `wald.llr_bernoulli`, `wald.sprt_thresholds`, `wald.sprt_decision` | `sequential_test.run_kelly_eprocess`, `sequential_test.run_wald_sprt` |
| `frm_ratchet.mcnemar_tail` + `holm_bonferroni_exact` + `russo_zou_expectation_bound` | 152 | `statistics.exact_mcnemar_fraction`, `statistics.holm_step_cutoff`, `statistics.russo_zou_floor` | `sequential_test.evaluate_mcnemar_holm_family` |
| `frm_experiment_gate.check_global_multiplicity` | 144 | `statistics.exact_mcnemar_fraction`, `statistics.holm_step_cutoff`, `statistics.russo_zou_floor` (explicit `units="bits"|"nats"`) | `sequential_test.evaluate_mcnemar_holm_family` |
| `frm_experiment_gate.check_split_disjointness` | 101 | `statistics.jaccard_ngrams`, `integrity.sha256_bytes`, `quotient.kernel_equivalence` | `self_audit.audit_frm_repo` |
| `frm_experiment_gate.check_truncation_and_sentinel_leakage` | 213 | `statistics.exact_auroc`, `integrity.scan_hygiene_text`, `quotient.stratum_split` | `review_budget.evaluate_review_document` |
| `frm_experiment_gate.check_plot_script_and_jitter` | 69 | `statistics.exact_pearson`, `integrity.sha256_file` | `self_audit.audit_frm_repo` |
| `frm_experiment_gate._read_chain` + `enroll_ticket` / `close_ticket` | 159 | `integrity.loads_strict_json`, `integrity.canonical_json_bytes`, `integrity.verify_hash_chain_step` | `belnap_ledger.verify_belnap_ledger` |
| `frm_review_budget.check_markdown_review` + `check_json_data` + `check_repo_tiers` | 709 | `integrity.count_words_strict`, `integrity.scan_hygiene_text`, `integrity.loads_strict_json`, `belnap.belnap_classify`, `quotient.stratum_split` | `review_budget.evaluate_review_document` |
| `frm_primitives.validate_ratchet` + `load_ratchet_state` + `export_topo_fragment` | 393 | `integrity.loads_strict_json`, `integrity.canonical_json_bytes`, `integrity.verify_hash_chain_step`, `integrity.count_words_strict`, `integrity.scan_hygiene_text` | `belnap_ledger.verify_belnap_ledger`, `self_audit.audit_frm_repo` |
| Missing in `t=0` (exposed blindly) | 0 | `belnap.*`, `quotient.*`, `polytope.*`, `simplex.*`, `wald.llr_*`/`sprt_*`, `holes.*` | `polytope_filter.*`, `belnap_ledger.*`, `sequential_test.run_wald_sprt`, `ripple_plan.*` |

## 2. Blind Self-Audit Belnap Ledger

Every claim is classified in 4-valued Belnap logic (`[10]` verified, `[01]` falsified, `[00]` open hole, `[11]` irreducible tension) and reproduced by `python3 -B -W error -m frm_tools self-audit --root .`:

| Claim ID | Belnap | Label | 5-Option Hole Route | Evidence and Mechanism |
|---|---|---|---|---|
| `AUDIT-L0-PURITY` | `[10]` | `VERIFIED` | n/a | All 8 modules in `frm_tools/atomics/` import Python stdlib only (`0` violations) and have `0` functions in the `>8`-bit stratum. |
| `AUDIT-L1-COMPOSITION` | `[10]` | `VERIFIED` | n/a | All 6 modules in `frm_tools/functionals/` import only Python stdlib and `frm_tools.atomics` (`0` violations). |
| `AUDIT-HYGIENE-CLEAN` | `[10]` | `VERIFIED` | n/a | `integrity.scan_hygiene_text` reports `0` forbidden paths, `0` dial slang tokens, and `0` typographic dashes outside the verbatim Axiom-0 block in `README.md`. |
| `AUDIT-T0-DUPLICATE-DRIFT` | `[01]` | `FALSIFIED` | n/a | `t=0` assumption that standalone copies stay identical is falsified: `14/15` helper pairs across 5 roles diverge (notably Russo-Zou `ln(2)` bits-vs-nats drift, McNemar exact cap presence, and JSON depth caps). |
| `AUDIT-T0-MISSING-ALGEBRAIC-ATOMICS` | `[00]` | `HOLE_UNKNOWN` | `MORE_POLICY` | `t=0` had binary PASS/FAIL + 3 buckets only; it lacked reusable Layer-0 primitives for Belnap bilattice algebra, `ker(Pi)` quotient collisions, half-space nogood cuts, simplex/SLERP norm conservation, Wald SPRT boundaries, and 5-option fuzz hole routing required by downstream derivatives. |
| `AUDIT-T0-SINGLE-TLPQ-COUPLING` | `[00]` | `HOLE_UNKNOWN` | `LESS_POLICY` | `t=0` required full plan/batch JSON envelopes (`frm/plan/4`, `frm/batch/4`) or repo trees to run a single statistical or integrity check; Layer-0 atomics remove that coupling for low-TLPQ callers. |
| `AUDIT-STANDALONE-VS-DRY-TENSION` | `[11]` | `CONTRADICTION_TENSION` | `COMBO` | `test_frm_experiment_gate.py::TestModuleConstraints::test_loc_and_pure_stdlib_only` enforces via AST that `frm_experiment_gate.py` imports stdlib only, preventing it from importing `frm_tools.atomics`. Resolution in `t=1`: preserve all 4 `t=0` scripts intact for standalone drop-in compatibility and prove behavioral equivalence against `frm_tools` atomics in `tests/`. |

## 3. Deterministic Ripple Manifest and Early Cutoff

Machine-readable manifest: [ripple_manifest.json](ripple_manifest.json) (generated by `python3 -B -W error -m frm_tools ripple-plan --root . --out docs/ripple_manifest.json` from [ECOSYSTEM.md](../ECOSYSTEM.md), `19` downstream `Atlas3DSS/*` derivatives).

### Early-Cutoff Fan-Out by Changed Layer-0 Atomic

When a future change modifies only a subset of Layer-0 atomics, downstream blind ripple agents spawn strictly for repositories whose dependency set intersects `--changed-atomics`:

| Changed Layer-0 Atomic | Spawned Derivatives | Early-Cutoff Skipped | Target Repositories |
|---|---:|---:|---|
| `polytope` | 2 | 17 | `frm-experiment-viewer`, `atlas-nogood-hypergraph` |
| `wald` | 2 | 17 | `meredith-entropy-spec-draft`, `monkey-fleas` |
| `simplex` | 4 | 15 | `sliding-window-kv-radon-nikodym`, `local-tangent-procrustes-hub`, `atlas-sacred-wuu-kv-falsifier`, `platos-toolkit` |
| `belnap` | 8 | 11 | `unlv-masters-thesis`, `frm-experiment-viewer`, `quotient-manifold-bridges`, `local-tangent-procrustes-hub`, `atlas-sacred-wuu-kv-falsifier`, `enclosure-bullshit-tunnel`, `ferm-falsified-bundles`, `platos-kaleidoscope` |
| `holes` | 8 | 11 | `unlv-masters-thesis`, `frm-experiment-viewer`, `quotient-manifold-bridges`, `local-tangent-procrustes-hub`, `atlas-sacred-wuu-kv-falsifier`, `enclosure-bullshit-tunnel`, `ferm-falsified-bundles`, `era-01-cuneiform-bronze` |
| `quotient` | 9 | 10 | `quotient-manifold-bridges`, `gutenbergs-slide-deck`, `gutenbergs-manifold`, `enclosure-bullshit-tunnel`, `platos-kaleidoscope`, `era-01-cuneiform-bronze`, `era-02-axial-classical`, `era-03-manuscript-codex`, `era-04-gutenberg-print-horizon` |
| `integrity` | 19 | 0 | All 19 standalone derivatives (`SHA256SUMS.txt` and strict JSON baseline) |
| `statistics` | 19 | 0 | All 19 standalone derivatives (McNemar/Holm/Russo-Zou evaluation baseline) |

Full per-repository mapping (`t=0 -> t=1` spawns all 19 on full baseline change; targeted changes apply exact early cutoff as above) is sealed in [ripple_manifest.json](ripple_manifest.json).

## 4. Minimal TLPQ Usage Examples

### Layer 0 (1-Line Atomic Call)

```python
from frm_tools.atomics.belnap import belnap_join
from frm_tools.atomics.polytope import evaluate_halfspace

assert belnap_join("10", "01") == "11"
assert evaluate_halfspace([3, 4], 10, [1, 1])["chebyshev_margin"] == 0.6
```

CLI single-atomic invocation:

```bash
python3 -B -W error -m frm_tools invoke belnap.belnap_join --args '["10", "01"]'
```

### Layer 1 (Explicit Functional Composition)

```python
from frm_tools.functionals.polytope_filter import filter_nogood_polytope
from frm_tools.functionals.sequential_test import run_wald_sprt

poly = filter_nogood_polytope([[0.2, 0.2], [0.9, 0.9]], [{"cut_id": "C1", "a": [1, 1], "b": 1}])
sprt = run_wald_sprt([1, 1, 1, 1, 1, 1, 1, 1, 1, 1], p0=0.5, p1=0.8)
```

### Layer 2 (Full Pipeline, Self-Audit, and Ripple Plan)

```bash
python3 -B -W error -m frm_tools self-audit --root .
python3 -B -W error -m frm_tools ripple-plan --root . --changed-atomics polytope,wald
python3 -B -W error frm_ratchet.py legacy-describe --n 200 --pos-flips 40 --neg-flips 5
```

## What We Cannot Say

Factoring `frm-tools` into 3 layers and passing all unit tests, purity checks, hygiene scans, and manifest checks verifies deterministic local code structure and equivalence on tested inputs only; it cannot certify that derivative repositories outside this workspace currently pin `t=1` commits, that `ECOSYSTEM.md` keyword cues capture undeclared transitive dependencies in unseen branches, or that no unmodeled mathematical edge case exists.

- `certifies_zero_unknowns: false`
