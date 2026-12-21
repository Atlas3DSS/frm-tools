# AGENT.md: Machine and Operator Contract (FRM Tools)

Authoritative files in this repository:

- [frm_ratchet.py](frm_ratchet.py) and [test_frm_ratchet_v02.py](test_frm_ratchet_v02.py)
- [frm_experiment_gate.py](frm_experiment_gate.py) and [test_frm_experiment_gate.py](test_frm_experiment_gate.py)
- [frm_review_budget.py](frm_review_budget.py) and [test_frm_review_budget.py](test_frm_review_budget.py)
- [frm_primitives.py](frm_primitives.py) and [test_frm_primitives.py](test_frm_primitives.py)
- [frm_tools/](frm_tools/__init__.py) (`atomics/`, `functionals/`, `facade.py`, `cli.py`) and [T0_TO_T1_ATOMIC_DECOMPOSITION.md](docs/T0_TO_T1_ATOMIC_DECOMPOSITION.md)
- [SCHEMA.json](primitives/SCHEMA.json), [INDEX.md](primitives/INDEX.md), and [composed_ngrams.jsonl](primitives/ngrams/composed_ngrams.jsonl)
- [README.md](README.md), [CENTAUR.md](CENTAUR.md), [ECOSYSTEM.md](ECOSYSTEM.md), [ACKNOWLEDGEMENTS.md](ACKNOWLEDGEMENTS.md), [LICENSE](LICENSE), and [SHA256SUMS.txt](SHA256SUMS.txt)

## Executive Summary

### Categories

- Statistical evaluation and pre-launch host gating via [frm_ratchet.py](frm_ratchet.py) and [frm_experiment_gate.py](frm_experiment_gate.py)
- Clean-Markdown review budgets and hash-chained primitives ratcheting via [frm_review_budget.py](frm_review_budget.py) and [frm_primitives.py](frm_primitives.py)

### Facts

- Every module runs on Python `3.10+` stdlib under `python3 -B -W error` with strict RFC 8259 JSON and zero external packages
- `primitives/` is hard-capped at `11` canonical files (`<= 12` ceiling) with zero symlinks, zero hardlinks, and zero per-primitive Markdown files
- All tools exit `0` strictly on pass and `2` fail-closed on contract, integrity, Unicode, leak, or CLI violations

**Backing Sources:** [README.md](README.md), [CENTAUR.md](CENTAUR.md), [SCHEMA.json](primitives/SCHEMA.json), [INDEX.md](primitives/INDEX.md)

## 1. Runtime and Determinism Contract

- Python `3.10+` standard library only (tested on Python `3.12`), zero external packages, zero network I/O.
- All modules and tests execute cleanly under `python3 -B -W error`.
- Strict RFC 8259 JSON handling across all four tools rejects `NaN`, `Infinity`, `-Infinity`, duplicate object keys, and symlink/path-traversal escapes; `frm_ratchet.py`, `frm_review_budget.py`, and `frm_primitives.py` additionally reject lone UTF-16 surrogates and NUL bytes.
- Epistemic boundary fields by tool: `frm_ratchet.py evaluate-family`, `frm_ratchet.py legacy-describe`, `frm_review_budget.py`, and `frm_primitives.py` emit `"certifies_zero_unknowns": false`; `frm_ratchet.py publish-bundle` writes `family_result.json` carrying `"certifies_zero_unknowns": false`; `frm_ratchet.py verify-bundle` emits an explicit `what_cannot_be_verified` list; `frm_experiment_gate.py` emits `{exit_code, gate, metrics, passed, violations}`.

## 2. `frm_ratchet.py` (v0.2)

Deterministic evaluator, atomic generation store, and fail-closed bundle verifier.

Schemas: `frm/plan/4`, `frm/batch/4`, `frm/family_result/4`, `frm/bundle/4`, `frm/witness_receipt/4`, `frm/release/4`, `frm/registry_checkpoint/4`.

Trust scopes:

- `local_integrity_only`: standalone offline evaluation without external witness receipts; verifies schemas, unit-level paired provenance, cluster-repeat policy, verified shared-control parity, pinned scorer/model digests, measured invariants, exact rational McNemar (`d <= 10000`, outward-rounded Robbins/Stirling certified intervals above cap), exact rational Holm-Bonferroni, Russo-Zou expectation bounds, and local bundle hashes.
- `externally_anchored`: requires `--receipts` and `--trust` (with optional `--releases`) proving an unbroken signed chain (`ADMIT -> FREEZE -> ACQUIRE -> RELEASE* -> PUBLISH`) with predeclared release-alphabet accounting and witnessed sequential e-process support; promoting an arm to `PASS_CONFIRMED_RELEASE` in `evaluate-family` also requires `--checkpoint`.

CLI subcommands and exit codes:

1. `evaluate-family --plan PLAN --batch BATCH [--receipts FILE --trust FILE] [--checkpoint FILE] [--releases FILE]`
2. `publish-bundle --plan PLAN --batch BATCH --store-dir DIR [--receipts FILE --trust FILE] [--checkpoint FILE] [--releases FILE]`
3. `verify-bundle --bundle-dir DIR --plan PLAN [--batch BATCH] [--receipts FILE --trust FILE] [--checkpoint FILE] [--releases FILE] [--expected-manifest-sha256 HEX] [--require local|release]`
4. `legacy-describe (--n N --pos-flips K --neg-flips M [--bits-leaked B] [--shared-control] [--exact-cap C] [--beyond-exact-policy certified_interval|unsupported] | --legacy-bundle-dir DIR --legacy-prereg FILE)`
5. Exit codes: `0` pass, `1` verification mismatch in `verify-bundle`, `2` fail-closed `FRMError` or CLI usage error.

## 3. `frm_experiment_gate.py`

Eight fail-closed deterministic host gates covering 12 CLI subcommands (JSON on `stdout`; exit `0` pass, `2` gate violation, `1` CLI usage error on `stderr`):

1. Split disjointness: `split-disjointness (--input FILE | --train FILE --eval FILE) [--max-jaccard 0.85]`.
2. Suite fingerprint and compatibility: `suite-fingerprint --spec FILE` and `suite-compatibility --input FILE [--allow-in-distribution]`.
3. Role and control parity: `role-parity --input FILE`.
4. Truncation and sentinel leakage: `truncation-sentinel --input FILE [--max-truncation-rate 0.10] [--suspicious-base-auroc 0.85] [--low-base-acc 0.50]`.
5. Pre-launch freeze and verification: `freeze-prelaunch --out FILE PATH [PATH ...]` and `verify-freeze --manifest FILE`.
6. Global multiplicity: `global-multiplicity --input FILE [--alpha 0.05] [--allow-partial-cells] [--min-required-cells N] [--total-planned-tests N] [--bits B] [--sigma 0.5]`.
7. Enrollment ledger: `enroll-ticket --ledger FILE --ticket FILE`, `close-ticket --ledger FILE --ticket-id ID --outcome FILE`, and `audit-ledger --ledger FILE [--allow-open-tickets]`.
8. Plot AST and jitter bounds: `plot-jitter --script FILE [--jitter FILE] [--axis-span X]`.

## 4. `frm_review_budget.py` (v0.3)

Clean-sheet LangSec attention-budget guard enforcing explicit caller-supplied strict ASCII base-10 positive integer caps (`1..999999999999999999`). Every execution emits one JSON object (`schema: "frm_review_budget_report/v1"`) on `stdout` and exits `0` on pass or `2` on any violation or CLI argument error (`--help` exits `0`).

1. `check-markdown TARGET --max-facts N --max-categories N --max-universals N [--allow-single-layer] [--corpus-root DIR] [--reject-packed-items] [--max-semicolons-per-item N] [--verify-anchors] [--json]`
2. `check-json TARGET --max-facts N --max-categories N --max-universals N [--allow-single-layer] [--corpus-root DIR] [--reject-packed-items] [--max-semicolons-per-item N] [--json]`
3. `check-repo-tiers REPO_DIR --max-front-words N [--require-caveat] [--json]`

## 5. `frm_primitives.py` (Primitives Ratchet and N-Gram Composer)

Zero-sprawl append-only hash-chained ledger of verified surviving primitives across eight fixed domains (`STAT`, `LOG`, `VER`, `TOPO`, `LING`, `SYS`, `ML`, `AUD`) plus typed 2-gram and 3-gram compositions (`primitives/ngrams/composed_ngrams.jsonl`).

Hard invariants enforced fail-closed (`exit 0` pass, `exit 2` violation):

- Fixed layout under `primitives/`: `SCHEMA.json` (hardcoded non-weakening ceilings), auto-generated `INDEX.md` (`<= 400` words across `wc -w`, regex word tokens, and non-punctuation counts), eight canonical ASCII sorted-key domain `.jsonl` files, and `ngrams/composed_ngrams.jsonl` (`11` files, hard cap `<= 12`, zero per-primitive `.md` files, zero symlinks, zero hardlinks `st_nlink == 1`).
- Per-primitive contract: monotonic `PRM-<CODE>-NNN`, `name <= 72` chars, `why_useful <= 3` LF-only lines and `<= 280` chars, single-line non-placeholder `agent_hook <= 220` chars and `centaur_hook <= 220` chars, zero C0/C1/BiDi/invisible (`Cf`) Unicode or whitespace padding, closed-vocabulary `io_types {in, out}`, `survival_status == "SURVIVED_VERIFIED"`, leak-free `evidence_ref`, `first_seen_phase`, `1..3` canonical `topo_anchors`, and SHA-256 `prev_sha256 -> record_sha256` chain.
- Per-N-gram contract: monotonic `NGRAM-NNN`, `k in {2, 3}`, pairwise-distinct existing primitive IDs with exact seam typing `A.io_types.out == B.io_types.in`, `why_useful <= 3` LF-only lines and `<= 280` chars, both non-placeholder hooks, `SURVIVED_VERIFIED`, leak-free `verification_receipt`, and SHA-256 hash chain.

CLI subcommands:

1. `validate [--root DIR]`
2. `append --domain DOMAIN --record-json FILE_OR_DASH [--root DIR]`
3. `query [--root DIR] [--domain DOMAIN] [--anchor ANCHOR] [--in-type TAG] [--out-type TAG] [--text SUBSTR] [--include-ngrams] [--format json|text]`
4. `ngram-candidates [--root DIR] [--k 2|3] [--domain DOMAIN] [--in-type TAG] [--out-type TAG] [--limit N]`
5. `append-ngram --record-json FILE_OR_DASH [--root DIR]`
6. `render-index [--root DIR]`
7. `export-topo-fragment --out FILE [--root DIR] [--created-utc ISO]`

## 6. Three-Layer `frm_tools` Package and CLI (`t=1`)

Deterministic 3-layer decomposition preserving 100% backward compatibility with the four standalone `t=0` modules:

- **Layer 0 (`frm_tools/atomics/`):** `8` pure-stdlib modules (`belnap`, `holes`, `integrity`, `polytope`, `quotient`, `simplex`, `statistics`, `wald`), `48` exported callables.
- **Layer 1 (`frm_tools/functionals/`):** `6` explicit compositions (`belnap_ledger`, `polytope_filter`, `review_budget`, `ripple_plan`, `self_audit`, `sequential_test`), `13` exported callables.
- **Layer 2 (`frm_tools/facade.py`, `frm_tools/cli.py`):** unified imports plus CLI (`python3 -B -m frm_tools` or `frm-tools`; exit `0` pass, `2` fail-closed):
  1. `list-atomics [--module MODULE]`
  2. `list-functionals [--module MODULE]`
  3. `inspect-atomic MODULE.FUNC`
  4. `invoke MODULE.FUNC [--args JSON_ARRAY] [--kwargs JSON_OBJECT]`
  5. `self-audit [--root DIR]`
  6. `ripple-plan [--root DIR] [--changed-atomics a,b,...] [--out FILE]`

## 7. Verification Commands

```bash
python3 -B -W error frm_review_budget.py check-repo-tiers . --max-front-words 400 --require-caveat
python3 -B -W error frm_primitives.py validate --root .
python3 -B -W error -m frm_tools self-audit --root .
python3 -B -W error -m unittest discover -s . -p 'test_*.py' -v
python3 -B -W error -m unittest discover -s tests -p 'test_*.py' -v
sha256sum --strict -c SHA256SUMS.txt
```

## What We Cannot Say

Passing all CLI contracts, unit tests, primitive-ratchet checks, and SHA-256 manifest checks verifies deterministic tool behavior and file integrity only; it does not certify absence of unmodeled experimental confounds, off-ledger shadow runs, or external key compromise.

- `certifies_zero_unknowns: false`
