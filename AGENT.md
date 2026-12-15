# AGENT.md — Machine and Operator Contract (FRM Tools v0.3)

Authoritative files in this release:

- [frm_ratchet.py](frm_ratchet.py) and [test_frm_ratchet_v02.py](test_frm_ratchet_v02.py)
- [frm_experiment_gate.py](frm_experiment_gate.py) and [test_frm_experiment_gate.py](test_frm_experiment_gate.py)
- [frm_review_budget.py](frm_review_budget.py) and [test_frm_review_budget.py](test_frm_review_budget.py)
- [README.md](README.md), [CENTAUR.md](CENTAUR.md), [LICENSE](LICENSE), and [SHA256SUMS.txt](SHA256SUMS.txt)

## 1. Runtime and Determinism Contract

- Python `3.10+` standard library only (tested on Python `3.12`), zero external packages, zero network I/O.
- All modules and tests execute cleanly under `python3 -B -W error`.
- Strict RFC 8259 JSON handling across all three tools rejects `NaN`, `Infinity`, `-Infinity`, duplicate object keys, and symlink/path-traversal escapes; `frm_ratchet.py` and `frm_review_budget.py` additionally reject lone UTF-16 surrogates.
- Epistemic boundary fields by tool: `frm_ratchet.py evaluate-family`, `frm_ratchet.py legacy-describe`, and all `frm_review_budget.py` reports emit `"certifies_zero_unknowns": false`; `frm_ratchet.py publish-bundle` writes `family_result.json` (carrying `"certifies_zero_unknowns": false`) and returns `{generation, generation_dir, manifest_sha256, manifest, publish_receipt}`; `frm_ratchet.py verify-bundle` emits an explicit `what_cannot_be_verified` list (and fails closed if `family_result.json` omits `"certifies_zero_unknowns": false`); `frm_experiment_gate.py` emits `{exit_code, gate, metrics, passed, violations}`.

## 2. `frm_ratchet.py` (v0.2)

Deterministic evaluator, atomic generation store, and fail-closed bundle verifier.

Schemas: `frm/plan/4`, `frm/batch/4`, `frm/family_result/4`, `frm/bundle/4`, `frm/witness_receipt/4`, `frm/release/4`, `frm/registry_checkpoint/4`.

Trust scopes:

- `local_integrity_only`: standalone offline evaluation without external witness receipts; verifies schemas, unit-level paired provenance, cluster-repeat policy, verified shared-control parity, pinned scorer/model digests, measured invariants, exact rational McNemar (`d <= 10000`, outward-rounded Robbins/Stirling certified intervals above cap), exact rational Holm-Bonferroni, Russo-Zou expectation bounds, and local bundle hashes.
- `externally_anchored`: requires `--receipts` and `--trust` (with optional `--releases`) proving an unbroken signed chain (`ADMIT -> FREEZE -> ACQUIRE -> RELEASE* -> PUBLISH`) with predeclared release-alphabet accounting and witnessed sequential e-process support; promoting an arm to `PASS_CONFIRMED_RELEASE` in `evaluate-family` also requires `--checkpoint`.

CLI subcommands and exit codes:

1. `evaluate-family --plan PLAN --batch BATCH [--receipts FILE --trust FILE] [--checkpoint FILE] [--releases FILE]`
2. `publish-bundle --plan PLAN --batch BATCH --store-dir DIR [--receipts FILE --trust FILE] [--checkpoint FILE] [--releases FILE]`
3. `verify-bundle --bundle-dir DIR --plan PLAN [--batch BATCH] [--receipts FILE --trust FILE] [--checkpoint FILE] [--releases FILE] [--expected-manifest-sha256 HEX] [--require local|release]` (`--require release` mandates `--receipts`, `--trust`, `--checkpoint`, and `--batch`, with optional `--releases`).
4. `legacy-describe (--n N --pos-flips K --neg-flips M [--bits-leaked B] [--shared-control] [--exact-cap C] [--beyond-exact-policy certified_interval|unsupported] | --legacy-bundle-dir DIR --legacy-prereg FILE)`
5. Exit codes: `0` pass (`verify-bundle` satisfies `--require`), `1` verification mismatch in `verify-bundle`, `2` fail-closed `FRMError` or CLI usage error.

## 3. `frm_experiment_gate.py`

Eight fail-closed deterministic host gates covering 12 CLI subcommands (JSON on `stdout`; exit `0` pass, `2` gate violation, `1` CLI usage error on `stderr`):

1. Split disjointness: `split-disjointness (--input FILE | --train FILE --eval FILE) [--max-jaccard 0.85]` (normalized SHA-256 disjointness and 5-gram Jaccard bound).
2. Suite fingerprint and compatibility: `suite-fingerprint --spec FILE` and `suite-compatibility --input FILE [--allow-in-distribution]` (canonical 7-field hash and zero-shot OOD trend isolation).
3. Role and control parity: `role-parity --input FILE` (arm-role enum, matched-suite control, `train_steps` parity, untagged pooling block).
4. Truncation and sentinel leakage: `truncation-sentinel --input FILE [--max-truncation-rate 0.10] [--suspicious-base-auroc 0.85] [--low-base-acc 0.50]` (truncation cap, zero judge-fed sentinels, `completed_only` stratum, `frozen_base` surface-leakage halt).
5. Pre-launch freeze and verification: `freeze-prelaunch --out FILE PATH [PATH ...]` and `verify-freeze --manifest FILE` (`lstat`/`S_ISREG` symlink rejection, transitive local-import hashing, `0o444` manifest, post-run byte parity).
6. Global multiplicity: `global-multiplicity --input FILE [--alpha 0.05] [--allow-partial-cells] [--min-required-cells N] [--total-planned-tests N] [--bits B] [--sigma 0.5]` (exact rational McNemar, global Holm-Bonferroni, Russo-Zou floor, partial-cell cherry-pick block).
7. Enrollment ledger: `enroll-ticket --ledger FILE --ticket FILE`, `close-ticket --ledger FILE --ticket-id ID --outcome FILE`, and `audit-ledger --ledger FILE [--allow-open-tickets]` (hash-chained JSONL enforcing kill rule, spend cap, prior-art log, freeze hash, and reconciled outcomes).
8. Plot AST and jitter bounds: `plot-jitter --script FILE [--jitter FILE] [--axis-span X]` (AST override scan, exact Pearson `|corr(dx, y)| <= 1e-6`, `max|dx| <= 0.015 * axis_span`).

## 4. `frm_review_budget.py` (v0.3)

Clean-sheet LangSec attention-budget guard enforcing explicit caller-supplied strict ASCII base-10 positive integer caps (`1..999999999999999999`; omitted, boolean, float, non-finite, zero, negative, or oversized caps fail closed). Every execution emits one JSON object (`schema: "frm_review_budget_report/v1"`) on `stdout` and exits `0` on pass or `2` on any violation or CLI argument error (`--help` exits `0`).

`v0.3` hardening over `v0.2`:
- Substantive epistemic caveats: `_is_substantive_caveat` rejects non-epistemic filler and denial caveats (e.g., arbitrary declarative sentences with `certifies_zero_unknowns: false` appended, or denial clauses like `"no real problems"` / `"zero defects"` / `"free of bias"`) unless explicit epistemic limitation/boundary/uncertainty phrases appear outside stripped placeholders, denial phrases, and the `certifies_zero_unknowns` token.
- Inline-code hype and exclamation scanning: `_scan_prose_hype` scans inline code spans (including inside link labels and boundary-preserving split tokens joined across backticks) for hype words, hype emojis, and non-operator exclamations while exempting operators (`!=`, `!in`, `!exists`, `!0`, `!`, factorials, regex lookaheads, macros), strict shebangs (`#!/...`), strictly neutral technical identifiers (`sota`, `magic_number`), and exact-substring verified bibliography titles (Cowan 2001, Miller 1956).
- `O_NOFOLLOW` fd-pinned reads: `_open_reg_nofollow` walks every path component with `O_RDONLY | O_DIRECTORY | O_NOFOLLOW` (without lexical `..` collapse, including when `corpus_root=None` or aliased) and opens regular files with `O_RDONLY | O_NOFOLLOW | O_NONBLOCK`, reading anchors directly from the opened fd and emitting `SYMLINK_REJECTED` (including for dangling in-root symlinks), `SYMLINK_LOOP`, or `SYMLINK_TRAVERSAL_ESCAPE` without TOCTOU races.

1. `check-markdown TARGET --max-facts N --max-categories N --max-universals N [--allow-single-layer] [--corpus-root DIR] [--reject-packed-items] [--max-semicolons-per-item N] [--verify-anchors] [--json]` (`--verify-anchors` applies only to `check-markdown`).
2. `check-json TARGET --max-facts N --max-categories N --max-universals N [--allow-single-layer] [--corpus-root DIR] [--reject-packed-items] [--max-semicolons-per-item N] [--json]` (input schema `frm_review_budget/v1`, depth `<= 64`, unknown keys rejected).
3. `check-repo-tiers REPO_DIR --max-front-words N [--require-caveat] [--json]` (validates `README.md`, `CENTAUR.md`, `AGENT.md` under Strict Clean-Markdown, distinct inodes/digests, tier links, telemetry/hype ceilings, and optional front-door caveat).

Strict Clean-Markdown rejects control/invisible/unassigned Unicode, tabs, bare `\r`, raw HTML/comments/entities, backslash escapes, reference definitions, Setext underlines, indented/embedded/unclosed fences, 4-space indented code blocks, nested containers, malformed/empty links, and symlink/traversal link escapes.

## 5. Breaking Changes (`v0.1` to `v0.2`) and `v0.2.1` Scope

- `frm_ratchet.py` replaces the `v0.1` CLI (`prereg`, `lint`, `publish`, `bet`, schema `frm_tools_prereg/v3`) with the `v0.2` v4 unit-level schemas, dual trust scopes, exact rational arithmetic, and atomic generation store. Use `legacy-describe` to inspect `v0.1` bundles or run summary-count descriptive checks; both modes emit `"mode": "descriptive_only"` and `"inferential_confirmation_allowed": false` (with `"verdict": "DESCRIPTIVE_ONLY"` in count mode).
- `frm_experiment_gate.py` and `frm_review_budget.py` are added as standalone zero-dependency modules in this release.
- Companion tools `frm_salt.py` (blind salting, currently targeting the `v0.1` `frm_ratchet` API) and `surprisal_interlock.py` (surprisal interlock harness, pending standalone CLI and artifact-test decoupling) are deferred to `v0.2.1` to keep `v0.2` self-contained without cross-module ABI breaks.

## 6. Verification Commands

```bash
python3 -B -W error frm_review_budget.py check-repo-tiers . --max-front-words 400 --require-caveat
python3 -B -W error -m unittest discover -s . -p 'test_*.py' -v
sha256sum --strict -c SHA256SUMS.txt
```

## What We Cannot Say

Passing all CLI contracts, unit tests, and SHA-256 manifest checks verifies deterministic tool behavior and file integrity only; it does not certify absence of unmodeled experimental confounds, off-ledger shadow runs, or external key compromise.

- `certifies_zero_unknowns: false`
