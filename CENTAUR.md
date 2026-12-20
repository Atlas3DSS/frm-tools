# CENTAUR.md: Human-in-the-Loop Protocol for FRM Tools

This guide defines the operator workflow linking human review decisions with the four deterministic tools in `FRM Tools`.

## Executive Summary

### Categories

- Pre-launch host discipline and three-bucket statistical evaluation via [frm_experiment_gate.py](frm_experiment_gate.py) and [frm_ratchet.py](frm_ratchet.py)
- Attention-budgeted technical review and typed primitives ratcheting via [frm_review_budget.py](frm_review_budget.py) and [frm_primitives.py](frm_primitives.py)

### Facts

- Human operators freeze entry scripts, verify split disjointness, and lock enrollment tickets before compute launch
- Standalone runs emit `local_integrity_only`, while external release claims require witnessed `externally_anchored` proofs
- Review budgets enforce caller caps and verified primitives ratchet only with paired agent and centaur hooks

**Backing Sources:** [README.md](README.md), [AGENT.md](AGENT.md), [INDEX.md](primitives/INDEX.md), [SCHEMA.json](primitives/SCHEMA.json)

## 1. Pre-Launch Host Discipline (`frm_experiment_gate.py`)

Run host gates before committing compute or interpreting outcomes:

1. Record the ticket in a hash-chained enrollment ledger (`enroll-ticket`) with an explicit kill rule, spend cap, prior-art log, and pre-launch freeze digest.
2. Verify split disjointness (`split-disjointness`), suite fingerprint compatibility (`suite-fingerprint`, `suite-compatibility`), and matched control/step parity (`role-parity`).
3. Freeze entry scripts and transitive local imports (`freeze-prelaunch`) into a read-only (`0o444`) manifest, then confirm post-run byte parity (`verify-freeze`) before scoring.
4. Check truncation caps, sentinel leakage, and frozen-base surface leakage (`truncation-sentinel`), then audit plot scripts and jitter correlation (`plot-jitter`) before publishing figures.

## 2. Evaluation and Three-Bucket Publishing (`frm_ratchet.py`)

Separate local integrity checks from externally witnessed inferential claims:

1. Standalone local runs produce `trust_scope = "local_integrity_only"`. They verify unit-level paired provenance, exact rational McNemar/Holm arithmetic, Russo-Zou expectation floors, invariant measurements, and local bundle consistency, but cannot prove absence of discarded local attempts.
2. External release claims require `trust_scope = "externally_anchored"` with a verified witness chain (`ADMIT -> FREEZE -> ACQUIRE -> RELEASE* -> PUBLISH`), signed checkpoint, and predeclared release alphabet.
3. Publish every evaluated family through atomic generation swaps (`publish-bundle`) across three buckets (`survived/`, `context_failed_1x/`, and `qa_non_confirmatory/`) so non-surviving and non-confirmatory arms remain recorded on disk, then verify with `verify-bundle --require release` supplying `--batch`, `--receipts`, `--trust`, and `--checkpoint` when external witnesses apply.
4. Use `legacy-describe` only for summary-count calculations or inspecting `v0.1` bundles; both modes emit `"mode": "descriptive_only"` and `"inferential_confirmation_allowed": false`.

## 3. Attention-Budgeted Review (`frm_review_budget.py`)

Every attention bound (`max_facts`, `max_categories`, `max_universals`, `max_front_words`) is an explicit caller choice matched to scope rather than a fixed constant:

| Review Scope | Example `max_facts / max_categories / max_universals` | Usage |
|---|---|---|
| Single focused patch or finding | `3 / 2 / 1` | Fast falsification check before reading raw diffs. |
| Multi-source technical synthesis | `5 / 3 / 1` | Executive summary plus per-layer evidence views. |
| Cross-subsystem incident audit | `7 / 4 / 2` | Multi-component review with backing primary files. |

Anti-Goodhart rules for human and AI drafters:

1. Retain a substantive `What We Cannot Say` section and `certifies_zero_unknowns: false` outside capped blocks.
2. Keep at least one relative backing link resolving on disk inside the corpus root.
3. Keep each bullet atomic rather than stuffing nested lists, HTML breaks, or tables into summary items.
4. Preserve repository tier separation: concise front door in [README.md](README.md), operator workflow in `CENTAUR.md`, and CLI/schema contracts in [AGENT.md](AGENT.md).

## 4. Primitives Ratchet and N-Gram Composition (`frm_primitives.py`)

Prevent documentation sprawl while compounding verified engineering mechanisms across sessions:

1. Never append killed, speculative, or unverified hypotheses: `append` and `append-ngram` accept only `survival_status = "SURVIVED_VERIFIED"` backed by an unblinded evidence reference or verification receipt.
2. Inspect both `agent_hook` and `centaur_hook` before ratcheting a primitive so every surviving method specifies both deterministic execution and human stop conditions.
3. Use `ngram-candidates --k 2` or `--k 3` to surface untried type-compatible seams (`A.io_types.out == B.io_types.in`), verify the composed pipeline on concrete evidence first, and only then ratchet it via `append-ngram`.
4. Never create per-primitive Markdown files under `primitives/`: let `render-index` regenerate the compact `<= 400`-word [INDEX.md](primitives/INDEX.md) deterministically.

## 5. Escalation Rules

Stop and escalate to a human reviewer whenever any tool exits non-zero, `trust_scope` downgrades from `externally_anchored` to `local_integrity_only`, `verify-freeze` reports any modified byte, `audit-ledger` flags an unclosed ticket, or `frm_primitives.py validate` flags a broken hash chain, type mismatch, or anti-sprawl violation.

## 6. Opt-In Integration Hooks

`FRM Tools` runs standalone offline with Python `3.10+` standard library only and imposes no external workflow. Operators integrating verified gates, review budgets, or typed primitives into broader Atlas stacks can optionally inspect [ECOSYSTEM.md](ECOSYSTEM.md), [Atlas3DSS/atlas-ingine](https://github.com/Atlas3DSS/atlas-ingine), [Atlas3DSS/atlas-verified-ledger](https://github.com/Atlas3DSS/atlas-verified-ledger), [Atlas3DSS/atlas-decision-966](https://github.com/Atlas3DSS/atlas-decision-966), and [Atlas3DSS/atlas-omni-wallet](https://github.com/Atlas3DSS/atlas-omni-wallet).

## What We Cannot Say

Following this centaur protocol does not guarantee that hypotheses are well-posed, that external witness keys remain uncompromised outside host storage, or that human reviewers read every linked primary file.

- `certifies_zero_unknowns: false`

Back to [README.md](README.md) · Operator contract: [AGENT.md](AGENT.md) · Primitives index: [INDEX.md](primitives/INDEX.md).
