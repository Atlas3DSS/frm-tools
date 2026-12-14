# CENTAUR.md — Human-in-the-Loop Protocol for FRM Tools v0.2

This guide defines the operator workflow linking human review decisions with the three deterministic checks in `FRM Tools` v0.2.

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
3. Publish every evaluated family through atomic generation swaps (`publish-bundle`) across three buckets (`survived/`, `context_failed_1x/`, and `qa_non_confirmatory/` for clustered units, unbounded release channels, and beyond-exact-cap or straddling outcomes) so non-surviving and non-confirmatory arms remain recorded on disk, then verify with `verify-bundle --require release` supplying `--batch`, `--receipts`, `--trust`, and `--checkpoint` when external witnesses apply.
4. Use `legacy-describe` only for summary-count calculations or inspecting `v0.1` bundles; both modes emit `"mode": "descriptive_only"` and `"inferential_confirmation_allowed": false` (with `"verdict": "DESCRIPTIVE_ONLY"` in count mode).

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

## 4. Escalation Rules

Stop and escalate to a human reviewer whenever any tool exits non-zero, `trust_scope` downgrades from `externally_anchored` to `local_integrity_only`, `verify-freeze` reports any modified byte, or `audit-ledger` flags an unclosed or inconsistent ticket. Never patch around a gate failure by lowering thresholds post-hoc or dropping non-surviving arms.

## What We Cannot Say

Following this centaur protocol does not guarantee that hypotheses are well-posed, that external witness keys remain uncompromised outside host storage, or that human reviewers read every linked primary file.

- `certifies_zero_unknowns: false`

Back to [README.md](README.md) · Operator contract: [AGENT.md](AGENT.md).
