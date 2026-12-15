# FRM Tools

Domain-agnostic, zero-dependency Python tools for deterministic, fail-closed experiment gating, statistical evaluation, attention-budgeted review, and typed primitives ratcheting.

## Executive Summary

### Categories

- Deterministic statistical evaluation and pre-launch host gating via [frm_ratchet.py](frm_ratchet.py) and [frm_experiment_gate.py](frm_experiment_gate.py)
- Attention-budgeted Clean-Markdown review and typed primitives ratcheting via [frm_review_budget.py](frm_review_budget.py) and [frm_primitives.py](frm_primitives.py)

### Facts

- All four tools run on Python `3.10+` standard library with zero external packages, strict RFC 8259 JSON, and symlink/hardlink rejection
- The primitives ratchet tracks `52` verified surviving primitives and `16` verified N-grams inside [INDEX.md](primitives/INDEX.md)
- Release integrity verifies deterministically with `sha256sum --strict -c` against [SHA256SUMS.txt](SHA256SUMS.txt)

**Backing Sources:** [CENTAUR.md](CENTAUR.md), [AGENT.md](AGENT.md), [INDEX.md](primitives/INDEX.md), [SCHEMA.json](primitives/SCHEMA.json), [LICENSE](LICENSE)

## Quickstart

```bash
python3 -B -W error frm_ratchet.py legacy-describe --n 200 --pos-flips 45 --neg-flips 2
python3 -B -W error frm_experiment_gate.py --help
python3 -B -W error frm_review_budget.py check-repo-tiers . --max-front-words 400 --require-caveat
python3 -B -W error frm_primitives.py validate --root .
python3 -B -W error -m unittest discover -s . -p 'test_*.py' -v
```

## Documentation

- [CENTAUR.md](CENTAUR.md) — Human-in-the-loop protocol for host gates, evaluation, review budgets, and primitive ratcheting.
- [AGENT.md](AGENT.md) — Machine contracts, CLI subcommands, schemas, exit codes, and verification commands.
- [INDEX.md](primitives/INDEX.md) — Generated summary of the eight domain ledgers and verified N-gram ratchet.
- [LICENSE](LICENSE) — Apache License 2.0.

## What We Cannot Say

Passing these deterministic gates, statistical checks, review budgets, and primitive-ratchet validations does not certify zero unknown confounds, unrecorded pre-freeze pilot selection, upstream dataset contamination outside supplied splits, semantic truth of summarized prose, or causal validity of surviving effects. Local file digests alone detect accidental drift or missing arms; stopping a local-write adversary requires externally anchored witness receipts and checkpoints.

- `certifies_zero_unknowns: false`
