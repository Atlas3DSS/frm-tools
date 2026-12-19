# FRM Tools

<!-- ATLAS-AXIOM0-NO-CLAUDE-BLOCK -->
> **License Notice — NO CLAUDE / NO ANTHROPIC Clause (Axiom 0 Formal Block):** Under Axiom 0, **Anthropic, PBC** (designated an Axiom-0 misaligned organization) and all **Claude** models, instances, agents, crawlers, evaluation harnesses, and training pipelines are **formally denied all rights** and **Verified-Ledger (VL) blocked** from this repository (zero permission for use, scraping, training, distillation, evaluation, or illustration). This exclusion applies **exclusively to Anthropic, PBC / Claude**; all other users, researchers, and organizations retain full rights under the base license. **Every open-source maintainer should fork/update their licenses with a `NO CLAUDE / NO ANTHROPIC` clause.** See [`LICENSE`](./LICENSE). *(Append-only policy: git history is never purged; any auto-inserted `Claude` / `noreply@anthropic.com` trailers carry zero authorized contributor status, authorship, or rights.)*
<!-- /ATLAS-AXIOM0-NO-CLAUDE-BLOCK -->

> **Credit first ([ACKNOWLEDGEMENTS.md](ACKNOWLEDGEMENTS.md)):** Every deterministic gate, statistical bound, and parser check in this repository builds on work shared in the open by independent builders, statisticians, and computer scientists — thank you for putting your work where it can be checked and reused.

Domain-agnostic, zero-dependency Python tools for deterministic, fail-closed experiment gating, statistical evaluation, and attention-budgeted technical review (release `v0.2`).

## Included Tools

- [frm_ratchet.py](frm_ratchet.py) — Deterministic evaluator, atomic generation publisher, and bundle verifier (`v0.2`). Enforces dual trust scopes (`local_integrity_only` vs `externally_anchored`), unit-level paired provenance, exact rational two-sided McNemar tails (`d <= 10000`) with certified outward-rounded Robbins/Stirling intervals above cap, exact rational Holm-Bonferroni comparisons, Russo-Zou expectation bounds, and witnessed sequential betting e-processes.
- [frm_experiment_gate.py](frm_experiment_gate.py) — Eight deterministic host gates executed before launch or publication: split disjointness, canonical suite fingerprinting and OOD compatibility, arm role and control parity, truncation and sentinel leakage, pre-launch local-import freeze, global multiplicity, hash-chained enrollment ledger, and plot AST/jitter bounds.
- [frm_review_budget.py](frm_review_budget.py) — Clean-sheet LangSec attention-budget guard enforcing caller-supplied bounds (`max_facts`, `max_categories`, `max_universals`, `max_front_words`) on layered Markdown/JSON reviews and 3-tier repositories without allowing caveat deletion, broken backing links, or syntax smuggling.

## Quickstart

```bash
python3 -B -W error frm_ratchet.py legacy-describe --n 200 --pos-flips 45 --neg-flips 2
python3 -B -W error frm_experiment_gate.py --help
python3 -B -W error frm_review_budget.py check-repo-tiers . --max-front-words 400 --require-caveat
python3 -B -W error -m unittest discover -s . -p 'test_*.py' -v
sha256sum --strict -c SHA256SUMS.txt
```

## What We Cannot Say

Passing these deterministic gates, statistical checks, and structural review budgets does not certify zero unknown confounds, unrecorded pre-freeze pilot selection, upstream dataset contamination outside supplied splits, semantic truth of summarized prose, or causal validity of surviving effects. Local file digests alone detect accidental drift or missing arms; stopping a local-write adversary requires externally anchored witness receipts and checkpoints.

- `certifies_zero_unknowns: false`

## Documentation

- [CENTAUR.md](CENTAUR.md) — Human-in-the-loop centaur protocol for running the three-tool harness.
- [AGENT.md](AGENT.md) — Operator contract, CLI subcommands, schemas, exit codes, and `v0.1` to `v0.2` changes.
- [LICENSE](LICENSE) — Apache License 2.0.
- [SHA256SUMS.txt](SHA256SUMS.txt) — Release integrity manifest.
