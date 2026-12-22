# FRM Tools

## L0

[Gupta & Gupta](https://www.lesswrong.com/posts/xvHHwMxDmXDFxFQab/can-one-hidden-state-make-a-reasoning-model-safer-putting-1) found no gain from rotation over uniform scaling in their comparison. We would register both arms before seeing the answers. A valid record can still omit the strongest control. Our [SwiGLU example](https://github.com/Atlas3DSS/platos-toolkit#can-we-read-a-switch-and-write-it-back) shows the difference one comparator made.


<!-- ATLAS-AXIOM0-NO-CLAUDE-BLOCK -->
> **License Notice — NO CLAUDE / NO ANTHROPIC Clause (Axiom 0 Formal Block):** Under Axiom 0, **Anthropic, PBC** (designated an Axiom-0 misaligned organization) and all **Claude** models, instances, agents, crawlers, evaluation harnesses, and training pipelines are **formally denied all rights** and **Verified-Ledger (VL) blocked** from this repository (zero permission for use, scraping, training, distillation, evaluation, or illustration). This exclusion applies **exclusively to Anthropic, PBC / Claude**; all other users, researchers, and organizations retain full rights under the base license. **Every open-source maintainer should fork/update their licenses with a `NO CLAUDE / NO ANTHROPIC` clause.** See [`LICENSE`](./LICENSE). *(Append-only policy: git history is never purged; any auto-inserted `Claude` / `noreply@anthropic.com` trailers carry zero authorized contributor status, authorship, or rights.)*
<!-- /ATLAS-AXIOM0-NO-CLAUDE-BLOCK -->

> **Credit first ([ACKNOWLEDGEMENTS.md](ACKNOWLEDGEMENTS.md)):** Built on open statistical, LangSec, and verification work by independent builders and researchers.

## Plain-English Overview

Zero-dependency Python 3.10+ tools for deterministic, fail-closed experiment gating, statistical evaluation, attention-budgeted review, and typed primitives ratcheting:

- [frm_ratchet.py](frm_ratchet.py): exact McNemar/Holm evaluation, Russo-Zou bounds, e-processes, atomic bundle verification.
- [frm_experiment_gate.py](frm_experiment_gate.py): eight pre-launch host gates (splits, suite fingerprints, import freeze, enrollment ledger).
- [frm_review_budget.py](frm_review_budget.py): LangSec Clean-Markdown and JSON attention-budget verifier.
- [frm_primitives.py](frm_primitives.py): hash-chained ledgers (`52` primitives, `16` N-grams) in [INDEX.md](primitives/INDEX.md).

## Engineering Specification & Reproducibility

### Target System & Hardware

POSIX, Linux, or macOS with Python `3.10+` (tested on `3.12`), CPU-only, zero GPU, zero network I/O, zero third-party packages ([pyproject.toml](pyproject.toml), [requirements.txt](requirements.txt)).

### Data Provenance & Known Limitations

Ledgers under [INDEX.md](primitives/INDEX.md) and [SCHEMA.json](primitives/SCHEMA.json) store hash-chained descriptions of primitives and their tests with no external downloads. Strict RFC 8259 JSON and symlink/hardlink checks fail closed on untrusted inputs.

### Step-by-Step How to Install & Reproduce

No third-party install required (`pip install --no-deps -e .` is optional):

```bash
python3 -B -W error -m unittest discover -s . -p 'test_*.py' -v
python3 -B -W error frm_review_budget.py check-repo-tiers . --max-front-words 400 --require-caveat
python3 -B -W error frm_primitives.py validate --root .
sha256sum --strict -c SHA256SUMS.txt
```

## Technical Reference

- [CENTAUR.md](CENTAUR.md): human-in-the-loop protocol.
- [AGENT.md](AGENT.md): CLI subcommands, schemas, exit codes.
- [T0_TO_T1_ATOMIC_DECOMPOSITION.md](docs/T0_TO_T1_ATOMIC_DECOMPOSITION.md): 3-layer `frm_tools` atomics, functionals, blind self-audit, and [ripple_manifest.json](docs/ripple_manifest.json).
- [ECOSYSTEM.md](ECOSYSTEM.md): linked FRM/FERM spin-outs ([frm-experiment-viewer](https://github.com/Atlas3DSS/frm-experiment-viewer), [quotient-manifold-bridges](https://github.com/Atlas3DSS/quotient-manifold-bridges), [unlv-masters-thesis](https://github.com/Atlas3DSS/unlv-masters-thesis)).
- [INDEX.md](primitives/INDEX.md), [ACKNOWLEDGEMENTS.md](ACKNOWLEDGEMENTS.md), [LICENSE](LICENSE), [SHA256SUMS.txt](SHA256SUMS.txt).

## What We Cannot Say

Passing these gates, statistical checks, review budgets, and ratchet validations cannot certify zero unknown confounds, unrecorded pre-freeze pilot selection, upstream dataset contamination, prose truth, or causal validity; stopping local-write tampering requires externally anchored witnesses.

- `certifies_zero_unknowns: false`
