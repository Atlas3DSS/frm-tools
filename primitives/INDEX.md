# FRM Primitives Ratchet Index

## Executive Summary

### Categories

- Eight append-only hash-chained domain ledgers with typed `in -> out` contracts
- Paired deterministic agent and centaur hooks for each surviving primitive
- Typed N-gram composition ratchet in [composed_ngrams.jsonl](ngrams/composed_ngrams.jsonl)

### Facts

- Verified surviving primitives total `52` across `8` fixed domains
- Verified N-gram compositions total `16` (`9` 2-grams and `7` 3-grams)
- Untried type-compatible candidates total `162` 2-grams and `428` 3-grams
- Anti-sprawl validation caps `primitives/` at `11` regular files governed by [SCHEMA.json](SCHEMA.json)

**Backing Sources:** [SCHEMA.json](SCHEMA.json), [composed_ngrams.jsonl](ngrams/composed_ngrams.jsonl), [frm_primitives.py](../frm_primitives.py), [README.md](../README.md)

## Domain Counts

| Domain | Code | Count | Ledger |
|---|---|---|---|
| `statistics_testing` | `STAT` | `8` | [STAT](domains/statistics_testing.jsonl) |
| `logic_reasoning` | `LOG` | `6` | [LOG](domains/logic_reasoning.jsonl) |
| `verification_shrinking` | `VER` | `8` | [VER](domains/verification_shrinking.jsonl) |
| `topology_geometry` | `TOPO` | `7` | [TOPO](domains/topology_geometry.jsonl) |
| `linguistics_semantics` | `LING` | `6` | [LING](domains/linguistics_semantics.jsonl) |
| `systems_indexing` | `SYS` | `5` | [SYS](domains/systems_indexing.jsonl) |
| `ml_inference_eval` | `ML` | `6` | [ML](domains/ml_inference_eval.jsonl) |
| `audit_hygiene` | `AUD` | `6` | [AUD](domains/audit_hygiene.jsonl) |

## Quick CLI Queries

```bash
python3 -B frm_primitives.py validate --root .
python3 -B frm_primitives.py query --domain topology_geometry
python3 -B frm_primitives.py ngram-candidates --k 2
```

## What We Cannot Say

This generated index tracks ledger counts and deterministic type seams only; it cannot establish unseen domain transfer, external dataset validity, or unrecorded failures outside cited evidence receipts.

- `certifies_zero_unknowns: false`
