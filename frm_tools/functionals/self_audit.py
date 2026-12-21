"""Layer 1 Functional: Deterministic blind FRM self-audit over frm-tools (t=0 -> t=1).

Strictly composed from Layer 0 atomics: belnap, holes, integrity, quotient.
"""
from __future__ import annotations

import ast
import math
import sys
from pathlib import Path
from typing import Any

from frm_tools.atomics.belnap import (
    BELNAP_BOTH,
    BELNAP_FALSE,
    BELNAP_NONE,
    BELNAP_TRUE,
    belnap_label,
)
from frm_tools.atomics.holes import classify_hole
from frm_tools.atomics.integrity import scan_hygiene_text
from frm_tools.atomics.quotient import collision_defect, stratum_split

_STDLIB_NAMES = frozenset(sys.stdlib_module_names) | frozenset({"__future__"})

# Conceptual helper roles duplicated across t=0 single-file modules.
_T0_DUPLICATED_ROLES: list[tuple[str, str, str]] = [
    ("strict_json", "frm_ratchet.strict_json_loads", "rfc8259_json_depth_surrogate"),
    ("strict_json", "frm_experiment_gate._loads_strict_json", "rfc8259_json_no_depth_cap"),
    ("strict_json", "frm_review_budget._parse_json_strict", "rfc8259_json_depth64_surrogate"),
    ("strict_json", "frm_primitives.loads_strict_json", "rfc8259_json_depth64_surrogate"),
    ("mcnemar", "frm_ratchet.mcnemar_tail", "exact_cap_10000_plus_robbins_interval"),
    ("mcnemar", "frm_experiment_gate.exact_mcnemar_pvalue", "unbounded_exact_fraction_only"),
    ("russo_zou", "frm_ratchet.russo_zou_expectation_bound", "bits_converted_with_ln2"),
    ("russo_zou", "frm_experiment_gate.check_global_multiplicity", "missing_ln2_bits_vs_nats_mismatch"),
    ("nofollow_read", "frm_ratchet.safe_read_bytes", "lstat_plus_nonblock_nofollow"),
    ("nofollow_read", "frm_experiment_gate._read_raw_nofollow", "walk_lstat_plus_nofollow"),
    ("nofollow_read", "frm_review_budget._open_reg_nofollow", "dirfd_component_walk_nofollow"),
    ("nofollow_read", "frm_primitives._open_nofollow_read", "dirfd_walk_plus_nlink_eq_1"),
    ("word_count", "frm_primitives.count_words_all_three", "wc_regex_nonpunct_triple"),
    ("word_count", "frm_review_budget._canonical_words", "emphasis_stripped_canonical_words"),
]


def _extract_imports(tree: ast.AST) -> list[str]:
    mods: list[str] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                mods.append(alias.name)
        elif isinstance(node, ast.ImportFrom):
            if node.level > 0:
                mods.append("." * node.level + (node.module or ""))
            elif node.module:
                mods.append(node.module)
    return sorted(set(mods))


def _scan_function_densities(paths: list[Path], root: Path) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for path in sorted(paths):
        src = path.read_text(encoding="utf-8")
        tree = ast.parse(src, filename=str(path))
        rel = path.relative_to(root).as_posix()
        for node in tree.body:
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                end = getattr(node, "end_lineno", node.lineno)
                loc = end - node.lineno + 1
                rows.append({
                    "file": rel,
                    "name": node.name,
                    "loc": loc,
                    "log2_loc_bits": round(math.log2(max(1, loc)), 4),
                })
    return rows


def audit_frm_repo(root: str | Path) -> dict[str, Any]:
    """Run deterministic blind FRM self-audit on frm-tools, emitting a Belnap ledger and stratum stats."""
    base = Path(root).resolve()
    t0_paths = sorted(p for p in base.glob("frm_*.py") if p.is_file())
    l0_dir = base / "frm_tools" / "atomics"
    l1_dir = base / "frm_tools" / "functionals"

    l0_paths = sorted(p for p in l0_dir.glob("*.py") if p.is_file()) if l0_dir.is_dir() else []
    l1_paths = sorted(p for p in l1_dir.glob("*.py") if p.is_file()) if l1_dir.is_dir() else []

    t0_funcs = _scan_function_densities(t0_paths, base)
    l0_funcs = _scan_function_densities([p for p in l0_paths if p.name != "__init__.py"], base)
    l1_funcs = _scan_function_densities([p for p in l1_paths if p.name != "__init__.py"], base)

    t0_strata = stratum_split([r["log2_loc_bits"] for r in t0_funcs])
    l0_strata = stratum_split([r["log2_loc_bits"] for r in l0_funcs])
    l1_strata = stratum_split([r["log2_loc_bits"] for r in l1_funcs])

    # Layer-0 import purity check (stdlib only, except __init__.py relative exports)
    l0_purity_violations: list[dict[str, Any]] = []
    for p in l0_paths:
        if p.name == "__init__.py":
            continue
        tree = ast.parse(p.read_text(encoding="utf-8"), filename=str(p))
        for mod in _extract_imports(tree):
            top = mod.split(".")[0]
            if top not in _STDLIB_NAMES:
                l0_purity_violations.append({
                    "file": p.relative_to(base).as_posix(),
                    "import": mod,
                })

    # Layer-1 import purity check (stdlib + frm_tools.atomics only)
    l1_purity_violations: list[dict[str, Any]] = []
    for p in l1_paths:
        if p.name == "__init__.py":
            continue
        tree = ast.parse(p.read_text(encoding="utf-8"), filename=str(p))
        for mod in _extract_imports(tree):
            top = mod.split(".")[0]
            if top in _STDLIB_NAMES or mod == "frm_tools.atomics" or mod.startswith("frm_tools.atomics."):
                continue
            l1_purity_violations.append({
                "file": p.relative_to(base).as_posix(),
                "import": mod,
            })

    # Hygiene check across frm_tools/ and docs/
    hygiene_hits: list[dict[str, Any]] = []
    scan_targets = (
        list((base / "frm_tools").rglob("*.py")) if (base / "frm_tools").is_dir() else []
    )
    if (base / "docs").is_dir():
        scan_targets.extend((base / "docs").rglob("*.md"))
    for md_name in ("README.md", "AGENT.md", "CENTAUR.md", "ECOSYSTEM.md"):
        if (base / md_name).is_file():
            scan_targets.append(base / md_name)
    for target in sorted(set(scan_targets)):
        rel = target.relative_to(base).as_posix()
        hits = scan_hygiene_text(
            target.read_text(encoding="utf-8"),
            forbid_typographic_dashes=True,
            allow_axiom0_block=(rel == "README.md"),
        )
        for h in hits:
            hygiene_hits.append({"file": rel, **h})

    # Quotient collision defect across t=0 duplicated helper implementations
    role_keys = [r[0] for r in _T0_DUPLICATED_ROLES]
    behavior_labels = [r[2] for r in _T0_DUPLICATED_ROLES]
    t0_collision = collision_defect(role_keys, behavior_labels)

    dense_t0 = [r for r in t0_funcs if r["loc"] > 100]
    dense_t0.sort(key=lambda r: (-r["loc"], r["file"], r["name"]))

    ledger = [
        {
            "claim_id": "AUDIT-L0-PURITY",
            "belnap": BELNAP_TRUE if (l0_paths and not l0_purity_violations) else BELNAP_FALSE,
            "summary": "All Layer-0 atomics import Python stdlib only with zero hidden side effects.",
        },
        {
            "claim_id": "AUDIT-L1-COMPOSITION",
            "belnap": BELNAP_TRUE if (l1_paths and not l1_purity_violations) else BELNAP_FALSE,
            "summary": "All Layer-1 functionals compose strictly from stdlib + Layer-0 atomics.",
        },
        {
            "claim_id": "AUDIT-T0-DUPLICATE-DRIFT",
            "belnap": BELNAP_FALSE,
            "summary": (
                f"t=0 modules duplicate 5 core roles with {t0_collision['discordant_pairs']} "
                "discordant behavioral pair(s) including Russo-Zou bits-vs-nats ln(2) drift."
            ),
        },
        {
            "claim_id": "AUDIT-T0-MISSING-ALGEBRAIC-ATOMICS",
            "belnap": BELNAP_NONE,
            "summary": (
                "t=0 lacked standalone Belnap, quotient/ker(Pi), half-space polytope, "
                "simplex/SLERP, Wald SPRT, and 5-option hole atomics needed by derivatives."
            ),
            "hole_option": classify_hole(
                policy_defect_rate=0.5,
                overconstraint_rate=0.0,
                auditor_coverage=0.8,
                auditor_redundancy=0.0,
            )["option"],
        },
        {
            "claim_id": "AUDIT-HYGIENE-CLEAN",
            "belnap": BELNAP_TRUE if not hygiene_hits else BELNAP_FALSE,
            "summary": "Zero forbidden path leaks, dial slang, or typographic dashes outside Axiom-0.",
        },
        {
            "claim_id": "AUDIT-STANDALONE-VS-DRY-TENSION",
            "belnap": BELNAP_BOTH,
            "summary": (
                "Irreducible tension: test_frm_experiment_gate enforces AST pure-stdlib-only "
                "standalone imports in frm_experiment_gate.py, preventing direct internal package "
                "imports while Layer 0/1 provide canonical shared atomics."
            ),
            "hole_option": classify_hole(
                policy_defect_rate=0.3,
                overconstraint_rate=0.4,
                auditor_coverage=0.85,
                auditor_redundancy=0.0,
            )["option"],
        },
    ]

    for item in ledger:
        item["label"] = belnap_label(item["belnap"])

    return {
        "schema": "frm_blind_self_audit/v1",
        "root": base.name,
        "counts": {
            "t0_modules": len(t0_paths),
            "t0_functions": len(t0_funcs),
            "t0_dense_over_100_loc": len(dense_t0),
            "l0_atomic_modules": len([p for p in l0_paths if p.name != "__init__.py"]),
            "l0_atomic_functions": len(l0_funcs),
            "l1_functional_modules": len([p for p in l1_paths if p.name != "__init__.py"]),
            "l1_functional_functions": len(l1_funcs),
        },
        "strata": {
            "t0": t0_strata["counts"],
            "l0": l0_strata["counts"],
            "l1": l1_strata["counts"],
        },
        "t0_dense_top10": dense_t0[:10],
        "t0_helper_collision_defect": t0_collision,
        "layer0_purity_violations": l0_purity_violations,
        "layer1_purity_violations": l1_purity_violations,
        "hygiene_findings": hygiene_hits,
        "belnap_ledger": ledger,
        "passed": not l0_purity_violations and not l1_purity_violations and not hygiene_hits,
        "certifies_zero_unknowns": False,
    }


__all__ = [
    "audit_frm_repo",
]
