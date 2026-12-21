"""Layer 1 Functional: Deterministic ripple-manifest diff and early-cutoff planner over ECOSYSTEM.md.

Strictly composed from Layer 0 atomics: belnap, integrity, quotient.
"""
from __future__ import annotations

import re
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from frm_tools.atomics.belnap import belnap_classify, belnap_label
from frm_tools.atomics.graph_peel import peel_2core, refine_from_seeds
from frm_tools.atomics.integrity import canonical_json_bytes, sha256_bytes
from frm_tools.atomics.quotient import kernel_equivalence

_REPO_LINK_RE = re.compile(r"\[(Atlas3DSS/[A-Za-z0-9._-]+)\]\((https://github\.com/[^)]+)\)")

ALL_LAYER0_ATOMICS: tuple[str, ...] = (
    "belnap",
    "graph_peel",
    "holes",
    "integrity",
    "polytope",
    "quotient",
    "simplex",
    "statistics",
    "wald",
)

# Deterministic word-boundary cues mapping ECOSYSTEM.md repo/method/mechanism to Layer-0 atomics.
_ATOMIC_CUES: dict[str, tuple[str, ...]] = {
    "integrity": ("sha", "archive", "hub", "thesis", "offline", "standalone", "bundle", "vault", "lean"),
    "statistics": ("mcnemar", "holm", "scaling", "pass", "kaleidoscope", "witness", "null", "percolation", "falsifier", "dip-stick"),
    "belnap": ("falsified", "archive", "audit", "falsifier", "thesis", "hub", "verifier", "control", "auditor"),
    "graph_peel": ("graph", "hypergraph", "procrustes", "tangent", "manifold", "flat map", "flatmap", "kaleidoscope", "enclosure"),
    "quotient": ("quotient", "manifold", "tokenizer", "flat map", "flatmap", "strata", "era", "cuneiform", "axial", "codex", "gutenberg", "dpi", "enclosure"),
    "polytope": ("polytope", "minkowski", "weyl", "nogood", "hypergraph", "navigator"),
    "simplex": ("radon-nikodym", "kv", "eviction", "procrustes", "tangent", "gauge", "geometry", "d4", "e8", "pvq", "cube-map", "acoustics", "routing"),
    "wald": ("entropy", "spec-draft", "markov", "plank-scale", "rans", "sequential", "gating", "fleas"),
    "holes": ("lacuna", "falsified", "navigator", "thesis", "enclosure", "attack", "falsifier", "audit", "auditor"),
}
_ATOMIC_PATTERNS: dict[str, tuple[re.Pattern[str], ...]] = {
    name: tuple(re.compile(r"(?<![a-z0-9])" + re.escape(cue) + r"(?![a-z0-9])") for cue in cues)
    for name, cues in _ATOMIC_CUES.items()
}

_FUNCTIONAL_MAP: dict[str, tuple[str, ...]] = {
    "polytope_filter": ("polytope",),
    "belnap_ledger": ("belnap", "holes"),
    "flat_projection_gate": ("graph_peel", "quotient"),
    "sequential_test": ("wald", "statistics"),
    "review_budget": ("integrity",),
    "self_audit": ("belnap", "quotient", "integrity"),
    "ripple_plan": ("quotient", "integrity"),
}


def parse_ecosystem_derivatives(ecosystem_md_text: str) -> list[dict[str, str]]:
    """Deterministically parse all Atlas3DSS/* derivative repository rows from ECOSYSTEM.md."""
    if not isinstance(ecosystem_md_text, str):
        raise ValueError("ecosystem_md_text must be str")
    section = "unknown"
    rows: list[dict[str, str]] = []
    seen: set[str] = set()
    for line in ecosystem_md_text.splitlines():
        stripped = line.strip()
        if stripped.startswith("## "):
            section = stripped[3:].strip()
            continue
        if not stripped.startswith("|"):
            continue
        cells = [c.strip() for c in stripped.strip("|").split("|")]
        if len(cells) < 4:
            continue
        m = _REPO_LINK_RE.search(cells[0])
        if not m:
            continue
        repo = m.group(1)
        if repo == "Atlas3DSS/frm-tools" or repo in seen:
            continue
        seen.add(repo)
        rows.append({
            "repo": repo,
            "url": m.group(2),
            "section": section,
            "col_2": cells[1],
            "col_3": cells[2],
            "col_4": cells[3],
        })
    return rows


def compute_derivative_dependencies(repo_record: dict[str, str]) -> dict[str, list[str]]:
    """Map one parsed ECOSYSTEM.md derivative row to its exact Layer-0 atomics and Layer-1 functionals."""
    hay = " ".join([
        repo_record.get("repo", ""),
        repo_record.get("col_2", ""),
        repo_record.get("col_3", ""),
        repo_record.get("col_4", ""),
    ]).lower()

    # Every standalone derivative uses integrity + statistics via frm-tools baseline contract.
    atomics: set[str] = {"integrity", "statistics"}
    for atomic_name, pats in _ATOMIC_PATTERNS.items():
        if any(p.search(hay) for p in pats):
            atomics.add(atomic_name)

    sorted_atomics = sorted(atomics)
    functionals = sorted(
        fname
        for fname, reqs in _FUNCTIONAL_MAP.items()
        if all(r in atomics for r in reqs)
    )
    return {
        "atomics": sorted_atomics,
        "functionals": functionals,
    }


def build_ripple_manifest(
    root: str | Path,
    *,
    changed_atomics: Sequence[str] | None = None,
    ecosystem_relpath: str = "ECOSYSTEM.md",
) -> dict[str, Any]:
    """Generate deterministic ripple-spawn manifest with early cutoff over ECOSYSTEM.md derivatives."""
    base = Path(root)
    eco_path = base / ecosystem_relpath
    if not eco_path.is_file():
        raise ValueError(f"ECOSYSTEM file not found: {eco_path}")

    if changed_atomics is None:
        changed = sorted(ALL_LAYER0_ATOMICS)
    else:
        if isinstance(changed_atomics, (str, bytes)):
            raise ValueError("changed_atomics must be a sequence of atomic names")
        bad = [a for a in changed_atomics if a not in ALL_LAYER0_ATOMICS]
        if bad:
            raise ValueError(f"Unknown atomic module(s): {bad}")
        changed = sorted(set(changed_atomics))
    changed_set = set(changed)

    eco_text = eco_path.read_text(encoding="utf-8")
    parsed = parse_ecosystem_derivatives(eco_text)

    derivatives: list[dict[str, Any]] = []
    spawn_keys: list[str] = []
    for rec in parsed:
        deps = compute_derivative_dependencies(rec)
        overlap = sorted(set(deps["atomics"]) & changed_set)
        spawn = len(overlap) > 0
        bcode = belnap_classify(spawn, not spawn)
        spawn_keys.append("SPAWN" if spawn else "CUTOFF")
        derivatives.append({
            "repo": rec["repo"],
            "url": rec["url"],
            "section": rec["section"],
            "depends_on_atomics": deps["atomics"],
            "depends_on_functionals": deps["functionals"],
            "affected_atomics": overlap,
            "spawn_ripple_agent": spawn,
            "early_cutoff": not spawn,
            "belnap_trigger": bcode,
            "belnap_label": belnap_label(bcode),
        })

    # Additive graph_peel structural diagnostics over the repo <-> atomic bipartite graph (<1 ms)
    node_idx: dict[str, int] = {}
    bipartite_edges: list[tuple[int, int]] = []
    for d in derivatives:
        ri = node_idx.setdefault(d["repo"], len(node_idx))
        for a in d["depends_on_atomics"]:
            ai = node_idx.setdefault(f"ATOMIC:{a}", len(node_idx))
            bipartite_edges.append((ri, ai))
    rev_idx = {v: k for k, v in node_idx.items()}
    seed_map = {
        node_idx[k]: f"A{i}"
        for i, k in enumerate(("ATOMIC:polytope", "ATOMIC:wald", "ATOMIC:quotient"))
        if k in node_idx
    }
    peel_diag = peel_2core(bipartite_edges, n_vertices=len(node_idx))
    ref_diag = refine_from_seeds(bipartite_edges, seeds=seed_map, rounds=3, n_vertices=len(node_idx))

    partition = kernel_equivalence(spawn_keys)
    manifest: dict[str, Any] = {
        "schema": "frm_ripple_manifest/v1",
        "source_ecosystem": ecosystem_relpath,
        "source_ecosystem_sha256": sha256_bytes(eco_text.encode("utf-8")),
        "changed_atomics": changed,
        "total_derivatives": len(derivatives),
        "spawn_count": len(partition.get("SPAWN", ())),
        "early_cutoff_count": len(partition.get("CUTOFF", ())),
        "structural_diagnostics": {
            "peel_ratio": peel_diag["peel_ratio"],
            "peel_worthwhile": peel_diag["peel_ratio"] >= 0.15,
            "stall_ratio": ref_diag["stall_ratio"],
            "mirror_twin_pairs": [[rev_idx[a], rev_idx[b]] for a, b in ref_diag["mirror_twin_pairs"]],
            "largest_stalled_block": [rev_idx[x] for x in ref_diag["stalled_classes"][0]] if ref_diag["stalled_classes"] else [],
        },
        "derivatives": derivatives,
        "certifies_zero_unknowns": False,
    }
    manifest["manifest_sha256"] = sha256_bytes(canonical_json_bytes(manifest))
    return manifest


__all__ = [
    "ALL_LAYER0_ATOMICS",
    "build_ripple_manifest",
    "compute_derivative_dependencies",
    "parse_ecosystem_derivatives",
]
