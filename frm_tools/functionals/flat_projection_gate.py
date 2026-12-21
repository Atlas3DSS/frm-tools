"""Layer 1 functional: Standardized Flat <-> Projected Round-Trip & Pre-Compute Pruning Gate.

Composes strictly from Layer 0 atomics (graph_peel, belnap, holes, quotient) to answer four
pre-compute questions anywhere a pipeline lifts from flat discrete structure to a projected/manifold
chart and projects back down:
  1. How much compute can O(n + |E|) 2-core leaf peeling safely prune BEFORE heavy compute?
  2. Which exact mirror-twin pairs / stalled ker(Pi) blocks require targeted 1-bit probes or M39 veto?
  3. Does a proposed 2D/low-rank projection introduce phantom crossing edges or collapse distinct nodes?
  4. Which operational action (PRUNE_TO_2CORE, PROBE_MIRROR_TWINS, ESCALATE_M39_EXACT,
     REJECT_PROJECTION_ARTIFACT, PASS_ROUNDTRIP) survives falsification?

Pure Python standard library + Layer 0 atomics only.
"""
from __future__ import annotations

import math
from typing import Any

from frm_tools.atomics import belnap, graph_peel, holes, quotient


def precompute_graph_gate(
    edges: list[tuple[int, int]] | list[list[int]],
    seeds: dict[int, str] | list[int] | None = None,
    rounds: int = 2,
    min_peel_savings: float = 0.15,
    n_vertices: int | None = None,
) -> dict[str, Any]:
    """Run O(n + |E|) 2-core pruning + seed-anchored mirror-twin/M39 check before heavy compute."""
    peel = graph_peel.peel_2core(edges, n_vertices=n_vertices)
    n = peel["n_vertices"]
    ref = graph_peel.refine_from_seeds(edges, seeds=seeds, rounds=rounds, n_vertices=n)

    peel_worthwhile = peel["peel_ratio"] >= min_peel_savings
    compute_ratio_remaining = round(len(peel["core_vertices"]) / n, 6) if n else 0.0

    if ref["m39_trigger"] == "GLOBAL_VETO":
        b_code = belnap.belnap_validate("11")
        action = "ESCALATE_M39_EXACT"
        hole = holes.classify_hole(
            policy_defect_rate=1.0,
            overconstraint_rate=0.0,
            auditor_coverage=0.0,
            auditor_redundancy=0.0,
        )["option"]
    elif ref["mirror_twin_pairs"] or ref["stalled_classes"]:
        b_code = belnap.belnap_validate("00")
        action = "PROBE_MIRROR_TWINS" if ref["mirror_twin_pairs"] else "PROBE_STALLED_CLASS"
        hole = holes.classify_hole(
            policy_defect_rate=0.0,
            overconstraint_rate=0.0,
            auditor_coverage=max(0.0, 1.0 - float(ref["stall_ratio"])),
            auditor_redundancy=0.0,
        )["option"]
    else:
        b_code = belnap.belnap_validate("10")
        action = "PRUNE_TO_2CORE" if peel_worthwhile else "RUN_FULL_GRAPH"
        hole = None

    return {
        "n_vertices": n,
        "core_vertices_count": len(peel["core_vertices"]),
        "peel_ratio": peel["peel_ratio"],
        "peel_worthwhile": peel_worthwhile,
        "compute_ratio_remaining": compute_ratio_remaining,
        "stall_ratio": ref["stall_ratio"],
        "mirror_twin_pairs": ref["mirror_twin_pairs"],
        "stalled_classes_count": len(ref["stalled_classes"]),
        "next_probe_candidates": ref["next_probe_candidates"],
        "m39_trigger": ref["m39_trigger"],
        "belnap": b_code,
        "belnap_label": belnap.belnap_label(b_code),
        "hole_option": hole,
        "recommended_action": action,
        "certifies_zero_unknowns": False,
    }


def _orient2d(a: tuple[float, float], b: tuple[float, float], c: tuple[float, float]) -> float:
    return (b[0] - a[0]) * (c[1] - a[1]) - (b[1] - a[1]) * (c[0] - a[0])


def _segments_strictly_cross(
    p1: tuple[float, float],
    p2: tuple[float, float],
    p3: tuple[float, float],
    p4: tuple[float, float],
    eps: float = 1e-9,
) -> bool:
    o1 = _orient2d(p1, p2, p3)
    o2 = _orient2d(p1, p2, p4)
    o3 = _orient2d(p3, p4, p1)
    o4 = _orient2d(p3, p4, p2)
    return (o1 * o2 < -eps) and (o3 * o4 < -eps)


def count_planar_crossings(
    edges: list[tuple[int, int]] | list[list[int]],
    coords_2d: list[tuple[float, float]] | list[list[float]],
) -> int:
    """Count strict 2D edge-crossing artifacts between non-incident edges in a planar downcast."""
    n, adj = graph_peel.normalize_graph(edges, n_vertices=len(coords_2d))
    edge_list = [(u, v) for u in range(n) for v in adj[u] if u < v]
    pts = [(float(p[0]), float(p[1])) for p in coords_2d]
    crossings = 0
    for i in range(len(edge_list)):
        u1, v1 = edge_list[i]
        for j in range(i + 1, len(edge_list)):
            u2, v2 = edge_list[j]
            if u1 == u2 or u1 == v2 or v1 == u2 or v1 == v2:
                continue
            if _segments_strictly_cross(pts[u1], pts[v1], pts[u2], pts[v2]):
                crossings += 1
    return crossings


def verify_projection_roundtrip(
    edges_flat: list[tuple[int, int]] | list[list[int]],
    coords_projected: list[list[float]] | list[tuple[float, ...]],
    *,
    edges_reconstructed: list[tuple[int, int]] | list[list[int]] | None = None,
    coords_flat: list[list[float]] | list[tuple[float, ...]] | None = None,
    coords_reconstructed: list[list[float]] | list[tuple[float, ...]] | None = None,
    collapse_eps: float = 1e-6,
    max_phantom_edge_rate: float = 0.05,
    max_edge_loss_rate: float = 0.05,
    reject_planar_crossings: bool = False,
) -> dict[str, Any]:
    """Falsify a flat -> projected -> reconstructed round-trip against crossing, collapse, and edge-drift bugs."""
    n, adj_f = graph_peel.normalize_graph(edges_flat, n_vertices=len(coords_projected))
    if n == 0:
        raise ValueError("coords_projected must be non-empty")
    dim = len(coords_projected[0])
    if dim < 1 or any(len(row) != dim for row in coords_projected):
        raise ValueError("all projected coordinates must share a positive dimension")

    # 1. Check distinct flat vertices collapsed together in projected chart (ker(Pi) collision!)
    collapsed_pairs = 0
    eps2 = float(collapse_eps) ** 2
    for i in range(n):
        pi = coords_projected[i]
        for j in range(i + 1, n):
            pj = coords_projected[j]
            d2 = sum((float(pi[k]) - float(pj[k])) ** 2 for k in range(dim))
            if d2 <= eps2:
                collapsed_pairs += 1

    # 2. Check 2D planar immersion crossing artifacts when dim == 2
    planar_crossings = count_planar_crossings(edges_flat, coords_projected) if dim == 2 else 0

    # 3. Compare flat edges vs reconstructed projected edges (phantom edges & lost edges)
    flat_set = {(u, v) for u in range(n) for v in adj_f[u] if u < v}
    if edges_reconstructed is not None:
        _, adj_r = graph_peel.normalize_graph(edges_reconstructed, n_vertices=n)
        rec_set = {(u, v) for u in range(n) for v in adj_r[u] if u < v}
    else:
        rec_set = set(flat_set)

    phantom_edges = len(rec_set - flat_set)
    lost_edges = len(flat_set - rec_set)
    denom = max(len(flat_set), 1)
    phantom_rate = round(phantom_edges / denom, 6)
    loss_rate = round(lost_edges / denom, 6)

    # 4. Quantized projection fiber collision check via Layer-0 quotient atomic
    q_keys = [tuple(round(float(x), 4) for x in row) for row in coords_projected]
    col_info = quotient.collision_defect(q_keys, list(range(n)))

    # 5. Optional relative L2 reconstruction metric (when flat & reconstructed coordinates are supplied)
    rel_l2: float | None = None
    if coords_flat is not None or coords_reconstructed is not None:
        if coords_flat is None or coords_reconstructed is None:
            raise ValueError("coords_flat and coords_reconstructed must both be provided together")
        if len(coords_flat) != n or len(coords_reconstructed) != n:
            raise ValueError("coords_flat and coords_reconstructed must match n_vertices")
        num_sq = 0.0
        den_sq = 0.0
        for row_f, row_r in zip(coords_flat, coords_reconstructed):
            if len(row_f) != len(row_r):
                raise ValueError("coords_flat and coords_reconstructed row dimensions must match")
            for xf, xr in zip(row_f, row_r):
                df = float(xf) - float(xr)
                num_sq += df * df
                den_sq += float(xf) * float(xf)
        rel_l2 = round(math.sqrt(num_sq) / max(math.sqrt(den_sq), 1e-12), 6)

    reasons: list[str] = []
    if collapsed_pairs > 0 or col_info["discordant_pairs"] > 0:
        reasons.append("KER_PI_VERTEX_COLLAPSE")
    if phantom_rate > max_phantom_edge_rate:
        reasons.append("PHANTOM_EDGE_RATE_EXCEEDED")
    if loss_rate > max_edge_loss_rate:
        reasons.append("EDGE_LOSS_RATE_EXCEEDED")
    if reject_planar_crossings and planar_crossings > 0:
        reasons.append("PLANAR_CROSSING_ARTIFACT")

    passed = len(reasons) == 0
    b_code = belnap.belnap_classify(passed, not passed)
    return {
        "n_vertices": n,
        "projected_dim": dim,
        "flat_edges": len(flat_set),
        "reconstructed_edges": len(rec_set),
        "collapsed_pairs": collapsed_pairs,
        "planar_crossing_artifacts": planar_crossings,
        "phantom_edges": phantom_edges,
        "lost_edges": lost_edges,
        "phantom_edge_rate": phantom_rate,
        "edge_loss_rate": loss_rate,
        "rel_l2": rel_l2,
        "belnap": b_code,
        "belnap_label": belnap.belnap_label(b_code),
        "verdict": "PASS_ROUNDTRIP" if passed else "REJECT_PROJECTION_ARTIFACT",
        "failure_reasons": reasons,
        "certifies_zero_unknowns": False,
    }


__all__ = [
    "count_planar_crossings",
    "precompute_graph_gate",
    "verify_projection_roundtrip",
]
