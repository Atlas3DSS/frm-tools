"""Layer 0 atomic: Linear-time 2-core leaf peeling, seed-anchored color refinement, and symmetry-wall detection.

Inspired by Xuda Ye (2026), 'Linear Expected Time for Graph Isomorphism under Independent Edge Sampling'
(leaf peeling to 2-core, seed-anchored naming propagation, stop-at-first-mismatch invariant checks,
and explicit detection of local-refinement symmetry stalls such as Cube Q3 vs. Mobius Ladder M8).
Pure Python standard library only; deterministic and fail-closed.
"""
from __future__ import annotations

from collections import Counter, deque
from typing import Any


def normalize_graph(
    edges: list[tuple[int, int]] | list[list[int]],
    n_vertices: int | None = None,
) -> tuple[int, dict[int, list[int]]]:
    """Validate and canonicalize a simple undirected graph into sorted adjacency lists."""
    if not isinstance(edges, (list, tuple)):
        raise ValueError("edges must be a sequence of (u, v) pairs")
    seen_pairs: set[tuple[int, int]] = set()
    max_v = -1
    for item in edges:
        if not isinstance(item, (list, tuple)) or len(item) != 2:
            raise ValueError(f"invalid edge {item!r}")
        u, v = item
        if isinstance(u, bool) or isinstance(v, bool) or not isinstance(u, int) or not isinstance(v, int):
            raise ValueError(f"vertex ids must be ints, got {item!r}")
        if u < 0 or v < 0 or u == v:
            raise ValueError(f"simple graph requires distinct non-negative vertices, got {item!r}")
        a, b = (u, v) if u < v else (v, u)
        seen_pairs.add((a, b))
        if b > max_v:
            max_v = b
    n = (max_v + 1) if n_vertices is None else int(n_vertices)
    if isinstance(n_vertices, bool) or n < 0 or (max_v >= 0 and n <= max_v):
        raise ValueError(f"invalid n_vertices={n_vertices!r} for max vertex {max_v}")
    adj: dict[int, list[int]] = {i: [] for i in range(n)}
    for a, b in sorted(seen_pairs):
        adj[a].append(b)
        adj[b].append(a)
    return n, adj


def peel_2core(
    edges: list[tuple[int, int]] | list[list[int]],
    n_vertices: int | None = None,
) -> dict[str, Any]:
    """Iteratively peel degree <= 1 leaves in O(n + |E|) to isolate the irreducible 2-core."""
    n, adj = normalize_graph(edges, n_vertices=n_vertices)
    deg = {u: len(adj[u]) for u in range(n)}
    alive = [True] * n
    frontier = sorted(u for u in range(n) if deg[u] <= 1)
    leaf_layers: list[list[int]] = []
    peeled_count = 0

    while frontier:
        leaf_layers.append(frontier)
        next_set: set[int] = set()
        for u in frontier:
            if not alive[u]:
                continue
            alive[u] = False
            peeled_count += 1
            for w in adj[u]:
                if alive[w]:
                    deg[w] -= 1
                    if deg[w] <= 1:
                        next_set.add(w)
        frontier = sorted(w for w in next_set if alive[w])

    core_vertices = [u for u in range(n) if alive[u]]
    core_set = set(core_vertices)
    core_edges = [
        [u, w]
        for u in core_vertices
        for w in adj[u]
        if w in core_set and u < w
    ]
    return {
        "n_vertices": n,
        "leaf_layers": leaf_layers,
        "peeled_count": peeled_count,
        "peel_ratio": round(peeled_count / n, 6) if n else 0.0,
        "core_vertices": core_vertices,
        "core_edges": core_edges,
        "has_cycle_core": len(core_vertices) > 0,
    }


def refine_from_seeds(
    edges: list[tuple[int, int]] | list[list[int]],
    seeds: dict[int, str] | list[int] | None = None,
    rounds: int = 2,
    n_vertices: int | None = None,
) -> dict[str, Any]:
    """Run deterministic seed-anchored color refinement (1-WL) and report stalled blind-spot classes."""
    if isinstance(rounds, bool) or not isinstance(rounds, int) or rounds < 0:
        raise ValueError(f"rounds must be a non-negative int, got {rounds!r}")
    n, adj = normalize_graph(edges, n_vertices=n_vertices)
    seed_map: dict[int, str] = {}
    if isinstance(seeds, dict):
        for k, v in seeds.items():
            ki = int(k)
            if ki < 0 or ki >= n:
                raise ValueError(f"seed vertex {ki} out of range [0, {n})")
            seed_map[ki] = str(v)
    elif isinstance(seeds, (list, tuple)):
        for idx, k in enumerate(seeds):
            ki = int(k)
            if ki < 0 or ki >= n:
                raise ValueError(f"seed vertex {ki} out of range [0, {n})")
            seed_map[ki] = f"S{idx}"
    elif seeds is not None:
        raise ValueError("seeds must be dict, list, or None")

    # Initial color: (degree, explicit VL seed tag or '')
    init_sigs = [(len(adj[u]), seed_map.get(u, "")) for u in range(n)]
    palette = {sig: idx for idx, sig in enumerate(sorted(set(init_sigs)))}
    colors = [palette[s] for s in init_sigs]

    for _ in range(rounds):
        sigs = [(colors[u], tuple(sorted(colors[w] for w in adj[u]))) for u in range(n)]
        new_pal = {sig: idx for idx, sig in enumerate(sorted(set(sigs)))}
        new_colors = [new_pal[s] for s in sigs]
        if new_colors == colors:
            break
        colors = new_colors

    classes: dict[int, list[int]] = {}
    for u, c in enumerate(colors):
        classes.setdefault(c, []).append(u)

    identifiable = sorted(vs[0] for vs in classes.values() if len(vs) == 1)
    stalled = sorted((sorted(vs) for vs in classes.values() if len(vs) > 1), key=lambda g: (-len(g), g[0]))
    stalled_nodes = sum(len(g) for g in stalled)
    stall_ratio = round(stalled_nodes / n, 6) if n else 0.0

    if stalled_nodes == 0:
        m39 = "NONE"
    elif stall_ratio >= 0.75 and len(stalled) == 1:
        m39 = "GLOBAL_VETO"
    else:
        m39 = "TARGETED_PROBE"

    # Highest-leverage 1-bit probe targets: canonical first vertex from each largest stalled class
    probe_targets = [grp[0] for grp in stalled[:4]]
    mirror_twins = [grp for grp in stalled if len(grp) == 2]
    return {
        "n_vertices": n,
        "rounds": rounds,
        "colors": colors,
        "n_classes": len(classes),
        "identifiable_vertices": identifiable,
        "stalled_classes": stalled,
        "mirror_twin_pairs": mirror_twins,
        "stall_ratio": stall_ratio,
        "m39_trigger": m39,
        "next_probe_candidates": probe_targets,
    }


def _edge_color_sig(adj: dict[int, list[int]], colors: list[int]) -> list[list[int]]:
    counts = Counter(
        (colors[u], colors[w]) if colors[u] <= colors[w] else (colors[w], colors[u])
        for u, nbrs in adj.items()
        for w in nbrs
        if u < w
    )
    return [[a, b, cnt] for (a, b), cnt in sorted(counts.items())]


def first_discrepancy(
    edges_g: list[tuple[int, int]] | list[list[int]],
    edges_h: list[tuple[int, int]] | list[list[int]],
    seeds_g: dict[int, str] | list[int] | None = None,
    seeds_h: dict[int, str] | list[int] | None = None,
    rounds: int = 2,
    n_vertices: int | None = None,
) -> dict[str, Any]:
    """Compare G and H through ordered linear invariant checks, stopping at the exact first discrepancy."""
    ng, adj_g = normalize_graph(edges_g, n_vertices=n_vertices)
    nh, adj_h = normalize_graph(edges_h, n_vertices=n_vertices)
    if ng != nh:
        return {"status": "DISCREPANCY", "stage": "vertex_count", "g": ng, "h": nh}

    eg = sum(len(v) for v in adj_g.values()) // 2
    eh = sum(len(v) for v in adj_h.values()) // 2
    if eg != eh:
        return {"status": "DISCREPANCY", "stage": "edge_count", "g": eg, "h": eh}

    dg = sorted(len(adj_g[u]) for u in range(ng))
    dh = sorted(len(adj_h[u]) for u in range(nh))
    if dg != dh:
        return {"status": "DISCREPANCY", "stage": "degree_multiset", "g": dg, "h": dh}

    pg = peel_2core(edges_g, n_vertices=ng)
    ph = peel_2core(edges_h, n_vertices=nh)
    lg_sizes = [len(lay) for lay in pg["leaf_layers"]]
    lh_sizes = [len(lay) for lay in ph["leaf_layers"]]
    if lg_sizes != lh_sizes or len(pg["core_vertices"]) != len(ph["core_vertices"]):
        return {
            "status": "DISCREPANCY",
            "stage": "peel_2core",
            "g": {"leaf_layer_sizes": lg_sizes, "core_size": len(pg["core_vertices"])},
            "h": {"leaf_layer_sizes": lh_sizes, "core_size": len(ph["core_vertices"])},
        }

    rg = refine_from_seeds(edges_g, seeds=seeds_g, rounds=rounds, n_vertices=ng)
    rh = refine_from_seeds(edges_h, seeds=seeds_h, rounds=rounds, n_vertices=nh)
    hg = sorted(Counter(rg["colors"]).values())
    hh = sorted(Counter(rh["colors"]).values())
    if hg != hh:
        return {"status": "DISCREPANCY", "stage": "color_histogram", "g": hg, "h": hh}

    esg = _edge_color_sig(adj_g, rg["colors"])
    esh = _edge_color_sig(adj_h, rh["colors"])
    if esg != esh:
        return {"status": "DISCREPANCY", "stage": "edge_color_signature", "g": esg, "h": esh}

    if rg["stalled_classes"] or rh["stalled_classes"]:
        return {
            "status": "SYMMETRY_WALL_UNRESOLVED",
            "stage": "refine_from_seeds",
            "stall_ratio_g": rg["stall_ratio"],
            "stall_ratio_h": rh["stall_ratio"],
            "m39_trigger": rg["m39_trigger"],
            "next_probe_candidates_g": rg["next_probe_candidates"],
        }
    return {"status": "CANONICAL_MATCH", "stage": "edge_color_signature", "n_vertices": ng}


def _bfs_distance_profile(n: int, adj: dict[int, list[int]], root: int) -> tuple[tuple[int, ...], bool]:
    dist = [-1] * n
    dist[root] = 0
    q: deque[int] = deque([root])
    bipartite = True
    while q:
        u = q.popleft()
        for w in adj[u]:
            if dist[w] == -1:
                dist[w] = dist[u] + 1
                q.append(w)
            elif (dist[w] & 1) == (dist[u] & 1):
                bipartite = False
    hist = Counter(d for d in dist if d >= 0)
    max_d = max(hist) if hist else 0
    return tuple(hist.get(k, 0) for k in range(max_d + 1)), bipartite


def bounded_symmetry_break(
    edges_g: list[tuple[int, int]] | list[list[int]],
    edges_h: list[tuple[int, int]] | list[list[int]],
    max_vertices: int = 32,
    n_vertices: int | None = None,
) -> dict[str, Any]:
    """Escalation check on small stalled cores (e.g. Cube Q3 vs. Mobius Ladder M8) via distance/bipartite + 1-vertex pinning."""
    ng, adj_g = normalize_graph(edges_g, n_vertices=n_vertices)
    nh, adj_h = normalize_graph(edges_h, n_vertices=n_vertices)
    if ng != nh:
        return {"status": "DISCREPANCY", "stage": "vertex_count", "g": ng, "h": nh}
    if ng > max_vertices:
        return {"status": "EXCEEDED_BOUND", "n_vertices": ng, "max_vertices": max_vertices}

    prof_g = sorted(_bfs_distance_profile(ng, adj_g, u) for u in range(ng))
    prof_h = sorted(_bfs_distance_profile(nh, adj_h, u) for u in range(nh))
    if prof_g != prof_h:
        return {
            "status": "DISCREPANCY",
            "stage": "bfs_distance_and_bipartite_profile",
            "g_sample": prof_g[0],
            "h_sample": prof_h[0],
        }

    # Individualization-refinement: pin 1 vertex and compare resulting multiset of 2-round color-edge signatures
    sig_g = sorted(
        tuple(tuple(x) for x in _edge_color_sig(adj_g, refine_from_seeds(edges_g, seeds=[u], rounds=3, n_vertices=ng)["colors"]))
        for u in range(ng)
    )
    sig_h = sorted(
        tuple(tuple(x) for x in _edge_color_sig(adj_h, refine_from_seeds(edges_h, seeds=[u], rounds=3, n_vertices=nh)["colors"]))
        for u in range(nh)
    )
    if sig_g != sig_h:
        return {"status": "DISCREPANCY", "stage": "1bit_individualization_refinement"}
    return {"status": "NO_1BIT_DISCREPANCY", "n_vertices": ng, "certifies_zero_unknowns": False}


__all__ = [
    "bounded_symmetry_break",
    "first_discrepancy",
    "normalize_graph",
    "peel_2core",
    "refine_from_seeds",
]
