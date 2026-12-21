"""Unit tests for Layer 0 graph_peel atomic using Xuda Ye (2026) 3-panel canonical fixtures."""
from __future__ import annotations

import unittest

from frm_tools.atomics import get_atomic, graph_peel


class TestGraphPeelAtomic(unittest.TestCase):
    def test_ye_panel1_degree_preserving_switch_splits_at_2core(self) -> None:
        # Both graphs have exact degree multiset [1, 1, 2, 2, 2, 2]:
        # Left: 6-vertex path P6 (collapses completely under leaf peeling)
        p6 = [(0, 1), (1, 2), (2, 3), (3, 4), (4, 5)]
        # Right: P3 (0-1-2) disjoint union triangle K3 (3-4-5-3)
        p3_k3 = [(0, 1), (1, 2), (3, 4), (4, 5), (5, 3)]

        peel_l = graph_peel.peel_2core(p6, n_vertices=6)
        peel_r = graph_peel.peel_2core(p3_k3, n_vertices=6)
        self.assertFalse(peel_l["has_cycle_core"])
        self.assertEqual(peel_l["core_vertices"], [])
        self.assertTrue(peel_r["has_cycle_core"])
        self.assertEqual(peel_r["core_vertices"], [3, 4, 5])

        cmp_res = graph_peel.first_discrepancy(p6, p3_k3, n_vertices=6)
        self.assertEqual(cmp_res["status"], "DISCREPANCY")
        self.assertEqual(cmp_res["stage"], "peel_2core")

    def test_ye_panel2_three_leaf_seeds_name_17_vertex_graph(self) -> None:
        # 14-vertex asymmetric 2-core + 3 distinct leaf seeds (14, 15, 16) attached to vertices (0, 5, 10)
        core_edges = [
            (0, 1), (1, 2), (2, 3), (3, 4), (4, 5), (5, 6), (6, 7),
            (7, 8), (8, 9), (9, 10), (10, 11), (11, 12), (12, 13), (13, 0),
            (0, 6), (2, 8), (4, 11), (5, 12), (1, 9),
        ]
        leaf_edges = [(14, 0), (15, 5), (16, 10)]
        edges = core_edges + leaf_edges

        unseeded = graph_peel.refine_from_seeds(edges, seeds=None, rounds=3, n_vertices=17)
        seeded = graph_peel.refine_from_seeds(edges, seeds={14: "L1", 15: "L2", 16: "L3"}, rounds=3, n_vertices=17)
        self.assertLessEqual(seeded["stall_ratio"], unseeded["stall_ratio"])
        self.assertEqual(seeded["stall_ratio"], 0.0)
        self.assertEqual(seeded["m39_trigger"], "NONE")
        self.assertEqual(len(seeded["identifiable_vertices"]), 17)

    def test_ye_panel3_cube_vs_mobius_ladder_triggers_m39_and_breaks_via_bounded_check(self) -> None:
        # Cube Q3 (8 vertices, 3-regular, bipartite)
        cube_q3 = [
            (0, 1), (1, 2), (2, 3), (3, 0),
            (4, 5), (5, 6), (6, 7), (7, 4),
            (0, 4), (1, 5), (2, 6), (3, 7),
        ]
        # Mobius Ladder M8 (8-cycle + 4 opposite diagonals, 3-regular, non-bipartite? Wait: 8-cycle+diags: (0-4) creates 5-cycle 0-1-2-3-4-0!)
        mobius_m8 = [
            (0, 1), (1, 2), (2, 3), (3, 4), (4, 5), (5, 6), (6, 7), (7, 0),
            (0, 4), (1, 5), (2, 6), (3, 7),
        ]

        ref_q = graph_peel.refine_from_seeds(cube_q3, rounds=3, n_vertices=8)
        ref_m = graph_peel.refine_from_seeds(mobius_m8, rounds=3, n_vertices=8)
        self.assertEqual(ref_q["stall_ratio"], 1.0)
        self.assertEqual(ref_m["stall_ratio"], 1.0)
        self.assertEqual(ref_q["m39_trigger"], "GLOBAL_VETO")
        self.assertEqual(ref_m["m39_trigger"], "GLOBAL_VETO")

        # 1-WL color refinement cannot separate Q3 and M8 -> explicit SYMMETRY_WALL_UNRESOLVED
        cmp_res = graph_peel.first_discrepancy(cube_q3, mobius_m8, rounds=3, n_vertices=8)
        self.assertEqual(cmp_res["status"], "SYMMETRY_WALL_UNRESOLVED")
        self.assertEqual(cmp_res["m39_trigger"], "GLOBAL_VETO")

        # Escalating to bounded_symmetry_break splits Q3 (bipartite, max dist 3) from M8 (odd 5-cycle, max dist 2)
        brk = graph_peel.bounded_symmetry_break(cube_q3, mobius_m8, max_vertices=16, n_vertices=8)
        self.assertEqual(brk["status"], "DISCREPANCY")
        self.assertEqual(brk["stage"], "bfs_distance_and_bipartite_profile")

        # Identical relabeled Q3 passes canonical check cleanly after 1-bit individualization
        perm = {0: 3, 1: 7, 2: 6, 3: 2, 4: 0, 5: 4, 6: 5, 7: 1}
        cube_perm = [(perm[u], perm[v]) for u, v in cube_q3]
        same = graph_peel.bounded_symmetry_break(cube_q3, cube_perm, max_vertices=16, n_vertices=8)
        self.assertEqual(same["status"], "NO_1BIT_DISCREPANCY")

    def test_shared_tangent_mirror_twins_collapse_on_third_anchor(self) -> None:
        # Two symmetric flat sheets (wings) hinged along a shared 2-node tangent edge (0, 1):
        # Wing A (2, 4, 6) and Wing B (3, 5, 7) are exact mirror reflections across tangent (0, 1).
        edges = [
            (0, 1),
            (0, 2), (1, 2), (2, 4), (4, 6), (1, 4),
            (0, 3), (1, 3), (3, 5), (5, 7), (1, 5),
        ]
        # With only 2 known anchors on the shared tangent line, all 3 wing pairs stay exact mirror twins!
        r2 = graph_peel.refine_from_seeds(edges, seeds={0: "T0", 1: "T1"}, rounds=3, n_vertices=8)
        self.assertEqual(sorted(r2["mirror_twin_pairs"]), [[2, 3], [4, 5], [6, 7]])
        self.assertEqual(r2["m39_trigger"], "TARGETED_PROBE")

        # Asking 1 bit about ONE member of the first mirror-twin pair (3rd mutually exclusive anchor!) collapses ALL twins!
        probe_v = r2["mirror_twin_pairs"][0][0]
        r3 = graph_peel.refine_from_seeds(edges, seeds={0: "T0", 1: "T1", probe_v: "A3"}, rounds=3, n_vertices=8)
        self.assertEqual(r3["mirror_twin_pairs"], [])
        self.assertEqual(r3["stall_ratio"], 0.0)
        self.assertEqual(r3["m39_trigger"], "NONE")
        self.assertEqual(len(r3["identifiable_vertices"]), 8)

    def test_registry_and_fail_closed_inputs(self) -> None:
        fn = get_atomic("graph_peel.peel_2core")
        self.assertEqual(fn([(0, 1), (1, 2)])["has_cycle_core"], False)
        with self.assertRaises(ValueError):
            graph_peel.normalize_graph([(0, 0)])  # self-loop rejected
        with self.assertRaises(ValueError):
            graph_peel.refine_from_seeds([(0, 1)], seeds=[5], n_vertices=2)


if __name__ == "__main__":
    unittest.main()
