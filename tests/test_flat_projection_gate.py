"""Unit tests for Layer 1 flat_projection_gate functional."""
from __future__ import annotations

import math
import unittest

from frm_tools.functionals import flat_projection_gate as fpg


class TestFlatProjectionGate(unittest.TestCase):
    def test_c5_pentagram_2d_crossing_falsified_while_4d_orthogonal_lift_passes(self) -> None:
        # Pentagram C5: 0-2-4-1-3-0 drawn on regular pentagon vertices around unit circle
        star_edges = [(0, 2), (2, 4), (4, 1), (1, 3), (3, 0)]
        pts_2d = [(math.cos(2 * math.pi * i / 5), math.sin(2 * math.pi * i / 5)) for i in range(5)]

        # 2D downcast has 5 strict edge-crossing artifacts -> REJECT when planar crossings are forbidden!
        res_2d = fpg.verify_projection_roundtrip(star_edges, pts_2d, reject_planar_crossings=True)
        self.assertEqual(res_2d["planar_crossing_artifacts"], 5)
        self.assertEqual(res_2d["verdict"], "REJECT_PROJECTION_ARTIFACT")
        self.assertEqual(res_2d["belnap"], "01")
        self.assertIn("PLANAR_CROSSING_ARTIFACT", res_2d["failure_reasons"])

        # Orthogonal 4D lift (k=1 + k=2 DFT planes) has ZERO crossings & ZERO collapsed vertices -> PASS!
        pts_4d = [
            [
                math.cos(2 * math.pi * i / 5),
                math.sin(2 * math.pi * i / 5),
                math.cos(4 * math.pi * i / 5),
                math.sin(4 * math.pi * i / 5),
            ]
            for i in range(5)
        ]
        res_4d = fpg.verify_projection_roundtrip(
            star_edges,
            pts_4d,
            coords_flat=pts_4d,
            coords_reconstructed=pts_4d,
            reject_planar_crossings=True,
        )
        self.assertEqual(res_4d["planar_crossing_artifacts"], 0)
        self.assertEqual(res_4d["collapsed_pairs"], 0)
        self.assertEqual(res_4d["rel_l2"], 0.0)
        self.assertEqual(res_4d["verdict"], "PASS_ROUNDTRIP")
        self.assertEqual(res_4d["belnap"], "10")

    def test_precompute_gate_prunes_sparse_and_flags_dense_not_worth_peeling(self) -> None:
        # Sparse tree+triangle: 8 leaves peeled out of 11 -> peel_ratio 0.727 >= 0.15
        sparse = [(0, 1), (1, 2), (2, 0), (0, 3), (3, 4), (4, 5), (1, 6), (6, 7), (2, 8), (8, 9), (9, 10)]
        g_sp = fpg.precompute_graph_gate(sparse, seeds={5: "S0", 7: "S1", 10: "S2"}, rounds=4, n_vertices=11)
        self.assertTrue(g_sp["peel_worthwhile"])
        self.assertGreater(g_sp["peel_ratio"], 0.7)
        self.assertEqual(g_sp["recommended_action"], "PRUNE_TO_2CORE")
        self.assertEqual(g_sp["belnap"], "10")

        # Dense K5: 0 leaves peeled -> peel_worthwhile=False, M39 GLOBAL_VETO!
        k5 = [(i, j) for i in range(5) for j in range(i + 1, 5)]
        g_dn = fpg.precompute_graph_gate(k5, n_vertices=5)
        self.assertFalse(g_dn["peel_worthwhile"])
        self.assertEqual(g_dn["recommended_action"], "ESCALATE_M39_EXACT")
        self.assertEqual(g_dn["belnap"], "11")


if __name__ == "__main__":
    unittest.main()
