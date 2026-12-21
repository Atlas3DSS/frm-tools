"""Comprehensive unit and equivalence tests for Layer 0 atomics (frm_tools.atomics)."""
from __future__ import annotations

import math
import os
import tempfile
import unittest
from fractions import Fraction
from pathlib import Path

import frm_experiment_gate as gate
import frm_ratchet as ratchet
from frm_tools.atomics import ATOMIC_MODULES, get_atomic, list_atomics
from frm_tools.atomics import belnap, holes, integrity, polytope, quotient, simplex, statistics, wald


class TestBelnapAtomic(unittest.TestCase):
    def test_bilattice_laws_and_classification(self) -> None:
        self.assertEqual(belnap.belnap_classify(True, False), "10")
        self.assertEqual(belnap.belnap_classify(False, True), "01")
        self.assertEqual(belnap.belnap_classify(False, False), "00")
        self.assertEqual(belnap.belnap_classify(True, True), "11")
        self.assertEqual(belnap.belnap_validate("[10]"), "10")
        self.assertEqual(belnap.belnap_join("10", "01"), "11")
        self.assertEqual(belnap.belnap_meet("10", "01"), "00")
        self.assertEqual(belnap.belnap_truth_join("00", "11"), "10")
        self.assertEqual(belnap.belnap_truth_meet("00", "11"), "01")

        # Involution & De Morgan over all 4 values
        for a in belnap.BELNAP_VALUES:
            self.assertEqual(belnap.belnap_negate(belnap.belnap_negate(a)), a)
            self.assertEqual(belnap.belnap_conflate(belnap.belnap_conflate(a)), a)
            self.assertEqual(belnap.belnap_join(a, a), a)
            self.assertEqual(belnap.belnap_meet(a, a), a)
            for b in belnap.BELNAP_VALUES:
                self.assertEqual(belnap.belnap_join(a, b), belnap.belnap_join(b, a))
                self.assertEqual(
                    belnap.belnap_negate(belnap.belnap_truth_join(a, b)),
                    belnap.belnap_truth_meet(belnap.belnap_negate(a), belnap.belnap_negate(b)),
                )
        self.assertFalse(belnap.belnap_is_consistent("11"))
        self.assertTrue(belnap.belnap_is_consistent("00"))
        self.assertFalse(belnap.belnap_is_complete("00"))
        self.assertEqual(belnap.belnap_label("11"), "CONTRADICTION_TENSION")

    def test_fail_closed_invalid_inputs(self) -> None:
        with self.assertRaises(ValueError):
            belnap.belnap_validate("22")
        with self.assertRaises(ValueError):
            belnap.belnap_classify(1, 0)  # type: ignore[arg-type]


class TestQuotientAtomic(unittest.TestCase):
    def test_projection_kernel_collision_and_entropy(self) -> None:
        fibers = quotient.quotient_project([10, 11, 20, 21], lambda x: x // 10)
        self.assertEqual(fibers, {1: [0, 1], 2: [2, 3]})
        self.assertAlmostEqual(quotient.fiber_entropy_bits(fibers), 1.0, places=12)

        keys = ["a", "a", "a", "b", "b"]
        labels = ["ok", "ok", "bad", "ok", "ok"]
        col = quotient.collision_defect(keys, labels)
        self.assertEqual(col["same_fiber_pairs"], 4)  # 3 in 'a' + 1 in 'b'
        self.assertEqual(col["discordant_pairs"], 2)  # (0,2) and (1,2)
        self.assertAlmostEqual(col["collision_defect_rate"], 0.5)
        self.assertEqual(col["colliding_fibers"], ["a"])
        self.assertFalse(col["is_label_consistent"])

    def test_stratum_split_0_4_vs_4_8(self) -> None:
        res = quotient.stratum_split([0.0, 2.5, 4.0, 4.01, 8.0, 9.5])
        self.assertEqual(res["stratum_0_4"], [0, 1, 2])
        self.assertEqual(res["stratum_4_8"], [3, 4])
        self.assertEqual(res["stratum_over_8"], [5])
        with self.assertRaises(ValueError):
            quotient.stratum_split([-0.1])
        with self.assertRaises(ValueError):
            quotient.stratum_split([float("nan")])


class TestPolytopeAtomic(unittest.TestCase):
    def test_halfspace_feasibility_and_chebyshev_margin(self) -> None:
        ev_in = polytope.evaluate_halfspace([3, 4], 10, [1, 1])
        self.assertTrue(ev_in["feasible"])
        self.assertEqual(ev_in["feasibility_bit"], 1)
        self.assertEqual(ev_in["slack_exact"], "3/1")
        self.assertAlmostEqual(ev_in["chebyshev_margin"], 0.6)

        ev_out = polytope.evaluate_halfspace([3, 4], 10, [3, 1])
        self.assertFalse(ev_out["feasible"])
        self.assertEqual(ev_out["feasibility_bit"], 0)
        self.assertAlmostEqual(ev_out["chebyshev_margin"], -0.6)

        self.assertEqual(polytope.feasibility_bit([1, 1], 2, [1, 1]), 1)
        self.assertAlmostEqual(polytope.chebyshev_margin([1, 0], 5, [2, 9]), 3.0)

        with self.assertRaises(ValueError):
            polytope.evaluate_halfspace([0, 0], 1, [1, 1])
        with self.assertRaises(ValueError):
            polytope.dot_exact([1, 2], [1])


class TestSimplexAtomic(unittest.TestCase):
    def test_simplex_conservation_and_projection(self) -> None:
        c1 = simplex.check_simplex_conservation([0.2, 0.3, 0.4])
        self.assertTrue(c1["conserved"])
        self.assertAlmostEqual(c1["slack"], 0.1)

        c2 = simplex.check_simplex_conservation([0.2, 0.3, 0.4], exact_sum=True)
        self.assertFalse(c2["conserved"])

        # Already inside capped simplex -> clamp negatives only
        p_cap = simplex.project_simplex([-0.5, 0.2, 0.3], radius=1.0, exact_sum=False)
        self.assertEqual(p_cap, [0.0, 0.2, 0.3])

        # Exceeds sum 1 -> projects onto boundary sum=1
        p_unit = simplex.project_simplex([0.8, 0.6, 0.1], radius=1.0, exact_sum=True)
        self.assertTrue(simplex.check_simplex_conservation(p_unit, exact_sum=True)["conserved"])
        self.assertTrue(all(w >= 0.0 for w in p_unit))

    def test_l2_spherical_blend_and_norm_check(self) -> None:
        mid = simplex.l2_spherical_blend([1.0, 0.0], [0.0, 1.0], 0.5)
        self.assertAlmostEqual(mid[0], math.sqrt(0.5), places=12)
        self.assertAlmostEqual(mid[1], math.sqrt(0.5), places=12)
        chk = simplex.check_l2_norm_conservation(mid)
        self.assertTrue(chk["conserved"])
        with self.assertRaises(ValueError):
            simplex.l2_spherical_blend([1.0, 0.0], [-1.0, 0.0], 0.5)


class TestWaldAtomic(unittest.TestCase):
    def test_llr_sprt_and_kelly_equivalence(self) -> None:
        l1 = wald.llr_bernoulli(1, 0.5, 0.8)
        l0 = wald.llr_bernoulli(0, 0.5, 0.8)
        self.assertAlmostEqual(l1, math.log(0.8 / 0.5), places=12)
        self.assertAlmostEqual(l0, math.log(0.2 / 0.5), places=12)

        lg = wald.llr_gaussian_mean(1.0, 0.0, 1.0, 1.0)
        self.assertAlmostEqual(lg, 0.5, places=12)

        thr = wald.sprt_thresholds(0.05, 0.10)
        self.assertEqual(wald.sprt_decision(thr["log_upper_A"] + 0.1, thr["log_lower_B"], thr["log_upper_A"]), "ACCEPT_H1")
        self.assertEqual(wald.sprt_decision(thr["log_lower_B"] - 0.1, thr["log_lower_B"], thr["log_upper_A"]), "ACCEPT_H0")
        self.assertEqual(wald.sprt_decision(0.0, thr["log_lower_B"], thr["log_upper_A"]), "CONTINUE")

        # Exact equivalence of Kelly single-step multiplier against frm_ratchet
        seq = [1, 1, 0, 1, 1, 1, 1, 0, 1, 1]
        w = Fraction(1)
        s = 0
        for idx, x in enumerate(seq):
            w *= wald.kelly_bet_factor(idx, s, x, kelly_fraction=0.5)
            s += x
        ref = ratchet.martingale_bet_evalue(seq, alpha=Fraction(1, 20), kelly_fraction=0.5)
        self.assertAlmostEqual(math.log10(float(w)), ref["log10_final_e"], places=5)


class TestHolesAtomic(unittest.TestCase):
    def test_all_five_options_reachable(self) -> None:
        self.assertTrue(holes.is_in_fuzz_band(0.06, 0.01, 0.10))
        self.assertFalse(holes.is_in_fuzz_band(0.001, 0.01, 0.10))

        self.assertEqual(
            holes.classify_hole(policy_defect_rate=0.5, overconstraint_rate=0.0, auditor_coverage=0.95, auditor_redundancy=0.0)["option"],
            holes.HOLE_MORE_POLICY,
        )
        self.assertEqual(
            holes.classify_hole(policy_defect_rate=0.0, overconstraint_rate=0.5, auditor_coverage=0.95, auditor_redundancy=0.0)["option"],
            holes.HOLE_LESS_POLICY,
        )
        self.assertEqual(
            holes.classify_hole(policy_defect_rate=0.0, overconstraint_rate=0.0, auditor_coverage=0.4, auditor_redundancy=0.0)["option"],
            holes.HOLE_MORE_AUDITORS,
        )
        self.assertEqual(
            holes.classify_hole(policy_defect_rate=0.0, overconstraint_rate=0.0, auditor_coverage=0.95, auditor_redundancy=0.6)["option"],
            holes.HOLE_FEWER_AUDITORS,
        )
        self.assertEqual(
            holes.classify_hole(policy_defect_rate=0.5, overconstraint_rate=0.0, auditor_coverage=0.4, auditor_redundancy=0.0)["option"],
            holes.HOLE_COMBO,
        )


class TestIntegrityAtomic(unittest.TestCase):
    def test_digest_json_hygiene_and_chain(self) -> None:
        d = integrity.sha256_bytes(b"abc")
        self.assertTrue(integrity.verify_sha256_digest(d, d))
        self.assertEqual(integrity.parse_sha256sums_line(f"{d}  README.md\n"), (d, "README.md"))

        self.assertEqual(integrity.loads_strict_json('{"a": 1}'), {"a": 1})
        with self.assertRaises(ValueError):
            integrity.loads_strict_json('{"a": 1, "a": 2}')
        with self.assertRaises(ValueError):
            integrity.loads_strict_json('{"x": NaN}')

        rec = {"id": "C1", "prev_sha256": "GENESIS"}
        rec["record_sha256"] = integrity.sha256_bytes(integrity.canonical_json_bytes(rec))
        chk = integrity.verify_hash_chain_step(rec, expected_prev_sha256="GENESIS")
        self.assertTrue(chk["valid"])

        # Hygiene catches dynamic path/dash violations and respects Axiom-0 exemption
        bad_text = "path " + "/" + "home/alice and dash \u2014 here"
        hits = integrity.scan_hygiene_text(bad_text)
        codes = {h["code"] for h in hits}
        self.assertIn("UNIX_HOME_PATH", codes)
        self.assertIn("TYPOGRAPHIC_DASH_FORBIDDEN", codes)

        exempt = "<!-- ATLAS-AXIOM0-NO-CLAUDE-BLOCK -->\nNotice \u2014 ok\n<!-- /ATLAS-AXIOM0-NO-CLAUDE-BLOCK -->\nclean"
        self.assertEqual(integrity.scan_hygiene_text(exempt, allow_axiom0_block=True), [])

        wc = integrity.count_words_strict("alpha beta -- gamma")
        self.assertEqual(wc, {"wc_w": 4, "regex_w": 3, "non_punct": 3})

    def test_sha256_file_rejects_symlink(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            real = root / "real.txt"
            real.write_bytes(b"hello")
            self.assertEqual(integrity.sha256_file(real), integrity.sha256_bytes(b"hello"))
            link = root / "link.txt"
            os.symlink(real, link)
            with self.assertRaises(ValueError):
                integrity.sha256_file(link)


class TestStatisticsAtomic(unittest.TestCase):
    def test_exact_equivalence_with_t0_modules(self) -> None:
        for pos, neg in ((0, 0), (5, 0), (12, 3), (30, 10)):
            f_atom = statistics.exact_mcnemar_fraction(pos, neg)
            f_gate = gate.exact_mcnemar_pvalue(pos, neg)
            t_ratchet = ratchet.mcnemar_tail(pos, neg)
            self.assertEqual(f_atom, f_gate)
            self.assertEqual(f_atom, Fraction(int(t_ratchet["numerator"]), int(t_ratchet["denominator"])))

        # Russo-Zou explicit bits vs nats matches frm_ratchet (bits) and documents gate (nats)
        rz_bits = statistics.russo_zou_floor(200, 3.0, width=1, units="bits")
        rz_ratchet = ratchet.russo_zou_expectation_bound(200, 3.0, width=1)["bound"]
        self.assertAlmostEqual(rz_bits, rz_ratchet, places=12)

        rz_nats = statistics.russo_zou_floor(200, 3.0, width=1, units="nats")
        self.assertAlmostEqual(rz_nats, 0.5 * math.sqrt(2.0 * 3.0 / 200.0), places=12)
        self.assertGreater(rz_nats, rz_bits)

        self.assertEqual(statistics.holm_step_cutoff(Fraction(1, 20), 4, 1), Fraction(1, 60))
        self.assertAlmostEqual(statistics.exact_auroc([0, 0, 1, 1], [0.1, 0.4, 0.35, 0.8]) or 0.0, 0.75)
        self.assertAlmostEqual(statistics.exact_pearson([1e200, 2e200, 3e200], [1e-160, 2e-160, 3e-160]), 1.0)
        self.assertAlmostEqual(statistics.jaccard_ngrams("a b c d e f", "a b c d e g", n=5), 1.0 / 3.0)


class TestAtomicRegistry(unittest.TestCase):
    def test_registry_discovers_all_modules(self) -> None:
        listed = list_atomics()
        self.assertEqual(set(listed.keys()), set(ATOMIC_MODULES.keys()))
        self.assertGreaterEqual(sum(len(v) for v in listed.values()), 40)
        fn = get_atomic("belnap.belnap_join")
        self.assertEqual(fn("10", "01"), "11")
        with self.assertRaises(ValueError):
            get_atomic("belnap.nonexistent")


if __name__ == "__main__":
    unittest.main()
