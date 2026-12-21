"""Comprehensive unit and purity tests for Layer 1 functionals (frm_tools.functionals)."""
from __future__ import annotations

import tempfile
import unittest
from fractions import Fraction
from pathlib import Path

from frm_tools.atomics.integrity import canonical_json_bytes, sha256_bytes
from frm_tools.functionals import (
    belnap_ledger,
    polytope_filter,
    review_budget,
    ripple_plan,
    self_audit,
    sequential_test,
)

REPO_ROOT = Path(__file__).resolve().parent.parent


class TestPolytopeFilterFunctional(unittest.TestCase):
    def test_h_to_v_filter_and_chebyshev_rank(self) -> None:
        candidates = [
            [0.2, 0.2],
            [0.45, 0.45],
            [0.8, 0.8],
            [-0.1, 0.5],
        ]
        halfspaces = [
            {"cut_id": "C1", "a": [1, 1], "b": 1},
            {"cut_id": "C2", "a": [-1, 0], "b": 0},
            {"cut_id": "C3", "a": [0, -1], "b": 0},
        ]
        res = polytope_filter.filter_nogood_polytope(candidates, halfspaces, require_simplex=True)
        self.assertEqual(res["surviving_count"], 2)
        self.assertEqual(res["eliminated_count"], 2)
        self.assertFalse(res["certifies_zero_unknowns"])

        ranked = polytope_filter.chebyshev_center_rank(candidates, halfspaces, require_simplex=True)
        self.assertEqual(ranked[0]["candidate_index"], 0)
        self.assertGreater(ranked[0]["min_chebyshev_margin"], ranked[1]["min_chebyshev_margin"])


class TestBelnapLedgerFunctional(unittest.TestCase):
    def test_vote_reconciliation_and_hash_chained_ledger(self) -> None:
        rec = belnap_ledger.reconcile_auditor_votes(["10", "01"])
        self.assertEqual(rec["knowledge_join"], "11")
        self.assertEqual(rec["knowledge_meet"], "00")
        self.assertFalse(rec["is_consistent"])

        e1 = {"claim_id": "C1", "belnap": "10", "prev_sha256": "GENESIS"}
        e1["record_sha256"] = sha256_bytes(canonical_json_bytes(e1))
        e2 = {
            "claim_id": "C2",
            "belnap": "00",
            "prev_sha256": e1["record_sha256"],
            "diagnostics": {
                "policy_defect_rate": 0.0,
                "overconstraint_rate": 0.0,
                "auditor_coverage": 0.4,
                "auditor_redundancy": 0.0,
            },
        }
        e2["record_sha256"] = sha256_bytes(canonical_json_bytes(e2))

        rep = belnap_ledger.verify_belnap_ledger([e1, e2], require_hash_chain=True)
        self.assertTrue(rep["passed"])
        self.assertEqual(rep["counts"]["verified_10"], 1)
        self.assertEqual(rep["counts"]["holes_00"], 1)
        self.assertEqual(rep["hole_classifications"][0]["classification"]["option"], "MORE_AUDITORS")

        # Tampered chain fails closed
        e2_bad = dict(e2, belnap="10")
        rep_bad = belnap_ledger.verify_belnap_ledger([e1, e2_bad], require_hash_chain=True)
        self.assertFalse(rep_bad["passed"])
        self.assertEqual(rep_bad["violations"][0]["code"], "HASH_CHAIN_BROKEN")


class TestSequentialTestFunctional(unittest.TestCase):
    def test_wald_sprt_kelly_and_mcnemar_holm(self) -> None:
        sprt_hi = sequential_test.run_wald_sprt([1] * 25, p0=0.5, p1=0.8, alpha=0.05, beta=0.05)
        self.assertEqual(sprt_hi["decision"], "ACCEPT_H1")
        self.assertIsNotNone(sprt_hi["stopped_at"])
        self.assertLess(sprt_hi["observations_used"], 25)

        sprt_lo = sequential_test.run_wald_sprt([0] * 25, p0=0.5, p1=0.8, alpha=0.05, beta=0.05)
        self.assertEqual(sprt_lo["decision"], "ACCEPT_H0")

        kelly = sequential_test.run_kelly_eprocess([1] * 20, alpha=Fraction(1, 20))
        self.assertTrue(kelly["rejects_null"])

        fam = sequential_test.evaluate_mcnemar_holm_family(
            {"arm_a": {"n": 100, "pos": 25, "neg": 1}, "arm_b": {"n": 100, "pos": 5, "neg": 4}},
            alpha=Fraction(1, 20),
            info_budget=1.0,
            width=1,
            units="bits",
        )
        self.assertTrue(fam["arms"]["arm_a"]["survived"])
        self.assertFalse(fam["arms"]["arm_b"]["survived"])


class TestReviewBudgetFunctional(unittest.TestCase):
    def test_document_budget_and_manifest(self) -> None:
        doc = "# Title\n\nShort factual note.\n\n- `certifies_zero_unknowns: false`\n"
        rep = review_budget.evaluate_review_document(doc, max_words=50)
        self.assertTrue(rep["passed"])
        self.assertEqual(rep["belnap"], "10")

        over = review_budget.evaluate_review_document(doc, max_words=3)
        self.assertFalse(over["passed"])
        self.assertEqual(over["violations"][0]["code"], "WORD_BUDGET_EXCEEDED")

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            f = root / "sample.txt"
            f.write_bytes(b"hello world\n")
            digest = sha256_bytes(b"hello world\n")
            (root / "SHA256SUMS.txt").write_text(f"{digest}  sample.txt\n", encoding="utf-8")
            m_ok = review_budget.evaluate_manifest_integrity(root)
            self.assertTrue(m_ok["passed"])
            self.assertEqual(m_ok["belnap"], "10")
            f.write_bytes(b"tampered\n")
            m_bad = review_budget.evaluate_manifest_integrity(root)
            self.assertFalse(m_bad["passed"])
            self.assertEqual(m_bad["belnap"], "01")
            self.assertEqual(m_bad["mismatches"][0]["code"], "SHA256_MISMATCH")


class TestSelfAuditAndRipplePlanFunctionals(unittest.TestCase):
    def test_live_repo_self_audit_passes_layer_purity_and_hygiene(self) -> None:
        rep = self_audit.audit_frm_repo(REPO_ROOT)
        self.assertTrue(rep["passed"], rep)
        self.assertEqual(rep["layer0_purity_violations"], [])
        self.assertEqual(rep["layer1_purity_violations"], [])
        self.assertEqual(rep["hygiene_findings"], [])
        self.assertEqual(rep["counts"]["l0_atomic_modules"], 8)
        self.assertEqual(rep["counts"]["l1_functional_modules"], 6)
        self.assertEqual(rep["strata"]["l0"]["stratum_over_8"], 0)
        self.assertEqual(rep["strata"]["l1"]["stratum_over_8"], 0)
        self.assertFalse(rep["certifies_zero_unknowns"])

    def test_ripple_plan_early_cutoff(self) -> None:
        full = ripple_plan.build_ripple_manifest(REPO_ROOT)
        self.assertEqual(full["total_derivatives"], 19)
        self.assertEqual(full["spawn_count"], 19)
        self.assertEqual(full["early_cutoff_count"], 0)

        narrow = ripple_plan.build_ripple_manifest(REPO_ROOT, changed_atomics=["polytope"])
        self.assertEqual(narrow["spawn_count"], 2)
        self.assertEqual(narrow["early_cutoff_count"], 17)
        spawned = {d["repo"] for d in narrow["derivatives"] if d["spawn_ripple_agent"]}
        self.assertEqual(
            spawned,
            {"Atlas3DSS/frm-experiment-viewer", "Atlas3DSS/atlas-nogood-hypergraph"},
        )

        wald_only = ripple_plan.build_ripple_manifest(REPO_ROOT, changed_atomics=["wald"])
        self.assertEqual(wald_only["spawn_count"], 2)
        self.assertEqual(wald_only["early_cutoff_count"], 17)


if __name__ == "__main__":
    unittest.main()
