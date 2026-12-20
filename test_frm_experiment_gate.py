#!/usr/bin/env python3
"""Comprehensive unit and adversarial regression test suite for
frm_experiment_gate.py.
"""

from __future__ import annotations

import ast
import io
import json
import math
import os
import stat
import subprocess
import sys
import tempfile
import time
import unittest
from contextlib import redirect_stderr, redirect_stdout
from fractions import Fraction
from pathlib import Path

MODULE_DIR = Path(__file__).resolve().parent
if str(MODULE_DIR) not in sys.path:
    sys.path.insert(0, str(MODULE_DIR))

import frm_experiment_gate as gate  # noqa: E402


def _codes(res: dict) -> set[str]:
    """Handle codes."""
    return {v["code"] for v in res["violations"]}


def _assert_rfc8259(text: str) -> dict:
    """Assert RFC 8259."""
    def _no_const(v: str) -> None:
        """Handle no const."""
        raise ValueError(f"Non-RFC8259 constant: {v}")
    return json.loads(text, parse_constant=_no_const)


def _base_suite_spec(**overrides) -> dict:
    """Handle base suite spec."""
    spec = {
        "generator_id": "modular_chain_v2",
        "domain_params": {"modulus": 100, "ops": ["+", "*"]},
        "depth_grid": [2, 4, 8, 16],
        "chance_floor": 0.01,
        "prompt_template_sha256": "a" * 64,
        "max_new_tokens": 512,
        "parser_id": "strict_final_int_v2",
    }
    spec.update(overrides)
    return spec


def _valid_ticket(freeze_sha: str, ticket_id: str = "TKT-001",
    **overrides) -> dict:
    """Handle valid ticket."""
    t = {
        "ticket_id": ticket_id,
        "pre_locked_kill_rule": "Kill if Holm-adjusted p > 0.05 or any cell "
        "fails Russo-Zou floor",
        "max_spend_usd": 25.0,
        "prior_art_checked": [
            {
                "query_or_repo": "arxiv:2401.00001 / local-baseline-audit",
                "checked_utc": "2026-12-13T07:00:00Z",
                "verdict": "no prior exact duplicate; controlled ablation "
                "justified",
            }
        ],
        "prelaunch_freeze_sha256": freeze_sha,
    }
    t.update(overrides)
    return t


class TestModuleConstraints(unittest.TestCase):
    """Tests for module constraints."""
    def test_loc_and_pure_stdlib_only(self) -> None:
        """Verify LOC and pure stdlib only."""
        src_path = MODULE_DIR / "frm_experiment_gate.py"
        lines = src_path.read_text(encoding="utf-8").splitlines()
        self.assertLessEqual(len(lines), 2500,
            f"LOC {len(lines)} exceeds 2500")
        tree = ast.parse("\n".join(lines), filename=str(src_path))
        stdlib = set(sys.stdlib_module_names) | {"__future__"}
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    self.assertIn(alias.name.split(".")[0], stdlib)
            elif isinstance(node, ast.ImportFrom) and node.module:
                self.assertIn(node.module.split(".")[0], stdlib)

    def test_finding_17_18_huge_int_and_hex64_trailing_newline(self) -> None:
        """Verify finding 17 18 huge int and 64-hex trailing newline."""
        huge = 10 ** 400
        # Zero OverflowError across all gates
        self.assertIn("INVALID_PARAMETER",
            _codes(
                gate.check_split_disjointness(["a"], ["b"], max_jaccard=huge)))
        with self.assertRaises(ValueError):
            gate.compute_suite_fingerprint(_base_suite_spec(chance_floor=huge))
        self.assertIn("INVALID_PARAMETER",
            _codes(
                gate.check_global_multiplicity(
                    [{"cell_id": "c1", "b": 10, "c": 0, "n": 20}],
                    alpha=huge)))
        with tempfile.TemporaryDirectory() as td:
            led = Path(td) / "l.jsonl"
            self.assertIn("INVALID_MAX_SPEND",
                _codes(
                    gate.enroll_ticket(led,
                    _valid_ticket("a" * 64, max_spend_usd=huge))))
            sc = Path(td) / "p.py"
            sc.write_text("import json\n", encoding="utf-8")
            res8 = gate.check_plot_script_and_jitter(sc,
                [(-huge, 1), (huge, 1)], axis_span=huge * 1000)
            self.assertTrue(res8["passed"], res8)
        # Finding #18 + Audit2 #11: trailing newline AND uppercase hex in
        # 64-hex MUST be rejected
        self.assertFalse(gate._is_hex64("a" * 64 + "\n"))
        self.assertFalse(gate._is_hex64("A" * 64))
        self.assertTrue(gate._is_hex64("a" * 64))
        with self.assertRaises(ValueError):
            gate.compute_suite_fingerprint(_base_suite_spec(
                prompt_template_sha256="A" * 64))


class TestGate1SplitDisjointness(unittest.TestCase):
    """Tests for gate1 split disjointness."""
    def test_pass_clean_disjoint_splits(self) -> None:
        """Verify pass clean disjoint splits."""
        train = [
            "Compute (17 + 29) mod 100 using modular arithmetic step by step.",
            "Evaluate the parity of the binary sequence 10110101.",
        ]
        evals = [
            "Determine the shortest path length in a weighted acyclic graph.",
            "Find the determinant of the 2x2 integer matrix [[3, 5], [7, "
            "11]].",
        ]
        res = gate.check_split_disjointness(train, evals)
        self.assertTrue(res["passed"])
        self.assertEqual(res["exit_code"], 0)

    def test_regression_c5_x_mcq_exact_and_near_dup_and_finding_10(
        self,
    ) -> None:
        # Exact + whitespace/case + invisible Unicode format chars (Finding
        # #10) + Variation Selectors (Audit2 #9)
        """Verify regression c5 x mcq exact and near dup and finding 10."""
        train = ["X_mcq Q104: Which reagent oxidizes primary alcohols to "
            "aldehydes?"]
        evals = ["  x\u200b\ufe00_mcq\u00ad\U000e0100   q104:\tWhich reagent "
            "oxidizes primary alcohols to aldehydes?\ufeff\ufe0f "]
        res = gate.check_split_disjointness(train, evals)
        self.assertIn("EXACT_SPLIT_LEAKAGE", _codes(res))

        # Near-duplicate 5-gram Jaccard
        stem = (
            "x_mcq item choose the exact oxidation state of manganese in "
            "potassium permanganate among options a four b five c six d seven"
        )
        res_near = gate.check_split_disjointness([stem + " version alpha"],
            [stem + " version beta"], max_jaccard=0.85)
        self.assertNotIn("EXACT_SPLIT_LEAKAGE", _codes(res_near))
        self.assertIn("NGRAM_JACCARD_LEAKAGE", _codes(res_near))

        # Finding #10 short text (< 5 tokens) vs 5-token text in BOTH
        # directions -> Jaccard 4/5 = 0.80
        res_short_a = gate.check_split_disjointness(["a b c d"], ["a b c d e"],
            max_jaccard=0.50)
        self.assertIn("NGRAM_JACCARD_LEAKAGE", _codes(res_short_a))
        self.assertAlmostEqual(res_short_a["metrics"]["max_observed_jaccard"],
            0.8)
        res_short_b = gate.check_split_disjointness(["a b c d e"], ["a b c d"],
            max_jaccard=0.50)
        self.assertIn("NGRAM_JACCARD_LEAKAGE", _codes(res_short_b))
        self.assertAlmostEqual(res_short_b["metrics"]["max_observed_jaccard"],
            0.8)

        # Finding #10 scale test: 500x500 streaming without O(N*M) list blowup
        t0 = time.perf_counter()
        big_train = [f"train sample {
            i} shared prefix alpha beta gamma unique_t_{i}" for i
            in range(500)]
        big_eval = [f"eval sample {
            i} shared prefix alpha beta gamma unique_e_{i}" for i
            in range(500)]
        res_big = gate.check_split_disjointness(big_train, big_eval,
            max_jaccard=0.85)
        self.assertTrue(res_big["passed"])
        self.assertLess(time.perf_counter() - t0, 3.0)

    def test_edge_cases_empty_non_string_and_bad_containers(self) -> None:
        """Verify edge cases empty non string and bad containers."""
        self.assertIn("EMPTY_SPLIT_POOL",
            _codes(gate.check_split_disjointness([], ["a"])))
        self.assertIn("NON_STRING_SPLIT_ITEM",
            _codes(gate.check_split_disjointness(["ok", 123], ["eval"])))
        self.assertIn("INVALID_SPLIT_INPUT",
            _codes(gate.check_split_disjointness("raw_str", ["eval"])))
        self.assertIn("INVALID_PARAMETER",
            _codes(
                gate.check_split_disjointness(["a"], ["b"],
                max_jaccard=float("nan"))))
        self.assertTrue(gate.check_split_disjointness(
            (s for s in ["alpha beta"]),
            (s for s in ["gamma delta"]))["passed"])


class TestGate2SuiteFingerprintAndCompatibility(unittest.TestCase):
    """Tests for gate2 suite fingerprint and compatibility."""
    def test_fingerprint_determinism_and_finding_19(self) -> None:
        """Verify fingerprint determinism and finding 19."""
        s1 = _base_suite_spec()
        s2 = _base_suite_spec(domain_params={"ops": ["+", "*"],
            "modulus": 100}, series_label="ignored_meta")
        self.assertEqual(gate.compute_suite_fingerprint(s1),
            gate.compute_suite_fingerprint(s2))
        self.assertNotEqual(gate.compute_suite_fingerprint(s1),
            gate.compute_suite_fingerprint(
                _base_suite_spec(max_new_tokens=220)))
        with self.assertRaises(ValueError):
            gate.compute_suite_fingerprint(_base_suite_spec(
                domain_params={"bad": float("nan")}))
        with self.assertRaises(ValueError):
            gate.compute_suite_fingerprint(_base_suite_spec(
                max_new_tokens=True))
        # Finding #19: prompt_template_sha256 must be valid 64-hex (no trailing
        # newline or garbage)
        with self.assertRaises(ValueError):
            gate.compute_suite_fingerprint(_base_suite_spec(
                prompt_template_sha256="not_a_sha256"))
        with self.assertRaises(ValueError):
            gate.compute_suite_fingerprint(_base_suite_spec(
                prompt_template_sha256="a" * 64 + "\n"))

    def test_regression_v1_mod10_on_mod100_and_finding_11(self) -> None:
        """Verify regression v1 mod10 on mod100 and finding 11."""
        mod10 = {**_base_suite_spec(
            domain_params={"modulus": 10, "ops": ["+", "*"]},
            chance_floor=0.10), "series_label": "v1_mod10"}
        mod100 = {**_base_suite_spec(
            domain_params={"modulus": 100, "ops": ["+", "*"]},
            chance_floor=0.01), "series_label": "v2_mod100"}
        self.assertIn("SUITE_FINGERPRINT_MISMATCH",
            _codes(gate.check_suite_compatibility([mod10, mod100])))

        ood = {**_base_suite_spec(), "series_label": "zero_shot_32b",
            "eval_in_train_distribution": False}
        id_arm = {**_base_suite_spec(), "series_label": "sft_7b_id",
            "eval_in_train_distribution": True}
        self.assertIn("ID_ON_OOD_TREND_FORBIDDEN",
            _codes(gate.check_suite_compatibility([ood, id_arm])))
        self.assertTrue(gate.check_suite_compatibility(
            [id_arm, {**id_arm, "series_label": "ctrl"}],
            allow_in_distribution=True)["passed"])

        # Finding #11: non-bool allow_in_distribution rejected; unhashable
        # trend_type rejected; case-insensitive trend_type
        self.assertIn("INVALID_PARAMETER",
            _codes(
                gate.check_suite_compatibility([id_arm],
                allow_in_distribution="false")))  # type: ignore[arg-type]
        self.assertIn("INVALID_SUITE_SPEC",
            _codes(
                gate.check_suite_compatibility(
                    [{**ood, "trend_type": ["ood"]}])))
        self.assertIn("ID_ON_OOD_TREND_FORBIDDEN",
            _codes(
                gate.check_suite_compatibility(
                    [{**id_arm, "trend_type": "Zero_Shot_OOD"}],
                    allow_in_distribution=True)))


class TestGate3RoleAndControlParity(unittest.TestCase):
    """Tests for gate3 role and control parity."""
    def setUp(self) -> None:
        """Create isolated test fixtures before each test."""
        self.spec = _base_suite_spec()
        self.fp = gate.compute_suite_fingerprint(self.spec)
        self.other_fp = gate.compute_suite_fingerprint(_base_suite_spec(
            max_new_tokens=220))

    def test_pass_paired_trained_control_and_zero_weight_update(self) -> None:
        """Verify pass paired trained control and zero weight update."""
        runs = [
            {"run_id": "base0", "arm_role": "frozen_base", "train_steps": 0,
            "eval_suite_fingerprint_sha256": self.fp, "series_label": "base"},
            {"run_id": "steer0", "arm_role": "intervention", "train_steps": 0,
            "zero_weight_update": True, "matched_control_id": "base0",
            "eval_suite_fingerprint_sha256": self.fp,
            "series_label": "steering"},
            {"run_id": "D1", "arm_role": "trained_control",
            "train_steps": 10000, "eval_suite_fingerprint_sha256": self.fp,
            "series_label": "D_ctrl"},
            {"run_id": "D2", "arm_role": "intervention", "train_steps": 10000,
            "matched_control_id": "D1",
            "eval_suite_fingerprint_sha256": self.fp, "series_label": "D_hh"},
        ]
        self.assertTrue(gate.check_role_and_control_parity(runs)["passed"])

    def test_regression_d1_pooled_and_step_asymmetry_and_finding_2(
        self,
    ) -> None:
        # Original regression fixture: D1 pooled as intervention + 14K vs 10K
        """Verify regression d1 pooled and step asymmetry and finding 2."""
        runs = [
            {"run_id": "D1_control_no_hh", "arm_role": "trained_control",
            "train_steps": 10000, "eval_suite_fingerprint_sha256": self.fp,
            "series_label": "HH_trained_series", "pooled_as": "intervention"},
            {"run_id": "D2_intervention_hh", "arm_role": "intervention",
            "train_steps": 14000, "matched_control_id": "D1_control_no_hh",
            "eval_suite_fingerprint_sha256": self.fp,
            "series_label": "HH_trained_series"},
        ]
        codes = _codes(gate.check_role_and_control_parity(runs))
        self.assertIn("STEP_ASYMMETRY_VIOLATION", codes)
        self.assertIn("POOLED_CONTROL_INTERVENTION_FORBIDDEN", codes)

        # Finding #2(a): BOTH suite_spec and disagreeing
        # eval_suite_fingerprint_sha256 -> SUITE_FINGERPRINT_MISMATCH
        disagree = [{"run_id": "r1", "arm_role": "frozen_base",
            "suite_spec": self.spec,
            "eval_suite_fingerprint_sha256": self.other_fp}]
        self.assertIn("SUITE_FINGERPRINT_MISMATCH",
            _codes(gate.check_role_and_control_parity(disagree)))

        # Finding #2(b): non-bool zero_weight_update rejected;
        # zero_weight_update=False at train_steps=0 CANNOT pair with
        # frozen_base
        bad_zwu = [
            {"run_id": "b0", "arm_role": "frozen_base", "train_steps": 0,
            "eval_suite_fingerprint_sha256": self.fp},
            {"run_id": "i0", "arm_role": "intervention", "train_steps": 0,
            "zero_weight_update": "yes",
            "eval_suite_fingerprint_sha256": self.fp},
        ]
        self.assertIn("INVALID_ZERO_WEIGHT_UPDATE_FLAG",
            _codes(gate.check_role_and_control_parity(bad_zwu)))
        false_zwu = [
            {"run_id": "b0", "arm_role": "frozen_base", "train_steps": 0,
            "eval_suite_fingerprint_sha256": self.fp},
            {"run_id": "i0", "arm_role": "intervention", "train_steps": 0,
            "zero_weight_update": False,
            "eval_suite_fingerprint_sha256": self.fp},
        ]
        self.assertIn("MISSING_MATCHED_CONTROL",
            _codes(gate.check_role_and_control_parity(false_zwu)))

        # Finding #2(c): reported_role=None MUST NOT mask
        # pooled_as="intervention", and null_permutation/frozen_base mixed with
        # intervention untagged MUST fail
        masked = [
            {"run_id": "c1", "arm_role": "trained_control",
            "train_steps": 1000, "eval_suite_fingerprint_sha256": self.fp,
            "reported_role": None, "pooled_as": "intervention"},
            {"run_id": "i1", "arm_role": "intervention", "train_steps": 1000,
            "eval_suite_fingerprint_sha256": self.fp},
        ]
        self.assertIn("POOLED_CONTROL_INTERVENTION_FORBIDDEN",
            _codes(gate.check_role_and_control_parity(masked)))
        mixed_null = [
            {"run_id": "c1", "arm_role": "trained_control",
            "train_steps": 1000, "eval_suite_fingerprint_sha256": self.fp,
            "series_label": "ctrl"},
            {"run_id": "n1", "arm_role": "null_permutation",
            "train_steps": 1000, "eval_suite_fingerprint_sha256": self.fp,
            "series_label": "mixed"},
            {"run_id": "i1", "arm_role": "intervention", "train_steps": 1000,
            "eval_suite_fingerprint_sha256": self.fp, "series_label": "mixed"},
        ]
        self.assertIn("POOLED_CONTROL_INTERVENTION_FORBIDDEN",
            _codes(gate.check_role_and_control_parity(mixed_null)))
        mixed_base = [
            {"run_id": "b0", "arm_role": "frozen_base", "train_steps": 0,
            "eval_suite_fingerprint_sha256": self.fp, "series_label": "mixed"},
            {"run_id": "i0", "arm_role": "intervention", "train_steps": 0,
            "zero_weight_update": True,
            "eval_suite_fingerprint_sha256": self.fp, "series_label": "mixed"},
        ]
        self.assertIn("POOLED_CONTROL_INTERVENTION_FORBIDDEN",
            _codes(gate.check_role_and_control_parity(mixed_base)))


class TestGate4TruncationAndSentinelLeakage(unittest.TestCase):
    """Tests for gate4 truncation and sentinel leakage."""
    def test_pass_clean_and_finding_12_verdict_for_colon_not_false_positive(
        self,
    ) -> None:
        """Verify pass clean and finding 12 verdict for colon not false."""
        recs = [
            {
                "sample_id": f"s{i}",
                "hit_max_tokens": False,
                "extracted_ans_passed_to_judge": str(i + 1),
                "judge_prompt": f"Verdict for: {i
                + 1}. None of the distractors equal {i + 1}.",
                "stratum": "completed_only",
                "arm_role": "frozen_base",
                "s": 0.0,
                "correct": i < 12,
                "judge_score": 0.8 if i < 12 else 0.3,
            }
            for i in range(19)
        ] + [{"sample_id": "s19", "hit_max_tokens": True,
        "sent_to_judge": False, "extracted_ans_passed_to_judge": None,
        "stratum": "truncated"}]
        res = gate.check_truncation_and_sentinel_leakage(recs)
        self.assertTrue(res["passed"], res)

    def test_regression_c3_and_finding_3_4_12(self) -> None:
        # C3 regression
        """Verify regression c3 and finding 3 4 12."""
        recs = [
            {
                "sample_id": f"c3_{i}", "hit_max_tokens": i < 8,
                "extracted_ans_passed_to_judge": "NONE" if i < 8 else str(i),
                "judge_prompt": "Verdict for NONE: grade." if i < 8
                else f"Verdict for {i}: grade.",
                "arm_role": "frozen_base", "s": 0.0, "correct": i >= 15,
                "judge_score": 0.95 if i >= 15 else 0.10,
            }
            for i in range(20)
        ]
        codes = _codes(gate.check_truncation_and_sentinel_leakage(recs))
        self.assertTrue({"TRUNCATION_CEILING_EXCEEDED",
            "SENTINEL_LEAKED_TO_JUDGE", "MISSING_COMPLETED_ONLY_STRATUM",
            "SUSPICIOUS_SURFACE_LEAKAGE_HALT"}.issubset(codes))

        # Finding #3: NaN / inf / bool judge_score / auroc / base_acc / s MUST
        # fail closed (never silently dropped)
        for bad_fields in (
            {"judge_score": float("nan")},
            {"judge_score": True},
            {"auroc": float("nan"), "base_acc": 0.2},
            {"auroc": 0.5, "base_auroc": float("nan"), "base_acc": 0.2},
            {"auroc": 0.9, "base_acc": float("inf")},
            {"s": float("nan")},
        ):
            r = [{"hit_max_tokens": False, "stratum": "completed_only",
                "arm_role": "frozen_base", "correct": True, **bad_fields}]
            self.assertIn("INVALID_NUMERIC_METRIC",
                _codes(gate.check_truncation_and_sentinel_leakage(r)),
                bad_fields)
        wrap_nan = {"records": [
            {"hit_max_tokens": False, "stratum": "completed_only"}],
            "frozen_base_metrics": {"s": 0.0, "auroc": float("nan"),
            "base_acc": 0.2}}
        self.assertIn("INVALID_NUMERIC_METRIC",
            _codes(gate.check_truncation_and_sentinel_leakage(wrap_nan)))

        # Finding #4 + Audit2 #6: wrapper strata["completed_only"] non-list,
        # empty dict [{}], unknown sample_id rejected; dict elements do NOT
        # crash TypeError
        self.assertIn("INVALID_COMPLETED_ONLY_STRATUM",
            _codes(
                gate.check_truncation_and_sentinel_leakage(
                    {"records": [{"hit_max_tokens": False}],
                    "strata": {"completed_only": None}})))
        self.assertIn("INVALID_COMPLETED_ONLY_STRATUM",
            _codes(
                gate.check_truncation_and_sentinel_leakage(
                    {"records": [{"hit_max_tokens": False}],
                    "strata": {"completed_only": {"ok": 1}}})))
        self.assertIn("INVALID_COMPLETED_ONLY_STRATUM",
            _codes(
                gate.check_truncation_and_sentinel_leakage(
                    {"records": [{"sample_id": "s1", "hit_max_tokens": False}],
                    "strata": {"completed_only": [{}]}})))
        self.assertIn("INVALID_COMPLETED_ONLY_STRATUM",
            _codes(
                gate.check_truncation_and_sentinel_leakage(
                    {"records": [{"sample_id": "s1", "hit_max_tokens": False}],
                    "strata": {"completed_only": [{"foo": "bar"}]}})))
        self.assertIn("INVALID_COMPLETED_ONLY_STRATUM",
            _codes(
                gate.check_truncation_and_sentinel_leakage(
                    {"records": [{"sample_id": "s1", "hit_max_tokens": False}],
                    "strata": {
                        "completed_only": [{"sample_id": "missing"}]}})))
        self.assertIn("INVALID_COMPLETED_ONLY_STRATUM",
            _codes(
                gate.check_truncation_and_sentinel_leakage(
                    {"records": [
                        {"sample_id": "s1", "hit_max_tokens": True,
                        "sent_to_judge": False}],
                        "strata": {
                            "completed_only": [{"hit_max_tokens": False}]}},
                            max_truncation_rate=1.0)))
        dict_list_ok = {"records": [
            {"sample_id": "s1", "hit_max_tokens": False}],
            "strata": {
                "completed_only": [
                    {"sample_id": "s1", "hit_max_tokens": False}]}}
        self.assertTrue(gate.check_truncation_and_sentinel_leakage(
            dict_list_ok)["passed"])
        dict_list_bad = {"records": [
            {"sample_id": "s1", "hit_max_tokens": True,
            "sent_to_judge": False}],
            "strata": {"completed_only": [{"sample_id": "s1"}]}}
        self.assertIn("TRUNCATED_IN_COMPLETED_STRATUM",
            _codes(
                gate.check_truncation_and_sentinel_leakage(dict_list_bad,
                max_truncation_rate=1.0)))
        self.assertIn("INVALID_RECORD_SCHEMA",
            _codes(
                gate.check_truncation_and_sentinel_leakage(
                    [{"sample_id": ["unhashable"], "hit_max_tokens": False,
                    "stratum": "completed_only"}])))

        # Finding #12 + Audit2 #8: quoted/labeled/empty sentinels caught AND
        # non-string judge_prompt rejected
        for prompt in ("Verdict for 'none': check", 'Model output: "null"',
            "Extracted answer: unparsed", "Response: n/a",
            "Model output: empty", "Verdict for :", 'Verdict for "": grade.',
            'Answer: "   "', "Answer: ''"):
            r = [{"hit_max_tokens": False, "judge_prompt": prompt,
                "stratum": "completed_only"}]
            self.assertIn("SENTINEL_LEAKED_TO_JUDGE",
                _codes(gate.check_truncation_and_sentinel_leakage(r)), prompt)
        self.assertIn("INVALID_RECORD_SCHEMA",
            _codes(
                gate.check_truncation_and_sentinel_leakage(
                    [{"hit_max_tokens": False,
                    "judge_prompt": ["Verdict for NONE:"],
                    "stratum": "completed_only"}])))


class TestGate5PrelaunchFreezeAndVerify(unittest.TestCase):
    """Tests for gate5 prelaunch freeze and verify."""
    def test_finding_1_ancestor_symlink_rejection(self) -> None:
        # /bin -> usr/bin on Ubuntu
        """Verify finding 1 ancestor symlink rejection."""
        if stat.S_ISLNK(os.lstat("/bin").st_mode):
            _, err = gate._lstat_regular(Path("/bin/ls"))
            self.assertIsNotNone(err)
            self.assertEqual(err["code"], "SYMLINK_FORBIDDEN")
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            real_dir = root / "real_dir"
            real_dir.mkdir()
            f = real_dir / "script.py"
            f.write_text("X = 1\n", encoding="utf-8")
            link_dir = root / "link_dir"
            link_dir.symlink_to(real_dir)
            manifest = root / "PRELAUNCH_FREEZE.json"
            # Symlinked parent directory rejected in Gate 5 (input + out
            # manifest); Audit2 #1 ".." traversal rejected BEFORE walking
            self.assertIn("SYMLINK_FORBIDDEN",
                _codes(
                    gate.freeze_prelaunch_manifest([link_dir / "script.py"],
                    manifest)))
            self.assertIn("PATH_TRAVERSAL_FORBIDDEN",
                _codes(
                    gate.freeze_prelaunch_manifest(
                        [link_dir / ".." / "real_dir" / "script.py"],
                        manifest)))
            self.assertIn("PATH_TRAVERSAL_FORBIDDEN",
                _codes(
                    gate.freeze_prelaunch_manifest([f],
                    root / "new_sub" / ".." / "link_dir"
                    / "PRELAUNCH_FREEZE.json")))
            self.assertIn("PATH_TRAVERSAL_FORBIDDEN",
                _codes(
                    gate.freeze_prelaunch_manifest([f],
                    root / "new_sub" / ".." / "PRELAUNCH_FREEZE.json")))
            self.assertIn("SYMLINK_FORBIDDEN",
                _codes(
                    gate.freeze_prelaunch_manifest([f],
                    link_dir / "PRELAUNCH_FREEZE.json")))
            # Symlinked parent dir AND ".." traversal rejected in Gate 7 and
            # Gate 8 too
            self.assertIn("SYMLINK_FORBIDDEN",
                _codes(
                    gate.audit_enrollment_ledger(link_dir / "ledger.jsonl")))
            self.assertIn("PATH_TRAVERSAL_FORBIDDEN",
                _codes(
                    gate.enroll_ticket(
                        root / "new_sub" / ".." / "ledger.jsonl",
                        _valid_ticket("a" * 64))))
            self.assertIn("PATH_TRAVERSAL_FORBIDDEN",
                _codes(
                    gate.audit_enrollment_ledger(
                        root / "new_sub" / ".." / "link_dir"
                        / "ledger.jsonl")))
            self.assertIn("SYMLINK_FORBIDDEN",
                _codes(
                    gate.check_plot_script_and_jitter(link_dir / "script.py",
                    [])))
            self.assertIn("PATH_TRAVERSAL_FORBIDDEN",
                _codes(
                    gate.check_plot_script_and_jitter(
                        root / "new_sub" / ".." / "real_dir" / "script.py",
                        [])))
            _, nul_err = gate._walk_lstat(Path("/tmp/a\x00b"))
            self.assertIsNotNone(nul_err)
            self.assertEqual(nul_err["code"], "INVALID_PATH")

    def test_finding_5_deep_package_relative_and_transitive_imports(
        self,
    ) -> None:
        """Verify finding 5 deep package from pkg import sub relative."""
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "a" / "b").mkdir(parents=True)
            (root / "a" / "__init__.py").write_text("A = 1\n",
                encoding="utf-8")
            (root / "a" / "b" / "__init__.py").write_text("B = 2\n",
                encoding="utf-8")
            (root / "a" / "b" / "c.py").write_text("from . import math\nC = "
                "math.VAL\n",
                encoding="utf-8")
            (root / "a" / "b" / "math.py").write_text("VAL = 99\n",
                encoding="utf-8")
            (root / "pkg").mkdir()
            (root / "pkg" / "__init__.py").write_text("P = 1\n",
                encoding="utf-8")
            (root / "pkg" / "sub.py").write_text("import pkg.deep\nS = "
                "pkg.deep.D\n",
                encoding="utf-8")
            # cycle guard!
            (root / "pkg" / "deep.py").write_text("import pkg.sub\nD = 7\n",
                encoding="utf-8")
            main_py = root / "blind_eos_v1.py"
            main_py.write_text("import a.b.c\nfrom pkg import sub\n",
                encoding="utf-8")

            manifest = root / "PRELAUNCH_FREEZE.json"
            f_res = gate.freeze_prelaunch_manifest([main_py], manifest)
            self.assertTrue(f_res["passed"], f_res)
            # main + a/__init__ + a/b/__init__ + a/b/c + a/b/math +
            # pkg/__init__ + pkg/sub + pkg/deep = 8 files
            self.assertEqual(f_res["metrics"]["file_count"], 8)
            self.assertEqual(stat.S_IMODE(os.lstat(manifest).st_mode), 0o444)
            self.assertTrue(gate.verify_postrun_freeze(manifest)["passed"])

            # Mutating any of the hidden local imports MUST fail post-run
            # verification
            for victim in (root / "a" / "__init__.py",
                root / "a" / "b" / "math.py", root / "pkg" / "sub.py",
                root / "pkg" / "deep.py"):
                orig = victim.read_text(encoding="utf-8")
                victim.write_text(orig + "# edit\n", encoding="utf-8")
                self.assertIn("INVALID_MIDFLIGHT_MUTATION",
                    _codes(gate.verify_postrun_freeze(manifest)), victim)
                victim.write_text(orig, encoding="utf-8")
            self.assertTrue(gate.verify_postrun_freeze(manifest)["passed"])

            # Writable manifest tamper & deleted frozen file MUST fail post-run
            # verification
            os.chmod(manifest, 0o644)
            self.assertIn("INVALID_MIDFLIGHT_MUTATION",
                _codes(gate.verify_postrun_freeze(manifest)))
            os.chmod(manifest, 0o444)
            (root / "pkg" / "deep.py").unlink()
            self.assertIn("INVALID_MIDFLIGHT_MUTATION",
                _codes(gate.verify_postrun_freeze(manifest)))

    def test_finding_15_non_string_paths_and_corrupt_utf8_manifest(
        self,
    ) -> None:
        """Verify finding 15 non string paths and corrupt UTF-8 manifest."""
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            self.assertIn("INVALID_FREEZE_PATH",
                _codes(
                    gate.freeze_prelaunch_manifest([None, 123, "bad\x00path"],
                    root / "m.json")))
            bad_m = root / "bad.json"
            bad_m.write_bytes(b"\xff\xfe\xfd")
            os.chmod(bad_m, 0o444)
            self.assertIn("INVALID_MIDFLIGHT_MUTATION",
                _codes(gate.verify_postrun_freeze(bad_m)))

            # Audit2 #2: NUL byte inside tampered manifest entry fails closed
            # (no ValueError crash)
            nul_entries = [{"path": str(root / "a\x00b.py"),
                "sha256": "a" * 64, "size_bytes": 1, "source": "explicit"}]
            nul_m = root / "nul_m.json"
            nul_m.write_text(json.dumps(
                {"files": nul_entries,
                "manifest_payload_sha256": gate._sha256_json(nul_entries)}),
                encoding="utf-8")
            os.chmod(nul_m, 0o444)
            self.assertIn("INVALID_MIDFLIGHT_MUTATION",
                _codes(gate.verify_postrun_freeze(nul_m)))

            # Audit2 #7: boolean size_bytes=true MUST NOT match 1-byte file
            one_b = root / "one.txt"
            one_b.write_bytes(b"x")
            bool_entries = [{"path": str(one_b), "sha256": gate._sha256(b"x"),
                "size_bytes": True, "source": "explicit"}]
            bool_m = root / "bool_m.json"
            bool_m.write_text(json.dumps(
                {"files": bool_entries,
                "manifest_payload_sha256": gate._sha256_json(bool_entries)}),
                encoding="utf-8")
            os.chmod(bool_m, 0o444)
            self.assertIn("INVALID_MIDFLIGHT_MUTATION",
                _codes(gate.verify_postrun_freeze(bool_m)))


class TestGate6GlobalMultiplicity(unittest.TestCase):
    """Tests for gate6 global multiplicity."""
    def test_exact_mcnemar_and_2x2_regression(self) -> None:
        """Verify exact McNemar and 2x2 regression."""
        p_huge = gate.exact_mcnemar_pvalue(5200, 4800)
        self.assertGreater(p_huge, Fraction(0, 1))
        self.assertLess(float(p_huge), 1e-4)
        cells_ok = [{"cell_id": f"c{i}", "b": 42, "c": 4, "n": 200} for i
            in range(4)]
        self.assertTrue(gate.check_global_multiplicity(cells_ok, alpha=0.05,
            require_all_cells=True)["passed"])
        cells_1of4 = [{"cell_id": "c0", "b": 42, "c": 4, "n": 200},
            {"cell_id": "c1", "b": 12, "c": 11, "n": 200},
            {"cell_id": "c2", "b": 10, "c": 10, "n": 200},
            {"cell_id": "c3", "b": 9, "c": 12, "n": 200}]
        self.assertIn("PARTIAL_CELL_CHERRY_PICK",
            _codes(gate.check_global_multiplicity(cells_1of4)))
        # Tiny delta fails Russo-Zou floor even when Holm-adjusted p < 0.05
        rz_cells = [{"cell_id": "rz_fail", "b": 20, "c": 0, "n": 2000}]
        self.assertIn("RUSSO_ZOU_FLOOR_NOT_CLEARED",
            _codes(
                gate.check_global_multiplicity(rz_cells, bits=4.0, sigma=0.5)))

    def test_finding_6_7_13_cell_integrity_total_planned_and_two_sided_rz0(
        self,
    ) -> None:
        # Finding #6: duplicate cell_id, negative a/d, forged delta, untrusted
        # per-cell bits/sigma
        """Verify finding 6 7 13 cell integrity total planned and two sided."""
        self.assertIn("DUPLICATE_CELL_ID",
            _codes(
                gate.check_global_multiplicity(
                    [{"cell_id": "c1", "b": 30, "c": 2, "n": 100},
                    {"cell_id": "c1", "b": 30, "c": 2, "n": 100}])))
        self.assertIn("INVALID_CELL_SCHEMA",
            _codes(
                gate.check_global_multiplicity(
                    [{"cell_id": "c1", "a": -50, "b": 30, "c": 2, "d": 100}])))
        self.assertIn("FORGED_CELL_DELTA",
            _codes(
                gate.check_global_multiplicity(
                    [{"cell_id": "c1", "b": 20, "c": 0, "n": 2000,
                    "delta": 0.99}])))
        self.assertIn("UNTRUSTED_RUSSO_ZOU_OVERRIDE",
            _codes(
                gate.check_global_multiplicity(
                    [{"cell_id": "c1", "b": 20, "c": 0, "n": 2000,
                    "bits": 0.0}], bits=4.0)))
        self.assertIn("UNTRUSTED_RUSSO_ZOU_OVERRIDE",
            _codes(
                gate.check_global_multiplicity(
                    [{"cell_id": "c1", "b": 20, "c": 0, "n": 2000,
                    "sigma": 0.01}], sigma=0.5)))

        # Finding #7: total_planned_tests invalid types / < len(cell_results)
        two = [{"cell_id": "c1", "b": 30, "c": 2, "n": 100},
            {"cell_id": "c2", "b": 30, "c": 2, "n": 100}]
        for bad_m in (True, 1.5, float("nan"), 0, 1, "4"):
            self.assertIn("INVALID_TOTAL_PLANNED_TESTS",
                _codes(
                    gate.check_global_multiplicity(two,
                    total_planned_tests=bad_m)),
                    bad_m)  # type: ignore[arg-type]

        # Finding #13: unhashable direction rejected; two_sided at rz==0.0
        # passes negative significant effect
        self.assertIn("INVALID_PARAMETER",
            _codes(
                gate.check_global_multiplicity(
                    [{"cell_id": "c1", "b": 30, "c": 2, "n": 100}],
                    direction=["positive"])))  # type: ignore[arg-type]
        neg_cell = [{"cell_id": "neg", "b": 0, "c": 20, "n": 100}]
        self.assertTrue(gate.check_global_multiplicity(neg_cell, bits=0.0,
            direction="two_sided")["passed"])
        self.assertTrue(gate.check_global_multiplicity(neg_cell, bits=0.0,
            direction="negative")["passed"])
        self.assertFalse(gate.check_global_multiplicity(neg_cell, bits=0.0,
            direction="positive")["passed"])

        # Audit2 #3: huge n = 10**400 causes zero OverflowError and exact
        # Russo-Zou comparison
        huge_n = 10 ** 400
        res_huge_rz = gate.check_global_multiplicity([
            {"cell_id": "huge", "b": 20, "c": 0, "n": huge_n}], bits=4.0,
            sigma=0.5)
        self.assertIn("RUSSO_ZOU_FLOOR_NOT_CLEARED", _codes(res_huge_rz))
        res_huge_ok = gate.check_global_multiplicity([
            {"cell_id": "huge", "b": 20, "c": 0, "n": huge_n}], bits=0.0,
            sigma=0.5)
        self.assertTrue(res_huge_ok["passed"], res_huge_ok)


class TestGate7EnrollmentLedger(unittest.TestCase):
    """Tests for gate7 enrollment ledger."""
    def test_finding_8_14_20_dup_keys_envelope_monotonic_u2028_ts(
        self,
    ) -> None:
        """Verify finding 8 14 20 dup keys extra envelope mismatch."""
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            ledger = root / "ledger.jsonl"

            # Un-enrolled close and missing prior_art_checked MUST fail closed
            self.assertIn("UNENROLLED_OUTCOME_FORBIDDEN",
                _codes(
                    gate.close_ticket(ledger, "NEVER",
                    {"status": "SURVIVED", "artifact_sha256": "c" * 64})))
            self.assertIn("MISSING_OR_INVALID_PRIOR_ART",
                _codes(
                    gate.enroll_ticket(ledger,
                    _valid_ticket("b" * 64, "T0", prior_art_checked=[]))))

            # Finding #20: explicit empty enrolled_utc / closed_utc rejected
            t_empty = _valid_ticket("b" * 64, "T1", enrolled_utc="")
            self.assertIn("INVALID_TIMESTAMP",
                _codes(gate.enroll_ticket(ledger, t_empty)))

            # Finding #14: U+2028 / U+2029 inside ticket safely ASCII-escaped
            # and round-trips without line-splitting!
            t_u = _valid_ticket("b" * 64, "T1",
                pre_locked_kill_rule="Kill\u2028line\u2029sep",
                enrolled_utc="2026-12-13T10:00:00Z")
            self.assertTrue(gate.enroll_ticket(ledger, t_u)["passed"])
            self.assertEqual(len(
                ledger.read_text(encoding="utf-8").split("\n")) - 1, 1)
            self.assertIn("OPEN_UNRECONCILED_TICKET",
                _codes(gate.audit_enrollment_ledger(ledger)))

            # Finding #20: explicit empty closed_utc rejected; backdated close
            # rejected
            self.assertIn("INVALID_TIMESTAMP",
                _codes(
                    gate.close_ticket(ledger, "T1",
                    {"status": "SURVIVED", "artifact_sha256": "c" * 64,
                    "closed_utc": ""})))
            self.assertIn("UNENROLLED_OUTCOME_FORBIDDEN",
                _codes(
                    gate.close_ticket(ledger, "T1",
                    {"status": "SURVIVED", "artifact_sha256": "c" * 64,
                    "closed_utc": "2026-12-13T09:00:00Z"})))
            self.assertTrue(gate.close_ticket(ledger, "T1",
                {"status": "SURVIVED", "artifact_sha256": "c" * 64,
                "closed_utc": "2026-12-13T11:00:00Z"})["passed"])
            self.assertTrue(gate.audit_enrollment_ledger(ledger)["passed"])

            # Finding #14: non-monotonic cross-ticket timestamp (2020 after
            # 2026) rejected on enroll
            t_old = _valid_ticket("b" * 64, "T2",
                enrolled_utc="2020-01-01T00:00:00Z")
            self.assertIn("NON_MONOTONIC_LEDGER_TIMESTAMP",
                _codes(gate.enroll_ticket(ledger, t_old)))

            # Finding #14: NaN inside prior_art_checked and unhashable
            # ticket_id/status fail closed cleanly
            t_nan_pa = _valid_ticket("b" * 64, "T3",
                prior_art_checked=[
                    {"query_or_repo": "q",
                    "checked_utc": "2026-12-13T07:00:00Z", "verdict": "ok",
                    "score": float("nan")}])
            self.assertIn("MISSING_OR_INVALID_PRIOR_ART",
                _codes(gate.enroll_ticket(ledger, t_nan_pa)))
            self.assertIn("UNENROLLED_OUTCOME_FORBIDDEN",
                _codes(
                    gate.close_ticket(ledger, ["T1"],
                    {"status": ["SURVIVED"], "artifact_sha256": "c" * 64})))

            # Finding #14: invalid UTF-8 ledger returns clean
            # HASH_CHAIN_CORRUPTED
            bad_utf = root / "bad_utf.jsonl"
            bad_utf.write_bytes(b"\xff\xfe")
            self.assertIn("HASH_CHAIN_CORRUPTED",
                _codes(gate.audit_enrollment_ledger(bad_utf)))

            # Finding #8: duplicate JSON keys, unexpected extra envelope key,
            # and envelope/payload ticket_id mismatch
            dup_led = root / "dup.jsonl"
            dup_led.write_text('{"seq":1,"seq":1,"event_type":"ENROLL"}\n',
                encoding="utf-8")
            self.assertIn("DUPLICATE_JSON_KEY",
                _codes(gate.audit_enrollment_ledger(dup_led)))

            extra_led = root / "extra.jsonl"
            body = {"seq": 1, "event_type": "ENROLL",
                "recorded_utc": "2026-12-13T10:00:00Z", "ticket_id": "TX",
                "payload": _valid_ticket("b" * 64, "TX"),
                "prev_hash": gate.GENESIS_HASH}
            entry_extra = {**body, "entry_hash": gate._sha256_json(body),
                "override": True}
            extra_led.write_text(json.dumps(entry_extra) + "\n",
                encoding="utf-8")
            self.assertIn("UNEXPECTED_ENVELOPE_KEY",
                _codes(gate.audit_enrollment_ledger(extra_led)))

            mismatch_led = root / "mismatch.jsonl"
            body_mm = {"seq": 1, "event_type": "ENROLL",
                "recorded_utc": "2026-12-13T10:00:00Z", "ticket_id": "ENV_ID",
                "payload": _valid_ticket("b" * 64, "PAY_ID"),
                "prev_hash": gate.GENESIS_HASH}
            entry_mm = {**body_mm, "entry_hash": gate._sha256_json(body_mm)}
            mismatch_led.write_text(json.dumps(entry_mm) + "\n",
                encoding="utf-8")
            self.assertIn("ENVELOPE_PAYLOAD_MISMATCH",
                _codes(
                    gate.audit_enrollment_ledger(mismatch_led,
                    allow_open_tickets=True)))

            # Tampered ledger hash-chain detection + Audit2 #4 astimezone
            # OverflowError + Audit2 #7 seq=true bool-as-int
            tampered_led = root / "tampered.jsonl"
            tampered_led.write_text(ledger.read_text(
                encoding="utf-8").replace("SURVIVED", "FALSIFIED"),
                encoding="utf-8")
            self.assertIn("HASH_CHAIN_CORRUPTED",
                _codes(gate.audit_enrollment_ledger(tampered_led)))

            self.assertIsNone(gate._parse_iso_utc("9999-12-31T23:59:59-05:00"))
            self.assertIsNone(gate._parse_iso_utc("0001-01-01T00:00:00+05:00"))
            self.assertIn("INVALID_TIMESTAMP",
                _codes(
                    gate.enroll_ticket(root / "ovf.jsonl",
                    _valid_ticket("b" * 64, "TOVF",
                    enrolled_utc="9999-12-31T23:59:59-05:00"))))

            bool_seq_led = root / "bool_seq.jsonl"
            body_bs = {"seq": True, "event_type": "ENROLL",
                "recorded_utc": "2026-12-13T10:00:00Z", "ticket_id": "TB",
                "payload": _valid_ticket("b" * 64, "TB"),
                "prev_hash": gate.GENESIS_HASH}
            entry_bs = {**body_bs, "entry_hash": gate._sha256_json(body_bs)}
            bool_seq_led.write_text(json.dumps(entry_bs) + "\n",
                encoding="utf-8")
            self.assertIn("HASH_CHAIN_CORRUPTED",
                _codes(
                    gate.audit_enrollment_ledger(bool_seq_led,
                    allow_open_tickets=True)))


class TestGate8PlotScriptAndJitter(unittest.TestCase):
    """Tests for gate8 plot script and jitter."""
    def test_finding_9_scale_invariant_pearson_and_nan_thresholds(
        self,
    ) -> None:
        """Verify finding 9 scale invariant pearson and nan thresholds."""
        with tempfile.TemporaryDirectory() as td:
            sc = Path(td) / "clean.py"
            sc.write_text("import json\npoints = 12\nSTYLE = {'linewidth': "
                "2.0, 'alpha': 0.85}\n",
                encoding="utf-8")
            # Finding #21: harmless scalar `points = 12` MUST PASS
            self.assertTrue(gate.check_plot_script_and_jitter(sc,
                [(-0.005, 0.5), (0.005, 0.5)], axis_span=1.0)["passed"])

            # Finding #9: huge scale 1e200 (zero overflow) and tiny scale
            # 1e-165 (zero underflow)
            res_huge = gate.check_plot_script_and_jitter(sc,
                [(-1e200, 1e200), (1e200, 2e200)], axis_span=1e203)
            self.assertIn("Y_COUPLED_JITTER_FORBIDDEN", _codes(res_huge))
            self.assertAlmostEqual(res_huge["metrics"]["pearson_corr"], 1.0)

            res_tiny = gate.check_plot_script_and_jitter(sc,
                [(-1e-165, 1e-165), (1e-165, 2e-165)], axis_span=1e-162)
            self.assertIn("Y_COUPLED_JITTER_FORBIDDEN", _codes(res_tiny))
            self.assertAlmostEqual(res_tiny["metrics"]["pearson_corr"], 1.0)

            # Finding #9: NaN/inf thresholds fail closed + oversized jitter
            # check
            self.assertIn("OVERSIZED_JITTER_FORBIDDEN",
                _codes(
                    gate.check_plot_script_and_jitter(sc,
                    [(-0.02, 0.5), (0.02, 0.5)], axis_span=1.0)))
            self.assertIn("INVALID_THRESHOLD",
                _codes(
                    gate.check_plot_script_and_jitter(sc, [],
                    max_abs_corr=float("nan"))))
            self.assertIn("INVALID_THRESHOLD",
                _codes(
                    gate.check_plot_script_and_jitter(sc, [],
                    max_jitter_fraction=float("inf"))))
            self.assertIn("INVALID_THRESHOLD",
                _codes(
                    gate.check_plot_script_and_jitter(sc, [],
                    axis_span=float("nan"))))

    def test_finding_16_expanded_ast_override_detection(self) -> None:
        """Verify finding 16 expanded AST override detection."""
        bad_snippets = [
            "xs = [1, 2, 3]\n",
            "dx = [-0.01, 0.01]\n",
            "Y_OVERRIDE = {'D1': 0.91, 'note': 'ok'}\n",
            "Y_OVERRIDE['D1'] = 0.91\n",
            "ax.plot([1, 2], [0.1, 0.9])\n",
            "plt.scatter([1, 2], [0.5, 0.9])\n",
            "d = {'x': 3 + 0}\n",
            "d = dict([('y', [0.1, 0.9])])\n",
            "manual_override: dict = {'D1': 0.91}\n",
            # Audit2 #5: np.array, .update, .extend, walrus NamedExpr
            "xs = np.array([1, 2, 3])\n",
            "xs = np.array(object=[1, 2, 3])\n",
            "ax.plot(np.asarray([1, 2]), [0.1, 0.9])\n",
            "Y_OVERRIDE.update({'D1': 0.91})\n",
            "Y_OVERRIDE.update([('D1', 0.91)])\n",
            "xs.extend([1, 2, 3])\n",
            "if (xs := [1, 2, 3]): pass\n",
            "if (Y_OVERRIDE := {'D1': 0.91}): pass\n",
            "Y_OVERRIDE |= {'D1': 0.91}\n",
            "ax.plot((tmp := [1, 2]), [0.1, 0.9])\n",
        ]
        with tempfile.TemporaryDirectory() as td:
            for idx, snippet in enumerate(bad_snippets):
                p = Path(td) / f"bad_{idx}.py"
                p.write_text(snippet, encoding="utf-8")
                res = gate.check_plot_script_and_jitter(p, [])
                self.assertIn("HARDCODED_COORDINATE_OVERRIDE", _codes(res),
                    f"Failed to catch snippet {idx}: {snippet}")


class TestCliInterfaceAndExitCodes(unittest.TestCase):
    """Tests for CLI interface and exit codes."""
    def _run_main(self, argv: list[str]) -> tuple[int, str, str]:
        """Run main."""
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            rc = gate.main(argv)
        return rc, out.getvalue(), err.getvalue()

    def test_finding_11_22_cli_rfc8259_nan_and_non_bool_allow_id(self) -> None:
        """Verify finding 11 22 CLI RFC 8259 nan and non bool allow id."""
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            sp = root / "split.json"
            sp.write_text(json.dumps(
                {"train_texts": ["alpha one"], "eval_texts": ["beta two"]}),
                encoding="utf-8")
            # Finding #22: --max-jaccard nan MUST emit strict RFC 8259 JSON (no
            # bare NaN) and exit 2
            proc = subprocess.run(
                [sys.executable, "-B", "-W", "error",
                str(MODULE_DIR / "frm_experiment_gate.py"),
                 "split-disjointness", "--input", str(sp), "--max-jaccard",
                 "nan"],
                capture_output=True, text=True, check=False,
            )
            self.assertEqual(proc.returncode, 2, proc.stderr)
            parsed = _assert_rfc8259(proc.stdout)
            self.assertFalse(parsed["passed"])

            # Finding #11: CLI suite-compatibility MUST NOT coerce "false"
            # string to True
            comp = root / "compat_bad_bool.json"
            comp.write_text(json.dumps(
                {"allow_in_distribution": "false",
                "series_specs": [
                    {**_base_suite_spec(),
                    "eval_in_train_distribution": True}]}), encoding="utf-8")
            rc, out, _ = self._run_main(["suite-compatibility", "--input",
                str(comp)])
            self.assertEqual(rc, 2)
            self.assertIn("INVALID_PARAMETER", _codes(_assert_rfc8259(out)))

            # Finding #15 + Audit2 #10: binary garbage, /dev/zero, FIFO, and
            # symlink JSON inputs fail closed (exit 1, no hang/OOM)
            bin_f = root / "bin.json"
            bin_f.write_bytes(b"\xff\xfe")
            rc_b, _, err_b = self._run_main(["role-parity", "--input",
                str(bin_f)])
            self.assertEqual(rc_b, 1)
            self.assertIn("CLI_USAGE_ERROR", err_b)
            rc_dev, _, err_dev = self._run_main(["role-parity", "--input",
                "/dev/zero"])
            self.assertEqual(rc_dev, 1)
            self.assertIn("NON_REGULAR_FILE_FORBIDDEN", err_dev)
            fifo_p = root / "pipe.json"
            os.mkfifo(fifo_p)
            rc_fifo, _, err_fifo = self._run_main(["role-parity", "--input",
                str(fifo_p)])
            self.assertEqual(rc_fifo, 1)
            self.assertIn("NON_REGULAR_FILE_FORBIDDEN", err_fifo)

    def test_cli_end_to_end_all_subcommands(self) -> None:
        """Verify CLI end to end all subcommands."""
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            spec_p = root / "spec.json"
            spec_p.write_text(json.dumps(_base_suite_spec()), encoding="utf-8")
            rc, out, _ = self._run_main(["suite-fingerprint", "--spec",
                str(spec_p)])
            self.assertEqual(rc, 0)
            fp = _assert_rfc8259(out)["metrics"]["eval_suite_fingerprint_sha25"
                "6"]

            target_py = root / "exp.py"
            target_py.write_text("points = 12\n", encoding="utf-8")
            manifest = root / "PRELAUNCH_FREEZE.json"
            rc, out, _ = self._run_main(["freeze-prelaunch", "--out",
                str(manifest), str(target_py)])
            self.assertEqual(rc, 0)
            freeze_sha = _assert_rfc8259(out)["metrics"]["manifest_sha256"]
            self.assertEqual(self._run_main(
                ["verify-freeze", "--manifest", str(manifest)])[0], 0)

            ledger = root / "ledger.jsonl"
            tkt_p = root / "tkt.json"
            tkt_p.write_text(json.dumps(_valid_ticket(freeze_sha, "TKT-CLI")),
                encoding="utf-8")
            self.assertEqual(self._run_main(
                ["enroll-ticket", "--ledger", str(ledger), "--ticket",
                str(tkt_p)])[0], 0)
            self.assertEqual(self._run_main(
                ["audit-ledger", "--ledger", str(ledger)])[0], 2)
            out_p = root / "out.json"
            out_p.write_text(json.dumps(
                {"status": "SURVIVED", "artifact_sha256": "f" * 64}),
                encoding="utf-8")
            self.assertEqual(self._run_main(
                ["close-ticket", "--ledger", str(ledger), "--ticket-id",
                "TKT-CLI", "--outcome", str(out_p)])[0], 0)
            self.assertEqual(self._run_main(
                ["audit-ledger", "--ledger", str(ledger)])[0], 0)

            jit_p = root / "jit.json"
            jit_p.write_text(json.dumps(
                {"axis_span": 10.0, "pairs": [[-0.05, 0.5], [0.05, 0.5]]}),
                encoding="utf-8")
            self.assertEqual(self._run_main(
                ["plot-jitter", "--script", str(target_py), "--jitter",
                str(jit_p)])[0], 0)
            self.assertEqual(self._run_main(["--unknown"])[0], 1)


if __name__ == "__main__":
    unittest.main()
