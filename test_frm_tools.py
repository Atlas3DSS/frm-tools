#!/usr/bin/env python3
"""Comprehensive unit tests for FRM Tools (`frm_ratchet.py`).

Zero external dependencies (Python 3.10+ stdlib unittest only).
Covers exact statistical bounds, numerical stability, symlink/atomicity safety,
anti-tamper verification, and regression tests for all pre-release blind audit catches.
"""
from __future__ import annotations

import json
import math
from pathlib import Path
import tempfile
import unittest

import frm_ratchet as fr


class TestFRMRatchet(unittest.TestCase):
    def test_exact_mcnemar_accuracy_cancellation_and_subnormal(self) -> None:
        self.assertEqual(fr.exact_mcnemar_p(0, 0), 1.0)
        self.assertEqual(fr.exact_mcnemar_p(5, 5), 1.0)
        self.assertEqual(fr.exact_mcnemar_p(1001, 1000), 1.0)
        self.assertEqual(fr.exact_mcnemar_p(5 * 10**12, 5 * 10**12), 1.0)
        p_big = fr.exact_mcnemar_p(5000100000, 4999900000)
        self.assertAlmostEqual(p_big, 0.04550026, delta=1e-4)
        p_med = fr.exact_mcnemar_p(501000, 499000)
        self.assertAlmostEqual(p_med, 0.04550026, delta=5e-4)
        self.assertGreater(fr.exact_mcnemar_p(1075, 0), 0.0)
        self.assertGreater(fr.exact_mcnemar_p(6900, 3100), 0.0)
        self.assertAlmostEqual(fr.exact_mcnemar_p(1050, 950), fr.exact_mcnemar_p(1051, 950), delta=0.005)
        with self.assertRaises(ValueError):
            fr.exact_mcnemar_p(10**309, 0)

    def test_alpha_budget_sums_exactly_to_005(self) -> None:
        self.assertAlmostEqual(sum(fr.FOLD_ALPHA_BUDGET.values()), 0.05, places=12)

    def test_russo_zou_overflow_safe_and_paired_se(self) -> None:
        rz_paired = fr.russo_zou_bias_floor(200, 2.0, shared_fixed_control=False)
        rz_shared = fr.russo_zou_bias_floor(200, 2.0, shared_fixed_control=True)
        self.assertAlmostEqual(rz_paired, 2.0 * rz_shared, places=12)
        # Finite at b=1e308 (no 2*1e308 overflow -> inf)
        ev_huge = fr.evaluate_ratchet(n=100, pos_flips=50, neg_flips=0, bits_leaked=1e308)
        self.assertTrue(math.isfinite(ev_huge["russo_zou_bias_floor"]))
        json.dumps(ev_huge, allow_nan=False)
        # Paired SE is ALWAYS 1/sqrt(n)
        ev_shared = fr.evaluate_ratchet(n=200, pos_flips=40, neg_flips=0, fold=2, shared_fixed_control=True)
        self.assertAlmostEqual(ev_shared["worst_case_paired_se"], 1.0 / math.sqrt(200), places=12)
        # Large ints raise clean ValueError (not OverflowError)
        with self.assertRaises(ValueError):
            fr.russo_zou_bias_floor(10**400, 1.0)
        with self.assertRaises(ValueError):
            fr.evaluate_ratchet(n=100, pos_flips=10, neg_flips=0, m_total_arms=10**400)
        with self.assertRaises(ValueError):
            fr.holm_bonferroni({"a": 0.01}, family_size=10**400)

    def test_holm_bonferroni_and_unscheduled_peek_isolation(self) -> None:
        with self.assertRaises(ValueError):
            fr.holm_bonferroni({}, alpha=0.05, family_size=-5)
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            pre = root / "pre.json"
            fr.create_prereg(pre, "Peek Isolation", "pass", "fail", ["arm_peeked", "arm_honest"], [], [])
            bat = root / "bat.json"
            bat.write_text(
                json.dumps(
                    {
                        "fold": 2,
                        "shared_fixed_control": True,
                        "candidates": [
                            {"id": "arm_peeked", "context": "c1", "n": 500, "pos_flips": 12, "neg_flips": 1, "unscheduled_peek": True},
                            {"id": "arm_honest", "context": "c1", "n": 500, "pos_flips": 130, "neg_flips": 92, "unscheduled_peek": False},
                        ],
                    }
                ),
                encoding="utf-8",
            )
            m = fr.publish_bundle(pre, bat, root / "out")
            self.assertEqual(m["survived_ids"], [])
            self.assertEqual(m["context_failed_1x_ids"], ["arm_honest", "arm_peeked"])
            # INDEX.md labels unscheduled_peek honestly instead of showing invalid fixed-horizon p
            idx = (root / "out" / "INDEX.md").read_text(encoding="utf-8")
            self.assertIn("e-process (unscheduled peek)", idx)

    def test_duplicate_json_keys_and_missing_batch_keys_fail_closed(self) -> None:
        with self.assertRaises(ValueError):
            fr._strict_json_loads('{"fold": 1, "fold": 3}')
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            pre = root / "pre.json"
            fr.create_prereg(pre, "T", "p", "f", ["arm1"], [], [])
            bat = root / "bat.json"
            bat.write_text(json.dumps({"fold": 1, "candidates": [{"id": "arm1", "n": 100}]}), encoding="utf-8")
            with self.assertRaises(ValueError):
                fr.publish_bundle(pre, bat, root / "out")

    def test_verify_bundle_blocks_all_without_batch_forgeries(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            pre = root / "prereg.json"
            fr.create_prereg(pre, "Audit Bundle", "pass", "fail", ["arm1", "arm2"], ["s1"], [])
            bat = root / "batch.json"
            bat.write_text(
                json.dumps(
                    {
                        "fold": 1,
                        "shared_fixed_control": False,
                        "candidates": [
                            {"id": "arm1", "context": "c1", "n": 200, "pos_flips": 41, "neg_flips": 15},
                            {"id": "arm2", "context": "c1", "n": 200, "pos_flips": 10, "neg_flips": 10},
                        ],
                    }
                ),
                encoding="utf-8",
            )
            out = root / "bundle"
            manifest = fr.publish_bundle(pre, bat, out)
            self.assertTrue(fr.verify_bundle(out, pre, batch_path=bat)["verified"])

            def _resign_file(rel: str, payload_bytes: bytes, *, move_to_survived: str | None = None) -> None:
                m_path = out / "publish_manifest.json"
                m = json.loads(m_path.read_text(encoding="utf-8"))
                if move_to_survived:
                    old_rel = f"context_failed_1x/{move_to_survived}.json"
                    (out / old_rel).unlink(missing_ok=True)
                    m["file_sha256"].pop(old_rel, None)
                    if move_to_survived in m["context_failed_1x_ids"]:
                        m["context_failed_1x_ids"].remove(move_to_survived)
                    if move_to_survived not in m["survived_ids"]:
                        m["survived_ids"].append(move_to_survived)
                (out / rel).write_bytes(payload_bytes)
                m["file_sha256"][rel] = fr._sha256_bytes(payload_bytes)
                m_path.write_text(json.dumps(m), encoding="utf-8")

            # Attack 1: Forge unscheduled_peek=True PASS_CONFIRMED with drift=0.99 into survived/
            forged_peek = {
                "id": "arm1", "control_baseline": "arm0_control", "context": "c1", "prereg_title": "Audit Bundle",
                "evaluation": {
                    "n": 200, "pos_flips": 0, "neg_flips": 100, "discordant_events": 100, "fold": 1, "m_total_arms": 2,
                    "bits_charged": 2.0, "shared_fixed_control": False, "fresh_draw": False,
                    "side_effect_drift": 0.99, "max_side_effect_drift": 0.05, "null_toggle_diff": 999.0,
                    "min_pos_neg_ratio": 1.5, "unscheduled_peek": True, "alpha_cutoff": 0.0005,
                    "clears_stat_gate": False, "verdict": "PASS_CONFIRMED", "bucket": "SURVIVED",
                    "mark": "", "x_count": 0, "net_delta": -0.5, "exact_mcnemar_p": 0.0,
                    "russo_zou_bias_floor": 0.1, "clears_russo_zou_floor": False, "worst_case_paired_se": 0.07,
                    "unscheduled_eprocess": None, "hard_fails": [], "warnings": [],
                },
            }
            _resign_file("survived/arm1.json", json.dumps(forged_peek).encode(), move_to_survived="arm1")
            v1 = fr.verify_bundle(out, pre)
            self.assertFalse(v1["verified"])

            # Attack 2: Forge fresh_draw=True record inside a fold=1 fresh_draw=False bundle
            fr.publish_bundle(pre, bat, out)
            forged_fresh = {
                "id": "arm1", "control_baseline": "arm0_control", "context": "c1", "prereg_title": "Audit Bundle",
                "scope_note": fr.SURVIVED_SCOPE_NOTE,
                "evaluation": fr.evaluate_ratchet(n=500, pos_flips=30, neg_flips=14, fold=1, m_total_arms=1, fresh_draw=True),
            }
            _resign_file("survived/arm1.json", json.dumps(forged_fresh).encode(), move_to_survived="arm1")
            v2 = fr.verify_bundle(out, pre)
            self.assertFalse(v2["verified"])
            self.assertTrue(any("RECORD_MANIFEST_PARAM_MISMATCH" in e for e in v2["errors"]))

            # Attack 3: Forge Holm rank-1 cutoff (0.001) on losing arm1 (p=0.000679 > 0.0005)
            fr.publish_bundle(pre, bat, out)
            forged_holm = {
                "id": "arm1", "control_baseline": "arm0_control", "context": "c1", "prereg_title": "Audit Bundle",
                "scope_note": fr.SURVIVED_SCOPE_NOTE,
                "evaluation": fr.evaluate_ratchet(n=200, pos_flips=41, neg_flips=15, fold=1, m_total_arms=2, holm_cutoff_override=0.001),
            }
            _resign_file("survived/arm1.json", json.dumps(forged_holm).encode(), move_to_survived="arm1")
            v3 = fr.verify_bundle(out, pre)
            self.assertFalse(v3["verified"])
            self.assertTrue(any("RECORD_EVALUATION_MISMATCH" in e for e in v3["errors"]))

            # Attack 4: Tamper INDEX.md content + resign hash -> caught by INDEX_MD_CONTENT_MISMATCH
            fr.publish_bundle(pre, bat, out)
            _resign_file("INDEX.md", b"# Fake clean index\n")
            v4 = fr.verify_bundle(out, pre)
            self.assertFalse(v4["verified"])
            self.assertTrue(any("INDEX_MD_CONTENT_MISMATCH" in e for e in v4["errors"]))

            # Attack 5: Unlisted file in bundle_root itself -> caught by UNLISTED_ROOT_ENTRY
            fr.publish_bundle(pre, bat, out)
            (out / "extra_unlisted.json").write_text("{}", encoding="utf-8")
            v5 = fr.verify_bundle(out, pre)
            self.assertFalse(v5["verified"])
            self.assertTrue(any("UNLISTED_ROOT_ENTRY" in e for e in v5["errors"]))
            (out / "extra_unlisted.json").unlink()

            # Attack 6: Directory at out/INDEX.md must fail pre-flight BEFORE mutating existing bundle or leaking .tmp
            (out / "INDEX.md").unlink()
            (out / "INDEX.md").mkdir()
            with self.assertRaises(ValueError):
                fr.publish_bundle(pre, bat, out)
            self.assertTrue((out / "context_failed_1x" / "arm1.json").exists())
            self.assertEqual(list(out.glob(".INDEX.md.tmp.*")), [])
            (out / "INDEX.md").rmdir()

            # Attack 7: Malformed prereg with non-string title or bad control_baseline rejected
            bad_pre = root / "bad_pre.json"
            bad_pre.write_text(
                json.dumps({
                    "schema": "frm_tools_prereg/v3",
                    "title": {"not": "str"},
                    "control_baseline": "` [click](https://x) `",
                    "max_side_effect_drift": 0.05,
                    "arms": ["arm1"],
                }),
                encoding="utf-8",
            )
            with self.assertRaises(ValueError):
                fr.publish_bundle(bad_pre, bat, root / "out2")

    def test_kelly_bounds_and_0bit_fresh_draw(self) -> None:
        with self.assertRaises(ValueError):
            fr.fractional_kelly_betting_evalue([1, 0], null_p0=1e-310)
        with self.assertRaises(ValueError):
            fr.fractional_kelly_betting_evalue([1, 0], alpha=1e-310)
        r_long = fr.fractional_kelly_betting_evalue([1] * 2000)
        self.assertTrue(r_long["rejects_null"])
        json.dumps(r_long, allow_nan=False)
        adapt = fr.evaluate_ratchet(n=600, pos_flips=90, neg_flips=5, fold=3, m_total_arms=1)
        self.assertEqual(adapt["verdict"], "PASS_SCREEN")
        conf = fr.evaluate_ratchet(n=600, pos_flips=60, neg_flips=10, fold=3, m_total_arms=1, fresh_draw=True)
        self.assertEqual(conf["verdict"], "PASS_CONFIRMED")
        self.assertTrue(any("SMALL_EVENT_COUNT_WARNING" in w for w in conf["warnings"]))

    def test_symlink_and_drift_relaxation_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            pre = root / "pre.json"
            fr.create_prereg(pre, "Drift Lock", "p", "f", ["arm1"], [], [], max_side_effect_drift=0.05)
            bad_bat = root / "bad.json"
            bad_bat.write_text(
                json.dumps({"fold": 2, "candidates": [{"id": "arm1", "n": 200, "pos_flips": 50, "neg_flips": 0, "side_effect_drift": 0.4, "max_side_effect_drift": 0.5}]}),
                encoding="utf-8",
            )
            with self.assertRaises(ValueError):
                fr.publish_bundle(pre, bad_bat, root / "out")

            good_bat = root / "good.json"
            good_bat.write_text(
                json.dumps({"fold": 2, "candidates": [{"id": "arm1", "n": 200, "pos_flips": 50, "neg_flips": 0}]}),
                encoding="utf-8",
            )
            victim = root / "victim.txt"
            victim.write_text("safe", encoding="utf-8")
            sym_dir = root / "sym_out"
            sym_dir.mkdir()
            try:
                (sym_dir / "INDEX.md").symlink_to(victim)
            except OSError:
                return
            with self.assertRaises(ValueError):
                fr.publish_bundle(pre, good_bat, sym_dir)
            self.assertEqual(victim.read_text(encoding="utf-8"), "safe")

    def test_tamper_and_boundary_regressions(self) -> None:
        # 1. exact_mcnemar_p tie cap > 10^15 raises ValueError
        with self.assertRaises(ValueError):
            fr.exact_mcnemar_p(10**15, 10**15)
        # 2. _strict_json_equal distinguishes -0.0 from 0.0
        self.assertFalse(fr._strict_json_equal(-0.0, 0.0))
        # 3. fresh_draw + unscheduled_peek emits explicit downgrade warning
        fd_peek = fr.evaluate_ratchet(
            n=600, pos_flips=45, neg_flips=0, fold=1, m_total_arms=1,
            fresh_draw=True, unscheduled_peek=True, unscheduled_outcomes=[1] * 45,
        )
        self.assertEqual(fd_peek["verdict"], "PASS_SCREEN")
        self.assertTrue(any("FRESH_DRAW_UNSCHEDULED_PEEK_DOWNGRADE" in w for w in fd_peek["warnings"]))

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            pre = root / "pre.json"
            fr.create_prereg(pre, "Regression Bundle", "pass", "fail", ["arm1", "arm2"], ["s1"], [])
            # 4. _validate_prereg rejects zero_discretion_publish=False / missing locked fields
            min_pre = root / "min_pre.json"
            min_pre.write_text(
                json.dumps({"schema": "frm_tools_prereg/v3", "title": "M", "control_baseline": "arm0", "max_side_effect_drift": 0.05, "zero_discretion_publish": False, "arms": ["arm1"]}),
                encoding="utf-8",
            )
            bat = root / "bat.json"
            bat.write_text(
                json.dumps({
                    "fold": 1, "shared_fixed_control": True,
                    "candidates": [
                        {"id": "arm1", "context": "c1", "n": 100, "pos_flips": 9, "neg_flips": 0, "unscheduled_peek": True, "unscheduled_outcomes": [1] * 9},
                        {"id": "arm2", "context": "c1", "n": 100, "pos_flips": 2, "neg_flips": 2},
                    ],
                }),
                encoding="utf-8",
            )
            with self.assertRaises(ValueError):
                fr.publish_bundle(min_pre, bat, root / "bad_out")

            out = root / "bundle"
            fr.publish_bundle(pre, bat, out)
            # Persisted unscheduled_outcomes verifies cleanly without --batch
            self.assertTrue(fr.verify_bundle(out, pre)["verified"])

            # 5. Impossible unscheduled_eprocess forgery into survived/ MUST fail without --batch
            a1 = json.loads((out / "context_failed_1x" / "arm1.json").read_text(encoding="utf-8"))
            a1["evaluation"]["clears_stat_gate"] = True
            a1["evaluation"]["verdict"] = "PASS_SCREEN"
            a1["evaluation"]["bucket"] = "SURVIVED"
            a1["evaluation"]["unscheduled_eprocess"]["rejects_null"] = True
            a1.pop("mark")
            a1.pop("x_count")
            a1["scope_note"] = fr.SURVIVED_SCOPE_NOTE
            (out / "context_failed_1x" / "arm1.json").unlink()
            a1_b = json.dumps(a1).encode()
            (out / "survived" / "arm1.json").write_bytes(a1_b)
            m = json.loads((out / "publish_manifest.json").read_text(encoding="utf-8"))
            m["survived_ids"] = ["arm1"]
            m["context_failed_1x_ids"] = ["arm2"]
            m["file_sha256"].pop("context_failed_1x/arm1.json")
            m["file_sha256"]["survived/arm1.json"] = fr._sha256_bytes(a1_b)
            (out / "publish_manifest.json").write_text(json.dumps(m), encoding="utf-8")
            self.assertFalse(fr.verify_bundle(out, pre)["verified"])

            # 6. Embedded null byte & missing context & altered scope_note & float fold=1.0 fail cleanly (no crash)
            fr.publish_bundle(pre, bat, out)
            m2 = json.loads((out / "publish_manifest.json").read_text(encoding="utf-8"))
            m2["file_sha256"]["evil\x00file"] = "0" * 64
            m2["fold"] = 1.0
            m2["extra_spoof"] = 1
            (out / "publish_manifest.json").write_text(json.dumps(m2), encoding="utf-8")
            v_nul = fr.verify_bundle(out, pre)
            self.assertFalse(v_nul["verified"])
            self.assertTrue(any("INVALID_MANIFEST_FOLD" in e for e in v_nul["errors"]))
            self.assertTrue(any("MANIFEST_UNEXPECTED_OR_MISSING_KEYS" in e for e in v_nul["errors"]))

            # 7. Dirty out_dir root file rejected in pre-flight before touching bundle
            fr.publish_bundle(pre, bat, out)
            (out / "stray.txt").write_text("x", encoding="utf-8")
            with self.assertRaises(ValueError):
                fr.publish_bundle(pre, bat, out)
            (out / "stray.txt").unlink()

            # 8. Bucket FIFO rejected in pre-flight before overwriting survived/arm1.json (POSIX only)
            import os
            if hasattr(os, "mkfifo"):
                (out / "context_failed_1x" / "arm2.json").unlink()
                os.mkfifo(out / "context_failed_1x" / "arm2.json")
                with self.assertRaises(ValueError):
                    fr.publish_bundle(pre, bat, out)
                (out / "context_failed_1x" / "arm2.json").unlink()

            # 9. Unknown batch/candidate keys fail closed against typos
            typo_bat = root / "typo.json"
            typo_bat.write_text(
                json.dumps({"flod": 3, "candidates": [{"id": "arm1", "n": 200, "pos_flips": 50, "neg_flips": 0}, {"id": "arm2", "n": 200, "pos_flips": 0, "neg_flips": 0}]}),
                encoding="utf-8",
            )
            with self.assertRaises(ValueError):
                fr.publish_bundle(pre, typo_bat, root / "typo_out")
            typo_cand = root / "typo_cand.json"
            typo_cand.write_text(
                json.dumps({"fold": 1, "candidates": [{"id": "arm1", "n": 200, "pos_flips": 50, "neg_flips": 0, "side_effect_drfit": 0.99}, {"id": "arm2", "n": 200, "pos_flips": 0, "neg_flips": 0}]}),
                encoding="utf-8",
            )
            with self.assertRaises(ValueError):
                fr.publish_bundle(pre, typo_cand, root / "typo_out2")

            # 10. Integrity-failed arm cannot step down Holm for a marginal sibling arm
            brok_bat = root / "broken.json"
            brok_bat.write_text(
                json.dumps({
                    "fold": 1, "shared_fixed_control": True,
                    "candidates": [
                        {"id": "arm1", "context": "c1", "n": 200, "pos_flips": 41, "neg_flips": 15},
                        {"id": "arm2", "context": "c1", "n": 200, "pos_flips": 100, "neg_flips": 0, "side_effect_drift": 0.99, "null_toggle_diff": 10.0},
                    ],
                }),
                encoding="utf-8",
            )
            m_brok = fr.publish_bundle(pre, brok_bat, root / "brok_out")
            self.assertEqual(m_brok["survived_ids"], [])
            self.assertTrue(fr.verify_bundle(root / "brok_out", pre, batch_path=brok_bat)["verified"])
            self.assertTrue(fr.verify_bundle(root / "brok_out", pre)["verified"])

            # 11. Unreadable file, chmod 0o111 bucket hide, ENAMETOOLONG, and lone surrogate fail closed cleanly
            m_hostile = json.loads((root / "brok_out" / "publish_manifest.json").read_text(encoding="utf-8"))
            m_hostile["file_sha256"]["a" * 300] = "0" * 64
            m_hostile["file_sha256"]["\ud800"] = "0" * 64
            (root / "brok_out" / "publish_manifest.json").write_text(json.dumps(m_hostile), encoding="utf-8")
            v_hostile = fr.verify_bundle(root / "brok_out", pre)
            self.assertFalse(v_hostile["verified"])
            fr.publish_bundle(pre, brok_bat, root / "brok_out")

            if os.name == "posix" and hasattr(os, "geteuid") and os.geteuid() != 0:
                idx_p = root / "brok_out" / "INDEX.md"
                idx_p.chmod(0o000)
                try:
                    self.assertFalse(fr.verify_bundle(root / "brok_out", pre)["verified"])
                finally:
                    idx_p.chmod(0o644)

                # Regression for Path.rglob silent PermissionError swallow on chmod 0o111 bucket dir
                surv_dir = root / "brok_out" / "survived"
                (surv_dir / "hidden.json").write_text("{}", encoding="utf-8")
                surv_dir.chmod(0o111)
                try:
                    v_111 = fr.verify_bundle(
                        root / "brok_out", pre, batch_path=brok_bat, expected_manifest_sha256=m_brok["manifest_sha256"]
                    )
                    self.assertFalse(v_111["verified"])
                    self.assertTrue(any("BUCKET_SCAN_ERROR" in e for e in v_111["errors"]))
                finally:
                    surv_dir.chmod(0o755)
                    (surv_dir / "hidden.json").unlink()

                # Verify 0o644 permissions on published files
                self.assertEqual(os.stat(root / "brok_out" / "INDEX.md").st_mode & 0o777, 0o644)

            # 12. Trailing newline regex bypass rejected across ID, SHA-256, and UTC; non-candidate bucket file preserved
            with self.assertRaises(ValueError):
                fr.create_prereg(root / "nl_pre.json", "T", "p", "f", ["arm1\n"], [], [])
            with self.assertRaises(ValueError):
                fr.create_prereg(root / "nl_pre2.json", "T", "p", "f", ["arm1"], [], [], control_baseline="arm0\n")
            self.assertIsNone(fr._SHA256_HEX_RE.match("a" * 64 + "\n"))
            self.assertIsNone(fr._UTC_ISO_RE.match("2026-12-12T00:00:00Z\n"))

            notes_p = root / "brok_out" / "survived" / "user_notes.txt"
            notes_p.write_text("keep_me", encoding="utf-8")
            with self.assertRaises(ValueError):
                fr.publish_bundle(pre, brok_bat, root / "brok_out")
            self.assertEqual(notes_p.read_text(encoding="utf-8"), "keep_me")
            notes_p.unlink()


if __name__ == "__main__":
    unittest.main()
