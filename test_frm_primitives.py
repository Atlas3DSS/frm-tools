#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Adversarial unit tests for frm_primitives.py (pure Python stdlib, zero
.pyc).
"""
from __future__ import annotations

import sys

sys.dont_write_bytecode = True

import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

import frm_primitives as fp

REPO_ROOT = Path(__file__).resolve().parent
CLI_PATH = REPO_ROOT / "frm_primitives.py"


def _make_sample_primitive(
    *,
    name: str = "Sample Deterministic Gate",
    why_useful: str = "Verifies invariant A without float drift.\nBlocks "
    "malformed records fail-closed.",
    agent_hook: str = "python3 -B frm_primitives.py validate --root .",
    centaur_hook: str = "Inspect exit code and zero violations before "
    "proceeding.",
    in_type: str = "raw_artifact_tree",
    out_type: str = "hygiene_verified_bundle",
    survival_status: str = "SURVIVED_VERIFIED",
    evidence_ref: str = "frm_tools_v03_release_20261214/SHA256SUMS.txt",
    first_seen_phase: str = "phase2_frm_tools",
    topo_anchors: list[str] | None = None,
) -> dict:
    """Build sample primitive."""
    return {
        "name": name,
        "why_useful": why_useful,
        "agent_hook": agent_hook,
        "centaur_hook": centaur_hook,
        "io_types": {"in": in_type, "out": out_type},
        "survival_status": survival_status,
        "evidence_ref": evidence_ref,
        "first_seen_phase": first_seen_phase,
        "topo_anchors": topo_anchors if topo_anchors is not None
        else ["ANCHOR:FRM:STAGE2_BREAK"],
    }


def _init_sandbox(tmp: Path) -> Path:
    """Handle init sandbox."""
    root = tmp / "sandbox"
    (root / "primitives" / "domains").mkdir(parents=True)
    (root / "primitives" / "ngrams").mkdir(parents=True)
    shutil.copyfile(REPO_ROOT / "primitives" / "SCHEMA.json",
        root / "primitives" / "SCHEMA.json")
    shutil.copyfile(REPO_ROOT / "frm_primitives.py",
        root / "frm_primitives.py")
    shutil.copyfile(REPO_ROOT / "README.md", root / "README.md")
    for dom in fp.DOMAIN_ORDER:
        (root / "primitives" / "domains" / f"{dom}.jsonl").write_text("",
            encoding="utf-8")
    (root / "primitives" / "ngrams" / "composed_ngrams.jsonl").write_text("",
        encoding="utf-8")
    fp.render_index(root)
    return root


def _run_cli(args: list[str], *, stdin_text: str | None = None) -> tuple[int,
    dict]:
    """Run CLI."""
    proc = subprocess.run(
        [sys.executable, "-B", "-W", "error", str(CLI_PATH), *args],
        input=stdin_text,
        capture_output=True,
        text=True,
    )
    data = json.loads(proc
        .stdout) if proc.stdout.strip().startswith("{") else {"raw":
            proc.stdout,
        "stderr": proc.stderr}
    return proc.returncode, data


class TestFrmPrimitivesLiveRepo(unittest.TestCase):
    """Tests for FRM primitives live repo."""
    def test_live_repo_validate_passes(self) -> None:
        """Verify live repo validate passes."""
        code, rep = _run_cli(["validate", "--root", str(REPO_ROOT)])
        self.assertEqual(code, 0, rep)
        self.assertTrue(rep["passed"])
        self.assertEqual(rep["violations"], [])
        self.assertFalse(rep["certifies_zero_unknowns"])
        self.assertLessEqual(rep["primitives_file_count"], 12)
        self.assertGreaterEqual(rep["total_primitives"], 40)
        self.assertGreaterEqual(rep["total_verified_ngrams"], 10)
        for dom in fp.DOMAIN_ORDER:
            self.assertGreaterEqual(rep["domain_counts"][dom], 5,
                f"Domain {dom} underpopulated")
        for counter_name, val in rep["index_word_counts"].items():
            self.assertLessEqual(val, 400,
                f"INDEX.md {counter_name}={val} > 400")

    def test_live_query_and_candidates(self) -> None:
        """Verify live query and candidates."""
        code, rep = _run_cli(["query", "--root", str(REPO_ROOT), "--domain",
            "topology_geometry", "--include-ngrams"])
        self.assertEqual(code, 0, rep)
        self.assertGreaterEqual(rep["match_count"], 5)
        self.assertGreaterEqual(rep["ngram_match_count"], 1)

        code2, c2 = _run_cli(["ngram-candidates", "--root", str(REPO_ROOT),
            "--k", "2", "--limit", "10"])
        self.assertEqual(code2, 0, c2)
        self.assertGreater(c2["total_candidates"], 0)
        for item in c2["candidates"]:
            self.assertEqual(item["k"], 2)
            self.assertEqual(len(item["sequence"]), 2)
            self.assertEqual(item["seam_types"][0], item["io_types"]["in"])
            self.assertEqual(item["seam_types"][-1], item["io_types"]["out"])

        code3, c3 = _run_cli(["ngram-candidates", "--root", str(REPO_ROOT),
            "--k", "3", "--domain", "topology_geometry", "--limit", "5"])
        self.assertEqual(code3, 0, c3)
        self.assertGreater(c3["total_candidates"], 0)
        for item in c3["candidates"]:
            self.assertIn("topology_geometry", item["domains"])

    def test_live_export_topo_fragment_deterministic_and_unique_edges(
        self,
    ) -> None:
        """Verify live export topological fragment deterministic and unique."""
        with tempfile.TemporaryDirectory() as td:
            out1 = Path(td) / "frag1.json"
            out2 = Path(td) / "frag2.json"
            c1, r1 = _run_cli(["export-topo-fragment", "--root",
                str(REPO_ROOT), "--out", str(out1)])
            c2, r2 = _run_cli(["export-topo-fragment", "--root",
                str(REPO_ROOT), "--out", str(out2)])
            self.assertEqual(c1, 0, r1)
            self.assertEqual(c2, 0, r2)
            self.assertEqual(r1["sha256"], r2["sha256"])
            self.assertEqual(out1.read_bytes(), out2.read_bytes())

            frag = json.loads(out1.read_text(encoding="utf-8"))
            self.assertEqual(frag["schema"],
                "atlas_topological_map_fragment/v1")
            self.assertFalse(frag["certifies_zero_unknowns"])
            cit_ids = {c["citation_id"] for c in frag["citations"]}
            node_ids = {n["node_id"] for n in frag["nodes"]}
            for node in frag["nodes"]:
                self.assertTrue(node["citation_ids"])
                for cid in node["citation_ids"]:
                    self.assertIn(cid, cit_ids)
                if node["kind"] == "open_tool":
                    self.assertIn("spdx_license", node)
            # MIN-3: strictly unique (source, target, relation) tuples
            seen_edges: set[tuple[str, str, str]] = set()
            for edge in frag["edges"]:
                self.assertIn(edge["source"], node_ids)
                self.assertIn(edge["target"], node_ids)
                for cid in edge["citation_ids"]:
                    self.assertIn(cid, cit_ids)
                key = (edge["source"], edge["target"], edge["relation"])
                self.assertNotIn(key, seen_edges, f"Duplicate edge {key}")
                seen_edges.add(key)

    def test_mod5_and_min1_live_repo_factual_and_hook_hygiene(self) -> None:
        """Verify mod5 and min1 live repo factual and hook hygiene."""
        _, by_domain, _, viols = fp.load_ratchet_state(REPO_ROOT)
        self.assertEqual(viols, [])
        all_prims = {p["id"]: p for dom in fp.DOMAIN_ORDER for p
            in by_domain[dom]}
        # MOD-5: PRM-LOG-002 accurately describes
        # chemistry_state_reference._loads
        self.assertNotIn("surrogate",
            all_prims["PRM-LOG-002"]["why_useful"].lower())
        # MOD-5: zero broken python3 -I -c module imports
        for pid, p in all_prims.items():
            self.assertNotIn("python3 -I -c", p["agent_hook"],
                f"{pid} uses broken -I -c")
        # MIN-1: secondary evidence refs and explicit python3 -B on chained
        # hooks
        stat2_refs = all_prims["PRM-STAT-002"]["evidence_ref"].split("; ")
        self.assertTrue(
            any(
                r.startswith("exp3q_")
                and r.endswith("_lfg_jenga_20261214/TOP_PAGE_SUMMARY.md")
                for r in stat2_refs
            ),
            stat2_refs,
        )
        self.assertIn(
            "exp3_fragility_mask_stage0_20261214/TOP_PAGE_SUMMARY.md",
            all_prims["PRM-LOG-003"]["evidence_ref"],
        )
        self.assertIn("&& python3 -B frm_experiment_gate.py",
            all_prims["PRM-VER-005"]["agent_hook"])
        self.assertIn("&& python3 -B frm_ratchet.py",
            all_prims["PRM-SYS-004"]["agent_hook"])


class TestFrmPrimitivesAdversarial(unittest.TestCase):
    """Tests for FRM primitives adversarial."""
    def setUp(self) -> None:
        """Create isolated test fixtures before each test."""
        self._td = tempfile.TemporaryDirectory()
        self.root = _init_sandbox(Path(self._td.name))

    def tearDown(self) -> None:
        """Clean up temporary test fixtures after each test."""
        self._td.cleanup()

    def test_monotonic_append_and_ngram_ratchet_happy_path(self) -> None:
        """Verify monotonic append and N-gram ratchet happy path."""
        p1 = _make_sample_primitive(name="Stage A Freeze",
            in_type="raw_artifact_tree", out_type="hygiene_verified_bundle")
        p2 = _make_sample_primitive(name="Stage B Split Gate",
            in_type="hygiene_verified_bundle", out_type="paired_eval_outcomes")
        p3 = _make_sample_primitive(name="Stage C Holm Test",
            in_type="paired_eval_outcomes", out_type="multiplicity_verdict")

        c1, r1 = _run_cli(["append", "--root", str(self.root), "--domain",
            "verification_shrinking", "--record-json", "-"],
            stdin_text=json.dumps(p1))
        self.assertEqual(c1, 0, r1)
        self.assertEqual(r1["appended_id"], "PRM-VER-001")
        self.assertEqual(r1["prev_sha256"], "GENESIS")

        c2, r2 = _run_cli(["append", "--root", str(self.root), "--domain",
            "verification_shrinking", "--record-json", "-"],
            stdin_text=json.dumps(p2))
        self.assertEqual(c2, 0, r2)
        self.assertEqual(r2["appended_id"], "PRM-VER-002")
        self.assertEqual(r2["prev_sha256"], r1["record_sha256"])

        c3, r3 = _run_cli(["append", "--root", str(self.root), "--domain",
            "statistics_testing", "--record-json", "-"],
            stdin_text=json.dumps(p3))
        self.assertEqual(c3, 0, r3)
        self.assertEqual(r3["appended_id"], "PRM-STAT-001")

        cc, rc = _run_cli(["ngram-candidates", "--root", str(self.root), "--k",
            "2"])
        self.assertEqual(cc, 0, rc)
        seqs = [x["sequence"] for x in rc["candidates"]]
        self.assertIn(["PRM-VER-001", "PRM-VER-002"], seqs)
        self.assertIn(["PRM-VER-002", "PRM-STAT-001"], seqs)

        ng2 = {
            "sequence": ["PRM-VER-001", "PRM-VER-002"],
            "name": "Freeze to Split Gate",
            "why_useful": "Chains source freeze directly into split "
            "disjointness.",
            "agent_hook": "frm_experiment_gate.py freeze-prelaunch -> "
            "split-disjointness",
            "centaur_hook": "Verify both gates exit 0 before training.",
            "survival_status": "SURVIVED_VERIFIED",
            "verification_receipt": "frm_tools_v03_release_20261214/"
            "SHA256SUMS.txt",
            "topo_anchors": ["ANCHOR:FRM:STAGE2_BREAK"],
        }
        cn, rn = _run_cli(["append-ngram", "--root", str(self.root),
            "--record-json", "-"], stdin_text=json.dumps(ng2))
        self.assertEqual(cn, 0, rn)
        self.assertEqual(rn["appended_id"], "NGRAM-001")

        cc2, rc2 = _run_cli(["ngram-candidates", "--root", str(self.root),
            "--k", "2"])
        self.assertEqual(cc2, 0, rc2)
        self.assertNotIn(["PRM-VER-001", "PRM-VER-002"],
            [x["sequence"] for x in rc2["candidates"]])

        ng3 = {
            "sequence": ["PRM-VER-001", "PRM-VER-002", "PRM-STAT-001"],
            "name": "Freeze to Split to Holm",
            "why_useful": "Chains freeze, split check, and Holm test "
            "end-to-end.",
            "agent_hook": "freeze-prelaunch -> split-disjointness -> "
            "evaluate-family",
            "centaur_hook": "Inspect final Holm verdict only if freeze and "
            "split checks pass.",
            "survival_status": "SURVIVED_VERIFIED",
            "verification_receipt": "frm_tools_v03_release_20261214/"
            "SHA256SUMS.txt",
            "topo_anchors": ["ANCHOR:FRM:STAGE4_DISCRIMINATE"],
        }
        cn3, rn3 = _run_cli(["append-ngram", "--root", str(self.root),
            "--record-json", "-"], stdin_text=json.dumps(ng3))
        self.assertEqual(cn3, 0, rn3)
        self.assertEqual(rn3["appended_id"], "NGRAM-002")

        cv, rv = _run_cli(["validate", "--root", str(self.root)])
        self.assertEqual(cv, 0, rv)

    def test_crit1_reject_non_lf_linebreaks_controls_ansi_and_bidi(
        self,
    ) -> None:
        # Non-LF line breaks smuggling >3 lines in why_useful
        """Verify crit1 reject non LF linebreaks controls ANSI and BiDi."""
        for sep in ("\x0c", "\x0b", "\x1c", "\x1d", "\x1e", "\x85", "\u2028",
            "\u2029"):
            p = _make_sample_primitive(why_useful=sep.join(
                ["Line1", "Line2", "Line3", "Line4", "Line5"]))
            c, r = _run_cli(["append", "--root", str(self.root), "--domain",
                "logic_reasoning", "--record-json", "-"],
                stdin_text=json.dumps(p))
            self.assertEqual(c, 2, f"Failed to block sep {sep!r}: {r}")
            self.assertEqual(r["violations"][0]["code"],
                "FORBIDDEN_CONTROL_OR_LINEBREAK")

        # Multiline hook smuggling via non-LF breaks
        for sep in ("\x0c", "\u2028", "\x85"):
            p = _make_sample_primitive(agent_hook=f"cmd_one{sep}cmd_two")
            c, r = _run_cli(["append", "--root", str(self.root), "--domain",
                "logic_reasoning", "--record-json", "-"],
                stdin_text=json.dumps(p))
            self.assertEqual(c, 2, r)
            self.assertEqual(r["violations"][0]["code"],
                "FORBIDDEN_CONTROL_OR_LINEBREAK")

        # ANSI escape in agent_hook and BiDi override in name
        p_ansi = _make_sample_primitive(agent_hook="\x1b[31mpython3 -B "
            "tool.py\x1b[0m")
        c_ansi, r_ansi = _run_cli(["append", "--root", str(self.root),
            "--domain", "logic_reasoning", "--record-json", "-"],
            stdin_text=json.dumps(p_ansi))
        self.assertEqual(c_ansi, 2)
        self.assertEqual(r_ansi["violations"][0]["code"],
            "FORBIDDEN_CONTROL_OR_LINEBREAK")

        p_bidi = _make_sample_primitive(name="Safe\u202eReversed Name")
        c_bidi, r_bidi = _run_cli(["append", "--root", str(self.root),
            "--domain", "logic_reasoning", "--record-json", "-"],
            stdin_text=json.dumps(p_bidi))
        self.assertEqual(c_bidi, 2)
        self.assertEqual(r_bidi["violations"][0]["code"],
            "FORBIDDEN_INVISIBLE_UNICODE")

        # Direct JSONL injection with recomputed valid hash caught by validate
        jpath = self.root / "primitives" / "domains" / "logic_reasoning.jsonl"
        smuggled = _make_sample_primitive(why_useful="A\u2028B\u2028C\u2028D")
        smuggled.update({"id": "PRM-LOG-001", "domain": "logic_reasoning",
            "prev_sha256": "GENESIS"})
        smuggled["record_sha256"] = fp.compute_record_sha256(smuggled)
        jpath.write_text(fp.canonical_json_bytes(smuggled).decode("ascii")
            + "\n", encoding="utf-8")
        cv, rv = _run_cli(["validate", "--root", str(self.root)])
        self.assertEqual(cv, 2)
        self.assertIn("FORBIDDEN_CONTROL_OR_LINEBREAK",
            {v["code"] for v in rv["violations"]})

    def test_crit2_reject_zero_width_cf_and_split_leak_bypass(self) -> None:
        # Zero-width / BOM hooks and blank-line smuggling
        """Verify crit2 reject zero width Cf and split leak bypass."""
        for bad in (
            _make_sample_primitive(agent_hook="\u200b"),
            _make_sample_primitive(centaur_hook="\ufeff"),
            _make_sample_primitive(why_useful="\u200b"),
            _make_sample_primitive(
                why_useful="Line one valid.\n\u200b\nLine three valid."),
        ):
            c, r = _run_cli(["append", "--root", str(self.root), "--domain",
                "audit_hygiene", "--record-json", "-"],
                stdin_text=json.dumps(bad))
            self.assertEqual(c, 2, r)
            self.assertEqual(r["violations"][0]["code"],
                "FORBIDDEN_INVISIBLE_UNICODE")

        # Zero-width split-token leak bypass blocked by BOTH append AND direct
        # scan_leaks_text
        split_home = "/" + "ho\u200bme/alice/secret.json"
        split_blind = "blind\u200b" + "-" + "alley/secret.json"
        self.assertEqual(fp.scan_leaks_text(split_home,
            location="t")[0]["code"], "LEAK_UNIX_HOME_PATH")
        self.assertEqual(fp.scan_leaks_text(split_blind,
            location="t")[0]["code"], "LEAK_BLIND_VAULT_TOKEN")

        c1, r1 = _run_cli(["append", "--root", str(self.root), "--domain",
            "audit_hygiene", "--record-json", "-"],
            stdin_text=json.dumps(
                _make_sample_primitive(evidence_ref=split_home)))
        self.assertEqual(c1, 2, r1)
        c2, r2 = _run_cli(["append", "--root", str(self.root), "--domain",
            "audit_hygiene", "--record-json", "-"],
            stdin_text=json.dumps(
                _make_sample_primitive(evidence_ref=split_blind)))
        self.assertEqual(c2, 2, r2)

        # Direct JSONL injection of Cf caught by validate
        jpath = self.root / "primitives" / "domains" / "audit_hygiene.jsonl"
        smuggled = _make_sample_primitive(evidence_ref=split_home)
        smuggled.update({"id": "PRM-AUD-001", "domain": "audit_hygiene",
            "prev_sha256": "GENESIS"})
        smuggled["record_sha256"] = fp.compute_record_sha256(smuggled)
        jpath.write_text(fp.canonical_json_bytes(smuggled).decode("ascii")
            + "\n", encoding="utf-8")
        cv, rv = _run_cli(["validate", "--root", str(self.root)])
        self.assertEqual(cv, 2)
        codes = {v["code"] for v in rv["violations"]}
        self.assertIn("FORBIDDEN_INVISIBLE_UNICODE", codes)
        self.assertIn("LEAK_UNIX_HOME_PATH", codes)

    def test_crit_r1_reject_variation_selectors_combining_fillers_nfkc(
        self,
    ) -> None:
        # Variation selector (U+FE0F, U+E0100), CGJ (U+034F), combining mark
        # (U+0301),
        # Hangul/Braille invisible fillers (U+115F, U+1160, U+3164, U+FFA0,
        # U+2800), non-ASCII Zs (U+00A0, U+3000)
        """Verify crit r1 reject variation selectors combining fillers NFKC."""
        for ch in ("\ufe0f", "\U000e0100", "\u034f", "\u0301", "\u115f",
            "\u1160", "\u3164", "\uffa0", "\u2800", "\u00a0", "\u3000"):
            split_home = "/" + "ho" + ch + "me/alice/secret.json"
            split_blind = "blind" + ch + "-" + "alley/secret.json"
            p = _make_sample_primitive(
                evidence_ref=split_home,
                why_useful=f"Visible line one.\n{ch}\nVisible line three.",
            )
            c, r = _run_cli(["append", "--root", str(self.root), "--domain",
                "audit_hygiene", "--record-json", "-"],
                stdin_text=json.dumps(p))
            self.assertEqual(c, 2,
                f"Char U+{ord(ch):04X} bypassed append: {r}")
            self.assertEqual(r["violations"][0]["code"],
                "FORBIDDEN_INVISIBLE_UNICODE")
            # Direct scan_leaks_text catches non-space invisible splits too
            if ch not in ("\u00a0", "\u3000"):
                self.assertEqual(fp.scan_leaks_text(split_home,
                    location="t")[0]["code"], "LEAK_UNIX_HOME_PATH")
                self.assertEqual(fp.scan_leaks_text(split_blind,
                    location="t")[0]["code"], "LEAK_BLIND_VAULT_TOKEN")

        # Fullwidth NFKC homoglyph leak blocked on BOTH append AND
        # scan_leaks_text
        fw_home = "\uff0f\uff48\uff4f\uff4d\uff45\uff0falice/secret.json"
        self.assertEqual(fp.scan_leaks_text(fw_home, location="t")[0]["code"],
            "LEAK_UNIX_HOME_PATH")
        c_fw, r_fw = _run_cli(["append", "--root", str(self.root), "--domain",
            "audit_hygiene", "--record-json", "-"],
            stdin_text=json.dumps(
                _make_sample_primitive(evidence_ref=fw_home)))
        self.assertEqual(c_fw, 2, r_fw)
        self.assertEqual(r_fw["violations"][0]["code"],
            "FORBIDDEN_COMPATIBILITY_UNICODE")

        # N-gram with variation selector / CGJ rejected fail-closed
        p1 = _make_sample_primitive(name="Base Gate A",
            in_type="raw_artifact_tree", out_type="hygiene_verified_bundle")
        p2 = _make_sample_primitive(name="Base Gate B",
            in_type="hygiene_verified_bundle",
            out_type="sealed_publish_receipt")
        self.assertEqual(_run_cli(
            ["append", "--root", str(self.root), "--domain", "audit_hygiene",
            "--record-json", "-"], stdin_text=json.dumps(p1))[0], 0)
        self.assertEqual(_run_cli(
            ["append", "--root", str(self.root), "--domain", "audit_hygiene",
            "--record-json", "-"], stdin_text=json.dumps(p2))[0], 0)
        bad_ng = {
            "sequence": ["PRM-AUD-001", "PRM-AUD-002"],
            "name": "Sneaky Seam",
            "why_useful": "Line one.\n\u034f\nLine three.",
            "agent_hook": "python3 -B frm_primitives.py validate --root .",
            "centaur_hook": "Verify clean seam.",
            "survival_status": "SURVIVED_VERIFIED",
            "verification_receipt": "results/"
            + "blind\ufe0f_holdout/secret.json",
            "topo_anchors": ["ANCHOR:FRM:STAGE2_BREAK"],
        }
        c_ng, r_ng = _run_cli(["append-ngram", "--root", str(self.root),
            "--record-json", "-"], stdin_text=json.dumps(bad_ng))
        self.assertEqual(c_ng, 2, r_ng)
        self.assertEqual(r_ng["violations"][0]["code"],
            "FORBIDDEN_INVISIBLE_UNICODE")

    def test_crit_r2_reject_escaped_leaks_in_schema_json(self) -> None:
        """Verify crit r2 reject escaped leaks in schema JSON."""
        spath = self.root / "primitives" / "SCHEMA.json"
        raw = spath.read_text(encoding="utf-8")
        # Inject RFC 8259 \uXXXX-escaped home path + blind token into
        # SCHEMA.json
        esc_payload = "/\\u0068ome/alice/secret blind\\u002dalley"
        mutated_raw = raw.replace("Exact McNemar", esc_payload)
        self.assertNotEqual(mutated_raw, raw)
        spath.write_text(mutated_raw, encoding="utf-8")

        c, r = _run_cli(["validate", "--root", str(self.root)])
        self.assertEqual(c, 2, r)
        self.assertIn(r["violations"][0]["code"],
            ("LEAK_UNIX_HOME_PATH", "LEAK_BLIND_VAULT_TOKEN"))

        c_exp, r_exp = _run_cli(["export-topo-fragment", "--root",
            str(self.root), "--out", str(Path(self._td.name) / "frag.json")])
        self.assertEqual(c_exp, 2, r_exp)

    def test_mod_r1_fail_closed_on_unhashable_json_values(self) -> None:
        # Unhashable list/dict in first_seen_phase must exit 2 with JSON (never
        # uncaught TypeError)
        """Verify mod r1 fail closed on unhashable JSON values."""
        for bad_fsp in (["unhashable"], {"k": "v"}):
            p = _make_sample_primitive()
            p["first_seen_phase"] = bad_fsp
            c, r = _run_cli(["append", "--root", str(self.root), "--domain",
                "logic_reasoning", "--record-json", "-"],
                stdin_text=json.dumps(p))
            self.assertEqual(c, 2, r)
            self.assertEqual(r["violations"][0]["code"],
                "INVALID_FIRST_SEEN_PHASE")

        # Direct JSONL injection of unhashable first_seen_phase caught cleanly
        # by validate
        jpath = self.root / "primitives" / "domains" / "logic_reasoning.jsonl"
        smuggled = _make_sample_primitive()
        smuggled.update({"id": "PRM-LOG-001", "domain": "logic_reasoning",
            "first_seen_phase": ["list"], "prev_sha256": "GENESIS"})
        smuggled["record_sha256"] = fp.compute_record_sha256(smuggled)
        jpath.write_text(fp.canonical_json_bytes(smuggled).decode("ascii")
            + "\n", encoding="utf-8")
        cv, rv = _run_cli(["validate", "--root", str(self.root)])
        self.assertEqual(cv, 2, rv)
        self.assertIn("INVALID_FIRST_SEEN_PHASE",
            {v["code"] for v in rv["violations"]})
        jpath.write_text("", encoding="utf-8")

        # Unhashable elements inside SCHEMA.json arrays must exit 2 JSON (never
        # TypeError)
        spath = self.root / "primitives" / "SCHEMA.json"
        orig = spath.read_text(encoding="utf-8")
        for key_path in (
            ("anti_sprawl", "allowed_relative_paths"),
            ("primitive_required_keys",),
            ("ngram_required_keys",),
        ):
            mut = json.loads(orig)
            if len(key_path) == 2:
                mut[key_path[0]][key_path[1]][0] = ["unhashable"]
            else:
                mut[key_path[0]][0] = {"unhashable": 1}
            spath.write_text(json.dumps(mut, indent=2) + "\n",
                encoding="utf-8")
            cs, rs = _run_cli(["validate", "--root", str(self.root)])
            self.assertEqual(cs, 2, f"Failed for {key_path}: {rs}")
            self.assertEqual(rs["violations"][0]["code"],
                "SCHEMA_CEILING_VIOLATION")
        spath.write_text(orig, encoding="utf-8")

    def test_min_r1_non_utf8_stdin_readonly_output_and_placeholder_prefixes(
        self,
    ) -> None:
        # Non-UTF-8 raw bytes on stdin -> fail-closed exit 2 JSON INVALID_UTF8
        """Verify min r1 non UTF-8 stdin readonly output and placeholder."""
        proc = subprocess.run(
            [sys.executable, "-B", "-W", "error", str(CLI_PATH), "append",
            "--root", str(self.root), "--domain", "logic_reasoning",
            "--record-json", "-"],
            input=b"\xff\xfe{}",
            capture_output=True,
        )
        self.assertEqual(proc.returncode, 2)
        rep = json.loads(proc.stdout.decode("utf-8"))
        self.assertEqual(rep["violations"][0]["code"], "INVALID_UTF8")

        # Read-only 0555 output directory -> fail-closed exit 2 JSON
        # FILE_WRITE_ERROR
        ro_dir = Path(self._td.name) / "ro_out"
        ro_dir.mkdir()
        os.chmod(ro_dir, 0o555)
        try:
            c_ro, r_ro = _run_cli(["export-topo-fragment", "--root",
                str(self.root), "--out", str(ro_dir / "frag.json")])
            self.assertEqual(c_ro, 2, r_ro)
            self.assertEqual(r_ro["violations"][0]["code"], "FILE_WRITE_ERROR")
        finally:
            os.chmod(ro_dir, 0o775)

        # Residual placeholder prefixes rejected
        for phrase in ("N/A - pending", "WIP: draft", "none yet", "null value",
            "TODO check later", "TBD fill in"):
            p = _make_sample_primitive(agent_hook=phrase)
            c_p, r_p = _run_cli(["append", "--root", str(self.root),
                "--domain", "logic_reasoning", "--record-json", "-"],
                stdin_text=json.dumps(p))
            self.assertEqual(c_p, 2, f"Placeholder phrase {phrase!r} accepted")
            self.assertEqual(r_p["violations"][0]["code"],
                "PLACEHOLDER_VALUE_FORBIDDEN")

    def test_mod_r2_corrupted_ref_primitive_io_types_fail_closed(self) -> None:
        # Build a valid 2-primitive + 1-ngram sandbox
        """Verify mod r2 corrupted referenced primitive I/O types fail."""
        p1 = _make_sample_primitive(name="Stage Alpha",
            in_type="raw_artifact_tree", out_type="hygiene_verified_bundle")
        p2 = _make_sample_primitive(name="Stage Beta",
            in_type="hygiene_verified_bundle",
            out_type="sealed_publish_receipt")
        self.assertEqual(_run_cli(
            ["append", "--root", str(self.root), "--domain", "audit_hygiene",
            "--record-json", "-"], stdin_text=json.dumps(p1))[0], 0)
        self.assertEqual(_run_cli(
            ["append", "--root", str(self.root), "--domain", "audit_hygiene",
            "--record-json", "-"], stdin_text=json.dumps(p2))[0], 0)
        ng = {
            "sequence": ["PRM-AUD-001", "PRM-AUD-002"],
            "name": "Alpha to Beta Seam",
            "why_useful": "Chains Alpha into Beta deterministically.",
            "agent_hook": "python3 -B frm_primitives.py validate --root .",
            "centaur_hook": "Verify Alpha and Beta outputs before promotion.",
            "survival_status": "SURVIVED_VERIFIED",
            "verification_receipt": "frm_tools_v03_release_20261214/"
            "SHA256SUMS.txt",
            "topo_anchors": ["ANCHOR:FRM:STAGE2_BREAK"],
        }
        self.assertEqual(_run_cli(
            ["append-ngram", "--root", str(self.root), "--record-json", "-"],
            stdin_text=json.dumps(ng))[0], 0)

        jpath = self.root / "primitives" / "domains" / "audit_hygiene.jsonl"
        orig_lines = jpath.read_text(encoding="utf-8").splitlines()
        orig_r1 = json.loads(orig_lines[0])
        orig_r2 = json.loads(orig_lines[1])

        corruption_shapes: list[tuple[str, object]] = [
            ("null", None),
            ("list", []),
            ("empty_dict", {}),
            ("missing_out", {"in": "raw_artifact_tree"}),
            ("delete_key", "__DELETE__"),
        ]
        sample_p3 = json.dumps(_make_sample_primitive(name="Stage Gamma"))
        sample_ng2 = json.dumps({
            "sequence": ["PRM-AUD-001", "PRM-AUD-002"],
            "name": "Gamma Seam",
            "why_useful": "Attempted append onto corrupted ratchet.",
            "agent_hook": "python3 -B frm_primitives.py validate --root .",
            "centaur_hook": "Reject append on corrupted state.",
            "survival_status": "SURVIVED_VERIFIED",
            "verification_receipt": "frm_tools_v03_release_20261214/"
            "SHA256SUMS.txt",
            "topo_anchors": ["ANCHOR:FRM:STAGE2_BREAK"],
        })

        for label, bad_io in corruption_shapes:
            r1 = dict(orig_r1)
            if bad_io == "__DELETE__":
                r1.pop("io_types", None)
            else:
                r1["io_types"] = bad_io
            r1["record_sha256"] = fp.compute_record_sha256(r1)
            r2 = dict(orig_r2)
            r2["prev_sha256"] = r1["record_sha256"]
            r2["record_sha256"] = fp.compute_record_sha256(r2)
            jpath.write_text(
                fp.canonical_json_bytes(r1).decode("ascii") + "\n"
                + fp.canonical_json_bytes(r2).decode("ascii") + "\n",
                encoding="utf-8",
            )

            # All 7 CLI subcommands must return fail-closed exit 2 with
            # structured JSON (never uncaught TypeError/KeyError)
            cv, rv = _run_cli(["validate", "--root", str(self.root)])
            self.assertEqual(cv, 2, f"validate crashed on {label}: {rv}")
            self.assertIn("REFERENCED_PRIMITIVE_INVALID_IO_TYPES",
                {v["code"] for v in rv["violations"]})

            for args, stdin_payload in (
                (["query", "--root", str(self.root)], None),
                (["ngram-candidates", "--root", str(self.root), "--k", "2"],
                None),
                (["render-index", "--root", str(self.root)], None),
                (["export-topo-fragment", "--root", str(self.root), "--out",
                str(Path(self._td.name) / "frag.json")], None),
                (["append", "--root", str(self.root), "--domain",
                "audit_hygiene", "--record-json", "-"], sample_p3),
                (["append-ngram", "--root", str(self.root), "--record-json",
                "-"], sample_ng2),
            ):
                cc, rc = _run_cli(args, stdin_text=stdin_payload)
                self.assertEqual(cc, 2,
                    f"{args[0]} failed non-cleanly on {label}: {rc}")
                self.assertFalse(rc["passed"])
                self.assertTrue(rc["violations"])

    def test_min_r2_rollback_jsonl_when_render_index_fails(self) -> None:
        # Seed 2 primitives so we can test rollback for BOTH append and
        # append-ngram
        """Verify min r2 rollback JSONL when render index fails."""
        p1 = _make_sample_primitive(name="Atomic Alpha",
            in_type="raw_artifact_tree", out_type="hygiene_verified_bundle")
        p2 = _make_sample_primitive(name="Atomic Beta",
            in_type="hygiene_verified_bundle",
            out_type="sealed_publish_receipt")
        self.assertEqual(_run_cli(
            ["append", "--root", str(self.root), "--domain", "audit_hygiene",
            "--record-json", "-"], stdin_text=json.dumps(p1))[0], 0)
        self.assertEqual(_run_cli(
            ["append", "--root", str(self.root), "--domain", "audit_hygiene",
            "--record-json", "-"], stdin_text=json.dumps(p2))[0], 0)

        pdir = self.root / "primitives"
        dom_file = pdir / "domains" / "audit_hygiene.jsonl"
        ng_file = pdir / "ngrams" / "composed_ngrams.jsonl"
        orig_dom_bytes = dom_file.read_bytes()
        orig_ng_bytes = ng_file.read_bytes()

        # Freeze primitives/ at 0555 while keeping domains/ and ngrams/
        # writable 0775:
        # JSONL write succeeds, render_index fails -> rollback must restore
        # JSONL byte-for-byte!
        os.chmod(pdir, 0o555)
        try:
            p3 = _make_sample_primitive(name="Atomic Rollback Prim")
            c_app, r_app = _run_cli(["append", "--root", str(self.root),
                "--domain", "audit_hygiene", "--record-json", "-"],
                stdin_text=json.dumps(p3))
            self.assertEqual(c_app, 2, r_app)
            self.assertEqual(r_app["violations"][0]["code"],
                "FILE_WRITE_ERROR")
            self.assertEqual(dom_file.read_bytes(), orig_dom_bytes)

            ng = {
                "sequence": ["PRM-AUD-001", "PRM-AUD-002"],
                "name": "Atomic Rollback Seam",
                "why_useful": "Verifies atomic rollback of "
                "composed_ngrams.jsonl when INDEX.md write fails.",
                "agent_hook": "python3 -B frm_primitives.py validate --root .",
                "centaur_hook": "Confirm zero INDEX_OUT_OF_SYNC drift after "
                "failed append.",
                "survival_status": "SURVIVED_VERIFIED",
                "verification_receipt": "frm_tools_v03_release_20261214/"
                "SHA256SUMS.txt",
                "topo_anchors": ["ANCHOR:FRM:STAGE2_BREAK"],
            }
            c_ng, r_ng = _run_cli(["append-ngram", "--root", str(self.root),
                "--record-json", "-"], stdin_text=json.dumps(ng))
            self.assertEqual(c_ng, 2, r_ng)
            self.assertEqual(r_ng["violations"][0]["code"], "FILE_WRITE_ERROR")
            self.assertEqual(ng_file.read_bytes(), orig_ng_bytes)

            # Repository remains 100% valid with zero INDEX_OUT_OF_SYNC drift
            cv, rv = _run_cli(["validate", "--root", str(self.root)])
            self.assertEqual(cv, 0, rv)
        finally:
            os.chmod(pdir, 0o775)

    def test_mod1_reject_non_canonical_jsonl_lines(self) -> None:
        """Verify mod1 reject non canonical JSONL lines."""
        p = _make_sample_primitive(name="Canonical \u2014 Test Gate")
        self.assertEqual(_run_cli(
            ["append", "--root", str(self.root), "--domain", "audit_hygiene",
            "--record-json", "-"], stdin_text=json.dumps(p))[0], 0)
        jpath = self.root / "primitives" / "domains" / "audit_hygiene.jsonl"
        rec = json.loads(jpath.read_text(encoding="utf-8").strip())

        # (a) Leading/trailing spaces and pretty separators
        jpath.write_text("  " + json.dumps(rec, sort_keys=True) + "  \n",
            encoding="utf-8")
        c1, r1 = _run_cli(["validate", "--root", str(self.root)])
        self.assertEqual(c1, 2)
        self.assertIn("NON_CANONICAL_JSONL_LINE",
            {v["code"] for v in r1["violations"]})

        # (b) Reversed key order
        rev = {k: rec[k] for k in reversed(list(rec.keys()))}
        jpath.write_text(json.dumps(rev, sort_keys=False,
            separators=(",", ":")) + "\n", encoding="utf-8")
        c2, r2 = _run_cli(["validate", "--root", str(self.root)])
        self.assertEqual(c2, 2)
        self.assertIn("NON_CANONICAL_JSONL_LINE",
            {v["code"] for v in r2["violations"]})

        # (c) Raw non-ASCII UTF-8 instead of canonical ASCII escape
        jpath.write_text(json.dumps(rec, sort_keys=True, separators=(",", ":"),
            ensure_ascii=False) + "\n", encoding="utf-8")
        c3, r3 = _run_cli(["validate", "--root", str(self.root)])
        self.assertEqual(c3, 2)
        self.assertIn("NON_CANONICAL_JSONL_LINE",
            {v["code"] for v in r3["violations"]})

    def test_mod2_reject_hardlinks(self) -> None:
        """Verify mod2 reject hardlinks."""
        target = self.root / "primitives" / "domains" / "audit_hygiene.jsonl"
        ext_link = Path(self._td.name) / "external_hardlink.jsonl"
        os.link(target, ext_link)
        try:
            c, r = _run_cli(["validate", "--root", str(self.root)])
            self.assertEqual(c, 2)
            self.assertIn("HARDLINK_FORBIDDEN",
                {v["code"] for v in r["violations"]})
        finally:
            ext_link.unlink()

        # Hardlinked --record-json input rejected
        rec_file = Path(self._td.name) / "rec.json"
        rec_file.write_text(json.dumps(_make_sample_primitive()),
            encoding="utf-8")
        rec_hl = Path(self._td.name) / "rec_hl.json"
        os.link(rec_file, rec_hl)
        try:
            c2, r2 = _run_cli(["append", "--root", str(self.root), "--domain",
                "audit_hygiene", "--record-json", str(rec_file)])
            self.assertEqual(c2, 2)
            self.assertEqual(r2["violations"][0]["code"], "HARDLINK_FORBIDDEN")
        finally:
            rec_hl.unlink()

    def test_mod3_reject_placeholders_whitespace_and_symlink_parents(
        self,
    ) -> None:
        """Verify mod3 reject placeholders whitespace and symlink parents."""
        for tok in ("TBD", "TODO", "N/A", "NONE", "...", "ab"):
            p = _make_sample_primitive(agent_hook=tok)
            c, r = _run_cli(["append", "--root", str(self.root), "--domain",
                "logic_reasoning", "--record-json", "-"],
                stdin_text=json.dumps(p))
            self.assertEqual(c, 2, f"Placeholder {tok!r} accepted")
            self.assertEqual(r["violations"][0]["code"],
                "PLACEHOLDER_VALUE_FORBIDDEN")

        for padded in (
            _make_sample_primitive(why_useful="Useful gate." + " " * 20),
            _make_sample_primitive(
                why_useful="Line one valid. \nLine two valid."),
            _make_sample_primitive(
                agent_hook="  python3 -B frm_primitives.py validate --root ."),
            _make_sample_primitive(
                centaur_hook="Inspect exit code cleanly.  "),
        ):
            c, r = _run_cli(["append", "--root", str(self.root), "--domain",
                "logic_reasoning", "--record-json", "-"],
                stdin_text=json.dumps(padded))
            self.assertEqual(c, 2, r)
            self.assertEqual(r["violations"][0]["code"],
                "WHITESPACE_PADDING_FORBIDDEN")

        # Symlink parent on --record-json rejected
        real_dir = Path(self._td.name) / "real_in"
        real_dir.mkdir()
        rec_path = real_dir / "rec.json"
        rec_path.write_text(json.dumps(_make_sample_primitive()),
            encoding="utf-8")
        sym_dir = Path(self._td.name) / "sym_in"
        os.symlink(str(real_dir), str(sym_dir))
        c_sym, r_sym = _run_cli(["append", "--root", str(self.root),
            "--domain", "logic_reasoning", "--record-json",
            str(sym_dir / "rec.json")])
        self.assertEqual(c_sym, 2)
        self.assertEqual(r_sym["violations"][0]["code"],
            "SYMLINK_OR_DIR_ERROR")

        # Symlink parent on export-topo-fragment --out rejected
        c_out, r_out = _run_cli(["export-topo-fragment", "--root",
            str(self.root), "--out", str(sym_dir / "frag.json")])
        self.assertEqual(c_out, 2)
        self.assertEqual(r_out["violations"][0]["code"],
            "SYMLINK_OR_DIR_ERROR")

        # Symlink --root rejected
        sym_root = Path(self._td.name) / "sym_root"
        os.symlink(str(self.root), str(sym_root))
        c_sr, r_sr = _run_cli(["validate", "--root", str(sym_root)])
        self.assertEqual(c_sr, 2)
        self.assertEqual(r_sr["violations"][0]["code"], "SYMLINK_OR_DIR_ERROR")

    def test_mod4_hardcoded_schema_ceilings_and_sprawl_on_all_commands(
        self,
    ) -> None:
        # Weakening SCHEMA.json rejected fail-closed
        """Verify mod4 hardcoded schema ceilings and sprawl on all commands."""
        spath = self.root / "primitives" / "SCHEMA.json"
        orig_schema = spath.read_text(encoding="utf-8")
        mutated = json.loads(orig_schema)
        mutated["anti_sprawl"]["max_files_in_primitives_dir"] = 999
        (
            mutated[
                "anti_sprawl"][
                    "allowed_relative_paths"].append("domains/sprawl.txt")
        )
        spath.write_text(json.dumps(mutated, indent=2) + "\n",
            encoding="utf-8")
        (self.root / "primitives" / "domains" / "sprawl.txt").write_text("x\n",
            encoding="utf-8")

        c, r = _run_cli(["validate", "--root", str(self.root)])
        self.assertEqual(c, 2)
        self.assertEqual(r["violations"][0]["code"],
            "SCHEMA_CEILING_VIOLATION")

        # Restore SCHEMA.json, leave sprawl.md, verify EVERY subcommand rejects
        # sprawl
        spath.write_text(orig_schema, encoding="utf-8")
        (self.root / "primitives" / "domains" / "sprawl.txt").unlink()
        sprawl_md = self.root / "primitives" / "domains" / "sprawl.md"
        sprawl_md.write_text("# Sprawl\n", encoding="utf-8")

        for cmd_args in (
            ["validate", "--root", str(self.root)],
            ["query", "--root", str(self.root)],
            ["ngram-candidates", "--root", str(self.root), "--k", "2"],
            ["render-index", "--root", str(self.root)],
            ["export-topo-fragment", "--root", str(self.root), "--out",
            str(Path(self._td.name) / "out.json")],
        ):
            cc, rr = _run_cli(cmd_args)
            self.assertEqual(cc, 2, f"Command {cmd_args} ignored sprawl: {rr}")
            self.assertIn("PER_PRIMITIVE_MARKDOWN_FORBIDDEN",
                {v["code"] for v in rr["violations"]})
        sprawl_md.unlink()

    def test_min2_fail_closed_filters_timestamps_and_unknown_ngram_pid(
        self,
    ) -> None:
        """Verify min2 fail closed filters timestamps and unknown N-gram."""
        for bad_args, exp_code in (
            (["query", "--root", str(self.root), "--in-type", "BOGUS_TYPE"],
            "UNKNOWN_IO_TYPE_TAG"),
            (["query", "--root", str(self.root), "--out-type", "BOGUS_TYPE"],
            "UNKNOWN_IO_TYPE_TAG"),
            (["query", "--root", str(self.root), "--anchor",
            "ANCHOR:FAKE:NOPE"], "UNKNOWN_TOPO_ANCHOR"),
            (["ngram-candidates", "--root", str(self.root), "--k", "2",
            "--in-type", "BOGUS_TYPE"], "UNKNOWN_IO_TYPE_TAG"),
            (["ngram-candidates", "--root", str(self.root), "--k", "2",
            "--limit", "-1"], "INVALID_LIMIT"),
            (["export-topo-fragment", "--root", str(self.root), "--out",
            str(Path(self._td.name) / "f.json"), "--created-utc",
            "NOT-A-TIMESTAMP"], "INVALID_TIMESTAMP"),
            (["export-topo-fragment", "--root", str(self.root), "--out",
            str(Path(self._td.name) / "f.json"), "--created-utc",
            "2026-02-30T00:00:00Z"], "INVALID_TIMESTAMP"),
        ):
            c, r = _run_cli(bad_args)
            self.assertEqual(c, 2, f"Expected fail on {bad_args}: {r}")
            self.assertEqual(r["violations"][0]["code"], exp_code)

        # append-ngram with unknown primitive ID and omitted io_types reports
        # UNKNOWN_PRIMITIVE_IN_NGRAM
        bad_ng = {
            "sequence": ["PRM-STAT-999", "PRM-LOG-999"],
            "name": "Ghost Primitive Seam",
            "why_useful": "Tests exact unknown primitive error code when "
            "io_types is omitted.",
            "agent_hook": "python3 -B frm_primitives.py validate --root .",
            "centaur_hook": "Verify unknown primitive IDs fail cleanly.",
            "survival_status": "SURVIVED_VERIFIED",
            "verification_receipt": "frm_tools_v03_release_20261214/"
            "SHA256SUMS.txt",
            "topo_anchors": ["ANCHOR:FRM:STAGE2_BREAK"],
        }
        c_ng, r_ng = _run_cli(["append-ngram", "--root", str(self.root),
            "--record-json", "-"], stdin_text=json.dumps(bad_ng))
        self.assertEqual(c_ng, 2)
        self.assertEqual(r_ng["violations"][0]["code"],
            "UNKNOWN_PRIMITIVE_IN_NGRAM")

    def test_reject_why_useful_over_3_lines_or_over_280_chars(self) -> None:
        """Verify reject why useful over 3 lines or over 280 chars."""
        bad_lines = _make_sample_primitive(why_useful="Line1\nLine2\nLine3\n"
            "Line4")
        c1, r1 = _run_cli(["append", "--root", str(self.root), "--domain",
            "logic_reasoning", "--record-json", "-"],
            stdin_text=json.dumps(bad_lines))
        self.assertEqual(c1, 2)
        self.assertEqual(r1["violations"][0]["code"],
            "WHY_USEFUL_LINES_EXCEEDED")

        bad_chars = _make_sample_primitive(why_useful="x" * 281)
        c2, r2 = _run_cli(["append", "--root", str(self.root), "--domain",
            "logic_reasoning", "--record-json", "-"],
            stdin_text=json.dumps(bad_chars))
        self.assertEqual(c2, 2)
        self.assertEqual(r2["violations"][0]["code"],
            "WHY_USEFUL_CHARS_EXCEEDED")

        bad_blank = _make_sample_primitive(why_useful="Line one\n\nLine three")
        c3, r3 = _run_cli(["append", "--root", str(self.root), "--domain",
            "logic_reasoning", "--record-json", "-"],
            stdin_text=json.dumps(bad_blank))
        self.assertEqual(c3, 2)
        self.assertEqual(r3["violations"][0]["code"], "WHY_USEFUL_BLANK_LINE")

    def test_reject_missing_hooks_and_non_survived_status(self) -> None:
        """Verify reject missing hooks and non survived status."""
        no_agent = _make_sample_primitive(agent_hook="   ")
        c1, r1 = _run_cli(["append", "--root", str(self.root), "--domain",
            "logic_reasoning", "--record-json", "-"],
            stdin_text=json.dumps(no_agent))
        self.assertEqual(c1, 2)
        self.assertEqual(r1["violations"][0]["code"],
            "MISSING_OR_EMPTY_AGENT_HOOK")

        no_centaur = _make_sample_primitive(centaur_hook="")
        c2, r2 = _run_cli(["append", "--root", str(self.root), "--domain",
            "logic_reasoning", "--record-json", "-"],
            stdin_text=json.dumps(no_centaur))
        self.assertEqual(c2, 2)
        self.assertEqual(r2["violations"][0]["code"],
            "MISSING_OR_EMPTY_CENTAUR_HOOK")

        for bad_status in ("KILLED", "SPECULATIVE", "UNVERIFIED", ""):
            bad = _make_sample_primitive(survival_status=bad_status)
            c, r = _run_cli(["append", "--root", str(self.root), "--domain",
                "logic_reasoning", "--record-json", "-"],
                stdin_text=json.dumps(bad))
            self.assertEqual(c, 2)
            self.assertEqual(r["violations"][0]["code"],
                "INVALID_SURVIVAL_STATUS")

    def test_reject_type_mismatched_ngram(self) -> None:
        """Verify reject type mismatched N-gram."""
        p1 = _make_sample_primitive(name="Graph Op",
            in_type="graph_or_point_cloud",
            out_type="topological_invariant_vector")
        p2 = _make_sample_primitive(name="Ledger Op",
            in_type="parsed_typed_record", out_type="ledger_state_receipt")
        self.assertEqual(_run_cli(
            ["append", "--root", str(self.root), "--domain",
            "topology_geometry", "--record-json", "-"],
            stdin_text=json.dumps(p1))[0], 0)
        self.assertEqual(_run_cli(
            ["append", "--root", str(self.root), "--domain", "logic_reasoning",
            "--record-json", "-"], stdin_text=json.dumps(p2))[0], 0)

        bad_ng = {
            "sequence": ["PRM-TOPO-001", "PRM-LOG-001"],
            "name": "Mismatched Seam",
            "why_useful": "Should fail because topological_invariant_vector "
            "!= parsed_typed_record.",
            "agent_hook": "broken_chain_command",
            "centaur_hook": "Should never pass review.",
            "survival_status": "SURVIVED_VERIFIED",
            "verification_receipt": "synthetic_seam_test_receipt",
            "topo_anchors": ["ANCHOR:FRM:STAGE2_BREAK"],
        }
        c, r = _run_cli(["append-ngram", "--root", str(self.root),
            "--record-json", "-"], stdin_text=json.dumps(bad_ng))
        self.assertEqual(c, 2)
        self.assertEqual(r["violations"][0]["code"],
            "NGRAM_TYPE_SEAM_MISMATCH")

    def test_reject_tampered_hash_chain(self) -> None:
        """Verify reject tampered hash chain."""
        p1 = _make_sample_primitive(name="Chain Row One")
        self.assertEqual(_run_cli(
            ["append", "--root", str(self.root), "--domain", "audit_hygiene",
            "--record-json", "-"], stdin_text=json.dumps(p1))[0], 0)
        jpath = self.root / "primitives" / "domains" / "audit_hygiene.jsonl"
        rec = json.loads(jpath.read_text(encoding="utf-8").strip())
        rec["name"] = "Silently Tampered Name"
        jpath.write_text(json.dumps(rec, sort_keys=True,
            separators=(",", ":")) + "\n", encoding="utf-8")

        c, r = _run_cli(["validate", "--root", str(self.root)])
        self.assertEqual(c, 2)
        codes = {v["code"] for v in r["violations"]}
        self.assertIn("HASH_CHAIN_RECORD_MISMATCH", codes)

    def test_reject_leaks_home_path_and_blind_tokens(self) -> None:
        """Verify reject leaks home path and blind tokens."""
        home_leak = "/" + "home/" + "alice/secret/pack.json"
        p_home = _make_sample_primitive(evidence_ref=home_leak)
        c1, r1 = _run_cli(["append", "--root", str(self.root), "--domain",
            "audit_hygiene", "--record-json", "-"],
            stdin_text=json.dumps(p_home))
        self.assertEqual(c1, 2)
        self.assertEqual(r1["violations"][0]["code"], "LEAK_UNIX_HOME_PATH")

        blind_tok = "blind" + "-" + "alley" + "/secret.json"
        p_blind = _make_sample_primitive(evidence_ref=blind_tok)
        c2, r2 = _run_cli(["append", "--root", str(self.root), "--domain",
            "audit_hygiene", "--record-json", "-"],
            stdin_text=json.dumps(p_blind))
        self.assertEqual(c2, 2)
        self.assertEqual(r2["violations"][0]["code"], "LEAK_BLIND_VAULT_TOKEN")

        blind_dir = "results/" + "blind_holdout/a.json"
        p_bdir = _make_sample_primitive(why_useful=f"Extracted from {
            blind_dir}.")
        c3, r3 = _run_cli(["append", "--root", str(self.root), "--domain",
            "audit_hygiene", "--record-json", "-"],
            stdin_text=json.dumps(p_bdir))
        self.assertEqual(c3, 2)
        self.assertEqual(r3["violations"][0]["code"], "LEAK_BLIND_DIR_REF")

    def test_reject_anti_sprawl_per_primitive_md_and_symlinks(self) -> None:
        """Verify reject anti sprawl per primitive Markdown and symlinks."""
        sprawl_md = self.root / "primitives" / "PRM-STAT-001.md"
        sprawl_md.write_text("# Sprawl\n", encoding="utf-8")
        c1, r1 = _run_cli(["validate", "--root", str(self.root)])
        self.assertEqual(c1, 2)
        self.assertIn("PER_PRIMITIVE_MARKDOWN_FORBIDDEN",
            {v["code"] for v in r1["violations"]})
        sprawl_md.unlink()

        f1 = self.root / "primitives" / "extra1.txt"
        f2 = self.root / "primitives" / "extra2.txt"
        f1.write_text("x\n", encoding="utf-8")
        f2.write_text("y\n", encoding="utf-8")
        c2, r2 = _run_cli(["validate", "--root", str(self.root)])
        self.assertEqual(c2, 2)
        codes2 = {v["code"] for v in r2["violations"]}
        self.assertIn("ANTI_SPRAWL_FILE_CAP_EXCEEDED", codes2)
        self.assertIn("UNEXPECTED_FILE", codes2)
        f1.unlink()
        f2.unlink()

        sym = self.root / "primitives" / "sneaky_link"
        os.symlink(str(self.root / "README.md"), str(sym))
        c3, r3 = _run_cli(["validate", "--root", str(self.root)])
        self.assertEqual(c3, 2)
        self.assertIn("SYMLINK_FORBIDDEN",
            {v["code"] for v in r3["violations"]})
        sym.unlink()

    def test_reject_strict_json_attacks_and_duplicates(self) -> None:
        """Verify reject strict JSON attacks and duplicates."""
        dup_json = '{"name":"A","name":"B"}'
        c1, r1 = _run_cli(["append", "--root", str(self.root), "--domain",
            "logic_reasoning", "--record-json", "-"], stdin_text=dup_json)
        self.assertEqual(c1, 2)
        self.assertEqual(r1["violations"][0]["code"], "DUPLICATE_JSON_KEY")

        bomb = '{"a":' * 70 + '1' + '}' * 70
        c2, r2 = _run_cli(["append", "--root", str(self.root), "--domain",
            "logic_reasoning", "--record-json", "-"], stdin_text=bomb)
        self.assertEqual(c2, 2)
        self.assertEqual(r2["violations"][0]["code"], "JSON_DEPTH_EXCEEDED")

        nan_json = '{"name": NaN}'
        c3, r3 = _run_cli(["append", "--root", str(self.root), "--domain",
            "logic_reasoning", "--record-json", "-"], stdin_text=nan_json)
        self.assertEqual(c3, 2)
        self.assertEqual(r3["violations"][0]["code"], "NON_FINITE_JSON")

        p = _make_sample_primitive(name="Unique Canonical Gate")
        self.assertEqual(_run_cli(
            ["append", "--root", str(self.root), "--domain", "logic_reasoning",
            "--record-json", "-"], stdin_text=json.dumps(p))[0], 0)
        c4, r4 = _run_cli(["append", "--root", str(self.root), "--domain",
            "audit_hygiene", "--record-json", "-"], stdin_text=json.dumps(p))
        self.assertEqual(c4, 2)
        self.assertEqual(r4["violations"][0]["code"],
            "DUPLICATE_PRIMITIVE_NAME")

    def test_reject_out_of_sync_or_oversized_index(self) -> None:
        """Verify reject out of sync or oversized index."""
        idx = self.root / "primitives" / "INDEX.md"
        idx.write_text("# Bloated\n\n" + ("word " * 420)
            + "\n- `certifies_zero_unknowns: false`\n", encoding="utf-8")
        c, r = _run_cli(["validate", "--root", str(self.root)])
        self.assertEqual(c, 2)
        codes = {v["code"] for v in r["violations"]}
        self.assertIn("INDEX_WORD_CAP_EXCEEDED", codes)
        self.assertIn("INDEX_OUT_OF_SYNC", codes)


if __name__ == "__main__":
    unittest.main()
