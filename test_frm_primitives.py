#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Adversarial unit tests for frm_primitives.py (pure Python stdlib, zero .pyc)."""
from __future__ import annotations

import sys

sys.dont_write_bytecode = True

import hashlib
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
    why_useful: str = "Verifies invariant A without float drift.\nBlocks malformed records fail-closed.",
    agent_hook: str = "python3 -B frm_primitives.py validate --root .",
    centaur_hook: str = "Inspect exit code and zero violations before proceeding.",
    in_type: str = "raw_artifact_tree",
    out_type: str = "hygiene_verified_bundle",
    survival_status: str = "SURVIVED_VERIFIED",
    evidence_ref: str = "frm_tools_v03_release_20261214/SHA256SUMS.txt",
    first_seen_phase: str = "phase2_frm_tools",
    topo_anchors: list[str] | None = None,
) -> dict:
    return {
        "name": name,
        "why_useful": why_useful,
        "agent_hook": agent_hook,
        "centaur_hook": centaur_hook,
        "io_types": {"in": in_type, "out": out_type},
        "survival_status": survival_status,
        "evidence_ref": evidence_ref,
        "first_seen_phase": first_seen_phase,
        "topo_anchors": topo_anchors if topo_anchors is not None else ["ANCHOR:FRM:STAGE2_BREAK"],
    }


def _init_sandbox(tmp: Path) -> Path:
    root = tmp / "sandbox"
    (root / "primitives" / "domains").mkdir(parents=True)
    (root / "primitives" / "ngrams").mkdir(parents=True)
    shutil.copyfile(REPO_ROOT / "primitives" / "SCHEMA.json", root / "primitives" / "SCHEMA.json")
    shutil.copyfile(REPO_ROOT / "frm_primitives.py", root / "frm_primitives.py")
    shutil.copyfile(REPO_ROOT / "README.md", root / "README.md")
    for dom in fp.DOMAIN_ORDER:
        (root / "primitives" / "domains" / f"{dom}.jsonl").write_text("", encoding="utf-8")
    (root / "primitives" / "ngrams" / "composed_ngrams.jsonl").write_text("", encoding="utf-8")
    fp.render_index(root)
    return root


def _run_cli(args: list[str], *, stdin_text: str | None = None) -> tuple[int, dict]:
    proc = subprocess.run(
        [sys.executable, "-B", "-W", "error", str(CLI_PATH), *args],
        input=stdin_text,
        capture_output=True,
        text=True,
    )
    data = json.loads(proc.stdout) if proc.stdout.strip().startswith("{") else {"raw": proc.stdout, "stderr": proc.stderr}
    return proc.returncode, data


class TestFrmPrimitivesLiveRepo(unittest.TestCase):
    def test_live_repo_validate_passes(self) -> None:
        code, rep = _run_cli(["validate", "--root", str(REPO_ROOT)])
        self.assertEqual(code, 0, rep)
        self.assertTrue(rep["passed"])
        self.assertEqual(rep["violations"], [])
        self.assertFalse(rep["certifies_zero_unknowns"])
        self.assertLessEqual(rep["primitives_file_count"], 12)
        self.assertGreaterEqual(rep["total_primitives"], 40)
        self.assertGreaterEqual(rep["total_verified_ngrams"], 10)
        for dom in fp.DOMAIN_ORDER:
            self.assertGreaterEqual(rep["domain_counts"][dom], 5, f"Domain {dom} underpopulated")
        for counter_name, val in rep["index_word_counts"].items():
            self.assertLessEqual(val, 400, f"INDEX.md {counter_name}={val} > 400")

    def test_live_query_and_candidates(self) -> None:
        code, rep = _run_cli(["query", "--root", str(REPO_ROOT), "--domain", "topology_geometry", "--include-ngrams"])
        self.assertEqual(code, 0, rep)
        self.assertGreaterEqual(rep["match_count"], 5)
        self.assertGreaterEqual(rep["ngram_match_count"], 1)

        code2, c2 = _run_cli(["ngram-candidates", "--root", str(REPO_ROOT), "--k", "2", "--limit", "10"])
        self.assertEqual(code2, 0, c2)
        self.assertGreater(c2["total_candidates"], 0)
        for item in c2["candidates"]:
            self.assertEqual(item["k"], 2)
            self.assertEqual(len(item["sequence"]), 2)
            self.assertEqual(item["seam_types"][0], item["io_types"]["in"])
            self.assertEqual(item["seam_types"][-1], item["io_types"]["out"])

        code3, c3 = _run_cli(["ngram-candidates", "--root", str(REPO_ROOT), "--k", "3", "--domain", "topology_geometry", "--limit", "5"])
        self.assertEqual(code3, 0, c3)
        self.assertGreater(c3["total_candidates"], 0)
        for item in c3["candidates"]:
            self.assertIn("topology_geometry", item["domains"])

    def test_live_export_topo_fragment_deterministic(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            out1 = Path(td) / "frag1.json"
            out2 = Path(td) / "frag2.json"
            c1, r1 = _run_cli(["export-topo-fragment", "--root", str(REPO_ROOT), "--out", str(out1)])
            c2, r2 = _run_cli(["export-topo-fragment", "--root", str(REPO_ROOT), "--out", str(out2)])
            self.assertEqual(c1, 0, r1)
            self.assertEqual(c2, 0, r2)
            self.assertEqual(r1["sha256"], r2["sha256"])
            self.assertEqual(out1.read_bytes(), out2.read_bytes())

            frag = json.loads(out1.read_text(encoding="utf-8"))
            self.assertEqual(frag["schema"], "atlas_topological_map_fragment/v1")
            self.assertFalse(frag["certifies_zero_unknowns"])
            cit_ids = {c["citation_id"] for c in frag["citations"]}
            node_ids = {n["node_id"] for n in frag["nodes"]}
            for node in frag["nodes"]:
                self.assertTrue(node["citation_ids"])
                for cid in node["citation_ids"]:
                    self.assertIn(cid, cit_ids)
                if node["kind"] == "open_tool":
                    self.assertIn("spdx_license", node)
            for edge in frag["edges"]:
                self.assertIn(edge["source"], node_ids)
                self.assertIn(edge["target"], node_ids)
                for cid in edge["citation_ids"]:
                    self.assertIn(cid, cit_ids)


class TestFrmPrimitivesAdversarial(unittest.TestCase):
    def setUp(self) -> None:
        self._td = tempfile.TemporaryDirectory()
        self.root = _init_sandbox(Path(self._td.name))

    def tearDown(self) -> None:
        self._td.cleanup()

    def test_monotonic_append_and_ngram_ratchet_happy_path(self) -> None:
        p1 = _make_sample_primitive(name="Stage A Freeze", in_type="raw_artifact_tree", out_type="hygiene_verified_bundle")
        p2 = _make_sample_primitive(name="Stage B Split Gate", in_type="hygiene_verified_bundle", out_type="paired_eval_outcomes")
        p3 = _make_sample_primitive(name="Stage C Holm Test", in_type="paired_eval_outcomes", out_type="multiplicity_verdict")

        c1, r1 = _run_cli(["append", "--root", str(self.root), "--domain", "verification_shrinking", "--record-json", "-"], stdin_text=json.dumps(p1))
        self.assertEqual(c1, 0, r1)
        self.assertEqual(r1["appended_id"], "PRM-VER-001")
        self.assertEqual(r1["prev_sha256"], "GENESIS")

        c2, r2 = _run_cli(["append", "--root", str(self.root), "--domain", "verification_shrinking", "--record-json", "-"], stdin_text=json.dumps(p2))
        self.assertEqual(c2, 0, r2)
        self.assertEqual(r2["appended_id"], "PRM-VER-002")
        self.assertEqual(r2["prev_sha256"], r1["record_sha256"])

        c3, r3 = _run_cli(["append", "--root", str(self.root), "--domain", "statistics_testing", "--record-json", "-"], stdin_text=json.dumps(p3))
        self.assertEqual(c3, 0, r3)
        self.assertEqual(r3["appended_id"], "PRM-STAT-001")

        # 2-gram candidate exists before append-ngram
        cc, rc = _run_cli(["ngram-candidates", "--root", str(self.root), "--k", "2"])
        self.assertEqual(cc, 0, rc)
        seqs = [x["sequence"] for x in rc["candidates"]]
        self.assertIn(["PRM-VER-001", "PRM-VER-002"], seqs)
        self.assertIn(["PRM-VER-002", "PRM-STAT-001"], seqs)

        ng2 = {
            "sequence": ["PRM-VER-001", "PRM-VER-002"],
            "name": "Freeze to Split Gate",
            "why_useful": "Chains source freeze directly into split disjointness.",
            "agent_hook": "frm_experiment_gate.py freeze-prelaunch -> split-disjointness",
            "centaur_hook": "Verify both gates exit 0 before training.",
            "survival_status": "SURVIVED_VERIFIED",
            "verification_receipt": "frm_tools_v03_release_20261214/SHA256SUMS.txt",
            "topo_anchors": ["ANCHOR:FRM:STAGE2_BREAK"],
        }
        cn, rn = _run_cli(["append-ngram", "--root", str(self.root), "--record-json", "-"], stdin_text=json.dumps(ng2))
        self.assertEqual(cn, 0, rn)
        self.assertEqual(rn["appended_id"], "NGRAM-001")

        # Now removed from ngram-candidates
        cc2, rc2 = _run_cli(["ngram-candidates", "--root", str(self.root), "--k", "2"])
        self.assertEqual(cc2, 0, rc2)
        self.assertNotIn(["PRM-VER-001", "PRM-VER-002"], [x["sequence"] for x in rc2["candidates"]])

        # Valid 3-gram
        ng3 = {
            "sequence": ["PRM-VER-001", "PRM-VER-002", "PRM-STAT-001"],
            "name": "Freeze to Split to Holm",
            "why_useful": "Chains freeze, split check, and Holm test end-to-end.",
            "agent_hook": "freeze-prelaunch -> split-disjointness -> evaluate-family",
            "centaur_hook": "Inspect final Holm verdict only if freeze and split checks pass.",
            "survival_status": "SURVIVED_VERIFIED",
            "verification_receipt": "frm_tools_v03_release_20261214/SHA256SUMS.txt",
            "topo_anchors": ["ANCHOR:FRM:STAGE4_DISCRIMINATE"],
        }
        cn3, rn3 = _run_cli(["append-ngram", "--root", str(self.root), "--record-json", "-"], stdin_text=json.dumps(ng3))
        self.assertEqual(cn3, 0, rn3)
        self.assertEqual(rn3["appended_id"], "NGRAM-002")

        cv, rv = _run_cli(["validate", "--root", str(self.root)])
        self.assertEqual(cv, 0, rv)

    def test_reject_why_useful_over_3_lines_or_over_280_chars(self) -> None:
        bad_lines = _make_sample_primitive(why_useful="L1\nL2\nL3\nL4")
        c1, r1 = _run_cli(["append", "--root", str(self.root), "--domain", "logic_reasoning", "--record-json", "-"], stdin_text=json.dumps(bad_lines))
        self.assertEqual(c1, 2)
        self.assertEqual(r1["violations"][0]["code"], "WHY_USEFUL_LINES_EXCEEDED")

        bad_chars = _make_sample_primitive(why_useful="x" * 281)
        c2, r2 = _run_cli(["append", "--root", str(self.root), "--domain", "logic_reasoning", "--record-json", "-"], stdin_text=json.dumps(bad_chars))
        self.assertEqual(c2, 2)
        self.assertEqual(r2["violations"][0]["code"], "WHY_USEFUL_CHARS_EXCEEDED")

        bad_blank = _make_sample_primitive(why_useful="Line one\n\nLine three")
        c3, r3 = _run_cli(["append", "--root", str(self.root), "--domain", "logic_reasoning", "--record-json", "-"], stdin_text=json.dumps(bad_blank))
        self.assertEqual(c3, 2)
        self.assertEqual(r3["violations"][0]["code"], "WHY_USEFUL_BLANK_LINE")

    def test_reject_missing_hooks_and_non_survived_status(self) -> None:
        no_agent = _make_sample_primitive(agent_hook="   ")
        c1, r1 = _run_cli(["append", "--root", str(self.root), "--domain", "logic_reasoning", "--record-json", "-"], stdin_text=json.dumps(no_agent))
        self.assertEqual(c1, 2)
        self.assertEqual(r1["violations"][0]["code"], "MISSING_OR_EMPTY_AGENT_HOOK")

        no_centaur = _make_sample_primitive(centaur_hook="")
        c2, r2 = _run_cli(["append", "--root", str(self.root), "--domain", "logic_reasoning", "--record-json", "-"], stdin_text=json.dumps(no_centaur))
        self.assertEqual(c2, 2)
        self.assertEqual(r2["violations"][0]["code"], "MISSING_OR_EMPTY_CENTAUR_HOOK")

        for bad_status in ("KILLED", "SPECULATIVE", "UNVERIFIED", ""):
            bad = _make_sample_primitive(survival_status=bad_status)
            c, r = _run_cli(["append", "--root", str(self.root), "--domain", "logic_reasoning", "--record-json", "-"], stdin_text=json.dumps(bad))
            self.assertEqual(c, 2)
            self.assertEqual(r["violations"][0]["code"], "INVALID_SURVIVAL_STATUS")

    def test_reject_type_mismatched_ngram(self) -> None:
        p1 = _make_sample_primitive(name="Graph Op", in_type="graph_or_point_cloud", out_type="topological_invariant_vector")
        p2 = _make_sample_primitive(name="Ledger Op", in_type="parsed_typed_record", out_type="ledger_state_receipt")
        self.assertEqual(_run_cli(["append", "--root", str(self.root), "--domain", "topology_geometry", "--record-json", "-"], stdin_text=json.dumps(p1))[0], 0)
        self.assertEqual(_run_cli(["append", "--root", str(self.root), "--domain", "logic_reasoning", "--record-json", "-"], stdin_text=json.dumps(p2))[0], 0)

        bad_ng = {
            "sequence": ["PRM-TOPO-001", "PRM-LOG-001"],
            "name": "Mismatched Seam",
            "why_useful": "Should fail because topological_invariant_vector != parsed_typed_record.",
            "agent_hook": "broken_chain",
            "centaur_hook": "Should never pass.",
            "survival_status": "SURVIVED_VERIFIED",
            "verification_receipt": "synthetic_test",
            "topo_anchors": ["ANCHOR:FRM:STAGE2_BREAK"],
        }
        c, r = _run_cli(["append-ngram", "--root", str(self.root), "--record-json", "-"], stdin_text=json.dumps(bad_ng))
        self.assertEqual(c, 2)
        self.assertEqual(r["violations"][0]["code"], "NGRAM_TYPE_SEAM_MISMATCH")

    def test_reject_tampered_hash_chain(self) -> None:
        p1 = _make_sample_primitive(name="Chain Row One")
        self.assertEqual(_run_cli(["append", "--root", str(self.root), "--domain", "audit_hygiene", "--record-json", "-"], stdin_text=json.dumps(p1))[0], 0)
        jpath = self.root / "primitives" / "domains" / "audit_hygiene.jsonl"
        rec = json.loads(jpath.read_text(encoding="utf-8").strip())
        rec["name"] = "Silently Tampered Name"
        jpath.write_text(json.dumps(rec, sort_keys=True, separators=(",", ":")) + "\n", encoding="utf-8")

        c, r = _run_cli(["validate", "--root", str(self.root)])
        self.assertEqual(c, 2)
        codes = {v["code"] for v in r["violations"]}
        self.assertIn("HASH_CHAIN_RECORD_MISMATCH", codes)

    def test_reject_leaks_home_path_and_blind_tokens(self) -> None:
        home_leak = "/" + "home/" + "alice/secret/pack.json"
        p_home = _make_sample_primitive(evidence_ref=home_leak)
        c1, r1 = _run_cli(["append", "--root", str(self.root), "--domain", "audit_hygiene", "--record-json", "-"], stdin_text=json.dumps(p_home))
        self.assertEqual(c1, 2)
        self.assertEqual(r1["violations"][0]["code"], "LEAK_UNIX_HOME_PATH")

        blind_tok = "blind" + "-" + "alley" + "/secret.json"
        p_blind = _make_sample_primitive(evidence_ref=blind_tok)
        c2, r2 = _run_cli(["append", "--root", str(self.root), "--domain", "audit_hygiene", "--record-json", "-"], stdin_text=json.dumps(p_blind))
        self.assertEqual(c2, 2)
        self.assertEqual(r2["violations"][0]["code"], "LEAK_BLIND_VAULT_TOKEN")

        blind_dir = "results/" + "blind_holdout/a.json"
        p_bdir = _make_sample_primitive(why_useful=f"Extracted from {blind_dir}.")
        c3, r3 = _run_cli(["append", "--root", str(self.root), "--domain", "audit_hygiene", "--record-json", "-"], stdin_text=json.dumps(p_bdir))
        self.assertEqual(c3, 2)
        self.assertEqual(r3["violations"][0]["code"], "LEAK_BLIND_DIR_REF")

    def test_reject_anti_sprawl_per_primitive_md_and_symlinks(self) -> None:
        # Per-primitive markdown forbidden
        sprawl_md = self.root / "primitives" / "PRM-STAT-001.md"
        sprawl_md.write_text("# Sprawl\n", encoding="utf-8")
        c1, r1 = _run_cli(["validate", "--root", str(self.root)])
        self.assertEqual(c1, 2)
        self.assertIn("PER_PRIMITIVE_MARKDOWN_FORBIDDEN", {v["code"] for v in r1["violations"]})
        sprawl_md.unlink()

        # Extra files pushing count > 12 rejected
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

        # Symlink forbidden
        sym = self.root / "primitives" / "sneaky_link"
        os.symlink(str(self.root / "README.md"), str(sym))
        c3, r3 = _run_cli(["validate", "--root", str(self.root)])
        self.assertEqual(c3, 2)
        self.assertIn("SYMLINK_FORBIDDEN", {v["code"] for v in r3["violations"]})
        sym.unlink()

    def test_reject_strict_json_attacks_and_duplicates(self) -> None:
        # Duplicate JSON key
        dup_json = '{"name":"A","name":"B"}'
        c1, r1 = _run_cli(["append", "--root", str(self.root), "--domain", "logic_reasoning", "--record-json", "-"], stdin_text=dup_json)
        self.assertEqual(c1, 2)
        self.assertEqual(r1["violations"][0]["code"], "DUPLICATE_JSON_KEY")

        # Depth > 64 bomb
        bomb = '{"a":' * 70 + '1' + '}' * 70
        c2, r2 = _run_cli(["append", "--root", str(self.root), "--domain", "logic_reasoning", "--record-json", "-"], stdin_text=bomb)
        self.assertEqual(c2, 2)
        self.assertEqual(r2["violations"][0]["code"], "JSON_DEPTH_EXCEEDED")

        # NaN constant
        nan_json = '{"name": NaN}'
        c3, r3 = _run_cli(["append", "--root", str(self.root), "--domain", "logic_reasoning", "--record-json", "-"], stdin_text=nan_json)
        self.assertEqual(c3, 2)
        self.assertEqual(r3["violations"][0]["code"], "NON_FINITE_JSON")

        # Duplicate primitive name across domains
        p = _make_sample_primitive(name="Unique Canonical Gate")
        self.assertEqual(_run_cli(["append", "--root", str(self.root), "--domain", "logic_reasoning", "--record-json", "-"], stdin_text=json.dumps(p))[0], 0)
        c4, r4 = _run_cli(["append", "--root", str(self.root), "--domain", "audit_hygiene", "--record-json", "-"], stdin_text=json.dumps(p))
        self.assertEqual(c4, 2)
        self.assertEqual(r4["violations"][0]["code"], "DUPLICATE_PRIMITIVE_NAME")

    def test_reject_out_of_sync_or_oversized_index(self) -> None:
        idx = self.root / "primitives" / "INDEX.md"
        idx.write_text("# Bloated\n\n" + ("word " * 420) + "\n- `certifies_zero_unknowns: false`\n", encoding="utf-8")
        c, r = _run_cli(["validate", "--root", str(self.root)])
        self.assertEqual(c, 2)
        codes = {v["code"] for v in r["violations"]}
        self.assertIn("INDEX_WORD_CAP_EXCEEDED", codes)
        self.assertIn("INDEX_OUT_OF_SYNC", codes)


if __name__ == "__main__":
    unittest.main()
