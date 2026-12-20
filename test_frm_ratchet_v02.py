#!/usr/bin/env python3
"""Comprehensive hostile acceptance & regression suite for frm_ratchet.py v0.2.

Covers every single row (AT-01..AT-11) of CODEX_FRM_RATCHET_V02_HOSTILE_SPEC.md
plus
dual-scope trust resolution, d=2000/d=10000 exact rational non-underflow,
certified outward
Stirling intervals, pluggable cryptographic verifiers, ancestor symlink
traversal, JSON budget
caps, and all four CLI subcommands.
"""
from __future__ import annotations

import concurrent.futures
import copy
import decimal
from fractions import Fraction
import hashlib
import io
import json
import os
from pathlib import Path
import resource
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
import frm_ratchet as fr


SHA_A = "a" * 64
SHA_B = "b" * 64
SHA_C = "c" * 64
SHA_D = "d" * 64
SHA_E = "e" * 64
SHA_F = "f" * 64


class DeterministicClock:
    """Represent deterministic clock state and behavior."""
    def __init__(self, start_sec: int = 0) -> None:
        """Initialize instance state."""
        self.sec = start_sec

    def __call__(self) -> str:
        """Invoke callable instance."""
        s = self.sec
        self.sec += 1
        hh, rem = divmod(s, 3600)
        mm, ss = divmod(rem, 60)
        return f"2026-12-13T{hh:02d}:{mm:02d}:{ss:02d}Z"


def make_plan(
    *,
    study_id: str = "study_01",
    family_id: str = "fam_01",
    attempt_id: str = "att_01",
    arms: list[str] | None = None,
    expected_n: int = 500,
    fresh_draw: bool = True,
    shared_control: bool = False,
    cluster_policy: str = "reject_repeats",
    method: str = "fixed_exact_mcnemar",
    peek_policy: str = "fixed_end",
    alpha_num: int = 1,
    alpha_den: int = 20,
    release_policy: dict | None = None,
    extra_invariants: list[dict] | None = None,
    gate_on_ratio: bool = False,
    min_ratio: float = 1.5,
    confirm_enabled: bool = True,
    sampling_frame_sha256: str = SHA_C,
    exact_cap: int | None = None,
    beyond_exact_policy: str | None = None,
    expected_unit_ids: list[str] | None = None,
    look_arms: list[str] | None = None,
) -> dict:
    """Build plan."""
    arms = arms or ["arm_1"]
    look_arms = look_arms or list(arms)
    design: dict = {
        "unit_kind": "independent_paired_item",
        "sampling_frame_sha256": sampling_frame_sha256,
        "acquisition_policy_sha256": SHA_D,
        "cluster_policy": cluster_policy,
        "weighting": "equal",
        "shared_control": shared_control,
    }
    if exact_cap is not None:
        design["exact_mcnemar_cap"] = exact_cap
    if beyond_exact_policy is not None:
        design["beyond_exact_policy"] = beyond_exact_policy
    if expected_unit_ids is not None:
        design["expected_unit_ids"] = expected_unit_ids

    rp = release_policy or {
        "alphabets": {
            "bin_bit": {"kind": "finite", "symbols": ["STOP", "CONTINUE"]}},
        "schedule": [],
        "extra_selection_choices": 1,
    }
    return {
        "schema": fr.SCHEMA_PLAN,
        "study_id": study_id,
        "family_id": family_id,
        "attempt_id": attempt_id,
        "arms": arms,
        "control_id": "arm0_control",
        "protocol_sha256": SHA_A,
        "model_sha256_by_arm": {a: fr.sha256_bytes(f"model:{a}".encode())
        for a in arms},
        "scorer_sha256": SHA_B,
        "design": design,
        "looks": [{
            "look_id": "look_1",
            "arms": look_arms,
            "method": method,
            "expected_n": expected_n,
            "order": 1,
            "alpha_num": alpha_num,
            "alpha_den": alpha_den,
            "peek_policy": peek_policy,
            "fresh_draw": fresh_draw,
        }],
        "release_policy": rp,
        "invariants": {
            "max_side_effect_drift": 0.05,
            "max_null_toggle_diff": 0.0,
            "min_pos_neg_ratio": min_ratio,
            "gate_on_pos_neg_ratio": gate_on_ratio,
            "extra_invariants": extra_invariants or [],
        },
        "confirm_slot": {
            "enabled": confirm_enabled,
            "min_independent_units": 500,
            "max_alpha_num": 1,
            "max_alpha_den": 20,
        },
    }


def make_pairs(
    arm_id: str,
    n: int,
    pos: int,
    neg: int,
    *,
    cluster_mod: int | None = None,
    discordant_order: list[int] | None = None,
    control_offset: int = 0,
) -> list[dict]:
    """Build pairs."""
    rows = []
    if discordant_order is not None:
        assert len(discordant_order) <= n
        seq = 1
        for sign in discordant_order:
            ctrl, trt = (0, 1) if sign == 1 else (1, 0)
            cid = f"c_{(seq - 1) % cluster_mod}" if cluster_mod else f"c_{seq}"
            rows.append({
                "arm_id": arm_id, "unit_id": f"u_{seq:05d}", "cluster_id": cid,
                "acquisition_seq": seq, "control": ctrl, "treated": trt,
            })
            seq += 1
        while seq <= n:
            cid = f"c_{(seq - 1) % cluster_mod}" if cluster_mod else f"c_{seq}"
            rows.append({
                "arm_id": arm_id, "unit_id": f"u_{seq:05d}", "cluster_id": cid,
                "acquisition_seq": seq, "control": 0, "treated": 0,
            })
            seq += 1
        return rows

    for i in range(n):
        if i < pos:
            ctrl, trt = 0, 1
        elif i < pos + neg:
            ctrl, trt = 1, 0
        else:
            ctrl = (i + control_offset) % 2
            trt = ctrl
        cid = f"c_{i % cluster_mod}" if cluster_mod else f"c_{i + 1}"
        rows.append({
            "arm_id": arm_id, "unit_id": f"u_{i + 1:05d}", "cluster_id": cid,
            "acquisition_seq": i + 1, "control": ctrl, "treated": trt,
        })
    return rows


def make_batch(
    plan: dict,
    pairs: list[dict],
    *,
    plan_bytes: bytes | None = None,
    look_id: str = "look_1",
    peek_mode: str = "fixed_end",
    drift_by_arm: dict[str, float] | None = None,
    toggle_by_arm: dict[str, float] | None = None,
    extra_meas: list[dict] | None = None,
    acquisition_receipt: dict | None = None,
) -> dict:
    """Build batch."""
    p_sha = fr.sha256_bytes(plan_bytes if plan_bytes is not None
        else fr.canonical_json_bytes(plan))
    lk = next(x for x in plan["looks"] if x["look_id"] == look_id)
    meas = []
    for aid in lk["arms"]:
        meas.append({
            "arm_id": aid, "metric_id": "side_effect_drift",
            "value": (drift_by_arm or {}).get(aid, 0.0),
            "evidence_sha256": SHA_E,
        })
        meas.append({
            "arm_id": aid, "metric_id": "null_toggle_diff",
            "value": (toggle_by_arm or {}).get(aid, 0.0),
            "evidence_sha256": SHA_F,
        })
    if extra_meas:
        meas.extend(extra_meas)
    return {
        "schema": fr.SCHEMA_BATCH,
        "study_id": plan["study_id"],
        "attempt_id": plan["attempt_id"],
        "look_id": look_id,
        "plan_sha256": p_sha,
        "scorer_sha256": plan["scorer_sha256"],
        "model_sha256_by_arm": {a: plan["model_sha256_by_arm"][a] for a
        in lk["arms"]},
        "peek_mode": peek_mode,
        "acquisition_receipt": acquisition_receipt,
        "pairs": pairs,
        "invariant_measurements": meas,
    }


def make_witness_and_trust(signer_id: str = "ext_witness_1",
    key: bytes = b"super-secret-witness-key-32bytes"):
    """Build witness and trust."""
    w = fr.InMemoryWitness(signer_id=signer_id, hmac_key=key,
        clock=DeterministicClock())
    t = fr.TrustPolicy(trusted_signers=frozenset({signer_id}),
        hmac_keys={signer_id: key})
    return w, t


class TestFRMRatchetV02Acceptance(unittest.TestCase):
    # ---- AT-01: Two early transcripts differing in numeric results, same
    # allowed release bit ----
    """Tests for FRM ratchet v0.2 acceptance."""
    def test_at01_selector_release_indistinguishability_and_private_replay(
        self,
    ) -> None:
        """Verify AT-01 selector release indistinguishability and private."""
        rp = {
            "alphabets": {
                "gate_bit": {"kind": "finite",
                "symbols": ["STOP", "CONTINUE"]}},
            "schedule": [
                {"look_id": "look_1", "alphabet_id": "gate_bit", "count": 1}],
            "extra_selection_choices": 1,
        }
        plan = make_plan(expected_n=60, fresh_draw=False, release_policy=rp)
        w1, _ = make_witness_and_trust()
        w2, _ = make_witness_and_trust()
        f1 = fr.register_study(plan, registry=w1)
        f2 = fr.register_study(plan, registry=w2)
        res1 = fr.evaluate_family(plan,
            make_batch(plan, make_pairs("arm_1", 60, 25, 4)))
        res2 = fr.evaluate_family(plan,
            make_batch(plan, make_pairs("arm_1", 60, 48, 1)))
        self.assertNotEqual(res1["arms"]["arm_1"]["net_delta"],
            res2["arms"]["arm_1"]["net_delta"])

        msg = {
            "schema": fr.SCHEMA_RELEASE, "study_id": plan["study_id"],
            "attempt_id": plan["attempt_id"],
            "look_id": "look_1", "alphabet_id": "gate_bit",
            "symbol": "CONTINUE",
        }
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            s1, p1 = root / "sel1", root / "priv1"
            s2, p2 = root / "sel2", root / "priv2"
            s_stop = root / "sel_stop"
            r1 = fr.record_release(f1, msg, registry=w1, plan=plan,
                slot_index=0, selector_dir=s1, private_dir=p1,
                private_record=res1)
            r2 = fr.record_release(f2, msg, registry=w2, plan=plan,
                slot_index=0, selector_dir=s2, private_dir=p2,
                private_record=res2)
            # Identical filenames, byte length, digest, and exact bytes for
            # selector!
            self.assertEqual([x.name for x in s1.iterdir()],
                [x.name for x in s2.iterdir()])
            self.assertEqual(r1["selector_filename"], r2["selector_filename"])
            self.assertEqual(r1["selector_bytes_len"],
                r2["selector_bytes_len"])
            self.assertEqual(r1["selector_sha256"], r2["selector_sha256"])
            self.assertEqual((s1 / r1["selector_filename"]).read_bytes(),
                (s2 / r2["selector_filename"]).read_bytes())
            # Even STOP vs CONTINUE must have identical constant byte length
            # (fresh witness since count=1)!
            w3, _ = make_witness_and_trust()
            f3 = fr.register_study(plan, registry=w3)
            msg_stop = {**msg, "symbol": "STOP"}
            r_stop = fr.record_release(f3, msg_stop, registry=w3, plan=plan,
                slot_index=0, selector_dir=s_stop)
            self.assertEqual(r_stop["selector_bytes_len"],
                r1["selector_bytes_len"])
            # Private records remain completely isolated and replay
            # independently after lock
            priv1 = fr.strict_json_loads(fr.safe_read_bytes(
                p1 / "private_0000.json"))
            priv2 = fr.strict_json_loads(fr.safe_read_bytes(
                p2 / "private_0000.json"))
            self.assertTrue(fr.strict_json_equal(priv1, res1))
            self.assertTrue(fr.strict_json_equal(priv2, res2))

    # ---- AT-02: Four arm bits released -> 16 messages (4 bits); unbounded
    # free-text disables adaptive ----
    def test_at02_four_arm_bits_and_unbounded_free_text_channel(self) -> None:
        """Verify AT-02 four arm bits and unbounded free text channel."""
        rp_4bits = {
            "alphabets": {
                "arm_bit": {"kind": "finite", "symbols": ["0", "1"]}},
            "schedule": [
                {"look_id": "look_1", "alphabet_id": "arm_bit", "count": 4}],
            "extra_selection_choices": 1,
        }
        plan_4 = make_plan(arms=["a1", "a2", "a3", "a4"], expected_n=50,
            fresh_draw=False, release_policy=rp_4bits)
        pairs_4 = sum((make_pairs(a, 50, 35, 2) for a in plan_4["arms"]), [])
        res_4 = fr.evaluate_family(plan_4, make_batch(plan_4, pairs_4))
        self.assertEqual(res_4["transcript_support_size"], 16)
        self.assertEqual(res_4["information_bound_bits"], 4.0)

        rp_free = {
            "alphabets": {"notes": {"kind": "unbounded_free_text"}},
            "schedule": [
                {"look_id": "look_1", "alphabet_id": "notes", "count": 1}],
            "extra_selection_choices": 1,
        }
        plan_free = make_plan(expected_n=100, fresh_draw=False,
            release_policy=rp_free)
        res_free = fr.evaluate_family(plan_free,
            make_batch(plan_free, make_pairs("arm_1", 100, 90, 0)))
        self.assertIsNone(res_free["information_bound_bits"])
        self.assertIsNone(res_free["transcript_support_size"])
        ar = res_free["arms"]["arm_1"]
        self.assertEqual(ar["verdict"], "EXPLORATORY_UNBOUNDED_CHANNEL")
        self.assertEqual(ar["bucket"], "QA_NON_CONFIRMATORY")
        self.assertTrue(ar[
            "expected_bias_bound"]["adaptive_inference_disabled"])
        self.assertIsNone(ar["expected_bias_bound"]["bound"])

    # ---- AT-03: 600 rows across 10 repeated cluster templates & unknown unit
    # IDs & legacy descriptive ----
    def test_at03_clustered_600_rows_unknown_units_and_legacy_descriptive(
        self,
    ) -> None:
        """Verify AT-03 clustered 600 rows unknown units and legacy."""
        plan = make_plan(expected_n=600, fresh_draw=True)
        # 600 rows labeled by only 10 repeated templates (cluster_mod=10)
        pairs_clustered = make_pairs("arm_1", 600, 600, 0, cluster_mod=10)
        batch = make_batch(plan, pairs_clustered)
        w, t = make_witness_and_trust()
        fr.register_study(plan, registry=w)
        acq = w.record_acquisition(
            plan["study_id"], plan["attempt_id"], "look_1",
            fr.acquisition_digest(batch,
            plan["design"]["sampling_frame_sha256"]),
            sampling_frame_sha256=plan["design"]["sampling_frame_sha256"],
            fresh_draw=True,
        )
        batch["acquisition_receipt"] = acq
        hist = fr.VerifiedHistory.from_receipts(w.receipts_for_study(
            plan["study_id"]), trust=t, study_id=plan["study_id"],
            checkpoint=w.checkpoint(plan["study_id"]))
        res = fr.evaluate_family(plan, batch, history=hist)
        ar = res["arms"]["arm_1"]
        self.assertEqual(ar["raw_unit_count"], 600)
        self.assertEqual(ar["independent_cluster_count"], 10)
        self.assertEqual(ar["independent_unit_count"], 10)
        self.assertEqual(ar["verdict"], "REJECTED_CLUSTERED_UNITS")
        self.assertEqual(ar["bucket"], "QA_NON_CONFIRMATORY")
        self.assertNotEqual(ar["verdict"], "PASS_CONFIRMED_RELEASE")

        # Unknown unit ID ("unknown") rejected
        bad_pairs = make_pairs("arm_1", 10, 10, 0)
        bad_pairs[0]["unit_id"] = "unknown"
        plan_10 = make_plan(expected_n=10, fresh_draw=False)
        with self.assertRaises(fr.ProvenanceError) as ctx:
            fr.evaluate_family(plan_10, make_batch(plan_10, bad_pairs))
        self.assertEqual(ctx.exception.code, "UNKNOWN_UNIT_ID")

        # Unknown unit ID outside frozen expected_unit_ids rejected
        plan_eu = make_plan(expected_n=2, fresh_draw=False,
            expected_unit_ids=["u_00001", "u_00002"])
        p_eu = make_pairs("arm_1", 2, 2, 0)
        p_eu[1]["unit_id"] = "u_99999"
        with self.assertRaises(fr.ProvenanceError) as ctx2:
            fr.evaluate_family(plan_eu, make_batch(plan_eu, p_eu))
        self.assertEqual(ctx2.exception.code, "UNKNOWN_UNIT_ID")

        # Summary-count legacy mode strictly descriptive_only
        leg = fr.legacy_describe(600, 600, 0)
        self.assertEqual(leg["mode"], "descriptive_only")
        self.assertEqual(leg["verdict"], "DESCRIPTIVE_ONLY")
        self.assertFalse(leg["inferential_confirmation_allowed"])

    # ---- AT-04: Shared-control parity failure rejects width-1 with no silent
    # fallback ----
    def test_at04_shared_control_parity_and_width_enforcement(self) -> None:
        """Verify AT-04 shared control parity and width enforcement."""
        plan_sc = make_plan(arms=["arm_1", "arm_2"], expected_n=20,
            fresh_draw=False, shared_control=True)
        p1 = make_pairs("arm_1", 20, 15, 0)
        p2 = make_pairs("arm_2", 20, 15, 0)
        # Positive control: identical unit_ids and control outcomes -> width 1
        res_ok = fr.evaluate_family(plan_sc, make_batch(plan_sc, p1 + p2))
        self.assertEqual(res_ok["dependence_scope"],
            "width_1_verified_shared_control")
        self.assertEqual(res_ok[
            "arms"]["arm_1"]["expected_bias_bound"]["width"], 1)

        # Flip one control outcome in arm_2 -> MUST reject (no silent fallback
        # to width 2!)
        p2_diff_ctrl = copy.deepcopy(p2)
        p2_diff_ctrl[0]["control"] = 1 - p2_diff_ctrl[0]["control"]
        with self.assertRaises(fr.ProvenanceError) as ctx1:
            fr.evaluate_family(plan_sc, make_batch(plan_sc, p1 + p2_diff_ctrl))
        self.assertEqual(ctx1.exception.code, "SHARED_CONTROL_PARITY_FAILED")

        # Different unit_id set in arm_2 -> MUST reject!
        p2_diff_unit = copy.deepcopy(p2)
        p2_diff_unit[0]["unit_id"] = "u_other"
        with self.assertRaises(fr.ProvenanceError) as ctx2:
            fr.evaluate_family(plan_sc, make_batch(plan_sc, p1 + p2_diff_unit))
        self.assertEqual(ctx2.exception.code, "SHARED_CONTROL_PARITY_FAILED")

        # Default shared_control=False -> width 2
        plan_w2 = make_plan(arms=["arm_1", "arm_2"], expected_n=20,
            fresh_draw=False, shared_control=False)
        res_w2 = fr.evaluate_family(plan_w2,
            make_batch(plan_w2, p1 + p2_diff_ctrl))
        self.assertEqual(res_w2["dependence_scope"],
            "width_2_paired_difference")
        self.assertEqual(res_w2[
            "arms"]["arm_1"]["expected_bias_bound"]["width"], 2)

    # ---- AT-05: Missing drift/toggle, absent/mismatched scorer, changed
    # artifact; explicit zero passes ----
    def test_at05_mandatory_invariants_pinned_artifacts_and_explicit_zero(
        self,
    ) -> None:
        """Verify AT-05 mandatory invariants pinned artifacts and explicit."""
        plan = make_plan(expected_n=30, fresh_draw=False,
            extra_invariants=[{"metric_id": "latency_drift", "max_abs": 0.1}])
        pairs = make_pairs("arm_1", 30, 25, 0)
        extra_ok = [{"arm_id": "arm_1", "metric_id": "latency_drift",
            "value": 0.0, "evidence_sha256": SHA_A}]
        # Explicit measured 0.0 with valid evidence_sha256 passes!
        res_ok = fr.evaluate_family(plan,
            make_batch(plan, pairs, extra_meas=extra_ok))
        self.assertEqual(res_ok["arms"]["arm_1"]["verdict"], "PASS_LOCAL_ONLY")

        # Missing side_effect_drift -> fail before ranking
        b_no_drift = make_batch(plan, pairs, extra_meas=extra_ok)
        b_no_drift["invariant_measurements"] = [m for m
            in b_no_drift["invariant_measurements"] if m["metric_id"]
            != "side_effect_drift"]
        with self.assertRaises(fr.ProvenanceError) as c1:
            fr.evaluate_family(plan, b_no_drift)
        self.assertEqual(c1.exception.code, "MISSING_MANDATORY_INVARIANT")

        # Missing null_toggle_diff -> fail before ranking
        b_no_tog = make_batch(plan, pairs, extra_meas=extra_ok)
        b_no_tog["invariant_measurements"] = [m for m
            in b_no_tog["invariant_measurements"] if m["metric_id"]
            != "null_toggle_diff"]
        with self.assertRaises(fr.ProvenanceError) as c2:
            fr.evaluate_family(plan, b_no_tog)
        self.assertEqual(c2.exception.code, "MISSING_MANDATORY_INVARIANT")

        # Missing extra plan-declared invariant -> fail
        with self.assertRaises(fr.ProvenanceError) as c3:
            fr.evaluate_family(plan, make_batch(plan, pairs))
        self.assertEqual(c3.exception.code, "MISSING_MANDATORY_INVARIANT")

        # Mismatched scorer_sha256 -> fail before ranking
        b_bad_scorer = make_batch(plan, pairs, extra_meas=extra_ok)
        b_bad_scorer["scorer_sha256"] = "1" * 64
        with self.assertRaises(fr.ProvenanceError) as c4:
            fr.evaluate_family(plan, b_bad_scorer)
        self.assertEqual(c4.exception.code, "SCORER_SHA256_MISMATCH")

        # Changed scored model artifact -> fail before ranking
        b_bad_model = make_batch(plan, pairs, extra_meas=extra_ok)
        b_bad_model["model_sha256_by_arm"]["arm_1"] = "2" * 64
        with self.assertRaises(fr.ProvenanceError) as c5:
            fr.evaluate_family(plan, b_bad_model)
        self.assertEqual(c5.exception.code, "MODEL_ARTIFACT_SHA256_MISMATCH")

        # Frozen flip-ratio gate works when enabled
        plan_ratio = make_plan(expected_n=40, fresh_draw=False,
            gate_on_ratio=True, min_ratio=3.0)
        res_ratio = fr.evaluate_family(plan_ratio,
            make_batch(plan_ratio, make_pairs("arm_1", 40, 24, 10)))
        self.assertEqual(res_ratio["arms"]["arm_1"]["verdict"],
            "FAIL_INVARIANT")
        self.assertIn("POS_NEG_RATIO_BELOW_GATE",
            res_ratio["arms"]["arm_1"]["reasons"])

    # ---- AT-06: Duplicate look, another fresh attempt, reused holdout,
    # post-acq freeze, idempotent replay ----
    def test_at06_registry_anti_reuse_ordering_and_idempotent_replay(
        self,
    ) -> None:
        """Verify AT-06 registry anti reuse ordering and idempotent replay."""
        w, _ = make_witness_and_trust()
        plan1 = make_plan(attempt_id="att_1", expected_n=500, fresh_draw=True,
            sampling_frame_sha256=SHA_C)
        f1 = fr.register_study(plan1, registry=w)
        # Idempotent replay returns exact original receipt without growing log
        f1_again = fr.register_study(plan1, registry=w)
        self.assertEqual(f1, f1_again)
        self.assertEqual(len(w.receipts_for_study(plan1["study_id"])), 2)

        acq1 = w.record_acquisition("study_01", "att_1", "look_1", SHA_A,
            sampling_frame_sha256=SHA_C, fresh_draw=True)
        # Idempotent replay of acquisition returns exact original receipt
        self.assertEqual(acq1,
            w.record_acquisition("study_01", "att_1", "look_1", SHA_A,
            sampling_frame_sha256=SHA_C, fresh_draw=True))

        # Duplicate look with different acquisition hash -> DUPLICATE_LOOK
        with self.assertRaises(fr.RegistryError) as c_dup:
            w.record_acquisition("study_01", "att_1", "look_1", SHA_B,
                sampling_frame_sha256=SHA_C, fresh_draw=True)
        self.assertEqual(c_dup.exception.code, "DUPLICATE_LOOK")

        # Post-acquisition freeze with modified plan -> POST_ACQUISITION_FREEZE
        plan1_mod = copy.deepcopy(plan1)
        plan1_mod["protocol_sha256"] = SHA_F
        with self.assertRaises(fr.RegistryError) as c_post:
            fr.register_study(plan1_mod, registry=w)
        self.assertEqual(c_post.exception.code, "POST_ACQUISITION_FREEZE")

        # Second fresh attempt on same study -> DUPLICATE_FRESH_ATTEMPT
        plan2 = make_plan(attempt_id="att_2", expected_n=500, fresh_draw=True,
            sampling_frame_sha256="9" * 64)
        with self.assertRaises(fr.RegistryError) as c_fresh:
            fr.register_study(plan2, registry=w)
        self.assertEqual(c_fresh.exception.code, "DUPLICATE_FRESH_ATTEMPT")

        # Reused holdout across exploratory then fresh draw -> REUSED_HOLDOUT
        w2, _ = make_witness_and_trust()
        p_exp = make_plan(study_id="study_holdout", attempt_id="att_exp",
            expected_n=50, fresh_draw=False, sampling_frame_sha256=SHA_C)
        fr.register_study(p_exp, registry=w2)
        w2.record_acquisition("study_holdout", "att_exp", "look_1", SHA_A,
            sampling_frame_sha256=SHA_C, fresh_draw=False)
        p_fresh_reuse = make_plan(study_id="study_holdout",
            attempt_id="att_fresh", expected_n=500, fresh_draw=True,
            sampling_frame_sha256=SHA_C)
        with self.assertRaises(fr.RegistryError) as c_reuse:
            fr.register_study(p_fresh_reuse, registry=w2)
        self.assertEqual(c_reuse.exception.code, "REUSED_HOLDOUT")

        # Acquire before freeze -> ACQUIRE_BEFORE_FREEZE
        w3, _ = make_witness_and_trust()
        with self.assertRaises(fr.RegistryError) as c_bef:
            w3.record_acquisition("s3", "a3", "look_1", SHA_A,
                sampling_frame_sha256=SHA_C, fresh_draw=False)
        self.assertEqual(c_bef.exception.code, "ACQUIRE_BEFORE_FREEZE")

    # ---- AT-07: Sequential order sensitivity, out-of-order provenance
    # rejection, peek_mode mismatch ----
    def test_at07_sequential_order_provenance_and_peek_mode_parity(
        self,
    ) -> None:
        """Verify AT-07 sequential order provenance and peek mode parity."""
        plan_seq = make_plan(
            expected_n=50, fresh_draw=False,
            method="sequential_martingale_bet",
            peek_policy="sequential_witnessed",
        )
        # Same totals (25 pos, 25 neg): 25 ones then 25 zeros rejects;
        # alternating does NOT reject
        streak_pairs = make_pairs("arm_1", 50, 25, 25,
            discordant_order=[1] * 25 + [0] * 25)
        alt_pairs = make_pairs("arm_1", 50, 25, 25,
            discordant_order=[1, 0] * 25)
        ev_streak = fr.martingale_bet_evalue([1] * 25 + [0] * 25,
            alpha=Fraction(1, 20))
        ev_alt = fr.martingale_bet_evalue([1, 0] * 25, alpha=Fraction(1, 20))
        self.assertTrue(ev_streak["rejects_null"])
        self.assertFalse(ev_alt["rejects_null"])

        # Out-of-order acquisition_seq rejects BEFORE computing e-process
        ooo_pairs = copy.deepcopy(streak_pairs)
        ooo_pairs[1], ooo_pairs[2] = ooo_pairs[2], ooo_pairs[1]
        with mock.patch.object(fr, "martingale_bet_evalue",
            side_effect=AssertionError("must not compute e-process")):
            with self.assertRaises(fr.ProvenanceError) as c_ooo:
                fr.evaluate_family(plan_seq,
                    make_batch(plan_seq, ooo_pairs,
                    peek_mode="sequential_witnessed"))
            self.assertEqual(c_ooo.exception.code,
                "OUT_OF_ORDER_ACQUISITION_SEQ")

            # Peek mode inconsistent with plan rejects BEFORE computing
            # e-process
            with self.assertRaises(fr.ProvenanceError) as c_peek:
                fr.evaluate_family(plan_seq,
                    make_batch(plan_seq, alt_pairs, peek_mode="fixed_end"))
            self.assertEqual(c_peek.exception.code, "PEEK_MODE_MISMATCH")

        # Witnessed order mismatch: witness signed alt_pairs, caller supplies
        # streak_pairs -> rejected before e-process!
        w, t = make_witness_and_trust()
        fr.register_study(plan_seq, registry=w)
        b_alt = make_batch(plan_seq, alt_pairs,
            peek_mode="sequential_witnessed")
        w.record_acquisition(
            plan_seq["study_id"], plan_seq["attempt_id"], "look_1",
            fr.acquisition_digest(b_alt,
            plan_seq["design"]["sampling_frame_sha256"]),
            sampling_frame_sha256=plan_seq["design"]["sampling_frame_sha256"],
            fresh_draw=False,
        )
        hist = fr.VerifiedHistory.from_receipts(w.receipts_for_study(
            plan_seq["study_id"]), trust=t, study_id=plan_seq["study_id"],
            checkpoint=w.checkpoint(plan_seq["study_id"]))
        with mock.patch.object(fr, "martingale_bet_evalue",
            side_effect=AssertionError("must not compute e-process")):
            with self.assertRaises(fr.RegistryError) as c_wit:
                fr.evaluate_family(plan_seq,
                    make_batch(plan_seq, streak_pairs,
                    peek_mode="sequential_witnessed"), history=hist)
            self.assertEqual(c_wit.exception.code,
                "ACQUISITION_NOT_WITNESSED_AFTER_FREEZE")

    # ---- AT-08: Caller-supplied Holm override or nonmember arm rejected; full
    # locked family ranking ----
    def test_at08_no_holm_override_backdoor_and_full_family_ranking(
        self,
    ) -> None:
        """Verify AT-08 no Holm override backdoor and full family ranking."""
        plan = make_plan(arms=["arm_1", "arm_2", "arm_3", "arm_4"],
            expected_n=20, fresh_draw=False, alpha_num=1, alpha_den=20)
        pairs = sum((make_pairs(a, 20, 15, 0) for a in plan["arms"]), [])
        # Caller-supplied Holm override keys rejected by closed schema
        for bad_key in ("holm_threshold", "holm_rejected",
            "holm_cutoff_override", "holm_sig_override"):
            b = make_batch(plan, pairs)
            b[bad_key] = (
                0.05 if "sig" not in bad_key and "rej" not in bad_key else True
            )
            with self.assertRaises(fr.SchemaError) as ctx:
                fr.evaluate_family(plan, b)
            self.assertEqual(ctx.exception.code, "UNKNOWN_SCHEMA_KEY")

        # Nonmember arm rejected
        b_non = make_batch(plan, pairs)
        b_non["pairs"].append({
            "arm_id": "rogue_arm", "unit_id": "u_999", "cluster_id": "c_999",
            "acquisition_seq": 999, "control": 0, "treated": 1,
        })
        with self.assertRaises(fr.SchemaError) as c_non:
            fr.evaluate_family(plan, b_non)
        self.assertEqual(c_non.exception.code, "NONMEMBER_ARM")

        # Full locked family ranking: 4 arms in plan, only 2 in look ->
        # denominator MUST stay m=4 (never shrinks to 2!)
        plan_sub = make_plan(
            arms=["arm_1", "arm_2", "arm_3", "arm_4"],
            look_arms=["arm_1", "arm_2"],
            expected_n=20, fresh_draw=False, alpha_num=1, alpha_den=20,
        )
        p_sub = make_pairs("arm_1", 20, 14, 0) + make_pairs("arm_2", 20, 8, 1)
        res_sub = fr.evaluate_family(plan_sub, make_batch(plan_sub, p_sub))
        self.assertEqual(res_sub["full_family_size"], 4)
        # Rank 0 cutoff = (1/20)/4 = 1/80; Rank 1 cutoff = (1/20)/3 = 1/60
        self.assertEqual(res_sub["arms"]["arm_1"]["holm"]["cutoff"],
            {"numerator": "1", "denominator": "80"})
        self.assertEqual(res_sub["arms"]["arm_2"]["holm"]["cutoff"],
            {"numerator": "1", "denominator": "60"})
        self.assertTrue(res_sub["arms"]["arm_1"]["holm"]["significant"])
        self.assertFalse(res_sub["arms"]["arm_2"]["holm"]["significant"])

    # ---- AT-09: Sub-float64 exact rational tails (d=2000, d=10000), exact <=
    # tie, d=2001 unsupported, certified interval ----
    def test_at09_exact_rational_non_underflow_ties_and_certified_intervals(
        self,
    ) -> None:
        # 1. d=2000 all-positive: exact 2^-1999 (never float64 0.0!)
        """Verify AT-09 exact rational non underflow ties and certified."""
        t2000 = fr.mcnemar_tail(2000, 0)
        self.assertEqual(t2000["kind"], "exact_rational")
        self.assertEqual(t2000["numerator"], "1")
        self.assertEqual(t2000["denominator"], str(1 << 1999))
        self.assertTrue(t2000["positive"])

        # 2. d=10_000 all-positive AND balanced-offset exact rational
        t10000 = fr.mcnemar_tail(10_000, 0)
        self.assertEqual(t10000["kind"], "exact_rational")
        self.assertEqual(t10000["numerator"], "1")
        self.assertEqual(t10000["denominator"], str(1 << 9999))
        t10k_mid = fr.mcnemar_tail(5150, 4850)
        self.assertEqual(t10k_mid["kind"], "exact_rational")
        self.assertTrue(int(t10k_mid["numerator"]) > 0)
        self.assertEqual(fr.compare_tail_to_rational(t10k_mid,
            Fraction(1, 20)), "reject")

        # 3. Exact cutoff tie: d=6, pos=6, neg=0 -> exact p = 1/32
        t6 = fr.mcnemar_tail(6, 0)
        self.assertEqual((t6["numerator"], t6["denominator"]), ("1", "32"))
        self.assertEqual(fr.compare_tail_to_rational(t6, Fraction(1, 32)),
            "reject")
        # Strictly below by 10^-30 (identical in binary64!) -> MUST
        # fail_to_reject!
        tiny_below = Fraction(1, 32) - Fraction(1, 10**30)
        # float64 collapses them!
        self.assertEqual(float(tiny_below), 1.0 / 32.0)
        self.assertEqual(fr.compare_tail_to_rational(t6, tiny_below),
            "fail_to_reject")

        # 4. d=2001 without certified method (exact_cap=2000,
        # policy=unsupported)
        t2001 = fr.mcnemar_tail(2001, 0, exact_cap=2000,
            beyond_exact_policy="unsupported")
        self.assertEqual(t2001["kind"], "unsupported")
        self.assertEqual(t2001["inference_status"],
            "unsupported_beyond_exact_bound")
        self.assertEqual(fr.compare_tail_to_rational(t2001, Fraction(1, 20)),
            "unsupported_beyond_exact_bound")

        # End-to-end plan boundary test at d=2001 unsupported
        plan_2001 = make_plan(expected_n=2001, fresh_draw=False,
            exact_cap=2000, beyond_exact_policy="unsupported")
        res_2001 = fr.evaluate_family(plan_2001,
            make_batch(plan_2001, make_pairs("arm_1", 2001, 2001, 0)))
        self.assertEqual(res_2001["arms"]["arm_1"]["verdict"],
            "UNSUPPORTED_BEYOND_EXACT_BOUND")
        self.assertEqual(res_2001["arms"]["arm_1"]["bucket"],
            "QA_NON_CONFIRMATORY")

        # 5. Certified outward interval soundness check against exact rational
        # across regimes
        for pos, neg in ((500, 0), (500, 200), (1200, 1000), (5100, 4900)):
            exact = fr.mcnemar_tail(pos, neg, exact_cap=10_000)
            iv = fr.mcnemar_tail(pos, neg, exact_cap=10,
                beyond_exact_policy="certified_interval")
            self.assertEqual(iv["kind"], "certified_interval")
            self.assertTrue(iv["positive"])
            with decimal.localcontext() as ctx:
                ctx.prec = 60
                p_ex = decimal.Decimal(exact[
                    "numerator"]) / decimal.Decimal(exact["denominator"])
                p_lo = decimal.Decimal(iv["p_lo"])
                p_hi = decimal.Decimal(iv["p_hi"])
                self.assertGreater(p_lo, decimal.Decimal(0))
                self.assertLessEqual(p_lo, p_ex)
                self.assertLessEqual(p_ex, p_hi)

        # 6. d=20_000 all-positive stays strictly positive (never underflows to
        # 0.0!)
        iv_20k = fr.mcnemar_tail(20_000, 0)
        self.assertEqual(iv_20k["kind"], "certified_interval")
        self.assertTrue(iv_20k["positive"])
        self.assertGreater(decimal.Decimal(iv_20k["p_lo"]), decimal.Decimal(0))
        self.assertEqual(fr.compare_tail_to_rational(iv_20k, Fraction(1, 20)),
            "reject")

        # 7. Straddling interval NEVER rejects!
        iv_straddle = fr.mcnemar_tail(10_500, 10_000)
        # Construct an artificial straddling cutoff right at the midpoint of
        # [p_lo, p_hi]
        mid_log = (decimal.Decimal(iv_straddle["log_p_lo"])
            + decimal.Decimal(iv_straddle["log_p_hi"])) / 2
        with decimal.localcontext() as ctx:
            ctx.prec = 50
            mid_p = mid_log.exp()
        straddle_cutoff = Fraction(mid_p)
        self.assertEqual(fr.compare_tail_to_rational(iv_straddle,
            straddle_cutoff), "straddling_interval_inconclusive")

    # ---- AT-10: Dual-scope verification: local succeeds while release fails
    # on missing/late/untrusted witness; positive control ----
    def test_at10_dual_scope_local_vs_externally_anchored_and_positive_control(
        self,
    ) -> None:
        """Verify AT-10 dual scope local vs externally anchored and."""
        plan = make_plan(expected_n=500, fresh_draw=True)
        pairs = make_pairs("arm_1", 500, 100, 10)
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            plan_p = root / "plan.json"
            batch_p = root / "batch.json"
            plan_b = fr.canonical_json_bytes(plan) + b"\n"
            plan_p.write_bytes(plan_b)

            # (A) Local-only evaluation & publish
            batch_local = make_batch(plan, pairs, plan_bytes=plan_b)
            batch_local_b = fr.canonical_json_bytes(batch_local) + b"\n"
            batch_p.write_bytes(batch_local_b)
            res_local = fr.evaluate_family(plan, batch_local,
                plan_bytes=plan_b, batch_bytes=batch_local_b)
            self.assertEqual(res_local["trust_scope"], fr.TRUST_LOCAL)
            self.assertEqual(res_local["what_cannot_be_verified"], [
                "freeze_timestamp_not_externally_witnessed",
                "prior_unrecorded_attempts_unknowable",
            ])
            self.assertEqual(res_local["arms"]["arm_1"]["verdict"],
                "PASS_LOCAL_ONLY")
            self.assertNotEqual(res_local["arms"]["arm_1"]["verdict"],
                "PASS_CONFIRMED_RELEASE")

            store_local = fr.BundleStore(root / "store_local")
            pub_local = fr.publish_bundle(res_local, store=store_local)

            # Verify local succeeds without witness or batch
            v_loc = fr.verify_bundle(store_local.root, plan_p, require="local")
            self.assertTrue(v_loc["local_bundle_consistent"])
            self.assertFalse(v_loc["recomputed_from_batch"])
            self.assertFalse(v_loc["freeze_witnessed"])
            self.assertFalse(v_loc["acquisition_order_verified"])
            self.assertFalse(v_loc["publication_witnessed"])
            self.assertFalse(v_loc["registry_complete"])
            self.assertFalse(v_loc["release_verified"])
            self.assertEqual(v_loc["trust_scope"], fr.TRUST_LOCAL)
            self.assertEqual(v_loc["errors"], [])

            # Release check on local bundle fails with separate reason flags
            v_rel_fail = fr.verify_bundle(store_local.root, plan_p,
                require="release")
            self.assertTrue(v_rel_fail["local_bundle_consistent"])
            self.assertFalse(v_rel_fail["release_verified"])
            self.assertIn("MISSING_WITNESS_RECEIPTS_AND_TRUST",
                v_rel_fail["errors"])
            self.assertIn("MISSING_BATCH_FOR_RELEASE_REPLAY",
                v_rel_fail["errors"])
            self.assertIn("LOCAL_BUNDLE_CANNOT_PASS_RELEASE_VERIFICATION",
                v_rel_fail["errors"])

            # Supplied matching pin sets supplied_pin_matches=True; wrong pin
            # fails
            v_pin = fr.verify_bundle(store_local.root, plan_p,
                expected_manifest_sha256=pub_local["manifest_sha256"],
                require="local")
            self.assertTrue(v_pin["supplied_pin_matches"])
            self.assertTrue(v_pin["local_bundle_consistent"])
            v_bad_pin = fr.verify_bundle(store_local.root, plan_p,
                expected_manifest_sha256="0" * 64, require="local")
            self.assertFalse(v_bad_pin["supplied_pin_matches"])
            self.assertIn("SUPPLIED_PIN_MISMATCH", v_bad_pin["errors"])

            # (B) Positive control: externally anchored ADMIT -> FREEZE ->
            # ACQUIRE -> PUBLISH + Checkpoint + Replay
            w, trust = make_witness_and_trust()
            fr.register_study(plan, registry=w, plan_bytes=plan_b)
            batch_anc = make_batch(plan, pairs, plan_bytes=plan_b)
            acq_rec = w.record_acquisition(
                plan["study_id"], plan["attempt_id"], "look_1",
                fr.acquisition_digest(batch_anc,
                plan["design"]["sampling_frame_sha256"]),
                sampling_frame_sha256=plan["design"]["sampling_frame_sha256"],
                fresh_draw=True,
            )
            batch_anc["acquisition_receipt"] = acq_rec
            batch_anc_p = root / "batch_anc.json"
            batch_anc_b = fr.canonical_json_bytes(batch_anc) + b"\n"
            batch_anc_p.write_bytes(batch_anc_b)

            hist = fr.VerifiedHistory.from_receipts(
                w.receipts_for_study(plan["study_id"]), trust=trust,
                study_id=plan["study_id"],
                checkpoint=w.checkpoint(plan["study_id"]),
            )
            res_anc = fr.evaluate_family(plan, batch_anc, history=hist,
                plan_bytes=plan_b, batch_bytes=batch_anc_b)
            self.assertEqual(res_anc["trust_scope"], fr.TRUST_ANCHORED)
            self.assertEqual(res_anc["arms"]["arm_1"]["verdict"],
                "PASS_CONFIRMED_RELEASE")

            store_anc = fr.BundleStore(root / "store_anc")
            fr.publish_bundle(res_anc, store=store_anc, registry=w)
            receipts = w.receipts_for_study(plan["study_id"])
            cp = w.checkpoint(plan["study_id"])

            v_pos = fr.verify_bundle(
                store_anc.root, plan_p, batch_path=batch_anc_p,
                receipts=receipts, trust=trust, checkpoint=cp,
                require="release",
            )
            self.assertTrue(v_pos["local_bundle_consistent"])
            self.assertTrue(v_pos["recomputed_from_batch"])
            self.assertTrue(v_pos["freeze_witnessed"])
            self.assertTrue(v_pos["acquisition_order_verified"])
            self.assertTrue(v_pos["publication_witnessed"])
            self.assertTrue(v_pos["registry_complete"])
            self.assertTrue(v_pos["release_verified"])
            self.assertEqual(v_pos["trust_scope"], fr.TRUST_ANCHORED)
            self.assertEqual(v_pos["errors"], [])

            # Negative controls against anchored bundle:
            # 1. Untrusted signer key
            wrong_trust = fr.TrustPolicy(trusted_signers=frozenset(
                {"ext_witness_1"}), hmac_keys={"ext_witness_1": b"wrong-key"})
            v_untrusted = fr.verify_bundle(
                store_anc.root, plan_p, batch_path=batch_anc_p,
                receipts=receipts, trust=wrong_trust, checkpoint=cp,
                require="release",
            )
            self.assertTrue(v_untrusted["local_bundle_consistent"])
            self.assertFalse(v_untrusted["freeze_witnessed"])
            self.assertFalse(v_untrusted["release_verified"])

            # 2. Missing checkpoint -> registry_complete=False,
            # release_verified=False
            v_nocp = fr.verify_bundle(
                store_anc.root, plan_p, batch_path=batch_anc_p,
                receipts=receipts, trust=trust, checkpoint=None,
                require="release",
            )
            self.assertFalse(v_nocp["registry_complete"])
            self.assertFalse(v_nocp["release_verified"])
            self.assertIn("REGISTRY_CHECKPOINT_MISSING", v_nocp["errors"])

            # 3. Late witness (synthetic chain with ACQUIRE before FREEZE)
            late_w_key = b"late-test-key"
            late_trust = fr.TrustPolicy(trusted_signers=frozenset({"w_late"}),
                hmac_keys={"w_late": late_w_key})
            late_w = fr.InMemoryWitness(signer_id="w_late",
                hmac_key=late_w_key, clock=DeterministicClock())
            late_w._append(plan["study_id"], plan["attempt_id"], "ADMIT",
                SHA_A)
            late_w._append(plan["study_id"], plan["attempt_id"], "ACQUIRE",
                res_anc["acquisition_sha256"])
            late_w._append(plan["study_id"], plan["attempt_id"], "FREEZE",
                res_anc["plan_sha256"])
            v_late = fr.verify_bundle(
                store_anc.root, plan_p, batch_path=batch_anc_p,
                receipts=late_w.receipts_for_study(plan["study_id"]),
                trust=late_trust,
                checkpoint=late_w.checkpoint(plan["study_id"]),
                require="release",
            )
            self.assertTrue(v_late["local_bundle_consistent"])
            self.assertFalse(v_late["acquisition_order_verified"])
            self.assertFalse(v_late["release_verified"])
            self.assertIn("POST_ACQUISITION_FREEZE_ORDER", v_late["errors"])

    # ---- AT-11: Interrupted writer, concurrent publishers, unowned file fails
    # BEFORE payload read ----
    def test_at11_atomic_generations_and_inventory_before_read(self) -> None:
        """Verify AT-11 atomic generations concurrency and inventory before."""
        plan = make_plan(expected_n=30, fresh_draw=False)
        plan_b = fr.canonical_json_bytes(plan) + b"\n"
        batch = make_batch(plan, make_pairs("arm_1", 30, 25, 0),
            plan_bytes=plan_b)
        res = fr.evaluate_family(plan, batch, plan_bytes=plan_b)

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            plan_p = root / "plan.json"
            plan_p.write_bytes(plan_b)
            store = fr.BundleStore(root / "store")

            # Commit gen_0001 cleanly
            p1 = fr.publish_bundle(res, store=store)
            self.assertEqual(p1["generation"], "gen_0001")
            gen1_dir = Path(p1["generation_dir"])

            # 1. Interrupted writer mid-commit -> CURRENT still points to
            # complete gen_0001!
            with self.assertRaises(RuntimeError):
                fr.publish_bundle(res, store=store, inject_crash_after=1)
            self.assertEqual(store.current_generation(), gen1_dir)
            v1 = fr.verify_bundle(store.root, plan_p, require="local")
            self.assertTrue(v1["local_bundle_consistent"])

            # 2. Unrelated regular JSON dropped in gen_0001 -> fails BEFORE
            # reading ANY payload file, bytes persist!
            unowned_path = gen1_dir / "unrelated.json"
            unowned_bytes = b'{"unowned": true}\n'
            unowned_path.write_bytes(unowned_bytes)

            read_paths: list[str] = []
            orig_read = fr.safe_read_bytes
            def spy_read(path: Path, **kw: object) -> bytes:
                """Handle spy read."""
                read_paths.append(path.name)
                return orig_read(path, **kw)

            with mock.patch.object(fr, "safe_read_bytes",
                side_effect=spy_read):
                v_dirty = fr.verify_bundle(gen1_dir, plan_p, require="local")
            self.assertFalse(v_dirty["local_bundle_consistent"])
            self.assertTrue(any(e.startswith("UNOWNED_OR_UNLISTED_FILES:")
                for e in v_dirty["errors"]))
            # ONLY publish_manifest.json was read — ZERO payload files
            # (INDEX.md, family_result.json, arm_1.json)!
            self.assertEqual(read_paths, ["publish_manifest.json"])
            # Unowned bytes persist untouched!
            self.assertEqual(unowned_path.read_bytes(), unowned_bytes)

            # 3. Concurrent publishers serialize cleanly on the SAME store
            # right after crash without deleting gen_0001 or unowned bytes
            def _pub(_: int) -> str:
                """Handle pub."""
                return fr.publish_bundle(res, store=store)["generation"]

            with concurrent.futures.ThreadPoolExecutor(max_workers=4) as ex:
                gens = sorted(ex.map(_pub, range(4)))
            self.assertEqual(gens,
                ["gen_0002", "gen_0003", "gen_0004", "gen_0005"])
            self.assertEqual(store.current_generation(),
                store.root / "gen_0005")
            self.assertTrue(fr.verify_bundle(store.root, plan_p,
                require="local")["local_bundle_consistent"])
            # Old gen_0001 and its unowned bytes still persist!
            self.assertEqual(unowned_path.read_bytes(), unowned_bytes)

    # ---- Pluggable Verifier Interface (Ed25519-style adapter) ----
    def test_pluggable_callable_verifier_interface(self) -> None:
        # Simulate an asymmetric/Ed25519 external signer & pluggable callable
        # verifier
        """Verify pluggable callable verifier interface."""
        secret_salt = b"ed25519-adapter-sim"
        def sign_fn(payload: bytes) -> str:
            """Handle sign fn."""
            return "ed25519:" + hashlib.sha512(secret_salt
                + payload).hexdigest()
        def verify_fn(payload: bytes, sig: str) -> bool:
            """Verify fn."""
            return sig == sign_fn(payload)

        w = fr.InMemoryWitness(signer_id="ed25519_hsm", sign_fn=sign_fn,
            clock=DeterministicClock())
        trust = fr.TrustPolicy(trusted_signers=frozenset({"ed25519_hsm"}),
            verifiers={"ed25519_hsm": verify_fn})
        plan = make_plan(expected_n=25, fresh_draw=False)
        fr.register_study(plan, registry=w)
        ok, errs = fr.verify_receipt_chain(w.receipts_for_study(
            plan["study_id"]), trust=trust, study_id=plan["study_id"],
            checkpoint=w.checkpoint(plan["study_id"]))
        self.assertTrue(ok, errs)

    # ---- Security & Wire Contract: Ancestor Symlinks, Duplicate Keys,
    # NaN/Inf, Budgets, Bool-as-Int ----
    def test_security_symlinks_strict_json_and_budgets(self) -> None:
        """Verify security symlinks strict JSON and budgets."""
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            real_dir = root / "real"
            real_dir.mkdir()
            (real_dir / "data.json").write_text('{"ok": 1}\n',
                encoding="utf-8")
            link_parent = root / "link_parent"
            link_parent.symlink_to(real_dir)
            # Ancestor symlink MUST be rejected via os.lstat walk!
            with self.assertRaises(fr.FileSecurityError) as c_anc:
                fr.safe_read_bytes(link_parent / "data.json")
            self.assertEqual(c_anc.exception.code, "SYMLINK_FORBIDDEN")

            # Leaf symlink MUST be rejected!
            leaf_link = root / "leaf.json"
            leaf_link.symlink_to(real_dir / "data.json")
            with self.assertRaises(fr.FileSecurityError) as c_leaf:
                fr.safe_read_bytes(leaf_link)
            self.assertEqual(c_leaf.exception.code, "SYMLINK_FORBIDDEN")

        # Duplicate keys
        with self.assertRaises(fr.SchemaError) as c_dup:
            fr.strict_json_loads('{"a": 1, "a": 2}')
        self.assertEqual(c_dup.exception.code, "DUPLICATE_JSON_KEY")

        # NaN / Infinity
        for bad in ('{"x": NaN}', '{"x": Infinity}', '{"x": -Infinity}'):
            with self.assertRaises(fr.SchemaError) as c_nan:
                fr.strict_json_loads(bad)
            self.assertEqual(c_nan.exception.code, "NON_RFC_JSON_CONSTANT")

        # Budgets: bytes, depth, records, string len
        with self.assertRaises(fr.BudgetError):
            fr.strict_json_loads("x" * 200, max_bytes=100)
        with self.assertRaises(fr.BudgetError):
            fr.strict_json_loads("[" * 40 + "]" * 40, max_depth=32)
        with self.assertRaises(fr.BudgetError):
            fr.strict_json_loads(json.dumps(list(range(50))), max_records=20)
        with self.assertRaises(fr.BudgetError):
            fr.strict_json_loads(json.dumps({"s": "a" * 5000}), max_str=4096)

        # Strict binary scores: bool True/False rejected
        plan = make_plan(expected_n=2, fresh_draw=False)
        bad_p = make_pairs("arm_1", 2, 2, 0)
        bad_p[0]["treated"] = True
        with self.assertRaises(fr.SchemaError) as c_bool:
            fr.evaluate_family(plan, make_batch(plan, bad_p))
        self.assertEqual(c_bool.exception.code, "INVALID_BINARY_SCORE")

    # ---- CLI End-to-End Tests: all 4 subcommands + legacy v0.1 inspector ----
    def test_cli_all_four_subcommands(self) -> None:
        """Verify CLI all four subcommands."""
        plan = make_plan(expected_n=30, fresh_draw=False)
        plan_b = fr.canonical_json_bytes(plan) + b"\n"
        batch = make_batch(plan, make_pairs("arm_1", 30, 26, 0),
            plan_bytes=plan_b)
        batch_b = fr.canonical_json_bytes(batch) + b"\n"

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            plan_p, batch_p, store_p = (
                root / "plan.json", root / "batch.json", root / "store"
            )
            plan_p.write_bytes(plan_b)
            batch_p.write_bytes(batch_b)

            def run_cli(argv: list[str]) -> tuple[int, dict]:
                """Run CLI."""
                buf = io.StringIO()
                with mock.patch("sys.stdout", buf):
                    rc = fr.main(argv)
                return rc, json.loads(buf.getvalue())

            # 1. evaluate-family
            rc, out = run_cli(["evaluate-family", "--plan", str(plan_p),
                "--batch", str(batch_p)])
            self.assertEqual(rc, 0)
            self.assertEqual(out["arms"]["arm_1"]["verdict"],
                "PASS_LOCAL_ONLY")

            # 2. publish-bundle
            rc, pub = run_cli(["publish-bundle", "--plan", str(plan_p),
                "--batch", str(batch_p), "--store-dir", str(store_p)])
            self.assertEqual(rc, 0)
            self.assertEqual(pub["generation"], "gen_0001")

            # 3. verify-bundle (--require local succeeds; --require release
            # fails)
            rc, vloc = run_cli(["verify-bundle", "--bundle-dir", str(store_p),
                "--plan", str(plan_p), "--batch", str(batch_p), "--require",
                "local"])
            self.assertEqual(rc, 0)
            self.assertTrue(vloc["local_bundle_consistent"])
            self.assertTrue(vloc["recomputed_from_batch"])

            rc, vrel = run_cli(["verify-bundle", "--bundle-dir", str(store_p),
                "--plan", str(plan_p), "--batch", str(batch_p), "--require",
                "release"])
            self.assertEqual(rc, 1)
            self.assertFalse(vrel["release_verified"])

            # 4. legacy-describe (counts mode + v0.1 bundle inspector)
            rc, leg = run_cli(["legacy-describe", "--n", "2000", "--pos-flips",
                "2000", "--neg-flips", "0"])
            self.assertEqual(rc, 0)
            self.assertEqual(leg["mode"], "descriptive_only")
            self.assertFalse(leg["inferential_confirmation_allowed"])
            self.assertEqual(leg["p_interval_or_fraction"]["denominator"],
                str(1 << 1999))

            # Nonzero exit on validation error
            bad_batch_p = root / "bad_batch.json"
            bad_b = copy.deepcopy(batch)
            bad_b["holm_cutoff_override"] = 0.05
            bad_batch_p.write_bytes(fr.canonical_json_bytes(bad_b))
            rc, err = run_cli(["evaluate-family", "--plan", str(plan_p),
                "--batch", str(bad_batch_p)])
            self.assertEqual(rc, 2)
            self.assertTrue(err["error"])
            self.assertEqual(err["code"], "UNKNOWN_SCHEMA_KEY")

            # Read-only legacy v0.1 bundle inspection
            leg_dir = root / "v01_bundle"
            leg_dir.mkdir()
            v01_pre_p = root / "v01_prereg.json"
            v01_pre_b = b'{"schema":"frm_tools_prereg/v3"}\n'
            v01_pre_p.write_bytes(v01_pre_b)
            (leg_dir / "publish_manifest.json").write_bytes(json.dumps({
                "schema": "frm_tools_publish_manifest/v3",
                "prereg_sha256": fr.sha256_bytes(v01_pre_b),
                "total_candidates": 2,
            }).encode("utf-8"))
            rc, v01_out = run_cli(["legacy-describe", "--legacy-bundle-dir",
                str(leg_dir), "--legacy-prereg", str(v01_pre_p)])
            self.assertEqual(rc, 0)
            self.assertEqual(v01_out["mode"], "descriptive_only")
            self.assertTrue(v01_out["prereg_sha256_matches"])
            self.assertFalse(v01_out["inferential_confirmation_allowed"])

    # ---- Red-Team Adversarial Tests: CLI --require release, FIFO, Spoofed
    # Local Verdict, d=10k E2E, Chain Tampering ----
    def test_cli_externally_anchored_release_positive_and_negative_controls(
        self,
    ) -> None:
        """Verify CLI externally anchored release positive and negative."""
        plan = make_plan(expected_n=500, fresh_draw=True)
        plan_b = fr.canonical_json_bytes(plan) + b"\n"
        key = b"cli-release-secret-key"
        w, _ = make_witness_and_trust(signer_id="cli_witness", key=key)
        fr.register_study(plan, registry=w, plan_bytes=plan_b)
        pairs = make_pairs("arm_1", 500, 120, 10)
        batch = make_batch(plan, pairs, plan_bytes=plan_b)
        acq = w.record_acquisition(
            plan["study_id"], plan["attempt_id"], "look_1",
            fr.acquisition_digest(batch,
            plan["design"]["sampling_frame_sha256"]),
            sampling_frame_sha256=plan["design"]["sampling_frame_sha256"],
            fresh_draw=True,
        )
        batch["acquisition_receipt"] = acq
        batch_b = fr.canonical_json_bytes(batch) + b"\n"

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            plan_p, batch_p, store_p = (
                root / "plan.json", root / "batch.json", root / "store"
            )
            trust_p, rec_p, cp_p = (
                root / "trust.json", root / "receipts.json",
                root / "checkpoint.json"
            )
            plan_p.write_bytes(plan_b)
            batch_p.write_bytes(batch_b)
            trust_p.write_bytes(fr.canonical_json_bytes({
                "trusted_signers": ["cli_witness"],
                "hmac_keys_hex": {"cli_witness": key.hex()},
            }))
            rec_p.write_bytes(fr.canonical_json_bytes(
                w.receipts_for_study(plan["study_id"])))
            cp_p.write_bytes(fr.canonical_json_bytes(
                w.checkpoint(plan["study_id"])))

            def run_cli(argv: list[str]) -> tuple[int, dict]:
                """Run CLI."""
                buf = io.StringIO()
                with mock.patch("sys.stdout", buf):
                    rc = fr.main(argv)
                return rc, json.loads(buf.getvalue())

            # Publish anchored bundle via CLI
            rc, pub = run_cli([
                "publish-bundle", "--plan", str(plan_p), "--batch",
                str(batch_p), "--store-dir", str(store_p),
                "--receipts", str(rec_p), "--trust", str(trust_p),
                "--checkpoint", str(cp_p),
            ])
            self.assertEqual(rc, 0)
            self.assertEqual(pub["manifest"]["trust_scope"], fr.TRUST_ANCHORED)

            # External witness signs PUBLISH receipt + fresh checkpoint
            w.record_publish(plan["study_id"], plan["attempt_id"],
                pub["manifest_sha256"])
            rec_p.write_bytes(fr.canonical_json_bytes(
                w.receipts_for_study(plan["study_id"])))
            cp_p.write_bytes(fr.canonical_json_bytes(
                w.checkpoint(plan["study_id"])))

            # CLI verify-bundle --require release MUST exit 0 with all flags
            # True!
            rc, vpos = run_cli([
                "verify-bundle", "--bundle-dir", str(store_p), "--plan",
                str(plan_p), "--batch", str(batch_p),
                "--receipts", str(rec_p), "--trust", str(trust_p),
                "--checkpoint", str(cp_p),
                "--expected-manifest-sha256", pub["manifest_sha256"],
                "--require", "release",
            ])
            self.assertEqual(rc, 0)
            self.assertTrue(vpos["release_verified"])
            self.assertTrue(vpos["supplied_pin_matches"])
            self.assertEqual(vpos["trust_scope"], fr.TRUST_ANCHORED)

            # Truncated receipts against checkpoint -> exit 1 +
            # CHECKPOINT_COMPLETENESS_MISMATCH
            trunc_p = root / "trunc_receipts.json"
            trunc_p.write_bytes(fr.canonical_json_bytes(
                w.receipts_for_study(plan["study_id"])[:-1]))
            rc, vtrunc = run_cli([
                "verify-bundle", "--bundle-dir", str(store_p), "--plan",
                str(plan_p), "--batch", str(batch_p),
                "--receipts", str(trunc_p), "--trust", str(trust_p),
                "--checkpoint", str(cp_p), "--require", "release",
            ])
            self.assertEqual(rc, 1)
            self.assertFalse(vtrunc["release_verified"])
            self.assertIn("CHECKPOINT_COMPLETENESS_MISMATCH", vtrunc["errors"])

    def test_redteam_d10000_e2e_extreme_intervals_and_center_soundness(
        self,
    ) -> None:
        # 1. End-to-end evaluate_family with 10,000 unit-level paired rows
        # (exact rational, zero underflow!)
        """Verify redteam d10000 e2e extreme intervals and center soundness."""
        plan_10k = make_plan(expected_n=10_000, fresh_draw=False)
        pairs_10k = make_pairs("arm_1", 10_000, 10_000, 0)
        res_10k = fr.evaluate_family(plan_10k, make_batch(plan_10k, pairs_10k))
        tail_10k = res_10k["arms"]["arm_1"]["p_interval_or_fraction"]
        self.assertEqual(tail_10k["kind"], "exact_rational")
        self.assertEqual(tail_10k["numerator"], "1")
        self.assertEqual(tail_10k["denominator"], str(1 << 9999))
        self.assertEqual(res_10k["arms"]["arm_1"]["verdict"],
            "PASS_LOCAL_ONLY")

        # 2. Extreme d=100_000 all-positive stays strictly positive (never
        # underflows to 0.0!)
        iv_100k = fr.mcnemar_tail(100_000, 0)
        self.assertEqual(iv_100k["kind"], "certified_interval")
        self.assertTrue(iv_100k["positive"])
        self.assertGreater(decimal.Decimal(iv_100k["p_lo"]),
            decimal.Decimal(0))
        self.assertEqual(fr.compare_tail_to_rational(iv_100k, Fraction(1, 20)),
            "reject")

        # 3. Near-center d=10_002, k=4992 certified outward interval strictly
        # brackets exact binomial sum!
        d, k = 10_002, 4_992
        term = total = 1
        for i in range(1, k + 1):
            term = (term * (d - i + 1)) // i
            total += term
        with decimal.localcontext() as ctx:
            ctx.prec = 60
            p_exact = (decimal.Decimal(2 * total)) / decimal.Decimal(1 << d)
        iv_center = fr.mcnemar_tail(d - k, k)
        self.assertLessEqual(decimal.Decimal(iv_center["p_lo"]), p_exact)
        self.assertLessEqual(p_exact, decimal.Decimal(iv_center["p_hi"]))

    def test_redteam_fifo_spoofed_verdict_unscheduled_release_and_plan_guards(
        self,
    ) -> None:
        """Verify redteam fifo spoofed verdict unscheduled release and plan."""
        plan = make_plan(expected_n=30, fresh_draw=False)
        plan_b = fr.canonical_json_bytes(plan) + b"\n"
        batch = make_batch(plan, make_pairs("arm_1", 30, 25, 0),
            plan_bytes=plan_b)
        res = fr.evaluate_family(plan, batch, plan_bytes=plan_b)

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            plan_p = root / "plan.json"
            plan_p.write_bytes(plan_b)
            store = fr.BundleStore(root / "store")
            p1 = fr.publish_bundle(res, store=store)
            gdir = Path(p1["generation_dir"])

            # 1. Spoofed local bundle claiming PASS_CONFIRMED_RELEASE (even
            # with forged consistent hashes!)
            spoof_dir = root / "spoof_gen"
            spoof_dir.mkdir()
            spoof_res = copy.deepcopy(res)
            spoof_res["arms"]["arm_1"]["verdict"] = "PASS_CONFIRMED_RELEASE"
            staged, _, m_bytes = fr._build_bundle_payloads(spoof_res)
            for rel, b in staged.items():
                fp = spoof_dir / rel
                fp.parent.mkdir(parents=True, exist_ok=True)
                fp.write_bytes(b)
            (spoof_dir / "publish_manifest.json").write_bytes(m_bytes)
            v_spoof = fr.verify_bundle(spoof_dir, plan_p, require="local")
            self.assertFalse(v_spoof["local_bundle_consistent"])
            self.assertIn("LOCAL_RESULT_SPOOFED_CONFIRMED_RELEASE",
                v_spoof["errors"])

            # 2. FIFO replacing INDEX.md rejected in inventory scan BEFORE
            # os.open (zero hang!)
            idx_p = gdir / "INDEX.md"
            idx_p.unlink()
            os.mkfifo(idx_p)
            v_fifo = fr.verify_bundle(gdir, plan_p, require="local")
            self.assertFalse(v_fifo["local_bundle_consistent"])
            self.assertIn("NON_REGULAR_FILE:INDEX.md", v_fifo["errors"])

            # 3. Symlink CURRENT rejected
            bad_store = root / "bad_store"
            bad_store.mkdir()
            real_ptr = root / "ptr.txt"
            real_ptr.write_text("gen_0001\n", encoding="ascii")
            (bad_store / "CURRENT").symlink_to(real_ptr)
            v_sym_cur = fr.verify_bundle(bad_store, plan_p, require="local")
            self.assertFalse(v_sym_cur["local_bundle_consistent"])
            self.assertTrue(any("SYMLINK_FORBIDDEN" in e for e
                in v_sym_cur["errors"]))

        # 4. Unscheduled release channel rejected
        w, t = make_witness_and_trust()
        freeze = fr.register_study(plan, registry=w)
        with self.assertRaises(fr.ProvenanceError) as c_unsched:
            fr.record_release(freeze, {
                "schema": fr.SCHEMA_RELEASE, "study_id": plan["study_id"],
                "attempt_id": plan["attempt_id"],
                "look_id": "look_1", "alphabet_id": "bin_bit",
                "symbol": "STOP",
            }, registry=w, plan=plan)
        self.assertEqual(c_unsched.exception.code,
            "UNSCHEDULED_RELEASE_CHANNEL")

        # 5. Canceled attempt recorded in checkpoint & tampering hash chain
        # detected
        w.record_cancel(plan["study_id"], "att_canceled", SHA_D)
        cp = w.checkpoint(plan["study_id"])
        self.assertIn("att_canceled", cp["attempt_ids"])
        tampered = w.receipts_for_study(plan["study_id"])
        tampered[1]["subject_sha256"] = "0" * 64
        ok, errs = fr.verify_receipt_chain(tampered, trust=t,
            study_id=plan["study_id"], checkpoint=cp)
        self.assertFalse(ok)
        self.assertIn("UNTRUSTED_OR_INVALID_RECEIPT_SEQ_2", errs)

        # 6. Plan validation guards + clustered_exploratory + integrity-failed
        # arm does not shrink Holm m_full
        bad_min_u = make_plan()
        bad_min_u["confirm_slot"]["min_independent_units"] = 499
        with self.assertRaises(fr.SchemaError) as c_mu:
            fr.validate_plan(bad_min_u)
        self.assertEqual(c_mu.exception.code, "CONFIRM_MIN_UNITS_TOO_LOW")

        bad_ctrl_arm = make_plan(arms=["ARM0_CONTROL"])
        with self.assertRaises(fr.SchemaError) as c_ca:
            fr.validate_plan(bad_ctrl_arm)
        self.assertEqual(c_ca.exception.code, "DUPLICATE_OR_CONTROL_ARM")

        plan_exp_cl = make_plan(expected_n=20, fresh_draw=False,
            cluster_policy="clustered_exploratory")
        res_cl = fr.evaluate_family(plan_exp_cl,
            make_batch(plan_exp_cl,
            make_pairs("arm_1", 20, 20, 0, cluster_mod=5)))
        self.assertEqual(res_cl["arms"]["arm_1"]["verdict"],
            "EXPLORATORY_CLUSTERED_UNITS")

        # Integrity-failed arm_1 must NOT shrink Holm denominator (stays m=2 ->
        # cutoff 1/40, NOT 1/20!)
        plan_2 = make_plan(arms=["arm_1", "arm_2"], expected_n=30,
            fresh_draw=False, alpha_num=1, alpha_den=20)
        p2 = make_pairs("arm_1", 30, 25, 0) + make_pairs("arm_2", 30, 10, 1)
        b2 = make_batch(plan_2, p2, drift_by_arm={"arm_1": 0.20, "arm_2": 0.0})
        r2 = fr.evaluate_family(plan_2, b2)
        self.assertEqual(r2["arms"]["arm_1"]["verdict"], "FAIL_INVARIANT")
        self.assertEqual(r2["arms"]["arm_2"]["holm"]["cutoff"],
            {"numerator": "1", "denominator": "40"})

    # ---- Dedicated Regressions for ALL 14 Hostile Auditor Findings (F01..F14)
    # ----
    def test_audit_f01_dotdot_traversal_before_abspath(self) -> None:
        """Verify audit f01 dotdot traversal before abspath."""
        with self.assertRaises(fr.FileSecurityError) as c1:
            fr.safe_read_bytes(Path("/bin/../include/stdio.h"))
        self.assertEqual(c1.exception.code, "PATH_TRAVERSAL_FORBIDDEN")
        with self.assertRaises(fr.FileSecurityError) as c2:
            fr.BundleStore(Path("/tmp/../tmp"))
        self.assertEqual(c2.exception.code, "PATH_TRAVERSAL_FORBIDDEN")
        with self.assertRaises(fr.FileSecurityError) as c3:
            fr.assert_no_symlink_ancestors(Path("/tmp/bad\x00path"))
        self.assertEqual(c3.exception.code, "NULL_BYTE_IN_PATH")
        v = fr.verify_bundle(Path("/bin/../tmp"),
            Path("/bin/../tmp/plan.json"), require="local")
        self.assertFalse(v["local_bundle_consistent"])
        self.assertTrue(any("PATH_TRAVERSAL_FORBIDDEN" in e for e
            in v["errors"]))

    def test_audit_f02_require_family_result_and_index_in_file_sha256(
        self,
    ) -> None:
        """Verify audit f02 require family result and index in file SHA-256."""
        plan = make_plan(expected_n=10, fresh_draw=False)
        plan_b = fr.canonical_json_bytes(plan) + b"\n"
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            plan_p = root / "plan.json"
            plan_p.write_bytes(plan_b)
            gen = root / "gen_0001"
            gen.mkdir()
            empty_man = {
                "schema": fr.SCHEMA_BUNDLE, "study_id": plan["study_id"],
                "family_id": plan["family_id"],
                "attempt_id": plan["attempt_id"], "look_id": "look_1",
                "plan_sha256": fr.sha256_bytes(plan_b), "batch_sha256": SHA_A,
                "acquisition_sha256": SHA_B,
                "trust_scope": fr.TRUST_LOCAL, "survived_ids": ["arm_1"],
                "context_failed_1x_ids": [], "qa_non_confirmatory_ids": [],
                "file_sha256": {},
            }
            (gen / "publish_manifest.json").write_bytes(fr
                .canonical_json_bytes(
                empty_man)
                + b"\n")
            v_empty = fr.verify_bundle(gen, plan_p, require="local")
            self.assertFalse(v_empty["local_bundle_consistent"])
            self.assertIn("MISSING_REQUIRED_BUNDLE_FILE", v_empty["errors"])

    def test_audit_f03_local_isolation_no_publish_receipt_and_no_promotion(
        self,
    ) -> None:
        """Verify audit f03 local isolation no publish receipt and no."""
        plan = make_plan(expected_n=500, fresh_draw=True)
        plan_b = fr.canonical_json_bytes(plan) + b"\n"
        pairs = make_pairs("arm_1", 500, 120, 10)
        batch = make_batch(plan, pairs, plan_bytes=plan_b)
        w, trust = make_witness_and_trust()
        fr.register_study(plan, registry=w, plan_bytes=plan_b)
        acq = w.record_acquisition(
            plan["study_id"], plan["attempt_id"], "look_1",
            fr.acquisition_digest(batch,
            plan["design"]["sampling_frame_sha256"]),
            sampling_frame_sha256=plan["design"]["sampling_frame_sha256"],
            fresh_draw=True,
        )
        batch["acquisition_receipt"] = acq
        batch_b = fr.canonical_json_bytes(batch) + b"\n"
        res_local = fr.evaluate_family(plan, batch, plan_bytes=plan_b,
            batch_bytes=batch_b)
        self.assertEqual(res_local["trust_scope"], fr.TRUST_LOCAL)

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            plan_p, batch_p = root / "plan.json", root / "batch.json"
            plan_p.write_bytes(plan_b)
            batch_p.write_bytes(batch_b)
            store = fr.BundleStore(root / "store")
            # Local result MUST NOT issue an external PUBLISH witness receipt!
            with self.assertRaises(fr.RegistryError) as c_pub:
                fr.publish_bundle(res_local, store=store, registry=w)
            self.assertEqual(c_pub.exception.code,
                "LOCAL_BUNDLE_CANNOT_ISSUE_PUBLISH_RECEIPT")

            # Even if published locally and an attacker manually records
            # PUBLISH, verify_bundle NEVER promotes it!
            pub = fr.publish_bundle(res_local, store=store)
            w.record_publish(plan["study_id"], plan["attempt_id"],
                pub["manifest_sha256"])
            v_loc = fr.verify_bundle(
                store.root, plan_p, batch_path=batch_p,
                receipts=w.receipts_for_study(plan["study_id"]), trust=trust,
                checkpoint=w.checkpoint(plan["study_id"]), require="local",
            )
            self.assertTrue(v_loc["local_bundle_consistent"])
            self.assertFalse(v_loc["release_verified"])
            self.assertEqual(v_loc["trust_scope"], fr.TRUST_LOCAL)

    def test_audit_f04_full_witness_chain_cancel_release_and_acq_receipt_audit(
        self,
    ) -> None:
        """Verify audit f04 full witness chain cancel release and acq."""
        plan = make_plan(expected_n=500, fresh_draw=True)
        plan_b = fr.canonical_json_bytes(plan) + b"\n"
        pairs = make_pairs("arm_1", 500, 120, 10)
        batch = make_batch(plan, pairs, plan_bytes=plan_b)

        # 1. Malformed batch.acquisition_receipt rejected EVEN in local mode!
        bad_b = copy.deepcopy(batch)
        bad_b["acquisition_receipt"] = {"schema": "bad"}
        with self.assertRaises(fr.SchemaError):
            fr.evaluate_family(plan, bad_b, plan_bytes=plan_b)

        # 2. Canceled attempt rejected by evaluate_family!
        w, trust = make_witness_and_trust()
        fr.register_study(plan, registry=w, plan_bytes=plan_b)
        acq = w.record_acquisition(
            plan["study_id"], plan["attempt_id"], "look_1",
            fr.acquisition_digest(batch,
            plan["design"]["sampling_frame_sha256"]),
            sampling_frame_sha256=plan["design"]["sampling_frame_sha256"],
            fresh_draw=True,
        )
        batch["acquisition_receipt"] = acq
        w.record_cancel(plan["study_id"], plan["attempt_id"], SHA_D)
        hist_can = fr.VerifiedHistory.from_receipts(w.receipts_for_study(
            plan["study_id"]), trust=trust, study_id=plan["study_id"],
            checkpoint=w.checkpoint(plan["study_id"]))
        with self.assertRaises(fr.RegistryError) as c_can:
            fr.evaluate_family(plan, batch, history=hist_can,
                plan_bytes=plan_b)
        self.assertIn("ATTEMPT_CANCELED_OR_FAILED", c_can.exception.code)

        # 3. Fresh draw contaminated by RELEASE receipt rejected!
        w2, trust2 = make_witness_and_trust()
        fr.register_study(plan, registry=w2, plan_bytes=plan_b)
        acq2 = w2.record_acquisition(
            plan["study_id"], plan["attempt_id"], "look_1",
            fr.acquisition_digest(batch,
            plan["design"]["sampling_frame_sha256"]),
            sampling_frame_sha256=plan["design"]["sampling_frame_sha256"],
            fresh_draw=True,
        )
        w2.record_release(plan["study_id"], plan["attempt_id"], "look_1",
            SHA_E)
        b2 = copy.deepcopy(batch)
        b2["acquisition_receipt"] = acq2
        h2 = fr.VerifiedHistory.from_receipts(w2.receipts_for_study(
            plan["study_id"]), trust=trust2, study_id=plan["study_id"],
            checkpoint=w2.checkpoint(plan["study_id"]))
        with self.assertRaises(fr.RegistryError) as c_rel:
            fr.evaluate_family(plan, b2, history=h2, plan_bytes=plan_b)
        self.assertEqual(c_rel.exception.code,
            "FRESH_DRAW_CONTAMINATED_BY_RELEASE")

        # 4. Checkpoint attempt_ids mismatch rejected!
        cp_bad = w2.checkpoint(plan["study_id"])
        cp_bad["attempt_ids"] = ["att_01", "att_ghost"]
        cp_bad["signature"] = w2._sign(fr.checkpoint_signing_bytes(cp_bad))
        ok, errs = fr.verify_receipt_chain(w2.receipts_for_study(
            plan["study_id"]), trust=trust2, study_id=plan["study_id"],
            checkpoint=cp_bad)
        self.assertFalse(ok)
        self.assertIn("CHECKPOINT_COMPLETENESS_MISMATCH", errs)

        # 5. Forged batch.acquisition_receipt signature rejected in
        # externally_anchored mode!
        w3, trust3 = make_witness_and_trust()
        fr.register_study(plan, registry=w3, plan_bytes=plan_b)
        acq3 = w3.record_acquisition(
            plan["study_id"], plan["attempt_id"], "look_1",
            fr.acquisition_digest(batch,
            plan["design"]["sampling_frame_sha256"]),
            sampling_frame_sha256=plan["design"]["sampling_frame_sha256"],
            fresh_draw=True,
        )
        b3 = copy.deepcopy(batch)
        b3["acquisition_receipt"] = {**acq3, "signature": "0" * 64}
        h3 = fr.VerifiedHistory.from_receipts(w3.receipts_for_study(
            plan["study_id"]), trust=trust3, study_id=plan["study_id"],
            checkpoint=w3.checkpoint(plan["study_id"]))
        with self.assertRaises(fr.RegistryError) as c_sig:
            fr.evaluate_family(plan, b3, history=h3, plan_bytes=plan_b)
        self.assertEqual(c_sig.exception.code,
            "BATCH_ACQUISITION_RECEIPT_MISMATCH")

        # 6. verify_bundle passes RELEASE receipts into replay: omitting
        # releases invalidates replay, supplying them succeeds!
        rp_rel = {"alphabets": {
            "g": {"kind": "finite", "symbols": ["STOP", "GO"]}},
            "schedule": [
                {"look_id": "look_1", "alphabet_id": "g", "count": 1}],
                "extra_selection_choices": 1}
        p_rel = make_plan(study_id="s_rel", attempt_id="a_rel", expected_n=60,
            fresh_draw=False, release_policy=rp_rel)
        p_rel_b = fr.canonical_json_bytes(p_rel) + b"\n"
        w4, trust4 = make_witness_and_trust()
        frz4 = fr.register_study(p_rel, registry=w4, plan_bytes=p_rel_b)
        b_rel = make_batch(p_rel, make_pairs("arm_1", 60, 45, 2),
            plan_bytes=p_rel_b)
        acq4 = w4.record_acquisition("s_rel", "a_rel", "look_1",
            fr.acquisition_digest(b_rel,
            p_rel["design"]["sampling_frame_sha256"]),
            sampling_frame_sha256=p_rel["design"]["sampling_frame_sha256"],
            fresh_draw=False)
        b_rel["acquisition_receipt"] = acq4
        b_rel_b = fr.canonical_json_bytes(b_rel) + b"\n"
        rel_msg = {"schema": fr.SCHEMA_RELEASE, "study_id": "s_rel",
            "attempt_id": "a_rel", "look_id": "look_1", "alphabet_id": "g",
            "symbol": "GO"}
        fr.record_release(frz4, rel_msg, registry=w4, plan=p_rel)
        h4 = fr.VerifiedHistory.from_receipts(w4.receipts_for_study("s_rel"),
            trust=trust4, study_id="s_rel", checkpoint=w4.checkpoint("s_rel"),
            releases=[rel_msg])
        res4 = fr.evaluate_family(p_rel, b_rel, history=h4, plan_bytes=p_rel_b,
            batch_bytes=b_rel_b)
        with tempfile.TemporaryDirectory() as td4:
            r4 = Path(td4)
            pp4, bp4 = r4 / "plan.json", r4 / "batch.json"
            pp4.write_bytes(p_rel_b)
            bp4.write_bytes(b_rel_b)
            st4 = fr.BundleStore(r4 / "store")
            fr.publish_bundle(res4, store=st4, registry=w4)
            recs4, cp4 = w4.receipts_for_study("s_rel"), w4.checkpoint("s_rel")
            # Omitting releases fails replay because RELEASE receipt in chain
            # is unaccounted!
            v_omit = fr.verify_bundle(st4.root, pp4, batch_path=bp4,
                receipts=recs4, trust=trust4, checkpoint=cp4,
                require="release")
            self.assertFalse(v_omit["release_verified"])
            self.assertFalse(v_omit["recomputed_from_batch"])
            # Supplying exact release message passes full release verification!
            v_full = fr.verify_bundle(st4.root, pp4, batch_path=bp4,
                receipts=recs4, trust=trust4, checkpoint=cp4,
                releases=[rel_msg], require="release")
            self.assertTrue(v_full["release_verified"])
            self.assertTrue(v_full["recomputed_from_batch"])

    def test_audit_f05_witness_anti_reuse_and_admission_freeze_cross_checks(
        self,
    ) -> None:
        """Verify audit f05 witness anti reuse and admission freeze cross."""
        w, _ = make_witness_and_trust()
        # 1. Admit exploratory then attempt freeze as fresh_draw ->
        # ADMISSION_FREEZE_MISMATCH!
        w.admit_attempt("s1", "f1", "a1", sampling_frame_sha256=SHA_C,
            fresh_draw=False)
        p_fresh = make_plan(study_id="s1", family_id="f1", attempt_id="a1",
            expected_n=500, fresh_draw=True, sampling_frame_sha256=SHA_C)
        with self.assertRaises(fr.RegistryError) as c1:
            fr.register_study(p_fresh, registry=w)
        self.assertEqual(c1.exception.code, "ADMISSION_FREEZE_MISMATCH")

        # 2. record_acquisition rejects non-bool fresh_draw & mismatched
        # frame/fresh_draw!
        p_exp = make_plan(study_id="s2", family_id="f2", attempt_id="a2",
            expected_n=50, fresh_draw=False, sampling_frame_sha256=SHA_C)
        fr.register_study(p_exp, registry=w)
        with self.assertRaises(fr.SchemaError):
            w.record_acquisition("s2", "a2", "look_1", SHA_A,
                sampling_frame_sha256=SHA_C,
                fresh_draw=1)  # type: ignore[arg-type]
        with self.assertRaises(fr.RegistryError) as c2:
            w.record_acquisition("s2", "a2", "look_1", SHA_A,
                sampling_frame_sha256=SHA_D, fresh_draw=False)
        self.assertEqual(c2.exception.code, "ACQUISITION_PLAN_MISMATCH")

        # 3. Global cross-study holdout reuse: s2 acquires SHA_C exploratory,
        # then s3 fresh_draw on SHA_C rejected!
        w.record_acquisition("s2", "a2", "look_1", SHA_A,
            sampling_frame_sha256=SHA_C, fresh_draw=False)
        p_s3 = make_plan(study_id="s3", family_id="f3", attempt_id="a3",
            expected_n=500, fresh_draw=True, sampling_frame_sha256=SHA_C)
        with self.assertRaises(fr.RegistryError) as c3:
            fr.register_study(p_s3, registry=w)
        self.assertEqual(c3.exception.code, "REUSED_HOLDOUT")

    def test_audit_f06_multi_look_fresh_draw_fwer_inflation_blocked(
        self,
    ) -> None:
        # Two fresh_draw looks in one plan -> rejected!
        """Verify audit f06 multi look fresh draw FWER inflation blocked."""
        p_two = make_plan(expected_n=500, fresh_draw=True)
        lk2 = copy.deepcopy(p_two["looks"][0])
        lk2["look_id"] = "look_2"
        lk2["order"] = 2
        p_two["looks"].append(lk2)
        with self.assertRaises(fr.SchemaError) as c1:
            fr.validate_plan(p_two)
        self.assertEqual(c1.exception.code, "MULTIPLE_FRESH_DRAW_LOOKS")

        # Mixing 1 fresh_draw look + 1 exploratory look on the same plan frame
        # -> rejected!
        p_mix = make_plan(expected_n=500, fresh_draw=True, alpha_num=1,
            alpha_den=40)
        lk_exp = copy.deepcopy(p_mix["looks"][0])
        lk_exp["look_id"] = "look_2"
        lk_exp["order"] = 2
        lk_exp["fresh_draw"] = False
        p_mix["looks"].append(lk_exp)
        with self.assertRaises(fr.SchemaError) as c2:
            fr.validate_plan(p_mix)
        self.assertEqual(c2.exception.code, "FRESH_DRAW_MUST_BE_SINGLE_LOOK")

        # Fresh draw alpha > confirm_slot max_alpha -> rejected!
        p_over = make_plan(expected_n=500, fresh_draw=True, alpha_num=1,
            alpha_den=10)
        with self.assertRaises(fr.SchemaError) as c3:
            fr.validate_plan(p_over)
        self.assertEqual(c3.exception.code, "CONFIRM_ALPHA_EXCEEDED")

    def test_audit_f07_fifo_nonblocking_safe_read_bytes(self) -> None:
        """Verify audit f07 fifo nonblocking safe read bytes."""
        with tempfile.TemporaryDirectory() as td:
            fifo = Path(td) / "pipe.json"
            os.mkfifo(fifo)
            with self.assertRaises(fr.FileSecurityError) as ctx:
                fr.safe_read_bytes(fifo)
            self.assertEqual(ctx.exception.code, "NON_REGULAR_FILE")

    def test_audit_f08_release_count_cap_extra_bits_and_no_exponent_dos(
        self,
    ) -> None:
        # 1. Release count enforcement
        """Verify audit f08 release count cap extra bits and no exponent."""
        rp = {"alphabets": {"b": {"kind": "finite", "symbols": ["0", "1"]}},
            "schedule": [
                {"look_id": "look_1", "alphabet_id": "b", "count": 1}],
                "extra_selection_choices": 1}
        plan = make_plan(expected_n=20, fresh_draw=False, release_policy=rp)
        w, _ = make_witness_and_trust()
        frz = fr.register_study(plan, registry=w)
        m0 = {"schema": fr.SCHEMA_RELEASE, "study_id": plan["study_id"],
            "attempt_id": plan["attempt_id"], "look_id": "look_1",
            "alphabet_id": "b", "symbol": "0"}
        m1 = {**m0, "symbol": "1"}
        r0 = fr.record_release(frz, m0, registry=w, plan=plan)
        # Idempotent replay succeeds
        self.assertEqual(r0["receipt"],
            fr.record_release(frz, m0, registry=w, plan=plan)["receipt"])
        # Exceeding count=1 with distinct release fails!
        with self.assertRaises(fr.RegistryError) as c_cnt:
            fr.record_release(frz, m1, registry=w, plan=plan)
        self.assertEqual(c_cnt.exception.code, "RELEASE_COUNT_EXCEEDED")

        # 2. Schedule count > 10_000 rejected; count = 10_000 computes
        # instantly without exponent DoS!
        rp_huge = {"alphabets": {
            "b": {"kind": "finite", "symbols": ["0", "1"]}},
            "schedule": [
                {"look_id": "look_1", "alphabet_id": "b", "count": 20_000}],
                "extra_selection_choices": 1}
        with self.assertRaises(fr.SchemaError):
            fr.validate_plan(make_plan(expected_n=20, fresh_draw=False,
                release_policy=rp_huge))
        rp_10k = {"alphabets": {
            "b": {"kind": "finite", "symbols": ["0", "1"]}},
            "schedule": [
                {"look_id": "look_1", "alphabet_id": "b", "count": 10_000}],
                "extra_selection_choices": 1}
        p_10k = make_plan(expected_n=20, fresh_draw=False,
            release_policy=rp_10k)
        bits, sup = fr.compute_information_bound(p_10k, p_10k["looks"][0])
        self.assertEqual(bits, 10_000.0)
        self.assertEqual(sup, "2^10000.000000")

        # 3. Finite-alphabet extra_releases account for excess bits (never 0
        # bits!)
        bits_ex, sup_ex = fr.compute_information_bound(plan, plan["looks"][0],
            extra_releases=(m0, m1))
        self.assertEqual(bits_ex, 2.0)
        self.assertEqual(sup_ex, 4)

    def test_audit_f09_no_unhandled_1e400_surrogates_cli_witness(self) -> None:
        """Verify audit f09 no unhandled exceptions 1e400 surrogates and."""
        with self.assertRaises(fr.SchemaError) as c_inf:
            fr.strict_json_loads('{"x": 1e400}')
        self.assertEqual(c_inf.exception.code, "NON_FINITE_JSON_FLOAT")
        with self.assertRaises(fr.SchemaError) as c_sur:
            fr.strict_json_loads(r'{"x": "\ud800"}')
        self.assertEqual(c_sur.exception.code, "INVALID_UNICODE_SURROGATE")
        with self.assertRaises(fr.SchemaError) as c_ts:
            fr.TrustPolicy.from_json_doc({"trusted_signers": "abc",
                "hmac_keys_hex": {}})
        self.assertEqual(c_ts.exception.code, "INVALID_TRUSTED_SIGNERS")
        with self.assertRaises(fr.SchemaError) as c_hex:
            fr.TrustPolicy.from_json_doc({"trusted_signers": ["w1"],
                "hmac_keys_hex": {"w1": "not-hex"}})
        self.assertEqual(c_hex.exception.code, "INVALID_HMAC_KEY_HEX")
        with self.assertRaises(fr.SchemaError):
            fr.legacy_describe(10**400, 1, 0)
        with self.assertRaises(fr.SchemaError):
            fr.russo_zou_expectation_bound(100, 1.0,
                width=True)  # type: ignore[arg-type]
        with self.assertRaises(fr.SchemaError):
            fr.martingale_bet_evalue([1], alpha=Fraction(1, 20),
                kelly_fraction="0.5")  # type: ignore[arg-type]
        iv = fr.mcnemar_tail(10_005, 0)
        self.assertEqual(fr.compare_tail_to_rational(iv, Fraction(0)),
            "fail_to_reject")

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            plan_p, batch_p, rec_p = (
                root / "plan.json", root / "batch.json", root / "rec.json"
            )
            plan_p.write_text("[1, 2, 3]\n", encoding="utf-8")
            batch_p.write_text("{}\n", encoding="utf-8")
            rec_p.write_text("[]\n", encoding="utf-8")
            # Non-dict plan in CLI -> clean exit 2 (no crash)
            buf = io.StringIO()
            with mock.patch("sys.stdout", buf):
                rc = fr.main(["evaluate-family", "--plan", str(plan_p),
                    "--batch", str(batch_p)])
            self.assertEqual(rc, 2)
            # --receipts without --trust -> clean exit 2 (NEVER silently
            # downgrades to local!)
            p_valid = make_plan(expected_n=5, fresh_draw=False)
            pb = fr.canonical_json_bytes(p_valid) + b"\n"
            plan_p.write_bytes(pb)
            batch_p.write_bytes(fr.canonical_json_bytes(
                make_batch(p_valid, make_pairs("arm_1", 5, 5, 0),
                plan_bytes=pb)))
            buf2 = io.StringIO()
            with mock.patch("sys.stdout", buf2):
                rc2 = fr.main(["evaluate-family", "--plan", str(plan_p),
                    "--batch", str(batch_p), "--receipts", str(rec_p)])
            self.assertEqual(rc2, 2)
            self.assertEqual(json.loads(buf2.getvalue())["code"],
                "INCOMPLETE_WITNESS_CLI_ARGS")

            # Corrupt CURRENT / missing gen_9999 -> clean error in
            # verify_bundle, zero crash
            bad_store = root / "bad_store"
            bad_store.mkdir()
            (bad_store / "CURRENT").write_bytes(b"\xff\xfe\n")
            v_cur = fr.verify_bundle(bad_store, plan_p, require="local")
            self.assertFalse(v_cur["local_bundle_consistent"])
            (bad_store / "CURRENT").write_bytes(b"gen_9999\n")
            v_miss = fr.verify_bundle(bad_store, plan_p, require="local")
            self.assertFalse(v_miss["local_bundle_consistent"])

    def test_audit_f10_opposite_rounding_mixed_holm_and_exact_martingale_ties(
        self,
    ) -> None:
        # 1. Mixed exact + certified_interval Holm sorting inside _dec_ctx()
        """Verify audit f10 opposite rounding mixed Holm and exact."""
        t_exact = fr.mcnemar_tail(20, 0)
        t_iv = fr.mcnemar_tail(10_500, 10_000)
        h = fr.holm_bonferroni_exact({"arm_a": t_exact, "arm_b": t_iv},
            Fraction(1, 20), family_size=2)
        self.assertTrue(h["arm_a"]["significant"])
        self.assertTrue(h["arm_b"]["significant"])
        # Interval reaching p_hi == 1 formats cleanly as "1" (never
        # "10^(0E+50)"); huge d stays positive!
        iv_one = fr.mcnemar_tail(5_000_002, 5_000_000)
        self.assertEqual(iv_one["p_hi"], "1")
        self.assertEqual(iv_one["log10_p_hi"], "0")
        iv_ext = fr.mcnemar_tail(5_000_000_000, 0)
        self.assertTrue(iv_ext["positive"])
        self.assertTrue(iv_ext["p_lo"].startswith("10^(-"))
        self.assertEqual(fr.compare_tail_to_rational(iv_ext, Fraction(1, 20)),
            "reject")

        # 2. Exact Fraction martingale tie test (<=500 steps) + >500 certified
        # ROUND_FLOOR test
        seq = [1] * 10
        w_exact = Fraction(1)
        s = 0
        for idx, x in enumerate(seq):
            lam = min(Fraction(19, 10),
                Fraction(1, 2) * max(Fraction(0),
                Fraction(s + 1, idx + 2) - Fraction(1, 2)) * 4)
            w_exact *= Fraction(1) + lam * (Fraction(x) - Fraction(1, 2))
            s += x
        exact_alpha = Fraction(2) / w_exact
        self.assertTrue(fr.martingale_bet_evalue(seq,
            alpha=exact_alpha)["rejects_null"])
        tighter_alpha = exact_alpha - Fraction(1, 10**30)
        self.assertFalse(fr.martingale_bet_evalue(seq,
            alpha=tighter_alpha)["rejects_null"])
        # >500 steps certified ROUND_FLOOR Decimal wealth
        ev_600 = fr.martingale_bet_evalue([1] * 600, alpha=Fraction(1, 20))
        self.assertTrue(ev_600["rejects_null"])
        self.assertGreater(ev_600["max_log10_e"], 10.0)

    def test_audit_f11_strict_alphabet_symbols(self) -> None:
        """Verify audit f11 strict alphabet symbols."""
        for bad_sym in (" STOP", "STOP ", "A|B", "A\nB", "A\rB", "A\u2028B",
            "A\u2029B", "caf\u00e9"):
            rp = {"alphabets": {"a": {"kind": "finite", "symbols": [bad_sym]}},
                "schedule": [], "extra_selection_choices": 1}
            with self.assertRaises(fr.SchemaError) as ctx:
                fr.validate_plan(make_plan(expected_n=10, fresh_draw=False,
                    release_policy=rp))
            self.assertEqual(ctx.exception.code, "INVALID_ALPHABET_SYMBOL")

    def test_audit_f12_undeclared_invariant_metric_rejected(self) -> None:
        """Verify audit f12 undeclared invariant metric rejected."""
        plan = make_plan(expected_n=10, fresh_draw=False)
        batch = make_batch(plan, make_pairs("arm_1", 10, 9, 0), extra_meas=[{
            "arm_id": "arm_1", "metric_id": "unregistered_metric",
            "value": 0.0, "evidence_sha256": SHA_A,
        }])
        with self.assertRaises(fr.SchemaError) as ctx:
            fr.evaluate_family(plan, batch)
        self.assertEqual(ctx.exception.code, "UNDECLARED_INVARIANT_METRIC")

    def test_audit_f13_gen10000_and_strict_store_root_unowned_rejection(
        self,
    ) -> None:
        """Verify audit f13 gen10000 and strict store root unowned."""
        plan = make_plan(expected_n=10, fresh_draw=False)
        plan_b = fr.canonical_json_bytes(plan) + b"\n"
        res = fr.evaluate_family(plan,
            make_batch(plan, make_pairs("arm_1", 10, 9, 0), plan_bytes=plan_b),
            plan_bytes=plan_b)
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            plan_p = root / "plan.json"
            plan_p.write_bytes(plan_b)
            store = fr.BundleStore(root / "store")
            # Seed gen_9999 so next commit creates gen_10000 (5 digits!)
            (store.root / "gen_9999").mkdir(parents=True)
            pub = fr.publish_bundle(res, store=store)
            self.assertEqual(pub["generation"], "gen_10000")
            self.assertTrue(fr.verify_bundle(store.root, plan_p,
                require="local")["local_bundle_consistent"])
            # Arbitrary unowned .staging_evil or .CURRENT.tmp.evil rejected by
            # _validate_root!
            for rogue in (".staging_evil", ".CURRENT.tmp.evil"):
                p = store.root / rogue
                p.write_bytes(b"rogue")
                with self.assertRaises(fr.FileSecurityError) as ctx:
                    fr.publish_bundle(res, store=store)
                self.assertEqual(ctx.exception.code, "UNOWNED_STORE_ENTRY")
                p.unlink()

    def test_audit_f14_strict_pin_no_shortcircuit_and_unverified_anchored_flag(
        self,
    ) -> None:
        """Verify audit f14 strict pin no shortcircuit and unverified."""
        plan = make_plan(expected_n=500, fresh_draw=True)
        plan_b = fr.canonical_json_bytes(plan) + b"\n"
        pairs = make_pairs("arm_1", 500, 120, 10)
        batch = make_batch(plan, pairs, plan_bytes=plan_b)
        w, trust = make_witness_and_trust()
        fr.register_study(plan, registry=w, plan_bytes=plan_b)
        acq = w.record_acquisition(
            plan["study_id"], plan["attempt_id"], "look_1",
            fr.acquisition_digest(batch,
            plan["design"]["sampling_frame_sha256"]),
            sampling_frame_sha256=plan["design"]["sampling_frame_sha256"],
            fresh_draw=True,
        )
        batch["acquisition_receipt"] = acq
        batch_b = fr.canonical_json_bytes(batch) + b"\n"
        hist = fr.VerifiedHistory.from_receipts(w.receipts_for_study(
            plan["study_id"]), trust=trust, study_id=plan["study_id"],
            checkpoint=w.checkpoint(plan["study_id"]))
        res_anc = fr.evaluate_family(plan, batch, history=hist,
            plan_bytes=plan_b, batch_bytes=batch_b)
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            plan_p = root / "plan.json"
            plan_p.write_bytes(plan_b)
            store = fr.BundleStore(root / "store")
            pub = fr.publish_bundle(res_anc, store=store, registry=w)
            # Uppercase pin rejected as invalid format WITHOUT flipping
            # local_bundle_consistent!
            v_up = fr.verify_bundle(store.root, plan_p,
                expected_manifest_sha256=pub["manifest_sha256"].upper(),
                require="local")
            self.assertFalse(v_up["supplied_pin_matches"])
            self.assertTrue(v_up["local_bundle_consistent"])
            self.assertIn("SUPPLIED_PIN_INVALID_FORMAT", v_up["errors"])
            # Mismatched lowercase pin STILL runs full stored-result checks
            # (does not short-circuit local_bundle_consistent!)
            v_mis = fr.verify_bundle(store.root, plan_p,
                expected_manifest_sha256="0" * 64, require="local")
            self.assertFalse(v_mis["supplied_pin_matches"])
            self.assertTrue(v_mis["local_bundle_consistent"])
            self.assertIn("SUPPLIED_PIN_MISMATCH", v_mis["errors"])
            # Unverified anchored/confirmed claim flagged explicitly in
            # what_cannot_be_verified!
            self.assertIn("unverified_anchored_or_confirmed_claim",
                v_up["what_cannot_be_verified"])
            self.assertFalse(v_up["release_verified"])
            self.assertEqual(v_up["trust_scope"], fr.TRUST_LOCAL)

    # ---- Dedicated Regressions for ALL 6 Re-Audit #2 Findings (RE2-F01..F06)
    # ----
    def test_re2_f01_exact_acquire_count_and_publish_ordering(self) -> None:
        """Verify re2 f01 exact acquire count and publish ordering."""
        plan = make_plan(expected_n=500, fresh_draw=True)
        plan_b = fr.canonical_json_bytes(plan) + b"\n"
        pairs = make_pairs("arm_1", 500, 120, 10)
        batch = make_batch(plan, pairs, plan_bytes=plan_b)
        acq_sha = fr.acquisition_digest(batch,
            plan["design"]["sampling_frame_sha256"])

        # 1. Multiple ACQUIRE receipts on fresh_draw attempt (draw1 + draw2) ->
        # MULTIPLE_ACQUIRE_ON_FRESH_DRAW!
        w, trust = make_witness_and_trust()
        fr.register_study(plan, registry=w, plan_bytes=plan_b)
        # cherry-picked prior draw1
        w._append(plan["study_id"], plan["attempt_id"], "ACQUIRE", SHA_D)
        # draw2
        acq2 = w._append(plan["study_id"], plan["attempt_id"], "ACQUIRE",
            acq_sha)
        batch["acquisition_receipt"] = acq2
        hist_multi = fr.VerifiedHistory.from_receipts(w.receipts_for_study(
            plan["study_id"]), trust=trust, study_id=plan["study_id"],
            checkpoint=w.checkpoint(plan["study_id"]))
        with self.assertRaises(fr.RegistryError) as c_ma:
            fr.evaluate_family(plan, batch, history=hist_multi,
                plan_bytes=plan_b)
        self.assertEqual(c_ma.exception.code, "MULTIPLE_ACQUIRE_ON_FRESH_DRAW")

        # 2. Early PUBLISH before latest ACQUIRE & conflicting PUBLISH receipts
        # -> CONFLICTING_OR_EARLY_PUBLISH!
        w2, trust2 = make_witness_and_trust()
        fr.register_study(plan, registry=w2, plan_bytes=plan_b)
        acq_ok = w2.record_acquisition(plan["study_id"], plan["attempt_id"],
            "look_1", acq_sha,
            sampling_frame_sha256=plan["design"]["sampling_frame_sha256"],
            fresh_draw=True)
        w2.record_publish(plan["study_id"], plan["attempt_id"], SHA_E)
        # Witness itself rejects conflicting second PUBLISH on same attempt
        with self.assertRaises(fr.RegistryError) as c_pub_conf:
            w2.record_publish(plan["study_id"], plan["attempt_id"], SHA_F)
        self.assertEqual(c_pub_conf.exception.code,
            "CONFLICTING_OR_EARLY_PUBLISH")
        # Direct chain audit also rejects conflicting PUBLISH and early PUBLISH
        # before latest ACQUIRE
        w2._append(plan["study_id"], plan["attempt_id"], "PUBLISH", SHA_F)
        audit_conf = fr._audit_attempt_receipts(
            w2.receipts_for_study(plan["study_id"]),
            attempt_id=plan["attempt_id"],
            expected_admit_sha=fr.admission_digest(plan["study_id"],
            plan["family_id"], plan["attempt_id"],
            plan["design"]["sampling_frame_sha256"], True),
            plan_sha=fr.sha256_bytes(plan_b), acq_sha=acq_sha,
            manifest_sha=SHA_E, max_acquires=1, fresh_draw=True,
        )
        self.assertFalse(audit_conf["pub_ok"])
        self.assertIn("CONFLICTING_OR_EARLY_PUBLISH", audit_conf["errors"])

        w3, _ = make_witness_and_trust()
        fr.register_study(plan, registry=w3, plan_bytes=plan_b)
        # early publish BEFORE acquire!
        w3._append(plan["study_id"], plan["attempt_id"], "PUBLISH", SHA_E)
        w3._append(plan["study_id"], plan["attempt_id"], "ACQUIRE", acq_sha)
        audit_early = fr._audit_attempt_receipts(
            w3.receipts_for_study(plan["study_id"]),
            attempt_id=plan["attempt_id"],
            expected_admit_sha=fr.admission_digest(plan["study_id"],
            plan["family_id"], plan["attempt_id"],
            plan["design"]["sampling_frame_sha256"], True),
            plan_sha=fr.sha256_bytes(plan_b), acq_sha=acq_sha,
            manifest_sha=SHA_E, max_acquires=1, fresh_draw=True,
        )
        self.assertFalse(audit_early["pub_ok"])
        self.assertIn("CONFLICTING_OR_EARLY_PUBLISH", audit_early["errors"])
        self.assertEqual(acq_ok["subject_sha256"], acq_sha)

    def test_re2_f02_bundlestore_crash_recovery_and_unowned(self) -> None:
        """Verify re2 f02 bundlestore crash recovery same store and unowned."""
        plan = make_plan(expected_n=20, fresh_draw=False)
        plan_b = fr.canonical_json_bytes(plan) + b"\n"
        res = fr.evaluate_family(plan,
            make_batch(plan, make_pairs("arm_1", 20, 18, 0),
            plan_bytes=plan_b), plan_bytes=plan_b)
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            plan_p = root / "plan.json"
            plan_p.write_bytes(plan_b)
            store = fr.BundleStore(root / "store")
            p1 = fr.publish_bundle(res, store=store)
            self.assertEqual(p1["generation"], "gen_0001")
            # Simulate crash leaving .staging_<pid>_<16hex> dir behind
            with self.assertRaises(RuntimeError):
                fr.publish_bundle(res, store=store, inject_crash_after=1)
            self.assertEqual(store.current_generation(),
                store.root / "gen_0001")
            # Next commit on SAME store MUST succeed without bricking!
            p2 = fr.publish_bundle(res, store=store)
            self.assertEqual(p2["generation"], "gen_0002")
            self.assertTrue(fr.verify_bundle(store.root, plan_p,
                require="local")["local_bundle_consistent"])
            # Unowned arbitrary file or regular file masquerading as
            # .staging_<pid>_<hex> STILL rejected!
            for bad_name in ("rogue.json", ".staging_evil",
                ".staging_1234_0123456789abcdef", ".CURRENT.tmp.evil"):
                bp = store.root / bad_name
                bp.write_bytes(b"rogue")
                with self.assertRaises(fr.FileSecurityError) as ctx:
                    fr.publish_bundle(res, store=store)
                self.assertEqual(ctx.exception.code, "UNOWNED_STORE_ENTRY")
                bp.unlink()

    def test_re2_f03_verify_bundle_local_validates_plan_identity_and_arms(
        self,
    ) -> None:
        """Verify re2 f03 verify bundle local validates plan identity and."""
        plan = make_plan(study_id="real_study", family_id="real_fam",
            attempt_id="real_att", arms=["arm_1"], expected_n=20,
            fresh_draw=False)
        plan_b = fr.canonical_json_bytes(plan) + b"\n"
        fake_plan = make_plan(study_id="fake_study", family_id="fake_fam",
            attempt_id="fake_att", arms=["rogue_arm"], expected_n=20,
            fresh_draw=False)
        fake_res = fr.evaluate_family(fake_plan,
            make_batch(fake_plan, make_pairs("rogue_arm", 20, 18, 0)))
        # Forge plan_sha256 to point at real plan while keeping fabricated
        # study_id & rogue_arm!
        fake_res["plan_sha256"] = fr.sha256_bytes(plan_b)
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            plan_p = root / "plan.json"
            plan_p.write_bytes(plan_b)
            store = fr.BundleStore(root / "store")
            fr.publish_bundle(fake_res, store=store)
            v = fr.verify_bundle(store.root, plan_p, require="local")
            self.assertFalse(v["local_bundle_consistent"])
            self.assertIn("PLAN_RESULT_IDENTITY_MISMATCH", v["errors"])

    def test_re2_f04_strict_releases_and_empty_receipts_guard(self) -> None:
        """Verify re2 f04 strict releases validation and CLI empty receipts."""
        for bad_rels in ("not_a_list", 123, {"alphabet_id": "a"}, [123]):
            with self.assertRaises(fr.SchemaError) as ctx:
                fr.VerifiedHistory.local_only(
                    releases=bad_rels  # type: ignore[arg-type]
                )
            self.assertEqual(ctx.exception.code, "INVALID_RELEASES_TYPE")

        plan = make_plan(expected_n=10, fresh_draw=False)
        plan_b = fr.canonical_json_bytes(plan) + b"\n"
        batch_b = fr.canonical_json_bytes(make_batch(plan,
            make_pairs("arm_1", 10, 9, 0), plan_bytes=plan_b)) + b"\n"
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            plan_p, batch_p = root / "plan.json", root / "batch.json"
            empty_rec_p, trust_p, bad_rel_p = (
                root / "empty_rec.json", root / "trust.json",
                root / "bad_rel.json"
            )
            plan_p.write_bytes(plan_b)
            batch_p.write_bytes(batch_b)
            empty_rec_p.write_text("[]\n", encoding="utf-8")
            trust_p.write_bytes(fr.canonical_json_bytes(
                {"trusted_signers": ["w1"],
                "hmac_keys_hex": {"w1": "aa" * 16}}))
            bad_rel_p.write_text("123\n", encoding="utf-8")

            # CLI --receipts [] --trust trust.json MUST fail closed (exit 2),
            # NEVER downgrade to local!
            buf = io.StringIO()
            with mock.patch("sys.stdout", buf):
                rc = fr.main(["evaluate-family", "--plan", str(plan_p),
                    "--batch", str(batch_p), "--receipts", str(empty_rec_p),
                    "--trust", str(trust_p)])
            self.assertEqual(rc, 2)
            self.assertIn("WITNESS_RECEIPTS_EMPTY",
                json.loads(buf.getvalue())["detail"])

            # CLI --releases 123 fails closed with INVALID_RELEASES_TYPE!
            buf2 = io.StringIO()
            with mock.patch("sys.stdout", buf2):
                rc2 = fr.main(["evaluate-family", "--plan", str(plan_p),
                    "--batch", str(batch_p), "--releases", str(bad_rel_p)])
            self.assertEqual(rc2, 2)
            self.assertEqual(json.loads(buf2.getvalue())["code"],
                "INVALID_RELEASES_TYPE")

    def test_re2_f05_extra_releases_symbol_validation_and_multiset_accounting(
        self,
    ) -> None:
        """Verify re2 f05 extra releases symbol validation and multiset."""
        rp = {"alphabets": {
            "g": {"kind": "finite", "symbols": ["STOP", "GO"]}},
            "schedule": [
                {"look_id": "look_1", "alphabet_id": "g", "count": 1}],
                "extra_selection_choices": 1}
        plan = make_plan(expected_n=50, fresh_draw=False, release_policy=rp)
        plan_b = fr.canonical_json_bytes(plan) + b"\n"
        # 1. Out-of-alphabet exfiltration payload in extra_releases rejected!
        exfil = {"schema": fr.SCHEMA_RELEASE, "study_id": plan["study_id"],
            "attempt_id": plan["attempt_id"], "look_id": "look_1",
            "alphabet_id": "g",
            "symbol": "FREE_TEXT_EXFILTRATION_SECRET_12345"}
        with self.assertRaises(fr.SchemaError) as c_sym:
            fr.compute_information_bound(plan, plan["looks"][0],
                extra_releases=(exfil,))
        self.assertEqual(c_sym.exception.code, "INVALID_RELEASE_SYMBOL")

        # 2. Multiset RELEASE receipt accounting: 3 identical-subject RELEASE
        # receipts require 3 entries in hist.releases!
        w, trust = make_witness_and_trust()
        fr.register_study(plan, registry=w, plan_bytes=plan_b)
        batch = make_batch(plan, make_pairs("arm_1", 50, 42, 1),
            plan_bytes=plan_b)
        acq = w.record_acquisition(plan["study_id"], plan["attempt_id"],
            "look_1",
            fr.acquisition_digest(batch,
            plan["design"]["sampling_frame_sha256"]),
            sampling_frame_sha256=plan["design"]["sampling_frame_sha256"],
            fresh_draw=False)
        batch["acquisition_receipt"] = acq
        rel_go = {"schema": fr.SCHEMA_RELEASE, "study_id": plan["study_id"],
            "attempt_id": plan["attempt_id"], "look_id": "look_1",
            "alphabet_id": "g", "symbol": "GO"}
        rel_sha = fr.sha256_bytes(fr.canonical_json_bytes(rel_go))
        # Append 3 RELEASE receipts sharing the same subject_sha256
        for _ in range(3):
            w._append(plan["study_id"], plan["attempt_id"], "RELEASE", rel_sha)
        recs, cp = w.receipts_for_study(plan[
            "study_id"]), w.checkpoint(plan["study_id"])
        # Supplying only 1 release entry fails multiset check!
        h_one = fr.VerifiedHistory.from_receipts(recs, trust=trust,
            study_id=plan["study_id"], checkpoint=cp, releases=[rel_go])
        with self.assertRaises(fr.RegistryError) as c_ms:
            fr.evaluate_family(plan, batch, history=h_one, plan_bytes=plan_b)
        self.assertEqual(c_ms.exception.code, "RELEASE_RECEIPT_COUNT_MISMATCH")
        # Supplying all 3 matching entries succeeds and charges ALL 3.0 bits
        # (support=8)!
        h_three = fr.VerifiedHistory.from_receipts(recs, trust=trust,
            study_id=plan["study_id"], checkpoint=cp,
            releases=[rel_go, rel_go, rel_go])
        res_three = fr.evaluate_family(plan, batch, history=h_three,
            plan_bytes=plan_b)
        self.assertEqual(res_three["information_bound_bits"], 3.0)
        self.assertEqual(res_three["transcript_support_size"], 8)

    def test_re2_f06_atomic_validation_before_witness_mutation(self) -> None:
        # 1. Invalid slot_index in record_release must NOT mutate witness log
        # or release_counts!
        """Verify re2 f06 atomic validation before witness mutation."""
        rp = {"alphabets": {
            "g": {"kind": "finite", "symbols": ["STOP", "GO"]}},
            "schedule": [
                {"look_id": "look_1", "alphabet_id": "g", "count": 1}],
                "extra_selection_choices": 1}
        plan = make_plan(expected_n=20, fresh_draw=False, release_policy=rp)
        w, _ = make_witness_and_trust()
        frz = fr.register_study(plan, registry=w)
        log_len_before = len(w.receipts_for_study(plan["study_id"]))
        rel_msg = {"schema": fr.SCHEMA_RELEASE, "study_id": plan["study_id"],
            "attempt_id": plan["attempt_id"], "look_id": "look_1",
            "alphabet_id": "g", "symbol": "GO"}
        with self.assertRaises(fr.SchemaError):
            fr.record_release(frz, rel_msg, registry=w, plan=plan,
                slot_index=-1)
        self.assertEqual(len(w.receipts_for_study(plan["study_id"])),
            log_len_before)
        # Subsequent valid slot_index=0 still succeeds (count was NOT
        # consumed!)
        fr.record_release(frz, rel_msg, registry=w, plan=plan, slot_index=0)

        # 2. Failing clock in admit_attempt leaves _fresh_by_study /
        # _reserved_frames unmutated!
        times = iter(["2026-12-13T10:00:05Z", "2026-12-13T10:00:01Z",
            "2026-12-13T10:00:10Z"])
        w_clk = fr.InMemoryWitness(signer_id="w_clk", hmac_key=b"key",
            clock=lambda: next(times))
        w_clk.admit_attempt("s_clk", "f1", "a_exp",
            sampling_frame_sha256=SHA_A, fresh_draw=False)
        # Second call triggers NON_MONOTONIC_WITNESS_CLOCK -> MUST NOT reserve
        # SHA_C or fresh slot!
        with self.assertRaises(fr.RegistryError) as c_clk:
            w_clk.admit_attempt("s_clk", "f1", "a_fresh",
                sampling_frame_sha256=SHA_C, fresh_draw=True)
        self.assertEqual(c_clk.exception.code, "NON_MONOTONIC_WITNESS_CLOCK")
        self.assertNotIn("s_clk", w_clk._fresh_by_study)
        self.assertNotIn(SHA_C, w_clk._reserved_frames)
        # Next call with valid monotonic clock succeeds cleanly!
        rec_ok = w_clk.admit_attempt("s_clk", "f1", "a_fresh2",
            sampling_frame_sha256=SHA_C, fresh_draw=True)
        self.assertEqual(rec_ok["event_type"], "ADMIT")

    # ---- Dedicated Regression for Re-Audit #3 Finding (Unhashable []/{} JSON
    # Guards across all 7 sites) ----
    def test_re3_unhashable_json_guards(self) -> None:
        # 1. _validate_receipt: event_type = [] / {}
        """Verify re3 unhashable JSON guards."""
        for bad in ([], {}):
            bad_rec = {
                "schema": fr.SCHEMA_RECEIPT, "domain": fr.DEFAULT_DOMAIN,
                "study_id": "s1",
                "attempt_id": "a1", "event_type": bad, "subject_sha256": SHA_A,
                "prev_receipt_sha256": "0" * 64, "sequence": 1,
                "witnessed_utc": "2026-12-13T00:00:00Z", "signer_id": "w1",
                "signature": "sig",
            }
            with self.assertRaises(fr.SchemaError):
                fr._validate_receipt(bad_rec)

        # 2. record_release: alphabet_id = [], look_id = [], symbol = []
        rp = {"alphabets": {
            "g": {"kind": "finite", "symbols": ["STOP", "GO"]}},
            "schedule": [
                {"look_id": "look_1", "alphabet_id": "g", "count": 1}],
                "extra_selection_choices": 1}
        plan = make_plan(expected_n=20, fresh_draw=False, release_policy=rp)
        w, _ = make_witness_and_trust()
        frz = fr.register_study(plan, registry=w)
        base_rel = {"schema": fr.SCHEMA_RELEASE, "study_id": plan["study_id"],
            "attempt_id": plan["attempt_id"], "look_id": "look_1",
            "alphabet_id": "g", "symbol": "GO"}
        for field_name in ("alphabet_id", "look_id", "symbol"):
            with self.assertRaises(fr.SchemaError):
                fr.record_release(frz, {**base_rel, field_name: []},
                    registry=w, plan=plan)

        # 3. validate_plan: expected_unit_ids containing [] / {}
        p_eu = make_plan(expected_n=2, fresh_draw=False,
            expected_unit_ids=["u_1", "u_2"])
        p_eu["design"]["expected_unit_ids"] = [["u_1"], {"u": 2}]
        with self.assertRaises(fr.SchemaError):
            fr.validate_plan(p_eu)

        # 4. validate_plan: look["arms"] containing [] / {}
        p_la = make_plan(expected_n=10, fresh_draw=False)
        p_la["looks"][0]["arms"] = [["arm_1"]]
        with self.assertRaises(fr.SchemaError):
            fr.validate_plan(p_la)

        # 5. validate_plan: schedule look_id / alphabet_id = [] / {}
        p_sc1 = make_plan(expected_n=10, fresh_draw=False,
            release_policy=copy.deepcopy(rp))
        p_sc1["release_policy"]["schedule"][0]["look_id"] = []
        with self.assertRaises(fr.SchemaError):
            fr.validate_plan(p_sc1)
        p_sc2 = make_plan(expected_n=10, fresh_draw=False,
            release_policy=copy.deepcopy(rp))
        p_sc2["release_policy"]["schedule"][0]["alphabet_id"] = {}
        with self.assertRaises(fr.SchemaError):
            fr.validate_plan(p_sc2)

        # 6. compute_information_bound: extra_releases look_id / alphabet_id /
        # symbol = [] / {}
        for field_name in ("look_id", "alphabet_id", "symbol"):
            with self.assertRaises(fr.SchemaError):
                fr.compute_information_bound(plan, plan["looks"][0],
                    extra_releases=({**base_rel, field_name: []},))

        # 7. evaluate_family: batch["look_id"] = [] / {} + CLI returns
        # structured exit 2 (zero TypeError!)
        b_bad = make_batch(plan, make_pairs("arm_1", 20, 18, 0))
        b_bad["look_id"] = []
        with self.assertRaises(fr.SchemaError):
            fr.evaluate_family(plan, b_bad)

        # CLI end-to-end check on unhashable batch.look_id & plan.looks[0].arms
        # -> exit 2 JSON error!
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            pp, bp = root / "plan.json", root / "batch.json"
            pp.write_bytes(fr.canonical_json_bytes(plan))
            bp.write_bytes(fr.canonical_json_bytes(b_bad))
            buf = io.StringIO()
            with mock.patch("sys.stdout", buf):
                rc = fr.main(["evaluate-family", "--plan", str(pp), "--batch",
                    str(bp)])
            self.assertEqual(rc, 2)
            self.assertEqual(json.loads(buf.getvalue())["code"], "INVALID_ID")

            pp.write_bytes(fr.canonical_json_bytes(p_la))
            buf2 = io.StringIO()
            with mock.patch("sys.stdout", buf2):
                rc2 = fr.main(["evaluate-family", "--plan", str(pp), "--batch",
                    str(bp)])
            self.assertEqual(rc2, 2)
            self.assertEqual(json.loads(buf2.getvalue())["code"], "INVALID_ID")

        # Bonus: TrustPolicy._check_sig with unhashable signer_id returns False
        # cleanly
        _, trust = make_witness_and_trust()
        self.assertFalse(trust._check_sig([], b"payload",
            "sig"))  # type: ignore[arg-type]


if __name__ == "__main__":
    unittest.main(verbosity=2)
