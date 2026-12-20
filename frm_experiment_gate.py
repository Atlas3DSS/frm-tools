#!/usr/bin/env python3
"""Host-controlled deterministic experiment gates (pure stdlib, fail-closed).
"""
from __future__ import annotations

import argparse
import ast
import hashlib
import json
import math
import os
import re
import stat
import sys
import unicodedata
from collections import Counter
from datetime import datetime, timezone
from fractions import Fraction
from pathlib import Path
from typing import Any

EXIT_PASS, EXIT_CLI_ERROR, EXIT_VIOLATION = 0, 1, 2
SUITE_FINGERPRINT_FIELDS = ("generator_id", "domain_params", "depth_grid",
    "chance_floor", "prompt_template_sha256", "max_new_tokens", "parser_id")
VALID_ARM_ROLES = frozenset(("frozen_base", "trained_control", "intervention",
    "null_permutation"))
VALID_OUTCOMES = frozenset(("SURVIVED", "FALSIFIED", "INVALID_CONFOUND",
    "ABORTED"))
LEDGER_ENVELOPE_KEYS = frozenset(("seq", "event_type", "recorded_utc",
    "ticket_id", "payload", "prev_hash", "entry_hash"))
GENESIS_HASH = "0" * 64
HEX64_RE, TOKEN_RE = (
    re.compile(r"\A[0-9a-f]{64}\Z"), re.compile(r"\w+|[+\-*/=<>^%]")
)
COORD_DICT_KEYS = frozenset("x y xs ys dx dy xy x_pos y_pos x_val y_val "
    "x_vals y_vals x_coord y_coord x_coords y_coords x_offset y_offset jitter "
    "jitter_x jitter_y jitter_dx offsets dx_override dy_override x_override "
    "y_override coord_override coords coordinates points".split())
COORD_VAR_NAMES = frozenset("xs ys dx dy x_vals y_vals x_coords y_coords "
    "jitter jitter_dx offsets x_offset y_offset coords coordinates points"
    .split())
PLOT_CALL_NAMES = frozenset(("plot", "scatter", "errorbar", "bar", "barh",
    "fill_between", "stem", "step"))
SEQ_WRAP_CALLS = frozenset(("array", "asarray", "asanyarray", "list", "tuple",
    "Series", "tensor"))
O_NOFOLLOW, MAX_CLI_JSON_BYTES = getattr(os, "O_NOFOLLOW", 0), 64 * 1024 * 1024

_is_int = lambda v: isinstance(v, int) and not isinstance(v, bool)
_is_num = lambda v: (not isinstance(v, bool)) and (isinstance(v, int)
    or (isinstance(v, float) and math.isfinite(v)))
_is_hex64 = lambda v: isinstance(v, str) and bool(HEX64_RE.match(v))
_nonempty = lambda v: isinstance(v, str) and bool(v.strip())
_is_path = lambda v: isinstance(v,
    (str, os.PathLike)) and bool((s := str(v)).strip()) and "\x00" not in s
_utc_now = lambda: datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
_canon = lambda obj: json.dumps(obj, sort_keys=True, separators=(",", ":"),
    ensure_ascii=True, allow_nan=False).encode("utf-8")
_sha256 = lambda b: hashlib.sha256(b).hexdigest()
_sha256_json = lambda obj: _sha256(_canon(obj))

def _safe_float(v: Any) -> float | None:
    """Handle safe float."""
    try:
        return f if (_is_num(v) and math.isfinite(f := float(v))) else None
    except OverflowError:
        return None
def _safe_frac_float(f: Fraction) -> float | str:
    """Handle safe frac float."""
    try:
        return v if math.isfinite(v := float(f)) else str(f)
    except OverflowError:
        return str(f)
def _json_safe(obj: Any) -> Any:
    """Handle JSON safe."""
    if obj is None or isinstance(obj, (bool, str, int)):
        return obj
    if isinstance(obj, float):
        return obj if math.isfinite(obj) else str(obj)
    return {str(k): _json_safe(v) for k, v in obj.items()} if isinstance(obj,
        dict) else ([_json_safe(v) for v in obj]
        if isinstance(obj, (list, tuple)) else str(obj))
_v = lambda code, msg, **detail: {"code": code, "message": msg,
    "detail": _json_safe(detail)}
_res = lambda gate, vs, m: {"gate": gate, "passed": not vs,
    "exit_code": EXIT_PASS if not vs else EXIT_VIOLATION, "violations": vs,
    "metrics": _json_safe(m)}
_fail = lambda gate, code, msg, m=None, **d: _res(gate, [_v(code, msg, **d)],
    m or {})
def _parse_iso_utc(v: Any) -> datetime | None:
    """Parse ISO UTC."""
    if not _nonempty(v):
        return None
    try:
        dt = datetime.fromisoformat(v.replace("Z", "+00:00"))
        return dt.astimezone(timezone.utc) if dt.tzinfo is not None else None
    except (ValueError, OverflowError):
        return None
def _loads_strict_json(text: str) -> Any:
    """Load and validate strict JSON."""
    def _pairs(ps: list[tuple[str, Any]]) -> dict[str, Any]:
        """Handle pairs."""
        out: dict[str, Any] = {}
        for k, v in ps:
            if k in out:
                raise ValueError(f"DUPLICATE_JSON_KEY:{k}")
            out[k] = v
        return out
    return json.loads(text, object_pairs_hook=_pairs,
        parse_constant=lambda val: (_ for _
        in ()).throw(ValueError(f"NON_FINITE_JSON_CONSTANT:{val}")))
def _walk_lstat(path: Path, *,
    allow_missing_tail: bool = False) -> tuple[os.stat_result | None,
    dict[str, Any] | None]:
    """Handle walk lstat."""
    if "\x00" in str(path):
        return None, _v("INVALID_PATH", "NUL byte forbidden in path",
            path=str(path))
    if ".." in path.parts:
        return None, _v("PATH_TRAVERSAL_FORBIDDEN",
            f"Parent traversal '..' forbidden: {path}", path=str(path))
    parts = path.parts if path.is_absolute() else (Path(os.getcwd()).parts
        + path.parts)
    cur, st = Path(parts[0]), None
    for idx, part in enumerate(parts):
        cur = Path(part) if idx == 0 else (cur if part == "." else cur / part)
        try:
            st = os.lstat(cur)
        except FileNotFoundError as exc:
            return (None, None) if allow_missing_tail else (None,
                _v("FILE_NOT_FOUND", f"Missing path component: {cur}",
                path=str(path), component=str(cur), error=str(exc)))
        except (OSError, ValueError) as exc:
            return None, _v("FILE_NOT_FOUND", f"Cannot lstat component: {cur}",
                path=str(path), component=str(cur), error=str(exc))
        if stat.S_ISLNK(st.st_mode):
            return None, _v("SYMLINK_FORBIDDEN",
                f"Symlink rejected at component: {cur}", path=str(path),
                component=str(cur))
        if (idx < len(parts) - 1
            or allow_missing_tail) and not stat.S_ISDIR(st.st_mode):
            return None, _v("NON_REGULAR_FILE_FORBIDDEN",
                f"Non-directory ancestor: {cur}", path=str(path),
                component=str(cur))
    return (st,
        None) if (allow_missing_tail
        or (st is not None and stat.S_ISREG(st.st_mode))) else (None,
        _v("NON_REGULAR_FILE_FORBIDDEN", f"Non-regular file: {path}",
        path=str(path)))
_lstat_regular = lambda path: _walk_lstat(path, allow_missing_tail=False)
def _read_raw_nofollow(path: Path, *, hash_only: bool = False,
    max_bytes: int | None = None) -> Any:
    """Read raw O_NOFOLLOW."""
    fd = os.open(path, os.O_RDONLY | O_NOFOLLOW)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise OSError(f"Non-regular file descriptor: {path}")
        if max_bytes is not None and st.st_size > max_bytes:
            raise OSError(f"File exceeds {max_bytes} byte limit: {path}")
        with os.fdopen(fd, "rb") as fh:
            fd = -1
            if not hash_only:
                data = fh.read(max_bytes
                    + 1) if max_bytes is not None else fh.read()
                if max_bytes is not None and len(data) > max_bytes:
                    raise OSError(f"File exceeds {
                        max_bytes} byte limit: {path}")
                return data.decode("utf-8")
            h, total = hashlib.sha256(), 0
            while chunk := fh.read(65536):
                h.update(chunk)
                total += len(chunk)
            return h.hexdigest(), total
    finally:
        os.close(fd) if fd >= 0 else None

# --- Gate 1: Split disjointness ---
_strip_invis = lambda ch: unicodedata.category(ch) in {"Cf",
    "Cc"} or (0xFE00 <= (cp := ord(ch)) <= 0xFE0F) or (0xE0100 <= cp
    <= 0xE01EF)
_norm_text = lambda s: " ".join("".join(" " if ch in "\t\n\r\f\v"
    else ("" if _strip_invis(ch) else ch) for ch
    in unicodedata.normalize("NFKC", s)).casefold().split())
_5grams = lambda toks: frozenset(tuple(toks[i : i + 5]) for i
    in range(len(toks) - 4)) if len(toks) >= 5 else frozenset()
def check_split_disjointness(train_texts: Any, eval_texts: Any,
    max_jaccard: float = 0.85) -> dict[str, Any]:
    """Check split disjointness and return validation results."""
    mj = _safe_float(max_jaccard)
    vs = [] if (mj is not None and 0.0 <= max_jaccard
        <= 1.0) else [_v("INVALID_PARAMETER", "max_jaccard must be in [0, 1]",
        max_jaccard=max_jaccard)]
    if isinstance(train_texts, (str, bytes, dict)) or isinstance(eval_texts,
        (str, bytes, dict)):
        return _res("split_disjointness",
            vs
            + [
                _v("INVALID_SPLIT_INPUT",
                "Splits must be sequences of strings")], {})
    try:
        t_list, e_list = list(train_texts), list(eval_texts)
    except TypeError:
        return _res("split_disjointness",
            vs + [_v("INVALID_SPLIT_INPUT", "Splits must be iterable")], {})
    meta = {"train_count": len(t_list), "eval_count": len(e_list)}
    if not t_list or not e_list:
        return _res("split_disjointness",
            vs
            + [
                _v("EMPTY_SPLIT_POOL", "Both splits must be non-empty",
                **meta)], meta)
    if bad := [{"split": sp, "index": i, "type": type(x).__name__} for sp,
        seq in (("train", t_list), ("eval", e_list)) for i,
        x in enumerate(seq) if not isinstance(x, str)]:
        return _res("split_disjointness",
            vs
            + [
                _v("NON_STRING_SPLIT_ITEM", "Non-string items", count=len(bad),
                examples=bad[:10])], meta)
    if vs or mj is None:
        return _res("split_disjointness", vs, meta)
    t_norm, e_norm = [_norm_text(s) for s in t_list], [_norm_text(s) for s
        in e_list]
    t_hash, e_hash = {}, {}
    for target, seq in ((t_hash, t_norm), (e_hash, e_norm)):
        for i, s in enumerate(seq):
            target.setdefault(_sha256(s.encode("utf-8")), []).append(i)
    if overlap := sorted(set(t_hash) & set(e_hash)):
        vs.append(_v("EXACT_SPLIT_LEAKAGE", f"{len(overlap)} exact overlap(s)",
            overlap_count=len(overlap),
            samples=[
                {"sha256": h, "train_idx": t_hash[h][0],
                "eval_idx": e_hash[h][0]} for h in overlap[:10]]))
    t_toks, e_toks = [TOKEN_RE.findall(s) for s
        in t_norm], [TOKEN_RE.findall(s) for s in e_norm]
    t_grams, t_sets = [_5grams(t) for t in t_toks], [frozenset(t) for t
        in t_toks]
    inv5, short_inv = {}, {}
    for idx, (toks, gs) in enumerate(zip(t_toks, t_grams)):
        for key in (gs if len(toks) >= 5 else t_sets[idx]):
            (inv5 if len(toks) >= 5 else short_inv).setdefault(key,
                []).append(idx)
    all_inv: dict[str, list[int]] | None = None
    if any(len(et) < 5 for et in e_toks):
        all_inv = {}
        for idx, tset in enumerate(t_sets):
            for tk in tset:
                all_inv.setdefault(tk, []).append(idx)
    max_obs, leak_count, top_pairs = 0.0, 0, []
    def _record(jac: float, ti: int, ei: int) -> None:
        """Handle record."""
        nonlocal max_obs, leak_count
        max_obs = max(max_obs, jac)
        if jac > mj:
            leak_count += 1
            if len(top_pairs) < 10 or (jac, -ei, -ti) > (top_pairs[-1][0],
                -top_pairs[-1][2], -top_pairs[-1][1]):
                top_pairs.append((jac, ti, ei))
                top_pairs.sort(key=lambda r: (-r[0], r[2], r[1]))
                del top_pairs[10:]
    for ei, et in enumerate(e_toks):
        if not et:
            continue
        if len(et) >= 5:
            len_eg = len(eg := _5grams(et))
            for ti, inter in Counter(ti for g in eg for ti
                in inv5.get(g, ())).items():
                len_tg = len(t_grams[ti])
                if (ub := min(len_eg, len_tg) / max(len_eg,
                    len_tg)) > mj or ub > max_obs:
                    _record(inter / (len_eg + len_tg - inter), ti, ei)
        if (tok_inv := short_inv if len(et) >= 5 else all_inv):
            eset = frozenset(et)
            for ti, inter in Counter(ti for tk in eset for ti
                in tok_inv.get(tk, ())).items():
                _record(inter / (len(eset) + len(t_sets[ti]) - inter), ti, ei)
    if leak_count:
        vs.append(_v("NGRAM_JACCARD_LEAKAGE",
            f"{leak_count} pair(s) > Jaccard {mj}",
            max_observed_jaccard=round(max_obs, 6), count=leak_count,
            pairs=[{"train_idx": ti, "eval_idx": ei, "jaccard": round(j, 6)}
            for j, ti, ei in top_pairs]))
    return _res("split_disjointness", vs,
        {**meta, "train_unique": len(t_hash), "eval_unique": len(e_hash),
        "exact_overlap_count": len(overlap),
        "max_observed_jaccard": round(max_obs, 6)})

# --- Gate 2: Suite fingerprint & compatibility ---
def compute_suite_fingerprint(spec_dict: dict[str, Any]) -> str:
    """Compute suite fingerprint."""
    if not isinstance(spec_dict, dict):
        raise ValueError("spec_dict must be a dict")
    if missing := [k for k in SUITE_FINGERPRINT_FIELDS if k not in spec_dict
        or spec_dict[k] is None]:
        raise ValueError(f"Missing suite fields: {missing}")
    dg, cf, mn = (
        spec_dict["depth_grid"], spec_dict["chance_floor"],
        spec_dict["max_new_tokens"]
    )
    cf_f = _safe_float(cf)
    if not _nonempty(spec_dict[
        "generator_id"]) or not _nonempty(spec_dict[
            "parser_id"]) or not _is_hex64(spec_dict[
                "prompt_template_sha256"]) or not isinstance(spec_dict[
                    "domain_params"], dict) or not isinstance(dg,
                    (list, tuple)) or not dg or not all(_is_num(d) for d
                    in dg) or cf_f is None or not (0.0 <= cf
                    <= 1.0) or not (_is_int(mn) and mn > 0):
        raise ValueError("Invalid suite fingerprint field value")
    try:
        return _sha256_json({
            **{k: spec_dict[k] for k in SUITE_FINGERPRINT_FIELDS},
            "depth_grid": list(dg), "chance_floor": cf_f,
            "max_new_tokens": int(mn)})
    except (TypeError, ValueError) as exc:
        raise ValueError(f"Non-JSON-serializable suite spec: {exc}") from exc

def check_suite_compatibility(series_specs: Any, *,
    allow_in_distribution: bool = False) -> dict[str, Any]:
    """Check suite compatibility and return validation results."""
    if not isinstance(allow_in_distribution,
        bool) or not isinstance(series_specs,
        (list, tuple)) or not series_specs:
        return _fail("suite_compatibility",
            "INVALID_PARAMETER" if not isinstance(allow_in_distribution, bool)
            else "EMPTY_SERIES_SPECS",
            "Invalid allow_in_distribution or empty series_specs")
    vs, resolved = [], []
    for i, sp in enumerate(series_specs):
        if not isinstance(sp, dict):
            vs.append(_v("INVALID_SUITE_SPEC", f"Series {i} must be dict",
                index=i))
            continue
        lbl, prov = str(sp.get("series_label") or sp.get("label")
            or f"series_{i}"), sp.get("eval_suite_fingerprint_sha256")
        if any(k in sp for k in SUITE_FINGERPRINT_FIELDS):
            try:
                fp = compute_suite_fingerprint(sp)
            except ValueError as exc:
                vs.append(_v("INVALID_SUITE_SPEC", f"{lbl}: {exc}", label=lbl))
                continue
            vs.append(_v("SUITE_FINGERPRINT_MISMATCH",
                f"{lbl}: fingerprint disagrees with spec", label=lbl,
                provided=prov, computed=fp)) if (prov is not None and prov
                != fp) else None
        elif _is_hex64(prov):
            fp = prov
        else:
            vs.append(_v("INVALID_SUITE_SPEC",
                f"{lbl}: lacks suite fields and valid fingerprint", label=lbl))
            continue
        if not isinstance(in_dist := sp.get("eval_in_train_distribution",
            False),
            bool) or ((trend := sp.get("trend_type")) is not None and
            not isinstance(trend, str)):
            vs.append(_v("INVALID_SUITE_SPEC",
                f"{lbl}: invalid eval_in_train_distribution or trend_type",
                label=lbl))
            continue
        resolved.append({"label": lbl, "fp": fp, "id": in_dist,
            "trend": trend.strip().lower() if isinstance(trend, str) else ""})
    vs.append(_v("SUITE_FINGERPRINT_MISMATCH",
        f"{len(fps)} distinct suite fingerprints on one axis",
        fingerprints={r["label"]: r["fp"] for r
        in resolved})) if len(fps := sorted(
            {r["fp"] for r in resolved})) > 1 else None
    id_s, ood_s = [r["label"] for r in resolved if r["id"]], [r["label"] for r
        in resolved if not r["id"]]
    vs.append(_v("ID_ON_OOD_TREND_FORBIDDEN",
        "eval_in_train_distribution=True forbidden on OOD trend",
        id_series=id_s, ood_series=ood_s)) if (id_s
        and ((not allow_in_distribution) or bool(ood_s)
        or any(r["trend"] in {"ood", "ood_scaling", "zero_shot_ood"} for r
        in resolved))) else None
    return _res("suite_compatibility", vs,
        {"series_count": len(series_specs), "unique_fingerprints": fps,
        "id_series": id_s, "ood_series": ood_s})

# --- Gate 3: Arm role enum, matched control parity, step parity, anti-pooling
# ---
def check_role_and_control_parity(runs: Any) -> dict[str, Any]:
    """Check role and control parity and return validation results."""
    if not isinstance(runs, (list, tuple)) or not runs:
        return _fail("role_and_control_parity", "EMPTY_RUNS",
            "runs must be non-empty")
    vs, by_id, parsed = [], {}, []
    for i, run in enumerate(runs):
        if not isinstance(run, dict) or not _nonempty(run.get("run_id")):
            vs.append(_v("INVALID_RUN_SCHEMA", f"Run {i} missing dict/run_id",
                index=i))
            continue
        rid, role = str(run["run_id"]), run.get("arm_role")
        if rid in by_id or not isinstance(role,
            str) or role not in VALID_ARM_ROLES:
            vs.append(_v("DUPLICATE_RUN_ID" if rid in by_id
                else "INVALID_ARM_ROLE",
                f"{rid}: duplicate id or invalid arm_role '{role}'",
                run_id=rid, arm_role=role))
            continue
        fp = run.get("eval_suite_fingerprint_sha256")
        if "suite_spec" in run and run["suite_spec"] is not None:
            try:
                spec_fp = compute_suite_fingerprint(run["suite_spec"])
            except ValueError as exc:
                vs.append(_v("MISSING_SUITE_FINGERPRINT",
                    f"{rid}: invalid suite_spec: {exc}", run_id=rid))
                continue
            if fp is not None and fp != spec_fp:
                vs.append(_v("SUITE_FINGERPRINT_MISMATCH",
                    f"{rid}: fingerprint disagrees with suite_spec",
                    run_id=rid, provided=fp, computed=spec_fp))
                continue
            fp = spec_fp
        steps = run.get("train_steps", 0 if role == "frozen_base" else None)
        if not _is_hex64(fp) or not _is_int(steps) or steps < 0:
            vs.append(_v("MISSING_SUITE_FINGERPRINT" if not _is_hex64(fp)
                else "MISSING_TRAIN_STEPS",
                f"{rid}: invalid fingerprint or train_steps", run_id=rid))
            continue
        if role == "frozen_base" and steps != 0:
            vs.append(_v("FROZEN_BASE_NONZERO_STEPS",
                f"{rid}: frozen_base train_steps={steps}", run_id=rid))
        if "zero_weight_update" in run and not isinstance(run[
            "zero_weight_update"], bool):
            vs.append(_v("INVALID_ZERO_WEIGHT_UPDATE_FLAG",
                f"{rid}: zero_weight_update must be bool", run_id=rid,
                value=run["zero_weight_update"]))
            continue
        lbl = (
            run.get("series_label") if run.get("series_label") is not None
            else run.get("series")
        )
        if (lbl is not None and
            not isinstance(lbl, str)) or (run.get("matched_control_id")
            is not None and
            not isinstance(run.get("matched_control_id"), str)):
            vs.append(_v("INVALID_RUN_SCHEMA",
                f"{rid}: series_label and matched_control_id must be str",
                run_id=rid))
            continue
        rec = {**run, "run_id": rid, "arm_role": role,
            "eval_suite_fingerprint_sha256": fp, "train_steps": steps}
        by_id[rid] = rec
        parsed.append(rec)
    groups: dict[str, list[dict[str, Any]]] = {}
    for run in parsed:
        for field in ("reported_role", "pooled_as", "explicit_role_tag",
            "role_tag"):
            if (val := run.get(field)) is not None and val != run["arm_role"]:
                vs.append(_v("POOLED_CONTROL_INTERVENTION_FORBIDDEN",
                    f"{
                        run['run_id']} ({
                            run['arm_role']}) pooled/mislabeled via {
                                field}={val}", run_id=run["run_id"],
                                field=field, value=val))
                break
        if run["arm_role"] == "intervention":
            zwu = run.get("zero_weight_update", False)
            if zwu is True and run["train_steps"] > 0:
                vs.append(_v("STEP_ASYMMETRY_VIOLATION",
                    f"{run['run_id']}: zero_weight_update=True with steps > 0",
                    run_id=run["run_id"]))
            else:
                allowed = {"trained_control",
                    "frozen_base"} if (zwu is True and run["train_steps"]
                    == 0) else {"trained_control"}
                cid = run.get("matched_control_id")
                pool = [by_id[cid]] if (cid is not None and cid
                    in by_id) else ([] if cid is not None else parsed)
                cands = [c for c in pool if c["arm_role"] in allowed
                    and c["eval_suite_fingerprint_sha256"]
                    == run["eval_suite_fingerprint_sha256"]]
                if not cands:
                    vs.append(_v("MISSING_MATCHED_CONTROL",
                        f"{
                            run['run_id']}: no paired control in {
                                sorted(allowed)} on matching suite",
                                run_id=run["run_id"]))
                elif not any(c["train_steps"] == run["train_steps"] for c
                    in cands):
                    vs.append(_v("STEP_ASYMMETRY_VIOLATION",
                        f"{
                            run['run_id']} ({
                                run['train_steps']}) step mismatch",
                                run_id=run["run_id"],
                                intervention_steps=run["train_steps"],
                                control_steps=[c["train_steps"] for c
                                in cands]))
        if _nonempty(lbl := (run.get("series_label")
            if run.get("series_label") is not None else run.get("series"))):
            groups.setdefault(lbl.strip(), []).append(run)
    for lbl, grp in sorted(groups.items()):
        if "intervention" in (roles := {r["arm_role"] for r
            in grp}) and len(roles) > 1:
            if untagged := [r["run_id"] for r in grp
                if (r.get("explicit_role_tag") if r.get("explicit_role_tag")
                is not None else r.get("role_tag")) != r["arm_role"]]:
                vs.append(_v("POOLED_CONTROL_INTERVENTION_FORBIDDEN",
                    f"Series '{lbl}' mixes {sorted(roles)} untagged",
                    series_label=lbl, roles=sorted(roles),
                    untagged_run_ids=untagged))
    return _res("role_and_control_parity", vs,
        {"run_count": len(parsed),
        "role_counts": dict(Counter(r["arm_role"] for r in parsed))})

# --- Gate 4: Truncation, sentinel leakage, completed_only, surface AUROC ---
_JUDGE_LABELS = (
    r"(?:verdict\s+for|model\s+output|extracted\s+answer|extracted(?:_ans)?|"
    r"prediction|answer|response)"
)
def _exact_auroc(labels: list[int], scores: list[float]) -> float | None:
    """Handle exact AUROC."""
    if not (n_pos := sum(labels)) or not (n_neg := len(labels) - n_pos):
        return None
    pairs, rank_sum, i = sorted(zip(scores, labels),
        key=lambda p: p[0]), 0.0, 0
    while i < len(pairs):
        j = i + 1
        while j < len(pairs) and pairs[j][0] == pairs[i][0]:
            j += 1
        rank_sum += sum(pairs[k][1] for k in range(i, j)) * ((i + 1 + j) / 2.0)
        i = j
    return (rank_sum - n_pos * (n_pos + 1) / 2.0) / (n_pos * n_neg)
def _prompt_leaks_sentinel(prompt: str, toks: tuple[str, ...],
    forbid_empty: bool) -> str | None:
    """Handle prompt leaks sentinel."""
    for tok in toks:
        esc = re.escape(tok)
        if re.search(rf"(?<!\w){esc}(?!\w)",
            prompt) or re.search(rf"(?i){
                _JUDGE_LABELS}(?:\s*[:=]\s*|\s+)['\"`]?{esc}['\"`]?(?!\w)",
                prompt):
            return tok
    return "" if (forbid_empty
        and (re.search(r"(?i)verdict\s+for\s+:", prompt)
        or re.search(
            (
                rf"(?i){ _JUDGE_LABELS}(?:\s*[:=]\s*|\s+)(?:\"\s*\"|'\s*'|"
                r"`\s*`|['\"`]?empty['\"`]?(?!\w))"
            ),
                prompt)
                or re.search(rf"(?i){_JUDGE_LABELS}\s*[:=]\s*(?:$|[\r\n])",
                prompt))) else None
def _check_unit(val: Any, name: str, idx: int | str,
    vs: list[dict[str, Any]]) -> float | None:
    """Check unit and return validation results."""
    if (f := _safe_float(val)) is None or not (0.0 <= val <= 1.0):
        vs.append(_v("INVALID_NUMERIC_METRIC",
            f"{name} must be finite in [0, 1]", index=idx, field=name,
            value=val))
        return None
    return f
def check_truncation_and_sentinel_leakage(records: Any,
    max_truncation_rate: float = 0.10,
    forbidden_sentinels: tuple[str, ...] = ("NONE", "", "UNPARSED", "N/A",
    "NULL"), suspicious_base_auroc: float = 0.85,
    low_base_acc: float = 0.50) -> dict[str, Any]:
    """Check truncation and sentinel leakage and return validation results."""
    mtr, sba, lba = (
        _safe_float(max_truncation_rate), _safe_float(suspicious_base_auroc),
        _safe_float(low_base_acc)
    )
    vs = [_v("INVALID_PARAMETER", f"{k} must be finite in [0, 1]", value=rv)
        for k, rv,
        fv
        in (("max_truncation_rate", max_truncation_rate, mtr),
        ("suspicious_base_auroc", suspicious_base_auroc, sba),
        ("low_base_acc", low_base_acc, lba)) if fv is None or
        not (0.0 <= rv <= 1.0)]
    wrapper = records if (isinstance(records, dict)
        and isinstance(records.get("records"), (list, tuple))) else {}
    samples = list(wrapper["records"]) if wrapper else (list(records)
        if isinstance(records, (list, tuple)) else None)
    if not samples:
        return _res("truncation_and_sentinel_leakage",
            vs
            + [
                _v("EMPTY_RECORDS" if samples is not None
                else "INVALID_RECORDS_INPUT", "Non-empty records required")],
                {})
    if not isinstance(forbidden_sentinels, (list, tuple, set, frozenset)):
        return _res("truncation_and_sentinel_leakage",
            vs
            + [
                _v("INVALID_PARAMETER",
                "forbidden_sentinels must be a collection")], {})
    norm_forbid = {str(s).strip().upper() for s in forbidden_sentinels}
    non_empty, forbid_empty = tuple(str(s).strip() for s
        in forbidden_sentinels if str(s).strip()), "" in norm_forbid
    (
        hits, leaks, per_rec_st, comp_cnt, trunc_in_comp, base_y, base_s,
        base_checks, by_sid
    ) = 0, [], True, 0, [], [], [], [], {}
    for i, rec in enumerate(samples):
        if not isinstance(rec,
            dict) or not isinstance(rec.get("hit_max_tokens"), bool):
            vs.append(_v("INVALID_RECORD_SCHEMA",
                f"Record {i} needs dict with bool hit_max_tokens", index=i))
            continue
        hit = rec["hit_max_tokens"]
        hits += int(hit)
        if rec.get("sample_id") is not None:
            by_sid.__setitem__(rec["sample_id"],
                hit) if (isinstance(rec["sample_id"], (str, int)) and
                not isinstance(rec["sample_id"],
                bool)) else vs.append(_v("INVALID_RECORD_SCHEMA",
                f"Record {i}: sample_id must be str or int", index=i))
        if "judge_prompt" in rec and rec["judge_prompt"] is not None \
            and not isinstance(rec[
            "judge_prompt"],
            str):
            vs.append(_v("INVALID_RECORD_SCHEMA",
                f"Record {i}: judge_prompt must be str", index=i))
        if rec.get("sent_to_judge", True) is not False:
            if "extracted_ans_passed_to_judge" in rec and ((
                ans := rec["extracted_ans_passed_to_judge"]) is None
                or str(ans).strip().upper() in norm_forbid):
                leaks.append({"index": i,
                    "field": "extracted_ans_passed_to_judge", "value": ans})
            if isinstance(rec.get("judge_prompt"),
                str) and (m := _prompt_leaks_sentinel(rec["judge_prompt"],
                non_empty, forbid_empty)) is not None:
                leaks.append({"index": i, "field": "judge_prompt",
                    "sentinel": m})
        if not _nonempty(st := rec.get("stratum")):
            per_rec_st = False
        elif st == "completed_only":
            comp_cnt += 1
            trunc_in_comp.append(i) if hit else None
        s_f = None
        if rec.get("s") is not None and (s_f := _safe_float(rec["s"])) is None:
            vs.append(_v("INVALID_NUMERIC_METRIC",
                f"Record {i}: s must be finite", index=i, field="s",
                value=rec["s"]))
        score_vals = [(sk, _safe_float(rec[sk])) for sk
            in ("judge_score", "score") if rec.get(sk) is not None]
        vs.extend(_v("INVALID_NUMERIC_METRIC",
            f"Record {i}: {sk} must be finite", index=i, field=sk,
            value=rec[sk]) for sk, sf in score_vals if sf is None)
        score_f = next((sf for _, sf in score_vals if sf is not None), None)
        auroc_vals = [_check_unit(rec[ak], ak, i, vs) for ak
            in ("auroc", "base_auroc") if rec.get(ak) is not None]
        auroc_f = next((af for af in auroc_vals if af is not None), None)
        acc_f = _check_unit(rec["base_acc"], "base_acc", i,
            vs) if rec.get("base_acc") is not None else None
        corr_raw = (
            rec.get("correct") if rec.get("correct") is not None
            else rec.get("is_correct")
        )
        vs.append(_v("INVALID_RECORD_SCHEMA",
            f"Record {i}: correct must be bool", index=i)) if (corr_raw
            is not None and not isinstance(corr_raw, bool)) else None
        if rec.get("arm_role") == "frozen_base" or (s_f is not None and s_f
            == 0.0):
            base_checks.append((auroc_f, acc_f)) if (auroc_f is not None
                and acc_f is not None) else None
            if isinstance(corr_raw, bool) and score_f is not None:
                base_y.append(int(corr_raw))
                base_s.append(score_f)
    trunc_rate = hits / len(samples)
    vs.append(_v("TRUNCATION_CEILING_EXCEEDED",
        f"truncation_rate={trunc_rate:.4f} > {mtr}",
        truncation_rate=round(trunc_rate, 6))) if (mtr is not None
        and trunc_rate > mtr) else None
    vs.append(_v("SENTINEL_LEAKED_TO_JUDGE",
        f"{len(leaks)} sentinel leak(s) to judge", count=len(leaks),
        examples=leaks[:10])) if leaks else None
    has_wrap = False
    if "strata" in wrapper:
        strata = wrapper["strata"]
        if not isinstance(strata,
            dict) or not isinstance(strata.get("completed_only"),
            list) or (not strata["completed_only"] and hits < len(samples)):
            vs.append(_v("INVALID_COMPLETED_ONLY_STRATUM",
                "wrapper strata.completed_only must be a valid non-empty "
                "list"))
        else:
            has_wrap = True
            if len(strata["completed_only"]) > len(samples) - hits:
                vs.append(_v("INVALID_COMPLETED_ONLY_STRATUM",
                    "strata.completed_only exceeds non-truncated sample "
                    "count"))
            for item in strata["completed_only"]:
                if isinstance(item, dict):
                    has_hit, has_sid = (
                        "hit_max_tokens" in item,
                        "sample_id" in item and item["sample_id"] is not None
                    )
                    bad_hit, bad_sid = has_hit and not isinstance(item[
                        "hit_max_tokens"],
                        bool), has_sid and not (isinstance(item["sample_id"],
                        (str, int)) and
                        not isinstance(item["sample_id"], bool))
                    if bad_hit or bad_sid or (not has_hit and
                        not has_sid) or (by_sid
                        and (not has_sid or item["sample_id"] not in by_sid)):
                        vs.append(_v("INVALID_COMPLETED_ONLY_STRATUM",
                            "Invalid dict item inside strata.completed_only",
                            value=item))
                        break
                    trunc_in_comp.append(item.get("sample_id",
                        -1)) if (item.get("hit_max_tokens") is True
                        or by_sid.get(item.get("sample_id")) is True) else None
                elif isinstance(item, (str, int)) and not isinstance(item,
                    bool):
                    if by_sid and item not in by_sid:
                        vs.append(_v("INVALID_COMPLETED_ONLY_STRATUM",
                            "Unknown sample_id inside strata.completed_only",
                            value=item))
                        break
                    (
                        trunc_in_comp.append(item) if by_sid.get(item) is True
                        else None
                    )
                else:
                    vs.append(_v("INVALID_COMPLETED_ONLY_STRATUM",
                        "Invalid element inside strata.completed_only",
                        value=item))
                    break
    vs.append(_v("TRUNCATED_IN_COMPLETED_STRATUM",
        "Truncated sample inside completed_only stratum",
        examples=trunc_in_comp[:10])) if trunc_in_comp else None
    vs.append(_v("MISSING_COMPLETED_ONLY_STRATUM",
        "Explicit completed_only stratum separation is required")) if not ((
            per_rec_st and (comp_cnt > 0 or hits == len(samples)))
            or has_wrap) else None
    if wrapper.get("frozen_base_metrics") is not None:
        if not isinstance(fbm := wrapper["frozen_base_metrics"], dict):
            vs.append(_v("INVALID_NUMERIC_METRIC",
                "frozen_base_metrics must be dict"))
        else:
            vs.append(_v("INVALID_NUMERIC_METRIC",
                "frozen_base_metrics.s must be finite",
                value=fbm.get("s"))) if (fs := _safe_float(
                    fbm.get("s", 0.0))) is None else None
            fa = _check_unit(fbm.get("auroc"), "frozen_base_metrics.auroc",
                "wrapper", vs) if "auroc" in fbm else None
            fc = _check_unit(fbm.get("base_acc"),
                "frozen_base_metrics.base_acc", "wrapper",
                vs) if "base_acc" in fbm else None
            base_checks.append((fa, fc)) if (fs == 0.0 and fa is not None
                and fc is not None) else None
    c_auroc, c_acc = (_exact_auroc(base_y, base_s),
        sum(base_y) / len(base_y)) if base_y else (None, None)
    base_checks.append((c_auroc, c_acc)) if (c_auroc is not None and c_acc
        is not None) else None
    vs.append(_v("SUSPICIOUS_SURFACE_LEAKAGE_HALT",
        f"frozen_base (s=0.0) AUROC={
            bad_base[0]:.4f} > {sba} with base_acc={bad_base[1]:.4f} < {lba}",
            auroc=round(bad_base[0], 6),
            base_acc=round(bad_base[1], 6))) if (sba is not None and lba
            is not None
            and (
                bad_base := next(
                    ((av, accv) for av,
                    accv in base_checks if av > sba and accv < lba),
                    None))) else None
    return _res("truncation_and_sentinel_leakage", vs,
        {"record_count": len(samples), "truncated_count": hits,
        "truncation_rate": round(trunc_rate, 6),
        "sentinel_leak_count": len(leaks), "completed_only_count": comp_cnt,
        "computed_frozen_base_auroc": round(c_auroc, 6) if c_auroc is not None
        else None,
        "computed_frozen_base_acc": round(c_acc, 6) if c_acc is not None
        else None})

# --- Gate 5: Immutable prelaunch freeze & postrun verify ---
def _resolve_mod_files(base: Path, mod: str) -> list[Path]:
    """Resolve mod files."""
    parts = [p for p in mod.split(".") if p]
    found = [p for k in range(1, len(parts))
        if os.path.lexists(p := base.joinpath(*parts[:k], "__init__.py"))]
    if parts and (hit := next(
        (c for c
        in (base.joinpath(*parts).with_suffix(".py"),
        base.joinpath(*parts) / "__init__.py") if os.path.lexists(c)), None)):
        found.append(hit)
    return found
def _discover_local_imports(py_path: Path,
    entry_roots: tuple[Path, ...]) -> list[Path]:
    """Handle discover local imports."""
    try:
        tree = ast.parse(_read_raw_nofollow(py_path, hash_only=False),
            filename=str(py_path))
    except (OSError, UnicodeDecodeError, SyntaxError):
        return []
    abs_roots, found = tuple(dict.fromkeys((py_path.parent, *entry_roots))), []
    for n in ast.walk(tree):
        if isinstance(n, ast.Import):
            for alias in n.names:
                [found.extend(_resolve_mod_files(r, alias.name)) for r
                    in abs_roots]
        elif isinstance(n, ast.ImportFrom):
            parents = py_path.parent.parents
            roots = ((parents[min(n.level - 2, len(parents) - 1)]
                if (n.level >= 2 and parents) else py_path.parent),
                ) if n.level > 0 else abs_roots
            mod = n.module or ""
            for r in roots:
                found.append(r / "__init__.py") if (n.level > 0
                    and os.path.lexists(r / "__init__.py")) else None
                found.extend(_resolve_mod_files(r, mod)) if mod else None
                [found.extend(
                    _resolve_mod_files(r,
                    f"{mod}.{a.name}" if mod else a.name)) for a in n.names
                    if a.name != "*"]
    return sorted(set(found), key=str)
def freeze_prelaunch_manifest(paths: Any,
    out_manifest_path: str | os.PathLike[str]) -> dict[str, Any]:
    """Handle freeze prelaunch manifest."""
    if isinstance(paths, (str, bytes, os.PathLike)) or not isinstance(paths,
        (list, tuple)) or not paths:
        return _fail("freeze_prelaunch_manifest", "EMPTY_FREEZE_PATHS",
            "paths must be non-empty list")
    if not _is_path(out_manifest_path):
        return _fail("freeze_prelaunch_manifest", "INVALID_MANIFEST_PATH",
            "out_manifest_path must be valid path")
    if ".." in (out_p := Path(out_manifest_path)).parts:
        return _fail("freeze_prelaunch_manifest", "PATH_TRAVERSAL_FORBIDDEN",
            f"Parent traversal '..' forbidden: {out_p}", path=str(out_p))
    if (anc := _walk_lstat(out_p.parent,
        allow_missing_tail=True)[1]) is not None:
        return _res("freeze_prelaunch_manifest", [anc], {})
    if os.path.lexists(out_p):
        return _fail("freeze_prelaunch_manifest",
            "SYMLINK_FORBIDDEN" if stat.S_ISLNK(os.lstat(out_p).st_mode)
            else "MANIFEST_ALREADY_EXISTS", f"Target exists: {out_p}",
            path=str(out_p))
    if bad_p := [_v("INVALID_FREEZE_PATH", f"Path {i} must be str or PathLike",
        index=i, value=p) for i, p in enumerate(paths) if not _is_path(p)]:
        return _res("freeze_prelaunch_manifest", bad_p, {})
    valid_paths = [Path(p) for p in paths]
    if trav := [_v("PATH_TRAVERSAL_FORBIDDEN",
        f"Parent traversal '..' forbidden: {p}", path=str(p)) for p
        in valid_paths if ".." in p.parts]:
        return _res("freeze_prelaunch_manifest", trav, {})
    entry_roots, queue, seen, entries, vs = tuple(dict.fromkeys(
        Path(os.path.abspath(p)).parent for p in valid_paths)), [(p,
        "explicit") for p in valid_paths], set(), [], []
    while queue:
        raw_p, src = queue.pop(0)
        if (err := _lstat_regular(raw_p)[1]) is not None:
            vs.append(err)
            continue
        if (key := os.path.abspath(raw_p)) in seen:
            continue
        seen.add(key)
        try:
            sha, sz = _read_raw_nofollow(raw_p, hash_only=True)
        except OSError as exc:
            vs.append(_v("FILE_READ_ERROR", f"Cannot read {raw_p}: {exc}",
                path=str(raw_p)))
            continue
        entries.append({"path": key, "sha256": sha, "size_bytes": sz,
            "source": src})
        queue.extend((imp, "local_import") for imp
            in _discover_local_imports(Path(key),
            entry_roots)) if raw_p.suffix == ".py" else None
    if vs:
        return _res("freeze_prelaunch_manifest", vs,
            {"checked_count": len(seen)})
    entries.sort(key=lambda e: e["path"])
    manifest = {"schema_version": "frm_prelaunch_freeze_v1",
        "created_utc": _utc_now(), "files": entries,
        "manifest_payload_sha256": _sha256_json(entries)}
    raw = (json.dumps(manifest, indent=2, sort_keys=True, allow_nan=False)
        + "\n").encode("utf-8")
    try:
        out_p.parent.mkdir(parents=True, exist_ok=True)
        tmp = out_p.with_name(f".{out_p.name}.tmp.{os.getpid()}")
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | O_NOFOLLOW,
            0o444)
        with os.fdopen(fd, "wb") as fh:
            fh.write(raw)
            fh.flush()
            os.fsync(fh.fileno())
            os.fchmod(fh.fileno(), 0o444)
        os.replace(tmp, out_p)
    except OSError as exc:
        return _fail("freeze_prelaunch_manifest", "MANIFEST_WRITE_ERROR",
            f"Cannot write manifest: {exc}", path=str(out_p))
    return _res("freeze_prelaunch_manifest", [],
        {"manifest_path": str(out_p), "manifest_sha256": _sha256(raw),
        "manifest_payload_sha256": manifest["manifest_payload_sha256"],
        "file_count": len(entries),
        "mode_octal": oct(stat.S_IMODE(os.lstat(out_p).st_mode))})
def verify_postrun_freeze(manifest_path: str | os.PathLike[str]) -> dict[str,
    Any]:
    """Verify postrun freeze."""
    if not _is_path(manifest_path):
        return _fail("verify_postrun_freeze", "INVALID_MIDFLIGHT_MUTATION",
            "manifest_path must be valid path")
    st, err = _lstat_regular(mp := Path(manifest_path))
    if err is not None or st is None:
        return _fail("verify_postrun_freeze", "INVALID_MIDFLIGHT_MUTATION",
            f"Manifest unusable: {mp}", {"manifest_path": str(mp)},
            reason=err["code"] if err else "missing")
    vs = [_v("INVALID_MIDFLIGHT_MUTATION",
        "Manifest writable (expected 0o444)",
        mode_octal=oct(stat.S_IMODE(st.st_mode)))] if (st.st_mode
        & 0o222) != 0 else []
    try:
        manifest = _loads_strict_json(_read_raw_nofollow(mp, hash_only=False,
            max_bytes=MAX_CLI_JSON_BYTES))
    except (OSError, UnicodeDecodeError, ValueError) as exc:
        return _fail("verify_postrun_freeze", "INVALID_MIDFLIGHT_MUTATION",
            f"Corrupt manifest: {exc}")
    if not isinstance(files := (manifest.get("files")
        if isinstance(manifest, dict) else None), list) or not files:
        return _fail("verify_postrun_freeze", "INVALID_MIDFLIGHT_MUTATION",
            "Empty manifest")
    if manifest.get("manifest_payload_sha256") != _sha256_json(files):
        vs.append(_v(
            "INVALID_MIDFLIGHT_MUTATION",
            "Manifest payload digest mismatch",
        ))
    verified = 0
    for e in files:
        if not isinstance(e,
            dict) or not (isinstance(e.get("path"), str)
            and _is_path(e.get("path"))) or not _is_hex64(e.get("sha256")):
            vs.append(_v("INVALID_MIDFLIGHT_MUTATION",
                "Malformed manifest entry", entry=e))
        elif (fe := _lstat_regular(fp := Path(e["path"]))[1]) is not None:
            vs.append(_v("INVALID_MIDFLIGHT_MUTATION",
                f"File missing/swapped: {fp}", path=str(fp),
                reason=fe["code"]))
        else:
            try:
                sha, sz = _read_raw_nofollow(fp, hash_only=True)
            except OSError as exc:
                vs.append(_v("INVALID_MIDFLIGHT_MUTATION",
                    f"Cannot read frozen file {fp}: {exc}", path=str(fp)))
                continue
            if sha != e["sha256"] or not _is_int(e.get(
                "size_bytes")) or sz != e["size_bytes"]:
                vs.append(_v("INVALID_MIDFLIGHT_MUTATION",
                    f"Byte mutation in {fp}", path=str(fp),
                    expected_sha256=e["sha256"], actual_sha256=sha))
            else:
                verified += 1
    return _res("verify_postrun_freeze", vs,
        {"manifest_path": str(mp), "total_files": len(files),
        "verified_files": verified})

# --- Gate 6: Exact McNemar + global Holm-Bonferroni + Russo-Zou floor ---
def exact_mcnemar_pvalue(b: int, c: int) -> Fraction:
    """Handle exact McNemar pvalue."""
    if not (_is_int(b) and _is_int(c) and b >= 0 and c >= 0):
        raise ValueError("b and c must be non-negative integers")
    if (m := b + c) == 0:
        return Fraction(1, 1)
    term = tail = math.comb(m, 0)
    for i in range(1, min(b, c) + 1):
        term = term * (m - i + 1) // i
        tail += term
    return Fraction(min(1 << m, 2 * tail), 1 << m)
def check_global_multiplicity(cell_results: Any, alpha: float = 0.05,
    require_all_cells: bool = True, *, min_required_cells: int | None = None,
    total_planned_tests: int | None = None, bits: float | None = None,
    sigma: float = 0.5, direction: str = "positive") -> dict[str, Any]:
    """Check global multiplicity and return validation results."""
    if not isinstance(cell_results, (list, tuple)) or not cell_results:
        return _fail("global_multiplicity", "EMPTY_CELL_RESULTS",
            "cell_results must be non-empty")
    alpha_f_num = _safe_float(alpha)
    sigma_f = _safe_float(sigma)
    bits_f = _safe_float(bits) if bits is not None else None
    vs = []
    if alpha_f_num is None or not (0.0 < alpha < 1.0) or sigma_f is None \
        or not (sigma > 0.0) or (bits
        is not None
        and (bits_f is None or
        not (bits >= 0.0))) or not isinstance(require_all_cells,
        bool) or not isinstance(direction,
        str) or direction not in {"positive", "negative",
        "two_sided"} or (min_required_cells is not None
        and (not _is_int(min_required_cells) or min_required_cells < 1)):
        vs.append(_v("INVALID_PARAMETER",
            "Invalid multiplicity gate parameter", alpha=alpha, sigma=sigma,
            bits=bits, direction=direction))
    if total_planned_tests is not None and (not _is_int(total_planned_tests)
        or total_planned_tests < 1 or total_planned_tests < len(cell_results)):
        vs.append(_v("INVALID_TOTAL_PLANNED_TESTS",
            "total_planned_tests must be int >= len(cell_results)",
            total_planned_tests=total_planned_tests,
            observed_cells=len(cell_results)))
    if vs or alpha_f_num is None or sigma_f is None:
        return _res("global_multiplicity", vs, {})
    planned_m = (
        total_planned_tests if total_planned_tests is not None
        else len(cell_results)
    )
    gate_bits, gate_sigma, alpha_frac, seen_ids, rows = (bits_f if bits_f
        is not None
        else math.log2(
            planned_m)), sigma_f, Fraction(str(alpha_f_num)), set(), []
    for i, cell in enumerate(cell_results):
        if not isinstance(cell,
            dict) or not _nonempty(raw_cid := cell.get("cell_id",
            f"cell_{i}")):
            vs.append(_v("INVALID_CELL_SCHEMA",
                f"Cell {i} needs dict with non-empty str cell_id", index=i))
            continue
        if (cid := raw_cid.strip()) in seen_ids:
            vs.append(_v("DUPLICATE_CELL_ID", f"Duplicate cell_id '{cid}'",
                cell_id=cid))
            continue
        seen_ids.add(cid)
        a, b, c, d, n = (
            cell.get("a"), cell.get("b"), cell.get("c"), cell.get("d"),
            cell.get("n")
        )
        if (a is not None and (not _is_int(a) or a < 0)) or (d is not None
            and (not _is_int(d) or d < 0)):
            vs.append(_v("INVALID_CELL_SCHEMA",
                f"{cid}: a and d must be non-negative ints", cell_id=cid))
            continue
        n = (a + b + c + d) if (n is None and _is_int(a) and _is_int(d)
            and _is_int(b) and _is_int(c)) else n
        if not (_is_int(b) and _is_int(c) and b >= 0 and c >= 0 and _is_int(n)
            and n > 0 and n >= b + c) or (a is not None and d is not None
            and a + b + c + d != n) or (a is not None and a + b + c > n) or (d
            is not None and d + b + c > n):
            vs.append(_v("INVALID_CELL_SCHEMA", f"{cid}: invalid counts or n",
                cell_id=cid))
            continue
        exact_delta_f = Fraction(b - c, n)
        exact_delta = float(exact_delta_f)
        if cell.get("delta") is not None and ((
            df := _safe_float(cell["delta"])) is None
            or abs(Fraction(df) - exact_delta_f) > Fraction(1, 10**9)):
            vs.append(_v("FORGED_CELL_DELTA",
                f"{cid}: delta={cell['delta']} != (b-c)/n={exact_delta:.6f}",
                cell_id=cid, supplied=cell["delta"], exact=exact_delta))
            continue
        eff, bad_rz = {"bits": gate_bits, "sigma": gate_sigma}, False
        for key, floor_v, strict_pos in (("bits", gate_bits, False),
            ("sigma", gate_sigma, True)):
            if cell.get(key) is not None:
                if (cf := _safe_float(cell[key])) is None or (cell[key] <= 0
                    if strict_pos else cell[key] < 0) or cf < floor_v:
                    vs.append(_v("UNTRUSTED_RUSSO_ZOU_OVERRIDE",
                        f"{
                            cid}: cell {
                                key} cannot weaken gate {key}={floor_v}",
                                cell_id=cid, field=key, supplied=cell[key],
                                floor=floor_v))
                    bad_rz = True
                else:
                    eff[key] = max(floor_v, cf)
        if bad_rz:
            continue
        rz = 0.0 if eff["bits"] == 0.0 else (math.exp(lr)
            if (lr := 0.5 * (math.log(2.0 * eff["bits"]) - math.log(n))
            + math.log(eff["sigma"])) < 709.0 else float("inf"))
        rz_ok = True if eff["bits"] == 0.0 else (Fraction(
            (b - c) ** 2) > Fraction(
                2) * Fraction(
                    str(eff["bits"])) * (Fraction(str(eff["sigma"])) ** 2) * n)
        p_ex = exact_mcnemar_pvalue(b, c)
        dir_ok = (b > c) if direction == "positive" else ((c > b) if direction
            == "negative" else (b != c))
        rows.append({"cell_id": cid, "arm_id": cell.get("arm_id"), "b": b,
            "c": c, "n": n, "delta": exact_delta, "p_exact": p_ex,
            "p_value": float(p_ex), "russo_zou_floor": rz,
            "direction_passed": dir_ok, "russo_zou_passed": rz_ok})
    if vs:
        return _res("global_multiplicity", vs, {"planned_tests": planned_m})
    rows.sort(key=lambda r: (r["p_exact"], r["cell_id"]))
    step_fail, prev_adj = False, Fraction(0, 1)
    for rank, r in enumerate(rows):
        rem = planned_m - rank
        prev_adj = min(Fraction(1, 1), max(prev_adj, r["p_exact"] * rem))
        step_fail = step_fail or (r["p_exact"] > alpha_frac / rem)
        r.update({"holm_adjusted_p": float(prev_adj),
            "holm_passed": not step_fail,
            "cell_passed": bool((not step_fail) and r["direction_passed"]
            and r["russo_zou_passed"])})
    passed, failed = [r["cell_id"] for r in rows
        if r["cell_passed"]], [r["cell_id"] for r in rows if
        not r["cell_passed"]]
    if rz_fail := [r["cell_id"] for r in rows if r["holm_passed"]
        and r["direction_passed"] and not r["russo_zou_passed"]]:
        vs.append(_v("RUSSO_ZOU_FLOOR_NOT_CLEARED",
            f"Failed Russo-Zou floor: {rz_fail}", cells=rz_fail))
    needed = max(planned_m,
        min_required_cells or 0) if require_all_cells else (min_required_cells
        or 1)
    if len(passed) < needed:
        vs.append(_v("PARTIAL_CELL_CHERRY_PICK"
            if ((require_all_cells and passed)
            or (min_required_cells is not None))
            else "GLOBAL_MULTIPLICITY_FAILED",
            f"{len(passed)}/{planned_m} cells passed (required {needed})",
            passed_cells=passed, failed_cells=failed, required_cells=needed))
    return _res("global_multiplicity", vs,
        {"planned_tests": planned_m, "alpha": alpha_f_num,
        "passed_cell_count": len(passed), "required_cell_count": needed,
        "cells": [{k: v for k, v in r.items() if k != "p_exact"} for r
        in rows]})

# --- Gate 7: Append-only SHA-256 hash-chained enrollment ledger ---
def _validate_ticket(t: Any) -> list[dict[str, Any]]:
    """Validate ticket."""
    if not isinstance(t, dict):
        return [_v("INVALID_TICKET", "ticket must be a dict")]
    pa = t.get("prior_art_checked")
    pa_ok = isinstance(pa,
        list) and bool(pa) and all(isinstance(x, dict)
        and _nonempty(x.get("query_or_repo"))
        and _parse_iso_utc(x.get("checked_utc")) is not None
        and _nonempty(x.get("verdict")) for x in pa)
    if pa_ok:
        try:
            _canon(pa)
        except (TypeError, ValueError):
            pa_ok = False
    spend_f = _safe_float(t.get("max_spend_usd"))
    return [_v(c, m) for ok, c,
        m in (
            (_nonempty(t.get("ticket_id")), "INVALID_TICKET_ID",
            "ticket_id required"),
            (_nonempty(t.get("pre_locked_kill_rule")), "MISSING_KILL_RULE",
            "pre_locked_kill_rule required"),
            (spend_f is not None and spend_f >= 0.0, "INVALID_MAX_SPEND",
            "max_spend_usd finite >= 0 required"),
            (pa_ok, "MISSING_OR_INVALID_PRIOR_ART",
            "prior_art_checked must be non-empty JSON-valid list"),
            (_is_hex64(t.get("prelaunch_freeze_sha256")),
            "INVALID_PRELAUNCH_FREEZE_SHA256",
            "prelaunch_freeze_sha256 must be 64-hex")) if not ok]
def _validate_outcome(o: Any) -> tuple[str | None, list[dict[str, Any]]]:
    """Validate outcome."""
    if not isinstance(o, dict):
        return None, [_v("INVALID_OUTCOME", "outcome must be dict")]
    st = o.get("status") if o.get("status") is not None else o.get("outcome")
    st_ok = isinstance(st, str) and st in VALID_OUTCOMES
    return (st if st_ok else None), ([] if st_ok
        else [
            _v("INVALID_OUTCOME_STATUS",
            f"status not in {sorted(VALID_OUTCOMES)}", status=st)]) + ([]
            if _is_hex64(o.get("artifact_sha256"))
            else [
                _v("INVALID_ARTIFACT_SHA256",
                "artifact_sha256 must be 64-hex")])
def _read_chain(path: Path) -> tuple[list[dict[str, Any]], dict[str, datetime],
    set[str], str, datetime | None, list[dict[str, Any]]]:
    """Read chain."""
    entries = []
    enrolled = {}
    closed = set()
    prev = GENESIS_HASH
    last_ts = None
    vs = []
    if "\x00" in str(path) or ".." in path.parts:
        return entries, enrolled, closed, prev, last_ts, [_v(
            "PATH_TRAVERSAL_FORBIDDEN" if ".." in path.parts
            else "INVALID_PATH", f"Unsafe ledger path: {path}",
            path=str(path))]
    if not os.path.lexists(path):
        vs.append(anc) if (anc := _walk_lstat(path.parent,
            allow_missing_tail=True)[1]) is not None else None
        return entries, enrolled, closed, prev, last_ts, vs
    if (err := _lstat_regular(path)[1]) is not None:
        return entries, enrolled, closed, prev, last_ts, [err]
    try:
        lines = _read_raw_nofollow(path, hash_only=False,
            max_bytes=MAX_CLI_JSON_BYTES).split("\n")
    except (OSError, UnicodeDecodeError) as exc:
        return entries, enrolled, closed, prev, last_ts, [_v(
            "HASH_CHAIN_CORRUPTED", f"Cannot decode ledger: {exc}")]
    lines.pop() if (lines and lines[-1] == "") else None
    for seq, line in enumerate(lines, start=1):
        try:
            rec = _loads_strict_json(line)
        except ValueError as exc:
            vs.append(_v("DUPLICATE_JSON_KEY"
                if str(exc).startswith("DUPLICATE_JSON_KEY:")
                else "HASH_CHAIN_CORRUPTED", f"Line {seq}: {exc}", line=seq))
            continue
        if not isinstance(rec,
            dict) or set(rec.keys()) != LEDGER_ENVELOPE_KEYS:
            extra = sorted(set(rec.keys())
                - LEDGER_ENVELOPE_KEYS) if isinstance(rec, dict) else []
            vs.append(_v("UNEXPECTED_ENVELOPE_KEY" if extra
                else "HASH_CHAIN_CORRUPTED",
                f"Line {seq}: invalid envelope keys", line=seq, extra=extra))
            prev = str(rec.get("entry_hash", "")) if isinstance(rec,
                dict) else ""
            continue
        try:
            exp = _sha256_json({k: rec[k] for k
                in ("seq", "event_type", "recorded_utc", "ticket_id",
                "payload", "prev_hash")})
        except (TypeError, ValueError) as exc:
            vs.append(_v("HASH_CHAIN_CORRUPTED", f"Line {seq}: {exc}",
                line=seq))
            continue
        if (
            not _is_int(rec["seq"])
            or rec["seq"] != seq
            or rec["prev_hash"] != prev
            or rec["entry_hash"] != exp
        ):
            vs.append(_v("HASH_CHAIN_CORRUPTED",
                f"Hash chain broken at line {seq}", line=seq))
            prev = str(rec["entry_hash"])
            continue
        prev = exp
        entries.append(rec)
        if (ts := _parse_iso_utc(rec["recorded_utc"])) is None:
            vs.append(_v("HASH_CHAIN_CORRUPTED",
                f"Bad timestamp at line {seq}", line=seq))
            continue
        if last_ts is not None and ts < last_ts:
            vs.append(_v("NON_MONOTONIC_LEDGER_TIMESTAMP",
                f"Line {seq} timestamp predates previous entry", line=seq))
        else:
            last_ts = ts
        ev, tid, pay = rec["event_type"], rec["ticket_id"], rec["payload"]
        if not _nonempty(tid):
            vs.append(_v("INVALID_TICKET_ID",
                f"Line {seq}: invalid envelope ticket_id", line=seq))
        elif ev == "ENROLL":
            vs.extend(_validate_ticket(pay))
            vs.append(_v("ENVELOPE_PAYLOAD_MISMATCH",
                f"Line {seq}: ticket_id mismatch", line=seq)) if (
                not isinstance(pay, dict) or pay.get("ticket_id")
                != tid) else None
            vs.append(_v("DUPLICATE_TICKET_ID",
                f"Duplicate enrollment '{tid}'",
                ticket_id
                =tid)) if tid in enrolled else enrolled.__setitem__(tid,
                ts)
        elif ev == "CLOSE":
            vs.extend(_validate_outcome(pay)[1])
            vs.append(_v("ENVELOPE_PAYLOAD_MISMATCH",
                f"Line {seq}: close ticket_id mismatch",
                line=seq)) if (isinstance(pay, dict) and "ticket_id" in pay
                and pay["ticket_id"] != tid) else None
            if tid not in enrolled or ts < enrolled[tid]:
                vs.append(_v("UNENROLLED_OUTCOME_FORBIDDEN",
                    f"Outcome without prior enrollment: {tid}", ticket_id=tid))
            elif tid in closed:
                vs.append(_v("TICKET_ALREADY_CLOSED", f"Already closed: {tid}",
                    ticket_id=tid))
            else:
                closed.add(tid)
        else:
            vs.append(_v("UNKNOWN_LEDGER_EVENT", f"Unknown event '{ev}'",
                line=seq))
    return entries, enrolled, closed, prev, last_ts, vs
def _append_chain(path: Path, seq: int, ev: str, ts: str, tid: str,
    pay: dict[str, Any], prev: str) -> dict[str, Any]:
    """Handle append chain."""
    body = {"seq": seq, "event_type": ev, "recorded_utc": ts, "ticket_id": tid,
        "payload": pay, "prev_hash": prev}
    entry = {**body, "entry_hash": _sha256_json(body)}
    path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND | O_NOFOLLOW,
        0o644)
    try:
        with os.fdopen(fd, "wb") as fh:
            fd = -1
            fh.write(_canon(entry) + b"\n")
            fh.flush()
            os.fsync(fh.fileno())
    finally:
        os.close(fd) if fd >= 0 else None
    return entry
def _check_ts_monotonic(src: Any, key: str, last_ts: datetime | None,
    vs: list[dict[str, Any]]) -> tuple[str, datetime | None]:
    """Check ts monotonic and return validation results."""
    raw = src.get(key) if isinstance(src, dict) else None
    ts = _utc_now() if (not isinstance(src, dict) or key not in src or raw
        is None) else raw
    if (dt := _parse_iso_utc(ts)) is None:
        vs.append(_v("INVALID_TIMESTAMP", f"{key} must be ISO-8601 UTC"))
    elif last_ts is not None and dt < last_ts:
        vs.append(_v("NON_MONOTONIC_LEDGER_TIMESTAMP",
            f"{key} predates latest ledger entry"))
    return ts, dt
def _prep_ledger(gate_name: str, ledger_path: Any,
    missing_code: str | None = None, tid: Any = None) -> tuple[Path | None,
    dict[str, Any] | None]:
    """Handle prep ledger."""
    if not _is_path(ledger_path):
        return None, _fail(gate_name, "INVALID_LEDGER_PATH",
            "ledger_path must be valid path")
    if ".." in (path := Path(ledger_path)).parts:
        return None, _fail(gate_name, "PATH_TRAVERSAL_FORBIDDEN",
            f"Parent traversal '..' forbidden: {path}",
            {"ledger_path": str(path)}, path=str(path))
    if (anc := _walk_lstat(path.parent,
        allow_missing_tail=True)[1]) is not None:
        return None, _res(gate_name, [anc], {"ledger_path": str(path)})
    if missing_code is not None and not os.path.lexists(path):
        return None, _fail(gate_name, missing_code, f"No ledger at {path}",
            ticket_id=tid)
    return path, None
def _append_safe(gate_name: str, path: Path, seq: int, ev: str, ts: str,
    tid: str, pay: dict[str, Any], prev: str,
    extra: dict[str, Any]) -> dict[str, Any]:
    """Handle append safe."""
    try:
        e = _append_chain(path, seq, ev, ts, tid, pay, prev)
    except (OSError, ValueError, TypeError) as exc:
        return _fail(gate_name, "LEDGER_WRITE_ERROR",
            f"Cannot append {ev}: {exc}")
    return _res(gate_name, [],
        {"ledger_path": str(path), "ticket_id": tid, "seq": e["seq"],
        "entry_hash": e["entry_hash"], **extra})
def enroll_ticket(ledger_path: str | os.PathLike[str],
    ticket: Any) -> dict[str, Any]:
    """Handle enroll ticket."""
    path, err = _prep_ledger("enroll_ticket", ledger_path)
    if err is not None or path is None:
        return err  # type: ignore[return-value]
    entries, enrolled, _, prev, last_ts, vs = _read_chain(path)
    vs.extend(_validate_ticket(ticket))
    ts, _ = _check_ts_monotonic(ticket, "enrolled_utc", last_ts, vs)
    if isinstance(ticket,
        dict) and _nonempty(ticket.get(
            "ticket_id")) and ticket["ticket_id"].strip() in enrolled:
        vs.append(_v("DUPLICATE_TICKET_ID",
            f"Already enrolled: {ticket['ticket_id'].strip()}",
            ticket_id=ticket["ticket_id"].strip()))
    if vs:
        return _res("enroll_ticket", vs, {"ledger_path": str(path)})
    pay = {"ticket_id": ticket["ticket_id"].strip(),
        "pre_locked_kill_rule": ticket["pre_locked_kill_rule"].strip(),
        "max_spend_usd": float(ticket["max_spend_usd"]),
        "prior_art_checked": ticket["prior_art_checked"],
        "prelaunch_freeze_sha256": ticket["prelaunch_freeze_sha256"]}
    return _append_safe("enroll_ticket", path, len(entries) + 1, "ENROLL", ts,
        pay["ticket_id"], pay, prev, {})
def close_ticket(ledger_path: str | os.PathLike[str], ticket_id: Any,
    outcome: Any) -> dict[str, Any]:
    """Handle close ticket."""
    path, err = _prep_ledger("close_ticket", ledger_path,
        "UNENROLLED_OUTCOME_FORBIDDEN", ticket_id)
    if err is not None or path is None:
        return err  # type: ignore[return-value]
    entries, enrolled, closed, prev, last_ts, vs = _read_chain(path)
    st, oe = _validate_outcome(outcome)
    vs.extend(oe)
    ts, cdt = _check_ts_monotonic(outcome, "closed_utc", last_ts, vs)
    tid = ticket_id.strip() if _nonempty(ticket_id) else None
    if tid is None or tid not in enrolled or (cdt is not None
        and cdt < enrolled[tid]):
        vs.append(_v("UNENROLLED_OUTCOME_FORBIDDEN",
            f"Outcome lacks prior enrollment for '{ticket_id}'",
            ticket_id=ticket_id))
    elif tid in closed:
        vs.append(_v("TICKET_ALREADY_CLOSED", f"Already closed: '{tid}'",
            ticket_id=tid))
    if vs or tid is None:
        return _res("close_ticket", vs,
            {"ledger_path": str(path), "ticket_id": ticket_id})
    pay = {"status": st, "artifact_sha256": outcome["artifact_sha256"],
        **({"notes": outcome["notes"].strip()}
        if _nonempty(outcome.get("notes")) else {})}
    return _append_safe("close_ticket", path, len(entries) + 1, "CLOSE", ts,
        tid, pay, prev, {"status": st})
def audit_enrollment_ledger(ledger_path: str | os.PathLike[str], *,
    allow_open_tickets: bool = False) -> dict[str, Any]:
    """Handle audit enrollment ledger."""
    if not isinstance(allow_open_tickets, bool):
        return _fail("audit_enrollment_ledger", "INVALID_PARAMETER",
            "allow_open_tickets must be bool")
    path, err = _prep_ledger("audit_enrollment_ledger", ledger_path,
        "LEDGER_NOT_FOUND")
    if err is not None or path is None:
        return err  # type: ignore[return-value]
    entries, enrolled, closed, head, _, vs = _read_chain(path)
    vs.append(_v("EMPTY_LEDGER", f"Empty ledger: {path}")) if (not entries and
        not vs) else None
    vs.append(_v("OPEN_UNRECONCILED_TICKET",
        f"{len(open_t)} open ticket(s) unreconciled",
        open_tickets=open_t)) if ((open_t := sorted(set(enrolled) - closed))
        and not allow_open_tickets) else None
    return _res("audit_enrollment_ledger", vs,
        {"ledger_path": str(path), "total_entries": len(entries),
        "enrolled_count": len(enrolled), "closed_count": len(closed),
        "open_tickets": open_t, "head_hash": head})

# --- Gate 8: Pure-AST plot override guard + scale-invariant exact Pearson ---
_callee_name = lambda fn: fn.id if isinstance(fn,
    ast.Name) else (fn.attr if isinstance(fn, ast.Attribute) else "")
_unwrap = lambda n: _unwrap(n.value) if isinstance(n, ast.NamedExpr) else n
_is_num_ast = lambda n: (isinstance(u := _unwrap(n), ast.Constant)
    and _is_num(u.value)) or (isinstance(u, ast.UnaryOp)
    and isinstance(u.op, (ast.UAdd, ast.USub))
    and _is_num_ast(u.operand)) or (isinstance(u, ast.BinOp)
    and isinstance(u.op,
    (ast.Add, ast.Sub, ast.Mult, ast.Div, ast.FloorDiv, ast.Mod, ast.Pow))
    and _is_num_ast(u.left) and _is_num_ast(u.right))
_is_num_seq = lambda n: (isinstance(u := _unwrap(n), (ast.List, ast.Tuple))
    and bool(u.elts)
    and all(_is_num_ast(e) or _is_num_seq(e) for e
    in u.elts)) or (isinstance(u, ast.Call) and _callee_name(u.func)
    in SEQ_WRAP_CALLS
    and (
        v := (u.args[0] if u.args
        else next((kw.value for kw in u.keywords if kw.arg == "object"),
        None))) is not None and _is_num_seq(v))
_is_num_cont = lambda n: _is_num_ast(n) or _is_num_seq(n)
_is_override_name = lambda vn: any(tok in vn for tok
    in ("override", "manual", "hardcoded"))
_is_coord_name = lambda vn: vn in COORD_VAR_NAMES or vn.endswith(("_coords",
    "_vals", "_offsets", "_jitter"))
_pairs_have_num = lambda seq: isinstance(seq,
    (ast.List, ast.Tuple)) and any(isinstance(el, (ast.List, ast.Tuple))
    and len(el.elts) == 2
    and (_is_num_cont(el.elts[1]) or _dict_has_any_num(el.elts[1])) for el
    in seq.elts)
def _dict_has_any_num(n: ast.AST) -> bool:
    """Handle dict has any num."""
    u = _unwrap(n)
    if isinstance(u, ast.Dict):
        return any(v is not None and (_is_num_cont(v) or _dict_has_any_num(v))
            for v in u.values)
    if isinstance(u, ast.Call) and isinstance(u.func,
        ast.Name) and u.func.id == "dict":
        return any(_is_num_cont(kw.value) or _dict_has_any_num(kw.value)
            for kw in u.keywords) or (len(u.args) == 1
            and _pairs_have_num(u.args[0]))
    return False
def _scan_plot_ast(script_path: Path) -> list[dict[str, Any]]:
    """Scan plot AST."""
    if (err := _lstat_regular(script_path)[1]) is not None:
        return [err]
    try:
        tree = ast.parse(_read_raw_nofollow(script_path, hash_only=False,
            max_bytes=MAX_CLI_JSON_BYTES), filename=str(script_path))
    except (OSError, UnicodeDecodeError, SyntaxError) as exc:
        return [_v("SCRIPT_SYNTAX_ERROR", f"Cannot parse script: {exc}",
            path=str(script_path))]
    hits: list[dict[str, Any]] = []
    for n in ast.walk(tree):
        if isinstance(n, ast.Dict):
            hits.extend(_v("HARDCODED_COORDINATE_OVERRIDE",
                f"Hardcoded dict key '{k.value}' at line {n.lineno}",
                line=n.lineno, key=k.value) for k,
                v in zip(n.keys, n.values) if isinstance(k, ast.Constant)
                and isinstance(k.value, str) and v is not None
                and k.value.strip().lower() in COORD_DICT_KEYS
                and _is_num_cont(v))
        elif isinstance(n, ast.Call):
            callee = _callee_name(n.func)
            if isinstance(n.func, ast.Name) and n.func.id == "dict":
                hits.extend(_v("HARDCODED_COORDINATE_OVERRIDE",
                    f"Hardcoded dict({kw.arg}=...) at line {n.lineno}",
                    line=n.lineno, key=kw.arg) for kw in n.keywords if kw.arg
                    and kw.arg.strip().lower() in COORD_DICT_KEYS
                    and _is_num_cont(kw.value))
                if len(n.args) == 1 and isinstance(n.args[0],
                    (ast.List, ast.Tuple)):
                    hits.extend(_v("HARDCODED_COORDINATE_OVERRIDE",
                        f"Hardcoded dict([('{
                            el.elts[0].value}', ...)]) at line {n.lineno}",
                            line=n.lineno, key=el.elts[0].value) for el
                            in n.args[0].elts
                            if isinstance(el, (ast.List, ast.Tuple))
                            and len(el.elts) == 2
                            and isinstance(el.elts[0], ast.Constant)
                            and isinstance(el.elts[0].value, str)
                            and el.elts[0].value.strip().lower()
                            in COORD_DICT_KEYS and _is_num_cont(el.elts[1]))
            if callee in PLOT_CALL_NAMES:
                hits.extend(_v("HARDCODED_COORDINATE_OVERRIDE",
                    f"Inline hardcoded numeric sequence in {
                        callee}() at line {n.lineno}", line=n.lineno,
                        call=callee) for arg in n.args if _is_num_seq(arg))
                hits.extend(_v("HARDCODED_COORDINATE_OVERRIDE",
                    f"Inline hardcoded {
                        callee}({kw.arg}=...) at line {n.lineno}",
                        line=n.lineno, call=callee, key=kw.arg) for kw
                        in n.keywords if kw.arg
                        in {"x", "y", "xerr", "yerr", "height", "width"}
                        and _is_num_seq(kw.value))
            if isinstance(n.func, ast.Attribute) and callee in {"update",
                "extend", "append", "insert", "setdefault"}:
                bn = n.func.value.id.strip().lower() if isinstance(n.func
                    .value,
                    ast.Name) else ""
                if (_is_override_name(bn)
                    or _is_coord_name(bn)) and (any(_is_num_cont(a)
                    or _dict_has_any_num(a) or _pairs_have_num(a) for a
                    in n.args)
                    or any(_is_num_cont(kw.value)
                    or _dict_has_any_num(kw.value) for kw in n.keywords)):
                    hits.append(_v("HARDCODED_COORDINATE_OVERRIDE",
                        f"Hardcoded {
                            bn}.{callee}() override at line {n.lineno}",
                            line=n.lineno, target=bn, call=callee))
                elif callee == "update" and any(kw.arg
                    and kw.arg.strip().lower() in COORD_DICT_KEYS
                    and _is_num_cont(kw.value) for kw in n.keywords):
                    hits.append(_v("HARDCODED_COORDINATE_OVERRIDE",
                        f"Hardcoded .update() coord override at line {
                            n.lineno}", line=n.lineno, call=callee))
                elif (
                    callee == "setdefault"
                    and len(n.args) >= 2
                    and isinstance(n.args[0], ast.Constant)
                    and isinstance(n.args[0].value, str)
                    and n.args[0].value.strip().lower() in COORD_DICT_KEYS
                    and _is_num_cont(n.args[1])
                ):
                    hits.append(_v("HARDCODED_COORDINATE_OVERRIDE",
                        f"Hardcoded .setdefault() coord override at line {
                            n.lineno}", line=n.lineno, key=n.args[0].value))
        elif isinstance(n,
            (ast.Assign, ast.AnnAssign, ast.AugAssign,
            ast.NamedExpr)) and n.value is not None:
            for t in (n.targets if isinstance(n, ast.Assign) else [n.target]):
                if isinstance(t, ast.Name):
                    vn = t.id.strip().lower()
                    if (_is_override_name(vn)
                        and (_is_num_cont(n.value)
                        or _dict_has_any_num(n.value))) or (_is_coord_name(vn)
                        and (_is_num_seq(n.value)
                        or _dict_has_any_num(n.value))):
                        hits.append(_v("HARDCODED_COORDINATE_OVERRIDE",
                            f"Hardcoded override '{t.id}' at line {n.lineno}",
                            line=n.lineno, target=t.id))
                elif isinstance(t, ast.Subscript) and _is_num_cont(n.value):
                    bn = t.value.id.strip().lower() if isinstance(t.value,
                        ast.Name) else ""
                    sk = t.slice.value.strip().lower() if (isinstance(t.slice,
                        ast.Constant)
                        and isinstance(t.slice.value, str)) else ""
                    if (
                        _is_override_name(bn) or _is_coord_name(bn) or sk
                        in COORD_DICT_KEYS
                    ):
                        hits.append(_v("HARDCODED_COORDINATE_OVERRIDE",
                            f"Hardcoded subscript override at line {n.lineno}",
                            line=n.lineno, target=bn or sk))
    return hits
def _exact_pearson(xs: list[Fraction], ys: list[Fraction]) -> float:
    """Handle exact pearson."""
    if (n := len(xs)) < 2:
        return 0.0
    mx, my = sum(xs) / n, sum(ys) / n
    dx, dy = [v - mx for v in xs], [v - my for v in ys]
    sx, sy = max(abs(v) for v in dx), max(abs(v) for v in dy)
    if sx == 0 or sy == 0:
        return 0.0
    ux, uy = [v / sx for v in dx], [v / sy for v in dy]
    return max(-1.0,
        min(1.0,
        float(
            sum(a * b for a, b in zip(ux, uy))) / math.sqrt(
                float(
                    sum(a * a for a in ux)) * float(sum(b * b for b in uy)))))
_extract_jitter = lambda item: (item.get("x"), item.get("dx"), item.get("y"),
    item.get("axis_span")) if isinstance(item,
    dict) else (((None, item[0], item[1], None) if len(item) == 2
    else (item[0], item[1], item[2], None))
    if (isinstance(item, (list, tuple)) and len(item) in (2, 3)) else None)
def check_plot_script_and_jitter(script_path: str | os.PathLike[str],
    jitter_pairs: Any, *, axis_span: float | None = None,
    max_jitter_fraction: float = 0.015,
    max_abs_corr: float = 1e-6) -> dict[str, Any]:
    """Check plot script and jitter and return validation results."""
    vs = [_v("INVALID_SCRIPT_PATH",
        "script_path must be valid path"
        )] if not _is_path(script_path) else _scan_plot_ast(Path(
            script_path))
    mjf, mac = _safe_float(max_jitter_fraction), _safe_float(max_abs_corr)
    vs.append(_v("INVALID_THRESHOLD",
        "max_jitter_fraction must be finite in [0, 1]",
        value=max_jitter_fraction)) if (mjf is None or
        not (0.0 <= max_jitter_fraction <= 1.0)) else None
    vs.append(_v("INVALID_THRESHOLD", "max_abs_corr must be finite in [0, 1]",
        value=max_abs_corr)) if (mac is None or
        not (0.0 <= max_abs_corr <= 1.0)) else None
    span, raw = (jitter_pairs.get("axis_span") if axis_span is None
        else axis_span,
        jitter_pairs.get("pairs", [])) if isinstance(jitter_pairs,
        dict) else (axis_span, jitter_pairs)
    if not isinstance(raw, (list, tuple)):
        return _res("plot_script_and_jitter",
            vs
            + [
                _v("INVALID_JITTER_INPUT",
                "jitter_pairs must be list or dict")], {})
    dxs, ys, xs_seen = [], [], []
    for i, item in enumerate(raw):
        if (parsed := _extract_jitter(
            item)) is None or not (_is_num(parsed[1]) and _is_num(parsed[2])):
            vs.append(_v("INVALID_JITTER_INPUT", f"Invalid jitter pair at {i}",
                index=i))
            continue
        xv, dx, y, item_span = parsed
        dxs.append(Fraction(dx))
        ys.append(Fraction(y))
        xs_seen.append(Fraction(xv)) if _is_num(xv) else None
        span = item_span if (span is None and item_span is not None) else span
    if span is None:
        span, span_assumed = (max(xs_seen) - min(xs_seen),
            False) if (len(xs_seen) >= 2
            and max(xs_seen) > min(xs_seen)) else (Fraction(1), True)
    elif not _is_num(span) or span <= 0:
        return _res("plot_script_and_jitter",
            vs
            + [
                _v("INVALID_THRESHOLD", "axis_span must be finite > 0",
                axis_span=span)], {})
    else:
        span, span_assumed = Fraction(span), False
    if mjf is None or mac is None:
        return _res("plot_script_and_jitter", vs,
            {"script_path": str(script_path), "pair_count": len(dxs)})
    max_dx_f, corr, lim_f = max((abs(d) for d in dxs),
        default=Fraction(0)), _exact_pearson(dxs,
        ys), Fraction(str(mjf)) * span
    vs.append(_v("Y_COUPLED_JITTER_FORBIDDEN",
        f"|corr(dx,y)|={abs(corr):.8f} > {mac}", pearson_corr=corr)) if (
        not math.isfinite(corr) or abs(corr) > mac) else None
    vs.append(_v("OVERSIZED_JITTER_FORBIDDEN",
        f"max|dx|={_safe_frac_float(max_dx_f)} > {_safe_frac_float(lim_f)}",
        max_abs_dx=_safe_frac_float(max_dx_f),
        max_allowed_dx=_safe_frac_float(lim_f))) if max_dx_f > lim_f else None
    return _res("plot_script_and_jitter", vs,
        {"script_path": str(script_path), "pair_count": len(dxs),
        "pearson_corr": corr, "max_abs_dx": _safe_frac_float(max_dx_f),
        "axis_span": _safe_frac_float(span), "axis_span_assumed": span_assumed,
        "max_allowed_dx": _safe_frac_float(lim_f)})
# --- CLI (0 = PASS, 2 = FAIL_CLOSED_VIOLATION, 1 = CLI/usage error) ---
class _CliUsageError(Exception):
    """Exception raised for CLI usage error conditions."""
class _StrictParser(argparse.ArgumentParser):
    """Represent strict parser state and behavior."""
    def error(self, message: str) -> None:
        """Fail closed by raising a parser error on invalid CLI input."""
        raise _CliUsageError(message)  # type: ignore[override]
def _load_json(path_str: str) -> Any:
    """Load and validate JSON."""
    if not _is_path(path_str):
        raise _CliUsageError(f"Invalid JSON path '{path_str}'")
    if (err := _lstat_regular(p := Path(path_str))[1]) is not None:
        raise _CliUsageError(f"Cannot load JSON '{
            path_str}': {err['code']}: {err['message']}")
    try:
        return _loads_strict_json(_read_raw_nofollow(p, hash_only=False,
            max_bytes=MAX_CLI_JSON_BYTES))
    except (OSError, UnicodeDecodeError, ValueError) as exc:
        raise _CliUsageError(f"Cannot load JSON '{path_str}': {exc}") from exc
def _build_parser() -> _StrictParser:
    """Build parser."""
    p, req, flt = (
        _StrictParser(prog="frm_experiment_gate.py"), {"required": True},
        {"type": float}
    )
    sub = p.add_subparsers(dest="cmd", required=True)
    for name, defs in {
        "split-disjointness": [(("--input",), {}), (("--train",), {}),
        (("--eval",), {"dest": "eval_file"}),
        (("--max-jaccard",), {**flt, "default": 0.85})],
        "suite-fingerprint": [(("--spec",), req)],
        "suite-compatibility": [(("--input",), req),
        (("--allow-in-distribution",), {"action": "store_true"})],
        "role-parity": [(("--input",), req)],
        "truncation-sentinel": [(("--input",), req),
        (("--max-truncation-rate",), {**flt, "default": 0.10}),
        (("--suspicious-base-auroc",), {**flt, "default": 0.85}),
        (("--low-base-acc",), {**flt, "default": 0.50})],
        "freeze-prelaunch": [(("--out",), req), (("paths",), {"nargs": "+"})],
        "verify-freeze": [(("--manifest",), req)],
        "global-multiplicity": [(("--input",), req),
        (("--alpha",), {**flt, "default": 0.05}),
        (("--allow-partial-cells",), {"action": "store_true"}),
        (("--min-required-cells",), {"type": int}),
        (("--total-planned-tests",), {"type": int}), (("--bits",), flt),
        (("--sigma",), {**flt, "default": 0.5})],
        "enroll-ticket": [(("--ledger",), req), (("--ticket",), req)],
        "close-ticket": [(("--ledger",), req), (("--ticket-id",), req),
        (("--outcome",), req)],
        "audit-ledger": [(("--ledger",), req),
        (("--allow-open-tickets",), {"action": "store_true"})],
        "plot-jitter": [(("--script",), req), (("--jitter",), {}),
        (("--axis-span",), flt)],
    }.items():
        sp = sub.add_parser(name)
        [sp.add_argument(*flags, **kw) for flags, kw in defs]
    return p
def _cli_split(a: argparse.Namespace) -> dict[str, Any]:
    """Handle CLI split."""
    if a.input:
        if not isinstance(d := _load_json(a.input), dict):
            raise _CliUsageError("--input must be a JSON object")
        return check_split_disjointness(d.get("train_texts"),
            d.get("eval_texts"), a.max_jaccard)
    if a.train and a.eval_file:
        return check_split_disjointness(_load_json(a.train),
            _load_json(a.eval_file), a.max_jaccard)
    raise _CliUsageError("Provide --input or both --train and --eval")
def _cli_fp(a: argparse.Namespace) -> dict[str, Any]:
    """Handle CLI fp."""
    try:
        return _res("suite_fingerprint", [],
            {"eval_suite_fingerprint_sha256": compute_suite_fingerprint(
                _load_json(a.spec))})
    except ValueError as exc:
        return _fail("suite_fingerprint", "INVALID_SUITE_SPEC", str(exc))
def _cli_compat(a: argparse.Namespace) -> dict[str, Any]:
    """Handle CLI compat."""
    d = _load_json(a.input)
    if not isinstance(d, dict):
        return check_suite_compatibility(d,
            allow_in_distribution=a.allow_in_distribution)
    raw_allow = d.get("allow_in_distribution", False)
    return check_suite_compatibility(d.get("series_specs"),
        allow_in_distribution=raw_allow if not isinstance(raw_allow, bool)
        else (a.allow_in_distribution or raw_allow))
def main(argv: list[str] | None = None) -> int:
    """Run the CLI entrypoint and return an exit code."""
    try:
        a = _build_parser().parse_args(argv)
        unwrap = lambda p, k: (d.get(k)
            if isinstance(d := _load_json(p), dict) else d)
        res = {
            "split-disjointness": lambda: _cli_split(a),
            "suite-fingerprint": lambda: _cli_fp(a),
            "suite-compatibility": lambda: _cli_compat(a),
            "role-parity": lambda: check_role_and_control_parity(
                unwrap(a.input, "runs")),
            "truncation-sentinel": lambda:
                check_truncation_and_sentinel_leakage(
                _load_json(a.input),
            a.max_truncation_rate,
            suspicious_base_auroc=a.suspicious_base_auroc,
            low_base_acc=a.low_base_acc),
            "freeze-prelaunch": lambda: freeze_prelaunch_manifest(a.paths,
            a.out), "verify-freeze": lambda: verify_postrun_freeze(a.manifest),
            "global-multiplicity": lambda: check_global_multiplicity(
                unwrap(a.input, "cell_results"), a.alpha,
                not a.allow_partial_cells,
                min_required_cells=a.min_required_cells,
                total_planned_tests=a.total_planned_tests, bits=a.bits,
                sigma=a.sigma),
            "enroll-ticket": lambda: enroll_ticket(a.ledger,
            _load_json(a.ticket)),
            "close-ticket": lambda: close_ticket(a.ledger, a.ticket_id,
            _load_json(a.outcome)),
            "audit-ledger": lambda: audit_enrollment_ledger(a.ledger,
            allow_open_tickets=a.allow_open_tickets),
            "plot-jitter": lambda: check_plot_script_and_jitter(a.script,
            _load_json(a.jitter) if a.jitter else [], axis_span=a.axis_span),
        }[a.cmd]()
    except _CliUsageError as exc:
        print(json.dumps({"error": "CLI_USAGE_ERROR", "message": str(exc)},
            allow_nan=False), file=sys.stderr)
        return EXIT_CLI_ERROR
    print(json.dumps(_json_safe(res), indent=2, sort_keys=True,
        allow_nan=False))
    return int(res["exit_code"])
if __name__ == "__main__":
    raise SystemExit(main())
