#!/usr/bin/env python3
"""Adversarial & Regression Test Suite for Clean-Sheet LangSec
`frm_review_budget.py`.

Covers strict caller-variable enforcement, Clean-Markdown LangSec intake, item
packing,
anti-Goodhart caveats, strict JSON schema, backing-link & symlink containment,
3-tier
repository separation, parser-differential regression cases, O(n) linear-time
DoS bounds,
and CLI contracts.
"""

from __future__ import annotations

import inspect
import json
import os
import pathlib
import subprocess
import sys
import tempfile
import time
import unittest

HERE = pathlib.Path(__file__).resolve().parent
SCRIPT = HERE / "frm_review_budget.py"

sys.path.insert(0, str(HERE))
import frm_review_budget as m  # noqa: E402


def _mk_corpus(root: pathlib.Path) -> None:
    """Build corpus."""
    (root / "source1.md").write_text(
        "# Source 1\n\n## Alpha Section\n\nPrimary data.\n\n## Aydınlı Clan — "
        "Section 2\n\nMore data.\n",
        encoding="utf-8",
    )
    (root / "source2.md").write_text("# Source 2\n\nSecondary data.\n",
        encoding="utf-8")
    (root / "logo.png").write_text("PNG_DATA", encoding="utf-8")


def _valid_md(
    *,
    cats: list[str] | None = None,
    facts: list[str] | None = None,
    univs: list[str] | None = None,
    include_layer: bool = True,
    extra: str = "",
    caveat_block: str | None = None,
    flag_line: str = "- `certifies_zero_unknowns: false`",
) -> str:
    """Handle valid Markdown."""
    cats = cats if cats is not None else ["Category Alpha"]
    facts = facts if facts is not None else ["Fact one backed by [Source "
        "1](source1.md#alpha-section)."]
    univs = univs if univs is not None else ["Candidate universal one.\n   - "
        "**Binary kill condition:** Falsified if null matches."]
    lines = ["# Technical Review", "", "## Executive Summary", "",
        f"### Categories ({len(cats)})"]
    lines.extend(f"{i}. {c}" for i, c in enumerate(cats, 1))
    lines.extend(["", f"### Verified Facts ({len(facts)})"])
    lines.extend(f"{i}. {f}" for i, f in enumerate(facts, 1))
    if univs:
        lines.extend(["",
            f"### Candidate Universal for Testing ({len(univs)})"])
        lines.extend(f"{i}. {u}" for i, u in enumerate(univs, 1))
    lines.extend(["",
        "**Deeper sipping:** [Source 1](source1.md) | [Source 2](source2.md)",
        "", "---", ""])
    if include_layer:
        lines.extend([
            "## Layer 1: Primary Mechanisms", "",
            "### Categories (1)", "1. Mechanism Class A", "",
            "### Facts (1)",
            "1. Observed invariant in [Source 2](source2.md).", "",
            "---", "",
        ])
    if extra:
        lines.extend([extra, ""])
    if caveat_block is None:
        lines.extend(["## What We Cannot Say", "",
            "Observed outputs do not certify untested regimes or omitted "
            "literature.",
            "", flag_line, ""])
    else:
        lines.extend([caveat_block, "", flag_line, ""])
    return "\n".join(lines)


def _valid_json_obj(**overrides: object) -> dict[str, object]:
    """Handle valid JSON obj."""
    obj: dict[str, object] = {
        "schema": m.INPUT_JSON_SCHEMA,
        "title": "Structured Technical Review",
        "executive_summary": {
            "title": "Executive Summary",
            "categories": ["Cat A"],
            "facts": ["Fact A backed by [Source 1](source1.md)."],
            "candidate_universals": [
                {"claim": "Universal claim A.",
                "binary_kill_condition": "Falsified if baseline matches."}
            ],
        },
        "layers": [
            {
                "title": "Layer 1",
                "categories": ["Cat B"],
                "facts": ["Fact B backed by [Source 2](source2.md)."],
            }
        ],
        "backing_links": ["source1.md", "source2.md"],
        "what_we_cannot_say": "Observed outputs do not certify untested "
        "regimes or omitted primary sources.",
        "certifies_zero_unknowns": False,
    }
    obj.update(overrides)
    return obj


def _mk_repo(
    root: pathlib.Path,
    *,
    readme: str | None = None,
    centaur: str | None = None,
    agent: str | None = None,
) -> None:
    """Build repo."""
    if readme is None:
        readme = (
            "# Demo Verifier\n\n"
            "Deterministic structural verifier for technical reviews.\n\n"
            "## Epistemic Boundaries\n\n"
            "- **What We Cannot Say:** Structural checks do not certify "
            "empirical truth or completeness.\n"
            "- `certifies_zero_unknowns: false`\n\n"
            "See [CENTAUR.md](CENTAUR.md) and [AGENT.md](AGENT.md).\n"
        )
    if centaur is None:
        centaur = (
            "# CENTAUR.md\n\nOperator guide for choosing review budgets.\n\n"
            "See [README.md](README.md) and [AGENT.md](AGENT.md).\n"
        )
    if agent is None:
        agent = (
            "# AGENT.md\n\nMachine wire contract and exit codes.\n\nSee "
            "[README.md](README.md) and [CENTAUR.md](CENTAUR.md).\n"
        )
    (root / "README.md").write_text(readme, encoding="utf-8")
    (root / "CENTAUR.md").write_text(centaur, encoding="utf-8")
    (root / "AGENT.md").write_text(agent, encoding="utf-8")
    (root / "logo.png").write_text("PNG", encoding="utf-8")


def _codes(report: dict[str, object]) -> set[str]:
    """Handle codes."""
    return {v["code"] for v in report["violations"]}  # type: ignore[index]


def _run_cli(*args: str) -> tuple[int, dict[str, object]]:
    """Run CLI."""
    proc = subprocess.run(
        [sys.executable, "-B", "-W", "error", str(SCRIPT), *args],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.stderr == "", f"Unexpected stderr under -W error: {proc
        .stderr!r}"
    return proc.returncode, json.loads(proc.stdout)


class TestStrictBudgetVariableEnforcement(unittest.TestCase):
    """Tests for strict budget variable enforcement."""
    def test_no_default_caps_in_signatures_or_dataclass(self) -> None:
        """Verify no default caps in signatures or dataclass."""
        for fn in (m.check_markdown_review, m.check_json_data,
            m.check_json_review):
            sig = inspect.signature(fn)
            for pname in ("max_facts", "max_categories", "max_universals"):
                self.assertIs(sig.parameters[pname].default,
                    inspect.Parameter.empty)
        sig_t = inspect.signature(m.check_repo_tiers)
        self.assertIs(sig_t.parameters["max_front_words"].default,
            inspect.Parameter.empty)
        with self.assertRaises(TypeError):
            m.ReviewBudget(max_facts=5,
                max_categories=3)  # type: ignore[call-arg]

    def test_validate_positive_and_non_negative_ints(self) -> None:
        """Verify validate positive and non negative ints."""
        for bad in (None, True, False, 0, -1, 5.0, float("nan"), float("inf"),
            float("-inf"), "5", 10**18):
            with self.assertRaises(m.BudgetValidationError):
                m.validate_positive_int("max_facts", bad)
        self.assertEqual(m.validate_positive_int("max_facts", 1), 1)
        self.assertEqual(m.validate_non_negative_int("max_semicolons_per_item",
            0), 0)
        with self.assertRaises(m.BudgetValidationError):
            m.validate_non_negative_int("max_semicolons_per_item", -1)

    def test_parse_cli_int_strict_rejects_hostile_tokens(self) -> None:
        """Verify parse CLI int strict rejects hostile tokens."""
        bad_tokens = [
            None, "", " ", " 5", "5 ", "true", "false", "NaN", "inf", "-inf",
            "5.0",
            "+5", "05", "00", "0", "-0", "-1", "٥", "1_000", "9" * 19,
            "9" * 4300,
        ]
        for tok in bad_tokens:
            with self.assertRaises(m.BudgetValidationError,
                msg=f"Should reject {tok!r}"):
                m.parse_cli_int_strict("max-facts", tok, min_value=1)
        # Regression: "-0" rejected even when min_value=0.
        with self.assertRaises(m.BudgetValidationError):
            m.parse_cli_int_strict("max-semicolons-per-item", "-0",
                min_value=0)
        self.assertEqual(m.parse_cli_int_strict("max-semicolons-per-item", "0",
            min_value=0), 0)
        self.assertEqual(m.parse_cli_int_strict("max-facts", "9" * 18,
            min_value=1), 10**18 - 1)


class TestVaryingDomainBudgetsAndStructure(unittest.TestCase):
    """Tests for varying domain budgets and structure."""
    def test_varying_domain_budgets_and_single_layer(self) -> None:
        """Verify varying domain budgets and single layer."""
        with tempfile.TemporaryDirectory() as td:
            d = pathlib.Path(td)
            _mk_corpus(d)
            for mf, mc, mu in ((3, 2, 1), (5, 3, 1), (7, 4, 2)):
                p = d / f"rev_{mf}_{mc}_{mu}.md"
                p.write_text(
                    _valid_md(
                        cats=[f"Cat {i}" for i in range(1, mc + 1)],
                        facts=[f"Fact {i} from [Source 1](source1.md)." for i
                        in range(1, mf + 1)],
                        univs=[f"Univ {i}." for i in range(1, mu + 1)],
                    ),
                    encoding="utf-8",
                )
                rep = m.check_markdown_review(p, max_facts=mf,
                    max_categories=mc, max_universals=mu)
                self.assertTrue(rep["passed"], rep["violations"])
                rep_tight = m.check_markdown_review(p,
                    max_facts=max(1, mf - 1), max_categories=mc,
                    max_universals=mu)
                if mf > 1:
                    self.assertFalse(rep_tight["passed"])
                    self.assertIn("FACT_CAP_EXCEEDED", _codes(rep_tight))

            # Single-layer requires explicit --allow-single-layer
            ps = d / "single.md"
            ps.write_text(_valid_md(include_layer=False, univs=[]),
                encoding="utf-8")
            self.assertIn("INSUFFICIENT_LAYERS",
                _codes(
                    m.check_markdown_review(ps, max_facts=3, max_categories=2,
                    max_universals=1)))
            self.assertTrue(m.check_markdown_review(ps, max_facts=3,
                max_categories=2, max_universals=1,
                allow_single_layer=True)["passed"])

    def test_structural_smuggling_and_declared_counts(self) -> None:
        """Verify structural smuggling and declared counts."""
        with tempfile.TemporaryDirectory() as td:
            d = pathlib.Path(td)
            _mk_corpus(d)
            # Declared count mismatch
            p1 = d / "mismatch.md"
            p1.write_text(_valid_md().replace("### Verified Facts (1)",
                "### Verified Facts (3)"), encoding="utf-8")
            self.assertIn("DECLARED_COUNT_MISMATCH",
                _codes(
                    m.check_markdown_review(p1, max_facts=5, max_categories=3,
                    max_universals=1)))
            # >18 digit declared count
            p2 = d / "bigcount.md"
            p2.write_text(_valid_md().replace("### Verified Facts (1)",
                f"### Verified Facts ({'9'*5000})"), encoding="utf-8")
            self.assertIn("DECLARED_COUNT_INVALID",
                _codes(
                    m.check_markdown_review(p2, max_facts=5, max_categories=3,
                    max_universals=1)))
            # Duplicate bucket
            p3 = d / "dup.md"
            p3.write_text(_valid_md().replace("**Deeper sipping:**",
                "### Facts (1)\n1. Extra fact.\n\n**Deeper sipping:**"),
                encoding="utf-8")
            self.assertIn("DUPLICATE_BUCKET_SUBSECTION",
                _codes(
                    m.check_markdown_review(p3, max_facts=5, max_categories=3,
                    max_universals=1)))
            # Unrecognized subheading
            p4 = d / "unrec.md"
            p4.write_text(_valid_md().replace("**Deeper sipping:**",
                "### Bonus Notes\n1. Hidden.\n\n**Deeper sipping:**"),
                encoding="utf-8")
            self.assertIn("UNRECOGNIZED_SUMMARY_SUBHEADING",
                _codes(
                    m.check_markdown_review(p4, max_facts=5, max_categories=3,
                    max_universals=1)))
            # Post-footer smuggling
            p5 = d / "postfoot.md"
            p5.write_text(_valid_md().replace(
                "**Deeper sipping:** [Source 1](source1.md) | [Source "
                "2](source2.md)",
                "**Deeper sipping:** [Source 1](source1.md)\n\nSmuggled text "
                "after footer."),
                encoding="utf-8")
            self.assertIn("POST_FOOTER_SMUGGLING",
                _codes(
                    m.check_markdown_review(p5, max_facts=5, max_categories=3,
                    max_universals=1)))
            # Post-separator smuggling
            p6 = d / "postsep.md"
            p6.write_text(_valid_md(
                extra="Smuggled paragraph right after separator without "
                "heading."),
                encoding="utf-8")
            self.assertIn("POST_SEPARATOR_SMUGGLING",
                _codes(
                    m.check_markdown_review(p6, max_facts=5, max_categories=3,
                    max_universals=1)))
            # Multi-subbullet under universal rejected
            p7 = d / "twosub.md"
            p7.write_text(_valid_md(
                univs=[
                    "Claim.\n   - **Kill condition:** A.\n   - **Second "
                    "bullet:** B."]),
                    encoding="utf-8")
            self.assertIn("BULLET_STUFFING",
                _codes(
                    m.check_markdown_review(p7, max_facts=5, max_categories=3,
                    max_universals=1)))
            # Clean --- followed directly by epistemic bullets is allowed
            p8 = d / "clean_footer.md"
            p8.write_text(
                _valid_md(
                    caveat_block="- **What We Cannot Say:** Structural bounds "
                    "do not establish prose truth."),
                encoding="utf-8",
            )
            self.assertTrue(m.check_markdown_review(p8, max_facts=5,
                max_categories=3, max_universals=1)["passed"])


class TestPackedItemStuffing(unittest.TestCase):
    """Tests for packed item stuffing."""
    def test_packing_code_citations_and_math_non_masking(self) -> None:
        """Verify packing code citations and math non masking."""
        with tempfile.TemporaryDirectory() as td:
            d = pathlib.Path(td)
            _mk_corpus(d)
            # Citations & inline code pass even with --reject-packed-items
            # --max-semicolons-per-item 0
            p_ok = d / "ok_cite.md"
            p_ok.write_text(
                _valid_md(
                    facts=[
                        "Uses `<br>` and ` • ` and `a; b; c` (Smith 2020; "
                        "Jones 2021) in [Source 1](source1.md)."]),
                encoding="utf-8",
            )
            rep_ok = m.check_markdown_review(p_ok, max_facts=3,
                max_categories=2, max_universals=1, reject_packed_items=True,
                max_semicolons_per_item=0)
            self.assertTrue(rep_ok["passed"], rep_ok["violations"])

            # Advisory when flags off; failure when enabled
            p_semi = d / "semi.md"
            p_semi.write_text(_valid_md(
                facts=[
                    "Claim A; Claim B; Claim C in [Source 1](source1.md)."]),
                    encoding="utf-8")
            rep_adv = m.check_markdown_review(p_semi, max_facts=3,
                max_categories=2, max_universals=1)
            self.assertTrue(rep_adv["passed"])
            self.assertTrue(any(a["code"] == "COMPOUND_ITEM_NOTICE" for a
                in rep_adv["advisories"]))
            self.assertIn("PACKED_SEMICOLON_STUFFING",
                _codes(
                    m.check_markdown_review(p_semi, max_facts=3,
                    max_categories=2, max_universals=1,
                    reject_packed_items=True)))
            self.assertIn("PACKED_SEMICOLON_STUFFING",
                _codes(
                    m.check_markdown_review(p_semi, max_facts=3,
                    max_categories=2, max_universals=1,
                    max_semicolons_per_item=1)))

            # Unclosed `(` in prose never blinds semicolon stuffing; `$...$`
            # never masks HTML/semicolons
            p_uncl = d / "uncl.md"
            p_uncl.write_text(_valid_md(
                facts=[
                    "Fact (; Claim B; Claim C; Claim D in [Source "
                    "1](source1.md)."]),
                    encoding="utf-8")
            self.assertIn("PACKED_SEMICOLON_STUFFING",
                _codes(
                    m.check_markdown_review(p_uncl, max_facts=3,
                    max_categories=2, max_universals=1,
                    reject_packed_items=True)))
            p_math = d / "math.md"
            p_math.write_text(_valid_md(
                facts=["$$A <br> B; C; D$$ in [Source 1](source1.md)."]),
                encoding="utf-8")
            c_math = _codes(m.check_markdown_review(p_math, max_facts=3,
                max_categories=2, max_universals=1, reject_packed_items=True))
            self.assertIn("RAW_HTML_FORBIDDEN", c_math)
            self.assertIn("PACKED_SEMICOLON_STUFFING", c_math)


class TestCaveatsAndStrictJson(unittest.TestCase):
    """Tests for caveats and strict JSON."""
    def test_strict_json_parsing_and_schema(self) -> None:
        """Verify strict JSON parsing and schema."""
        with tempfile.TemporaryDirectory() as td:
            d = pathlib.Path(td)
            _mk_corpus(d)
            p_ok = d / "ok.json"
            p_ok.write_text(json.dumps(_valid_json_obj()), encoding="utf-8")
            self.assertTrue(m.check_json_review(p_ok, max_facts=3,
                max_categories=2, max_universals=1)["passed"])

            for nm, raw in [
                ("nan", '{"a": NaN}'),
                ("inf", '{"a": Infinity}'),
                ("overflow", '{"a": 1e309}'),
                ("dup", '{"title": "A", "title": "B"}'),
                ("deep", "[" * 70 + "]" * 70),
                ("surrogate", '{"title": "\\ud800"}'),
                ("nul", '{"title": "a\\u0000b"}'),
            ]:
                pf = d / f"{nm}.json"
                pf.write_text(raw, encoding="utf-8")
                rep = m.check_json_review(pf, max_facts=3, max_categories=2,
                    max_universals=1)
                self.assertFalse(rep["passed"], f"{nm} should fail")
                self.assertIn("INVALID_JSON", _codes(rep))

            # Unknown field, ambiguous alias, null layers, non-bool
            # certifies_zero_unknowns, true flag
            self.assertIn("UNKNOWN_JSON_FIELD",
                _codes(
                    m.check_json_data(_valid_json_obj(extra_key=1),
                    corpus_root=d, max_facts=3, max_categories=2,
                    max_universals=1)))
            self.assertIn("INVALID_FIELD_TYPE",
                _codes(
                    m.check_json_data(_valid_json_obj(layers=None),
                    corpus_root=d, max_facts=3, max_categories=2,
                    max_universals=1)))
            self.assertIn("INVALID_CERTIFIES_ZERO_UNKNOWNS",
                _codes(
                    m.check_json_data(
                        _valid_json_obj(certifies_zero_unknowns=0),
                        corpus_root=d, max_facts=3, max_categories=2,
                        max_universals=1)))
            self.assertIn("CERTIFIES_ZERO_UNKNOWNS_TRUE",
                _codes(
                    m.check_json_data(
                        _valid_json_obj(certifies_zero_unknowns=True),
                        corpus_root=d, max_facts=3, max_categories=2,
                        max_universals=1)))
            bad_blk = dict(_valid_json_obj()["executive_summary"],
                verified_facts=["Dup"])  # type: ignore[arg-type]
            self.assertIn("AMBIGUOUS_FIELD_ALIAS",
                _codes(
                    m.check_json_data(
                        _valid_json_obj(executive_summary=bad_blk),
                        corpus_root=d, max_facts=3, max_categories=2,
                        max_universals=1)))

    def test_certifies_true_in_fenced_block_and_hollow_caveats(self) -> None:
        """Verify certifies true in fenced block and hollow caveats."""
        with tempfile.TemporaryDirectory() as td:
            d = pathlib.Path(td)
            _mk_corpus(d)
            p_f = d / "czu_fence.md"
            p_f.write_text(_valid_md(
                extra
                ="## Notes\n\n```yaml\ncertifies_zero_unknowns: true\n```"),
                encoding="utf-8")
            self.assertIn("CERTIFIES_ZERO_UNKNOWNS_TRUE",
                _codes(
                    m.check_markdown_review(p_f, max_facts=3, max_categories=2,
                    max_universals=1)))

            for stub in ("TBD", "None", "No known caveats exist.",
                "Work in progress"):
                ps = d / "stub.md"
                ps.write_text(_valid_md(
                    caveat_block=f"## What We Cannot Say\n\n{stub}"),
                    encoding="utf-8")
                self.assertIn("EMPTY_OR_STUB_CAVEAT",
                    _codes(
                        m.check_markdown_review(ps, max_facts=3,
                        max_categories=2, max_universals=1)))

            # Empty H1 What We Cannot Say cannot steal subsequent H2 sections
            p_steal = d / "steal.md"
            p_steal.write_text(
                "# What We Cannot Say\n\n"
                + _valid_md(
                    caveat_block="## Appendix\n\nLong narrative paragraph "
                    "here."),
                encoding="utf-8",
            )
            self.assertIn("EMPTY_OR_STUB_CAVEAT",
                _codes(
                    m.check_markdown_review(p_steal, max_facts=3,
                    max_categories=2, max_universals=1)))


class TestBackingLinksAndContainment(unittest.TestCase):
    """Tests for backing links and containment."""
    def test_broken_traversal_symlink_schemes_anchors_and_io(self) -> None:
        """Verify broken traversal symlink schemes anchors and I/O."""
        with tempfile.TemporaryDirectory() as td:
            base = pathlib.Path(td)
            corp = base / "corpus"
            corp.mkdir()
            outside = base / "outside.md"
            outside.write_text("# Outside Secret\n", encoding="utf-8")
            _mk_corpus(corp)
            os.symlink(outside, corp / "escape.md")
            os.symlink(corp / "loop_b.md", corp / "loop_a.md")
            os.symlink(corp / "loop_a.md", corp / "loop_b.md")
            os.symlink(base, corp / "symdir")

            cases = [
                ("missing.md", "BROKEN_BACKING_LINK"),
                ("../outside.md", "PATH_TRAVERSAL_ESCAPE"),
                ("escape.md", "SYMLINK_TRAVERSAL_ESCAPE"),
                ("loop_a.md", "SYMLINK_LOOP"),
                ("//evil.example/x", "PROTOCOL_RELATIVE_LINK_FORBIDDEN"),
                ("?query=1", "INVALID_LINK_TARGET"),
                ("/etc/passwd", "ABSOLUTE_LINK_FORBIDDEN"),
                ("javascript:alert(1)", "FORBIDDEN_LINK_SCHEME"),
                ("file:///etc/passwd", "FORBIDDEN_LINK_SCHEME"),
                ("source1.md#nonexistent", "BROKEN_ANCHOR_FRAGMENT"),
            ]
            for target, exp in cases:
                p = corp / "rev.md"
                p.write_text(_valid_md(
                    facts=[
                        f"Fact linking [T]({target}) and [S](source1.md)."]),
                        encoding="utf-8")
                rep = m.check_markdown_review(p, max_facts=3, max_categories=2,
                    max_universals=1, corpus_root=corp, verify_anchors=True)
                self.assertIn(exp, _codes(rep),
                    f"Target {target!r} got {_codes(rep)}")

            # Symlinked intermediate directory escaping --corpus-root emits
            # SYMLINK_TRAVERSAL_ESCAPE
            (base / "ext_rev.md").write_text(_valid_md(), encoding="utf-8")
            rep_symdir = m.check_markdown_review(
                corp / "symdir" / "ext_rev.md",
                max_facts=3, max_categories=2, max_universals=1,
                corpus_root=corp)
            self.assertIn("SYMLINK_TRAVERSAL_ESCAPE", _codes(rep_symdir))

            # Unicode GFM slug anchor passes
            p_uni = corp / "uni.md"
            p_uni.write_text(_valid_md(
                facts=["Link [Clan](source1.md#aydınlı-clan--section-2)."]),
                encoding="utf-8")
            self.assertTrue(m.check_markdown_review(p_uni, max_facts=3,
                max_categories=2, max_universals=1,
                verify_anchors=True)["passed"])

            # Anchor target FIFO, invalid UTF-8, NUL byte fail closed without
            # hanging or raising
            fifo = corp / "pipe.md"
            os.mkfifo(fifo)
            (corp / "badutf8.md").write_bytes(b"\xff\xfe# Title\n")
            (corp / "nullbin.md").write_bytes(b"# Title\x00\n")
            for bad_f, exp in (("pipe.md#x", "BACKING_LINK_NOT_FILE"),
                ("badutf8.md#x", "TARGET_INVALID_UTF8"),
                ("nullbin.md#x", "TARGET_BINARY_OR_NULL_BYTE")):
                p = corp / "io_rev.md"
                p.write_text(_valid_md(
                    facts=[f"Ref [B]({bad_f}) and [S](source1.md)."]),
                    encoding="utf-8")
                self.assertIn(exp,
                    _codes(
                        m.check_markdown_review(p, max_facts=3,
                        max_categories=2, max_universals=1,
                        verify_anchors=True)))


class TestRepoTiers(unittest.TestCase):
    """Tests for repo tiers."""
    def test_tiers_separation_walls_hype_and_symlinks(self) -> None:
        """Verify tiers separation walls hype and symlinks."""
        with tempfile.TemporaryDirectory() as td:
            base = pathlib.Path(td)
            r = base / "clean"
            r.mkdir()
            _mk_repo(r)
            rep = m.check_repo_tiers(r, max_front_words=100,
                require_caveat=True)
            self.assertTrue(rep["passed"], rep["violations"])
            self.assertEqual(rep["tiers"]["README.md"]["word_count"],
                rep["front_metrics"]["word_count"])

            # Word ceiling exceeded (including fenced code block words!)
            r_fw = base / "fenced_words"
            r_fw.mkdir()
            _mk_repo(r_fw,
                readme="# Tool\n\nSee [CENTAUR.md](CENTAUR.md) and "
                "[AGENT.md](AGENT.md).\n\n```text\n"
                + ("word " * 80) + "\n```\n")
            self.assertIn("FRONT_WORD_CEILING_EXCEEDED",
                _codes(m.check_repo_tiers(r_fw, max_front_words=50)))

            # Symlink loop vs symlink escape on AGENT.md
            r_loop = base / "loop"
            r_loop.mkdir()
            _mk_repo(r_loop)
            (r_loop / "AGENT.md").unlink()
            os.symlink(r_loop / "b.md", r_loop / "AGENT.md")
            os.symlink(r_loop / "AGENT.md", r_loop / "b.md")
            self.assertIn("SYMLINK_LOOP",
                _codes(m.check_repo_tiers(r_loop, max_front_words=200)))

            outside = base / "out.md"
            outside.write_text("# Out\n", encoding="utf-8")
            r_esc = base / "esc"
            r_esc.mkdir()
            _mk_repo(r_esc)
            (r_esc / "AGENT.md").unlink()
            os.symlink(outside, r_esc / "AGENT.md")
            self.assertIn("SYMLINK_TRAVERSAL_ESCAPE",
                _codes(m.check_repo_tiers(r_esc, max_front_words=200)))

            # CRLF duplicate content detected
            r_dup = base / "dup"
            r_dup.mkdir()
            _mk_repo(r_dup)
            (r_dup / "AGENT.md").write_bytes((
                r_dup / "CENTAUR.md").read_text().replace("\n",
                "\r\n").encode("utf-8"))
            self.assertIn("DUPLICATE_TIER_FILES",
                _codes(m.check_repo_tiers(r_dup, max_front_words=200)))

            # Telemetry walls: badges, untagged JSON fence >=15, raw SHA256
            # wall, hype
            r_wall = base / "wall"
            r_wall.mkdir()
            badges = " ".join((
                f"[![b{ i}](https://img.shields.io/badge/a-b-blue)](https://"
                "example.com)"
            )
                for i in range(4))
            json_dump = "```\n{\n" + "".join(f'  "k{i}": {i},\n' for i
                in range(15)) + "}\n```\n"
            _mk_repo(r_wall,
                readme=(
                    f"# Tool\n\n{ badges}\n\n{ json_dump}\nSee "
                    "[CENTAUR.md](CENTAUR.md) and [AGENT.md](AGENT.md).\n"
                ))
            self.assertIn("TELEMETRY_WALL_DETECTED",
                _codes(m.check_repo_tiers(r_wall, max_front_words=400)))

            # Non-hype technical terms must NOT false-trigger (`!=`, `fast`,
            # `state`)
            r_tech = base / "tech"
            r_tech.mkdir()
            _mk_repo(r_tech,
                readme="# Verifier\n\nChecks `x != y` in linear state scans "
                "with fast deterministic validation.\n\nSee "
                "[CENTAUR.md](CENTAUR.md) and [AGENT.md](AGENT.md).\n")
            self.assertTrue(m.check_repo_tiers(r_tech,
                max_front_words=200)["passed"])


class TestParserDifferentialRegressionsA(unittest.TestCase):
    """Explicit regression tests covering reference definitions, container
    smuggling, and JSON edge cases.
    """

    def test_a9_crit_01_refdef_before_inline_backticks(self) -> None:
        """Verify a9 crit 01 refdef before inline backticks."""
        with tempfile.TemporaryDirectory() as td:
            d = pathlib.Path(td)
            _mk_corpus(d)
            p1 = d / "c1a.md"
            p1.write_text(_valid_md(
                caveat_block='[Observed outputs do not certify untested '
                'regimes`]: javascript:alert(1) "certifies_zero_unknowns: '
                'false`]"',
                flag_line=""),
                encoding="utf-8")
            self.assertIn("REF_LINK_DEF_FORBIDDEN",
                _codes(
                    m.check_markdown_review(p1, max_facts=3, max_categories=2,
                    max_universals=1)))
            p2 = d / "c1b.md"
            p2.write_text(_valid_md(
                extra='[a`]: https://example.com "`]"\n    indented_code()'),
                encoding="utf-8")
            c2 = _codes(m.check_markdown_review(p2, max_facts=3,
                max_categories=2, max_universals=1))
            self.assertIn("REF_LINK_DEF_FORBIDDEN", c2)
            self.assertIn("INDENTED_CODE_BLOCK_FORBIDDEN", c2)

    def test_a9_crit_02_code_span_link_title_swallowing(self) -> None:
        """Verify a9 crit 02 code span link title swallowing."""
        with tempfile.TemporaryDirectory() as td:
            d = pathlib.Path(td)
            _mk_corpus(d)
            p1 = d / "c2a.md"
            p1.write_text(_valid_md(
                extra='`[](x "` certifies_zero_unknowns: tr&#117;e `")`'),
                encoding="utf-8")
            self.assertIn("CERTIFIES_ZERO_UNKNOWNS_TRUE",
                _codes(
                    m.check_markdown_review(p1, max_facts=3, max_categories=2,
                    max_universals=1)))
            p2 = d / "c2b.md"
            p2.write_text(_valid_md(
                extra='```text\n[](x "\n```\ncertifies_zero_unknowns: tr&#117;'
                'e\n```text\n")\n```'),
                encoding="utf-8")
            self.assertIn("CERTIFIES_ZERO_UNKNOWNS_TRUE",
                _codes(
                    m.check_markdown_review(p2, max_facts=3, max_categories=2,
                    max_universals=1)))
            p3 = d / "c2c.md"
            p3.write_text(_valid_md(
                extra='## `[](x "` Layer 2: Uncapped `")`\n\n### `[](x "` '
                'Categories `")`\n1. C1\n2. C2\n3. C3\n\n### `[](x "` Facts '
                '`")`\n1. F1\n2. F2\n3. F3\n4. F4'),
                encoding="utf-8")
            self.assertIn("FACT_CAP_EXCEEDED",
                _codes(
                    m.check_markdown_review(p3, max_facts=3, max_categories=2,
                    max_universals=1)))
            r = d / "r_c2d"
            r.mkdir()
            _mk_repo(r,
                readme='# Tool\n\n## Agent `[](x "` Contract `")`\n\nSee '
                '[CENTAUR.md](CENTAUR.md) and [AGENT.md](AGENT.md).\n')
            self.assertIn("TIER_SEPARATION_VIOLATION",
                _codes(m.check_repo_tiers(r, max_front_words=400)))

    def test_a9_crit_03_non_ascii_ws_blank_line_and_code_img_hype_split(
        self,
    ) -> None:
        """Verify a9 crit 03 non ASCII ws blank line and code img hype."""
        with tempfile.TemporaryDirectory() as td:
            d = pathlib.Path(td)
            for nm, body, exp in [
                ("setext",
                "# Tool\n\nAgent Contract\n\u00a0\n===\n\nSee "
                "[CENTAUR.md](CENTAUR.md) and [AGENT.md](AGENT.md).\n",
                "SETEXT_HEADING_FORBIDDEN"),
                ("table",
                "# Tool\n\n| A | B |\n|---|---|\n" + "| 1 | 2 |\n" * 12
                + "\u00a0\n" + "| 1 | 2 |\n" * 12
                + "\nSee [CENTAUR.md](CENTAUR.md) and [AGENT.md](AGENT.md).\n",
                "TELEMETRY_WALL_DETECTED"),
                ("nbsp_hype",
                "# Tool\n\nA blazing\n\u00a0\nfast tool.\n\nSee "
                "[CENTAUR.md](CENTAUR.md) and [AGENT.md](AGENT.md).\n",
                "HYPE_LANGUAGE_DETECTED"),
                ("code_hype",
                "# Tool\n\nA blazing\n` `\nfast tool.\n\nSee "
                "[CENTAUR.md](CENTAUR.md) and [AGENT.md](AGENT.md).\n",
                "HYPE_LANGUAGE_DETECTED"),
                ("img_hype",
                "# Tool\n\nA blazing\n![](logo.png)\nfast tool.\n\nSee "
                "[CENTAUR.md](CENTAUR.md) and [AGENT.md](AGENT.md).\n",
                "HYPE_LANGUAGE_DETECTED"),
            ]:
                r = d / nm
                r.mkdir()
                _mk_repo(r, readme=body)
                self.assertIn(exp,
                    _codes(m.check_repo_tiers(r, max_front_words=400)))

    def test_a9_crit_04_image_paren_packing_zwsp_and_bull_entity(self) -> None:
        """Verify a9 crit 04 image paren packing zwsp and bull entity."""
        with tempfile.TemporaryDirectory() as td:
            d = pathlib.Path(td)
            _mk_corpus(d)
            for nm, fact, exp in [
                ("imgp",
                "Fact A ![(](source1.md); Fact 2; Fact 3; Fact 4; ![)"
                "](source1.md) [S](source1.md)",
                "PACKED_SEMICOLON_STUFFING"),
                ("zwsp",
                "Fact A \u200b•\u200b Fact 2 \u200b|\u200b Fact 3 (\u200ba) X "
                "(\u200bb) Y [S](source1.md)",
                "FORBIDDEN_INVISIBLE_OR_CONTROL_CHAR"),
                ("bull", "Fact A &bull; Fact 2 [S](source1.md)",
                "HTML_ENTITY_FORBIDDEN"),
            ]:
                p = d / f"{nm}.md"
                p.write_text(_valid_md(facts=[fact]), encoding="utf-8")
                self.assertIn(exp,
                    _codes(
                        m.check_markdown_review(p, max_facts=3,
                        max_categories=2, max_universals=1,
                        reject_packed_items=True, max_semicolons_per_item=0)))

    def test_a9_crit_05_pre_h1_container_and_partial_bold_buckets(
        self,
    ) -> None:
        """Verify a9 crit 05 pre h1 buckets container headings and partial."""
        with tempfile.TemporaryDirectory() as td:
            d = pathlib.Path(td)
            _mk_corpus(d)
            p1 = d / "preh1.md"
            p1.write_text("### Categories\n1. C1\n2. C2\n3. C3\n\n### Facts\n"
                "1. F1\n2. F2\n3. F3\n4. F4\n\n"
                + _valid_md(),
                encoding="utf-8")
            self.assertIn("UNACCOUNTED_SUMMARY_ITEM",
                _codes(
                    m.check_markdown_review(p1, max_facts=3, max_categories=2,
                    max_universals=1)))
            p2 = d / "bqlayer.md"
            p2.write_text(_valid_md(
                extra="> ## Layer 2\n> ### Categories\n> 1. C1\n> ### Facts\n"
                "> 1. F1\n> 2. F2\n> 3. F3\n> 4. F4"),
                encoding="utf-8")
            self.assertIn("CONTAINER_HEADING_FORBIDDEN",
                _codes(
                    m.check_markdown_review(p2, max_facts=3, max_categories=2,
                    max_universals=1)))
            for nm, extra in (("b1",
                "## Appendix\n\n**Facts** (5)\n1. F1\n2. F2"),
                ("b2", "## Appendix\n\n**Fa**cts\n1. F1\n2. F2")):
                p = d / f"{nm}.md"
                p.write_text(_valid_md(extra=extra), encoding="utf-8")
                self.assertIn("UNACCOUNTED_SUMMARY_ITEM",
                    _codes(
                        m.check_markdown_review(p, max_facts=3,
                        max_categories=2, max_universals=1)))

    def test_a9_crit_06_07_08_emph_invisible_bare_cr_and_unassigned_ignorable(
        self,
    ) -> None:
        """Verify a9 crit 06 07 08 emph invisible bare cr and unassigned."""
        with tempfile.TemporaryDirectory() as td:
            d = pathlib.Path(td)
            _mk_corpus(d)
            # 06: *\u200b*, **&zwnj;**, and * *
            r6 = d / "r6"
            r6.mkdir()
            _mk_repo(r6,
                readme="# Tool\n\n[*\u200b*](CENTAUR.md) [**&zwnj;"
                "**](AGENT.md)\n",
                centaur="*\u200b*\n")
            c6 = _codes(m.check_repo_tiers(r6, max_front_words=400))
            self.assertIn("FORBIDDEN_INVISIBLE_OR_CONTROL_CHAR", c6)
            self.assertIn("EMPTY_OR_INVISIBLE_LINK_LABEL", c6)
            p6 = d / "empty_star.md"
            p6.write_text(_valid_md(facts=["* *"]), encoding="utf-8")
            self.assertIn("EMPTY_SUMMARY_ITEM",
                _codes(
                    m.check_markdown_review(p6, max_facts=3, max_categories=2,
                    max_universals=1)))
            # 07: bare \r in Markdown and JSON
            p7 = d / "cr.md"
            p7.write_bytes(_valid_md(
                extra="> certifies_zero_unknowns:\r> true").encode("utf-8"))
            c7 = _codes(m.check_markdown_review(p7, max_facts=3,
                max_categories=2, max_universals=1))
            self.assertIn("FORBIDDEN_INVISIBLE_OR_CONTROL_CHAR", c7)
            self.assertIn("CERTIFIES_ZERO_UNKNOWNS_TRUE", c7)
            j7 = _valid_json_obj(what_we_cannot_say="Substantive limitation "
                "here.\r> certifies_zero_unknowns:\r> true")
            self.assertIn("CERTIFIES_ZERO_UNKNOWNS_TRUE",
                _codes(
                    m.check_json_data(j7, corpus_root=d, max_facts=3,
                    max_categories=2, max_universals=1)))
            # 08: U+2065, U+E0080, U+E01F0, U+1BC9D
            r8 = d / "r8"
            r8.mkdir()
            _mk_repo(r8,
                readme="# \u2065\n\nA revo\u2065lutionary verifier. \u1bc9d\n"
                "\n## Ag\u2065ent Contract\n\nSee [\u2065](CENTAUR.md) and "
                "[\U000e0080](AGENT.md).\n")
            self.assertIn("FORBIDDEN_INVISIBLE_OR_CONTROL_CHAR",
                _codes(m.check_repo_tiers(r8, max_front_words=400)))

    def test_a9_mod_09_to_13_and_minor_14_15(self) -> None:
        """Verify a9 mod 09 to 13 and minor 14 15."""
        with tempfile.TemporaryDirectory() as td:
            d = pathlib.Path(td)
            _mk_corpus(d)
            # MOD 9: ## Agent `<x` Contract fails; valid # `<T>` passes
            r9a = d / "r9a"
            r9a.mkdir()
            _mk_repo(r9a,
                readme="# Tool\n\n## Agent `<x` Contract\n\nSee "
                "[CENTAUR.md](CENTAUR.md) and [AGENT.md](AGENT.md).\n")
            self.assertIn("TIER_SEPARATION_VIOLATION",
                _codes(m.check_repo_tiers(r9a, max_front_words=400)))
            r9b = d / "r9b"
            r9b.mkdir()
            _mk_repo(r9b,
                readme="# `<T>`\n\nClean verifier.\n\nSee "
                "[CENTAUR.md](CENTAUR.md) and [AGENT.md](AGENT.md).\n")
            self.assertTrue(m.check_repo_tiers(r9b,
                max_front_words=400)["passed"])
            # MOD 10: entity newline hype
            r10 = d / "r10"
            r10.mkdir()
            _mk_repo(r10,
                readme="# Tool\n\nA blazing&#10;fast, world&#13;class tool.\n"
                "\nSee [CENTAUR.md](CENTAUR.md) and [AGENT.md](AGENT.md).\n")
            self.assertIn("HTML_ENTITY_FORBIDDEN",
                _codes(m.check_repo_tiers(r10, max_front_words=400)))
            # MOD 11: inline caveat stops on sibling bullet indent & blockquote
            p11a = d / "c11a.md"
            p11a.write_text(_valid_md(
                caveat_block="## Footer\n\n  - **What We Cannot Say:** TBD\n  "
                "- **What We Can Falsify:** Structural budget bounds are "
                "verified here."),
                encoding="utf-8")
            self.assertIn("EMPTY_OR_STUB_CAVEAT",
                _codes(
                    m.check_markdown_review(p11a, max_facts=3,
                    max_categories=2, max_universals=1)))
            p11b = d / "c11b.md"
            p11b.write_text(_valid_md(
                caveat_block="## Footer\n\n- **What We Cannot Say:** TBD\n> "
                "Unrelated blockquote outside the list item."),
                encoding="utf-8")
            self.assertIn("EMPTY_OR_STUB_CAVEAT",
                _codes(
                    m.check_markdown_review(p11b, max_facts=3,
                    max_categories=2, max_universals=1)))
            # MOD 12: no**ne** to**do** em**pty**
            p12 = d / "c12.md"
            p12.write_text(_valid_md(
                caveat_block="## What We Cannot Say\n\nno**ne** to**do** "
                "em**pty**"),
                encoding="utf-8")
            self.assertIn("EMPTY_OR_STUB_CAVEAT",
                _codes(
                    m.check_markdown_review(p12, max_facts=3, max_categories=2,
                    max_universals=1)))
            # MOD 13: JSON indented code in facts & dict universals
            j13 = _valid_json_obj(executive_summary={"title": "Exec",
                "categories": ["C1"],
                "facts": ["    smuggled code 1\n    smuggled code 2"]})
            self.assertIn("INDENTED_CODE_BLOCK_FORBIDDEN",
                _codes(
                    m.check_json_data(j13, corpus_root=d, max_facts=3,
                    max_categories=2, max_universals=1)))
            # MIN 14: JSON list what_we_cannot_say with hidden image / fence
            j14a = _valid_json_obj(what_we_cannot_say=[
                "Observed outputs do not certify untested regimes.",
                "![hidden alt](source1.md)"])
            self.assertIn("EMPTY_OR_STUB_CAVEAT",
                _codes(
                    m.check_json_data(j14a, corpus_root=d, max_facts=3,
                    max_categories=2, max_universals=1)))
            j14b = _valid_json_obj(what_we_cannot_say=[
                "Observed outputs do not certify untested regimes.",
                "```text\nsecret\n```"])
            c14b = _codes(m.check_json_data(j14b, corpus_root=d, max_facts=3,
                max_categories=2, max_universals=1))
            self.assertIn("FENCED_BLOCK_IN_SUMMARY", c14b)
            self.assertIn("EMPTY_OR_STUB_CAVEAT", c14b)
            # MIN 15: embedded NUL byte in path returns fail-closed report (no
            # uncaught ValueError!)
            rep15_md = m.check_markdown_review("bad\x00path.md", max_facts=1,
                max_categories=1, max_universals=1)
            rep15_js = m.check_json_review("bad\x00path.json", max_facts=1,
                max_categories=1, max_universals=1)
            self.assertFalse(rep15_md["passed"])
            self.assertFalse(rep15_js["passed"])
            self.assertIn("TARGET_READ_ERROR", _codes(rep15_md))


class TestParserDifferentialRegressionsB(unittest.TestCase):
    """Explicit regression tests covering canonical headings, link targets,
    Setext breaks, and invisible code points.
    """

    def test_a8_crit_02_canonical_formatted_headings_and_buckets(self) -> None:
        """Verify a8 crit 02 canonical formatted headings and buckets."""
        with tempfile.TemporaryDirectory() as td:
            d = pathlib.Path(td)
            _mk_corpus(d)
            p1 = d / "bold_layer.md"
            p1.write_text(_valid_md(
                extra="## **Layer 2: Hidden**\n\n### **Categories**\n- C1\n- "
                "C2\n- C3\n\n### **Facts**\n1. F1\n2. F2\n3. F3\n4. F4"),
                encoding="utf-8")
            self.assertIn("FACT_CAP_EXCEEDED",
                _codes(
                    m.check_markdown_review(p1, max_facts=3, max_categories=2,
                    max_universals=1)))
            p2 = d / "dup_exec.md"
            p2.write_text(_valid_md(
                extra="## **Executive Summary**\n\n__Categories__\n- C1\n\n"
                "__Facts__\n- F1"),
                encoding="utf-8")
            self.assertIn("MULTIPLE_EXECUTIVE_SUMMARIES",
                _codes(
                    m.check_markdown_review(p2, max_facts=3, max_categories=2,
                    max_universals=1)))

    def test_a8_crit_03_space_padded_link_targets_rejected(self) -> None:
        """Verify a8 crit 03 space padded link targets rejected."""
        with tempfile.TemporaryDirectory() as td:
            d = pathlib.Path(td)
            _mk_corpus(d)
            r = d / "r3"
            r.mkdir()
            _mk_repo(r,
                readme="# Tool\n\nSee [C](<  CENTAUR.md  >) and [A](&#x20;"
                "AGENT.md).\n")
            self.assertFalse(m.check_repo_tiers(r,
                max_front_words=400)["passed"])
            j3 = _valid_json_obj(backing_links=["  source1.md  "])
            self.assertIn("INVALID_LINK_CHARACTER",
                _codes(
                    m.check_json_data(j3, corpus_root=d, max_facts=3,
                    max_categories=2, max_universals=1)))

    def test_a8_crit_04_05_06_setext_hard_break_and_link_title_parens(
        self,
    ) -> None:
        """Verify a8 crit 04 05 06 Setext hard break and link title parens."""
        with tempfile.TemporaryDirectory() as td:
            d = pathlib.Path(td)
            _mk_corpus(d)
            # 04: Setext container tricks
            for nm, seq in (("empty_li", "Agent Contract\n- \n==="),
                ("ind_sub", "Agent Contract\n    - # sub\n==="),
                ("ord_sub", "Agent Contract\n2. # sub\n===")):
                r = d / nm
                r.mkdir()
                _mk_repo(r,
                    readme=(
                        f"# Tool\n\n{ seq}\n\nSee [CENTAUR.md](CENTAUR.md) "
                        "and [AGENT.md](AGENT.md).\n"
                    ))
                self.assertIn("SETEXT_HEADING_FORBIDDEN",
                    _codes(m.check_repo_tiers(r, max_front_words=400)))
            j4 = _valid_json_obj(executive_summary={"title": "Exec",
                "categories": ["C1"], "facts": ["Hidden Heading\n- \n==="]})
            self.assertIn("SETEXT_HEADING_FORBIDDEN",
                _codes(
                    m.check_json_data(j4, corpus_root=d, max_facts=3,
                    max_categories=2, max_universals=1)))
            # 05: Hard line break `\` before `\n`
            p5 = d / "hb.md"
            p5.write_text(_valid_md(extra="certifies_zero_unknowns:\\\ntrue"),
                encoding="utf-8")
            c5 = _codes(m.check_markdown_review(p5, max_facts=3,
                max_categories=2, max_universals=1))
            self.assertIn("BACKSLASH_ESCAPE_FORBIDDEN", c5)
            self.assertIn("CERTIFIES_ZERO_UNKNOWNS_TRUE", c5)
            r5 = d / "r5"
            r5.mkdir()
            _mk_repo(r5,
                readme="# Tool\n\nA blazing\\\nfast, world\\\nclass "
                "verifier.\n\nSee [CENTAUR.md](CENTAUR.md) and "
                "[AGENT.md](AGENT.md).\n")
            self.assertIn("BACKSLASH_ESCAPE_FORBIDDEN",
                _codes(m.check_repo_tiers(r5, max_front_words=400)))
            # 06: Unbalanced parens in link titles
            p6 = d / "lp.md"
            p6.write_text(_valid_md(
                facts=[
                    '[Fact A](source1.md "("); Fact B; Fact C; Fact D; '
                    '[End](source1.md ")")']),
                    encoding="utf-8")
            self.assertIn("MALFORMED_LINK_SYNTAX",
                _codes(
                    m.check_markdown_review(p6, max_facts=3, max_categories=2,
                    max_universals=1, reject_packed_items=True,
                    max_semicolons_per_item=0)))

    def test_a8_mod_07_to_11_and_minor_13(self) -> None:
        """Verify a8 mod 07 to 11 and minor 13."""
        with tempfile.TemporaryDirectory() as td:
            d = pathlib.Path(td)
            _mk_corpus(d)
            # MOD 7: JSON titles reject multiline/fences/blockquotes
            j7 = _valid_json_obj(executive_summary={
                "title": "Exec\n- Smuggled\n> Quoted\n\n```py\n1\n```",
                "categories": ["C1"], "facts": ["F1"]})
            c7 = _codes(m.check_json_data(j7, corpus_root=d, max_facts=3,
                max_categories=2, max_universals=1))
            self.assertIn("FENCED_BLOCK_IN_SUMMARY", c7)
            self.assertIn("BLOCKQUOTE_IN_SUMMARY_FORBIDDEN", c7)
            # MOD 8: Invisible Mn variation selectors & Khmer vowels
            r8 = d / "r8"
            r8.mkdir()
            _mk_repo(r8,
                readme="# Tool\n\n## A\u180bgent Contract\n\nA "
                "revo\u17b4lutionary tool.\n\nSee [CENTAUR.md](CENTAUR.md) "
                "and [AGENT.md](AGENT.md).\n")
            self.assertIn("FORBIDDEN_INVISIBLE_OR_CONTROL_CHAR",
                _codes(m.check_repo_tiers(r8, max_front_words=400)))
            # MOD 9: Escaped caveat stubs
            p9 = d / "esc_stub.md"
            p9.write_text(_valid_md(
                caveat_block="## What We Cannot Say\n\nto\\-be\\-determined"),
                encoding="utf-8")
            c9 = _codes(m.check_markdown_review(p9, max_facts=3,
                max_categories=2, max_universals=1))
            self.assertIn("BACKSLASH_ESCAPE_FORBIDDEN", c9)
            self.assertIn("EMPTY_OR_STUB_CAVEAT", c9)
            # MOD 10: GFM table non-interrupting `2. | Value` and `|
            # ![A|B](logo.png) |`
            r10a = d / "r10a"
            r10a.mkdir()
            _mk_repo(r10a,
                readme="# Tool\n\nMetrics:\n2. | Value\n--- | ---\n"
                + "a | b\n" * 20
                + "\nSee [CENTAUR.md](CENTAUR.md) and [AGENT.md](AGENT.md).\n")
            self.assertIn("TELEMETRY_WALL_DETECTED",
                _codes(m.check_repo_tiers(r10a, max_front_words=400)))
            r10b = d / "r10b"
            r10b.mkdir()
            _mk_repo(r10b,
                readme="# Tool\n\n| ![A|B](logo.png) |\n| --- | --- |\n"
                + "| 1 | 2 |\n" * 20
                + "\nSee [CENTAUR.md](CENTAUR.md) and [AGENT.md](AGENT.md).\n")
            self.assertIn("TELEMETRY_WALL_DETECTED",
                _codes(m.check_repo_tiers(r10b, max_front_words=400)))
            # MOD 11: Inline caveat contiguity across fenced code blocks
            p11 = d / "c11.md"
            p11.write_text(_valid_md(
                caveat_block="## Footer\n\n- **What We Cannot Say:** TBD\n"
                "```\ncode\n```\nUnrelated narrative paragraph outside the "
                "bullet."),
                encoding="utf-8")
            self.assertIn("EMPTY_OR_STUB_CAVEAT",
                _codes(
                    m.check_markdown_review(p11, max_facts=3, max_categories=2,
                    max_universals=1)))
            # MIN 13: Literal code H1 `# `&amp;nbsp;`` passes (no
            # double-unescape); raw `# &amp;nbsp;` fails on entity (not
            # MISSING_FRONT_TITLE)
            r13a = d / "r13a"
            r13a.mkdir()
            _mk_repo(r13a,
                readme="# `&amp;nbsp;`\n\nClean verifier.\n\nSee "
                "[CENTAUR.md](CENTAUR.md) and [AGENT.md](AGENT.md).\n")
            self.assertTrue(m.check_repo_tiers(r13a,
                max_front_words=400)["passed"])
            r13b = d / "r13b"
            r13b.mkdir()
            _mk_repo(r13b,
                readme="# &amp;nbsp;\n\nClean verifier.\n\nSee "
                "[CENTAUR.md](CENTAUR.md) and [AGENT.md](AGENT.md).\n")
            c13b = _codes(m.check_repo_tiers(r13b, max_front_words=400))
            self.assertIn("HTML_ENTITY_FORBIDDEN", c13b)
            self.assertNotIn("MISSING_FRONT_TITLE", c13b)


class TestLinearTimeDoS(unittest.TestCase):
    """Linear-time O(n) scanner stress matrix (`k=4000` nested links < 100 ms).
    """

    def test_linear_time_stress_under_100ms(self) -> None:
        """Verify linear time stress under 100ms."""
        payloads = [
            ("nested_links_k4000", "[![" * 4000 + "`a`" + "]](b)" * 4000),
            ("open_brackets_16k", "[" * 16000),
            ("link_joins_16k", "](" * 8000),
            ("unclosed_dest_parens", "[a](" + "(a)" * 4000 + " "),
            ("staircase_backticks",
            " ".join("`" * (i % 50 + 1) + "x" for i in range(500))),
            ("many_parens_semi", "(" * 8000 + ";" * 8000),
            ("refdef_escapes", "[" + "\\a" * 8000),
            ("nested_containers", "> " * 5000 + "# H"),
        ]
        for name, text in payloads:
            t0 = time.perf_counter()
            sc = m._scan_clean_markdown(text, location_prefix=name)
            dt_ms = (time.perf_counter() - t0) * 1000.0
            self.assertLess(dt_ms, 100.0,
                f"{name} took {dt_ms:.2f} ms (>= 100 ms)")
            if name == "nested_links_k4000":
                self.assertTrue(any(v.code == "NESTED_LINK_FORBIDDEN" for v
                    in sc.violations))


class TestProactiveLangSecDefense(unittest.TestCase):
    """Proactive LangSec defense tests covering additional parser-differential
    attack classes.
    """

    def test_refdef_no_space_multiline_escaped_and_container_nested(
        self,
    ) -> None:
        """Verify refdef no space multiline escaped and container nested."""
        with tempfile.TemporaryDirectory() as td:
            d = pathlib.Path(td)
            _mk_corpus(d)
            for nm, extra in [
                ("nospace", "[a]:source1.md"),
                ("nospace_angle", "[a]:<source1.md>"),
                ("three_line", "[multi\nline\nlabel]: source1.md"),
                ("escaped_bracket", "[a\\]b]: source1.md"),
                ("nested_cont", "> - 1. [a]:source1.md"),
            ]:
                p = d / f"{nm}.md"
                p.write_text(_valid_md(extra=extra), encoding="utf-8")
                self.assertIn("REF_LINK_DEF_FORBIDDEN",
                    _codes(
                        m.check_markdown_review(p, max_facts=3,
                        max_categories=2, max_universals=1)), nm)

    def test_inline_hazards_in_labels_nested_links_and_bare_images(
        self,
    ) -> None:
        """Verify inline hazards inside link labels nested links and bare."""
        with tempfile.TemporaryDirectory() as td:
            d = pathlib.Path(td)
            _mk_corpus(d)
            r = d / "r_img"
            r.mkdir()
            _mk_repo(r,
                readme="# Tool\n\n![CENTAUR](CENTAUR.md) ![AGENT](AGENT.md)\n")
            c_img = _codes(m.check_repo_tiers(r, max_front_words=200))
            self.assertIn("MISSING_TIER_LINK", c_img)

            # Image alt cannot satisfy What We Cannot Say or
            # certifies_zero_unknowns: false
            r_alt = d / "r_alt"
            r_alt.mkdir()
            _mk_repo(r_alt,
                readme="# Tool\n\n- **What We Cannot Say:** ![Twenty words "
                "hidden inside image alt text do not count](logo.png)\n- "
                "![certifies_zero_unknowns: false](logo.png)\n\nSee "
                "[CENTAUR.md](CENTAUR.md) and [AGENT.md](AGENT.md).\n")
            c_alt = _codes(m.check_repo_tiers(r_alt, max_front_words=200,
                require_caveat=True))
            self.assertIn("EMPTY_OR_STUB_CAVEAT", c_alt)
            self.assertIn("MISSING_CERTIFIES_ZERO_UNKNOWNS_FALSE", c_alt)

            # Hazards inside link labels & nested links
            for nm, frag, exp in [
                ("cmt_lbl", "[Src <!-- x -->](source1.md)",
                "HTML_COMMENT_FORBIDDEN"),
                ("html_lbl", "[Src <script>](source1.md)",
                "RAW_HTML_FORBIDDEN"),
                ("ent_lbl", "[Src &nbsp;](source1.md)",
                "HTML_ENTITY_FORBIDDEN"),
                ("bs_lbl", "[Src \\- 1](source1.md)",
                "BACKSLASH_ESCAPE_FORBIDDEN"),
                ("auto_lbl", "[<https://example.com>](source1.md)",
                "NESTED_LINK_FORBIDDEN"),
                ("img_nest", "![[Src](source1.md)](logo.png)",
                "NESTED_LINK_FORBIDDEN"),
                ("link_nest", "[[Src](source1.md)](source2.md)",
                "NESTED_LINK_FORBIDDEN"),
                ("base_tag",
                "<base href='https://evil.example'> [Src](source1.md)",
                "UNSAFE_HTML_BASE_TAG"),
            ]:
                p = d / f"{nm}.md"
                p.write_text(_valid_md(
                    facts=[f"Fact {frag} plus [S2](source2.md)."]),
                    encoding="utf-8")
                self.assertIn(exp,
                    _codes(
                        m.check_markdown_review(p, max_facts=3,
                        max_categories=2, max_universals=1)), nm)

    def test_tabs_rejected_everywhere_including_fences(self) -> None:
        """Verify tabs rejected everywhere including fences."""
        with tempfile.TemporaryDirectory() as td:
            d = pathlib.Path(td)
            r_bad = d / "tab_bad"
            r_bad.mkdir()
            _mk_repo(r_bad,
                readme="# Tool\n\n>\tindented code\n\nSee "
                "[CENTAUR.md](CENTAUR.md) and [AGENT.md](AGENT.md).\n")
            self.assertIn("FORBIDDEN_INVISIBLE_OR_CONTROL_CHAR",
                _codes(m.check_repo_tiers(r_bad, max_front_words=200)))

            r_fence = d / "tab_fence"
            r_fence.mkdir()
            _mk_repo(r_fence,
                readme="# Tool\n\n```makefile\nall:\n\tpython3 -V\n```\n\nSee "
                "[CENTAUR.md](CENTAUR.md) and [AGENT.md](AGENT.md).\n")
            self.assertIn("FORBIDDEN_INVISIBLE_OR_CONTROL_CHAR",
                _codes(m.check_repo_tiers(r_fence, max_front_words=200)))

    def test_gfm_tables_list_prefixed_unclosed_fence_hype_and_czu(
        self,
    ) -> None:
        """Verify GFM tables 1col 9col list prefixed unclosed fence hype."""
        with tempfile.TemporaryDirectory() as td:
            d = pathlib.Path(td)
            _mk_corpus(d)
            # 1-col table with pipeless data rows
            r1 = d / "t1"
            r1.mkdir()
            _mk_repo(r1,
                readme="# Tool\n\n| Col |\n| --- |\n" + "val\n" * 16
                + "\nSee [CENTAUR.md](CENTAUR.md) and [AGENT.md](AGENT.md).\n")
            self.assertIn("TELEMETRY_WALL_DETECTED",
                _codes(m.check_repo_tiers(r1, max_front_words=400)))
            # 9-col 0-row wide table
            r9 = d / "t9"
            r9.mkdir()
            hdr = "| " + " | ".join(f"C{i}" for i in range(9)) + " |\n"
            dlm = "| " + " | ".join("---" for _ in range(9)) + " |\n"
            _mk_repo(r9,
                readme=(
                    f"# Tool\n\n{ hdr}{ dlm}\nSee [CENTAUR.md](CENTAUR.md) "
                    "and [AGENT.md](AGENT.md).\n"
                ))
            self.assertIn("TELEMETRY_WALL_DETECTED",
                _codes(m.check_repo_tiers(r9, max_front_words=400)))
            # List-prefixed 16-row table
            rl = d / "tl"
            rl.mkdir()
            _mk_repo(rl,
                readme="# Tool\n\n- | A | B |\n  |---|---|\n"
                + "  | 1 | 2 |\n" * 16
                + "\nSee [CENTAUR.md](CENTAUR.md) and [AGENT.md](AGENT.md).\n")
            self.assertIn("TELEMETRY_WALL_DETECTED",
                _codes(m.check_repo_tiers(rl, max_front_words=400)))
            # Unclosed >=25-line fence triggers BOTH UNCLOSED_FENCE and
            # TELEMETRY_WALL_DETECTED
            ru = d / "tu"
            ru.mkdir()
            _mk_repo(ru,
                readme="# Tool\n\nSee [CENTAUR.md](CENTAUR.md) and "
                "[AGENT.md](AGENT.md).\n\n```bash\n"
                + "echo hi\n" * 26)
            cu = _codes(m.check_repo_tiers(ru, max_front_words=400))
            self.assertIn("UNCLOSED_FENCE", cu)
            self.assertIn("TELEMETRY_WALL_DETECTED", cu)
            # Hype variants: bare ![great!!!!], link-split, blockquote-wrapped,
            # bold-split
            for nm, line in [
                ("bare_excl", "![great!!!!]"),
                ("link_hype",
                "A [blazing](CENTAUR.md)-[fast](AGENT.md) verifier."),
                ("bq_hype", "> A blazing\n> fast verifier."),
                ("bold_hype", "A **revo**lutionary verifier."),
            ]:
                rh = d / f"h_{nm}"
                rh.mkdir()
                _mk_repo(rh,
                    readme=(
                        f"# Tool\n\n{ line}\n\nSee [CENTAUR.md](CENTAUR.md) "
                        "and [AGENT.md](AGENT.md).\n"
                    ))
                self.assertIn("HYPE_LANGUAGE_DETECTED",
                    _codes(m.check_repo_tiers(rh, max_front_words=400)), nm)
            # Obfuscated certifies_zero_unknowns: true via backticks, bold,
            # multiline bq, JSON fields
            for nm, payload in [
                ("bt_split", "certifies_zero_unknowns: tr`u`e"),
                ("bold_split", "certifies_zero_unknowns: tr**u**e"),
                ("bq_ml", "> certifies_zero_unknowns:\n> true"),
            ]:
                pc = d / f"czu_{nm}.md"
                pc.write_text(_valid_md(extra=f"## Notes\n\n{payload}"),
                    encoding="utf-8")
                self.assertIn("CERTIFIES_ZERO_UNKNOWNS_TRUE",
                    _codes(
                        m.check_markdown_review(pc, max_facts=3,
                        max_categories=2, max_universals=1)), nm)
            j_czu = _valid_json_obj(what_we_can_falsify="certifies_zero_unknow"
                "ns: true")
            self.assertIn("CERTIFIES_ZERO_UNKNOWNS_TRUE",
                _codes(
                    m.check_json_data(j_czu, corpus_root=d, max_facts=3,
                    max_categories=2, max_universals=1)))


class TestParserDifferentialRegressionsC(unittest.TestCase):
    """Explicit regression pins covering closing fences, separator smuggling,
    bullet stuffing, and non-Latin caveats.
    """

    def test_a10_crit_01_closing_fence_trailing_tab_fails_and_parses_aftermath(
        self,
    ) -> None:
        """Verify a10 crit 01 closing fence trailing tab fails and parses."""
        with tempfile.TemporaryDirectory() as td:
            d = pathlib.Path(td)
            _mk_corpus(d)
            # Closing fence with trailing tab must BOTH reject tab AND close
            # fence so hidden payload is caught
            smuggled = (
                "## Appendix\n\n```text\nok\n```\t\n\n"
                "## Layer 2: Smuggled\n\n### Categories (1)\n1. Hidden\n\n"
                "### Facts (6)\n1. A\n2. B\n3. C\n4. D\n5. E\n6. [Escape](../"
                "outside.md)\n\n"
                "<script>alert(1)</script>\n"
            )
            p = d / "tab_close.md"
            p.write_text(_valid_md(extra=smuggled), encoding="utf-8")
            c_md = _codes(m.check_markdown_review(p, max_facts=3,
                max_categories=2, max_universals=1))
            self.assertIn("FORBIDDEN_INVISIBLE_OR_CONTROL_CHAR", c_md)
            self.assertIn("FACT_CAP_EXCEEDED", c_md)
            self.assertIn("RAW_HTML_FORBIDDEN", c_md)
            self.assertIn("PATH_TRAVERSAL_ESCAPE", c_md)

            r = d / "repo_tab"
            r.mkdir()
            _mk_repo(
                r,
                readme="# Tool\n\n```text\nok\n```\t\n\n## Agent Contract\n\n"
                "Revolutionary!!!\n\nSee [CENTAUR.md](CENTAUR.md) and "
                "[AGENT.md](AGENT.md).\n",
            )
            c_repo = _codes(m.check_repo_tiers(r, max_front_words=300))
            self.assertIn("FORBIDDEN_INVISIBLE_OR_CONTROL_CHAR", c_repo)
            self.assertIn("TIER_SEPARATION_VIOLATION", c_repo)
            self.assertIn("HYPE_LANGUAGE_DETECTED", c_repo)

    def test_a10_crit_02_nested_image_and_linked_image_alt_never_credited(
        self,
    ) -> None:
        """Verify a10 crit 02 nested image and linked image alt never."""
        with tempfile.TemporaryDirectory() as td:
            d = pathlib.Path(td)
            _mk_corpus(d)
            # 1) Nested ![![CENTAUR](logo.png)](CENTAUR.md) must fail
            # NESTED_LINK_FORBIDDEN + MISSING_TIER_LINK
            r = d / "repo_nest"
            r.mkdir()
            _mk_repo(r,
                readme="# Tool\n\n![![CENTAUR](logo.png)](CENTAUR.md)\n"
                "![![AGENT](logo.png)](AGENT.md)\n")
            rep_r = m.check_repo_tiers(r, max_front_words=200)
            self.assertFalse(rep_r["passed"])
            self.assertFalse(rep_r["front_metrics"]["links_to_centaur"])
            self.assertFalse(rep_r["front_metrics"]["links_to_agent"])
            self.assertIn("NESTED_LINK_FORBIDDEN", _codes(rep_r))
            self.assertIn("MISSING_TIER_LINK", _codes(rep_r))

            # 2) Linked-image alt text [![...](logo.png)](source1.md) cannot
            # satisfy backing, caveat, or czu:false
            p = d / "linked_img_only.md"
            p.write_text(
                "# Review\n\n## Executive Summary\n\n### Categories (1)\n1. "
                "Cat A\n\n"
                "### Verified Facts (1)\n1. Observed fact [![Source "
                "1](logo.png)](source1.md).\n\n"
                "## What We Cannot Say\n\n"
                "[![Observed outputs do not certify untested regimes or "
                "omitted literature.](logo.png)](source1.md)\n\n"
                "[![certifies_zero_unknowns: false](logo.png)](source1.md)\n",
                encoding="utf-8",
            )
            c_li = _codes(m.check_markdown_review(p, max_facts=3,
                max_categories=2, max_universals=1, allow_single_layer=True))
            self.assertIn("MISSING_BACKING_LINKS", c_li)
            self.assertIn("EMPTY_OR_STUB_CAVEAT", c_li)
            self.assertIn("MISSING_CERTIFIES_ZERO_UNKNOWNS_FALSE", c_li)

    def test_a10_crit_03_backslash_in_link_destinations_rejected(self) -> None:
        """Verify a10 crit 03 backslash in link destinations."""
        with tempfile.TemporaryDirectory() as td:
            d = pathlib.Path(td)
            _mk_corpus(d)
            # Backslash-escaped paren/title smuggling in link destinations
            p = d / "bs_dest.md"
            p.write_text(
                _valid_md(
                    caveat_block="## What We Cannot Say\n\n[See](https://"
                    "example.com/a\\) (Observed outputs do not certify "
                    "completeness.))",
                    flag_line="[Flag](https://example.com/a\\) "
                    "(certifies_zero_unknowns: false))",
                ),
                encoding="utf-8",
            )
            c_md = _codes(m.check_markdown_review(p, max_facts=3,
                max_categories=2, max_universals=1))
            self.assertTrue({"MALFORMED_LINK_SYNTAX",
                "BACKSLASH_ESCAPE_FORBIDDEN", "BACKSLASH_IN_LINK"} & c_md,
                c_md)

            # Backslash-obfuscated shields\.io badge wall in README.md
            r = d / "bs_badge"
            r.mkdir()
            badges = " ".join((
                f"[![b{ i}](https://img.shields\\.io/badge/a-b-blue)](https:"
                "//example.com)"
            )
                for i in range(6))
            _mk_repo(r,
                readme=(
                    f"# Tool\n\n{ badges}\n\nSee [CENTAUR.md](CENTAUR.md) "
                    "and [AGENT.md](AGENT.md).\n"
                ))
            c_b = _codes(m.check_repo_tiers(r, max_front_words=400))
            self.assertTrue({"MALFORMED_LINK_SYNTAX",
                "BACKSLASH_ESCAPE_FORBIDDEN", "BACKSLASH_IN_LINK"} & c_b, c_b)

            # JSON backing_links with backslash in external URL must fail
            # BACKSLASH_IN_LINK
            j = _valid_json_obj(backing_links=["source1.md",
                "https://img.shields\\.io/badge/a-b-blue"])
            self.assertIn("BACKSLASH_IN_LINK",
                _codes(
                    m.check_json_data(j, corpus_root=d, max_facts=3,
                    max_categories=2, max_universals=1)))

    def test_a10_crit_04_trailing_fences_in_summary_before_heading_or_eof(
        self,
    ) -> None:
        """Verify a10 crit 04 trailing fences in summary before heading or."""
        with tempfile.TemporaryDirectory() as td:
            d = pathlib.Path(td)
            _mk_corpus(d)
            # Trailing fence at end of Executive Summary right before ## Layer
            # 1
            p1 = d / "trail_exec.md"
            p1.write_text(
                "# Review\n\n## Executive Summary\n\n### Categories (1)\n1. "
                "Cat A\n\n"
                "### Facts (1)\n1. [Source 1](source1.md).\n\n```text\n"
                "SMUGGLED EXEC\n```\n\n"
                "## Layer 1\n\n### Categories (1)\n1. Cat B\n\n### Facts (1)\n"
                "1. [Source 2](source2.md).\n\n"
                "## What We Cannot Say\n\nObserved outputs do not certify "
                "completeness.\n\n- `certifies_zero_unknowns: false`\n",
                encoding="utf-8",
            )
            self.assertIn("FENCED_BLOCK_IN_SUMMARY",
                _codes(
                    m.check_markdown_review(p1, max_facts=3, max_categories=2,
                    max_universals=1)))

            # Trailing fence at end of final Layer right before EOF
            p2 = d / "trail_eof.md"
            p2.write_text(
                "# Review\n\n## What We Cannot Say\n\nObserved outputs do not "
                "certify completeness.\n\n- `certifies_zero_unknowns: false`\n"
                "\n"
                "## Executive Summary\n\n### Categories (1)\n1. Cat A\n\n### "
                "Facts (1)\n1. [Source 1](source1.md).\n\n"
                "## Layer 1\n\n### Categories (1)\n1. Cat B\n\n### Facts (1)\n"
                "1. [Source 2](source2.md).\n\n"
                "```text\nSMUGGLED EOF\n```\n",
                encoding="utf-8",
            )
            self.assertIn("FENCED_BLOCK_IN_SUMMARY",
                _codes(
                    m.check_markdown_review(p2, max_facts=3, max_categories=2,
                    max_universals=1)))

    def test_a10_crit_05_08_indented_headings_code_and_containers(
        self,
    ) -> None:
        """Verify a10 crit 05 and 08 indented headings 4space code and."""
        with tempfile.TemporaryDirectory() as td:
            d = pathlib.Path(td)
            _mk_corpus(d)
            # 4-space indented headings inside list under Appendix (markdown +
            # repo-tiers)
            p1 = d / "ind_list_h.md"
            p1.write_text(
                _valid_md(
                    extra="## Appendix\n\n- Notes\n    ## Layer 2\n    ### "
                    "Categories (1)\n    1. Hidden\n"),
                encoding="utf-8",
            )
            self.assertIn("INDENTED_CODE_BLOCK_FORBIDDEN",
                _codes(
                    m.check_markdown_review(p1, max_facts=3, max_categories=2,
                    max_universals=1)))

            r1 = d / "ind_repo"
            r1.mkdir()
            _mk_repo(r1,
                readme="# Tool\n\n- Notes\n    ## Agent Contract\n\nSee "
                "[CENTAUR.md](CENTAUR.md) and [AGENT.md](AGENT.md).\n")
            self.assertIn("INDENTED_CODE_BLOCK_FORBIDDEN",
                _codes(m.check_repo_tiers(r1, max_front_words=200)))

            # 1..3 space indented ATX heading rejected
            p2 = d / "ind_1sp_h.md"
            p2.write_text(_valid_md(extra=" ## Indented Heading\n\nBody."),
                encoding="utf-8")
            self.assertIn("CONTAINER_HEADING_FORBIDDEN",
                _codes(
                    m.check_markdown_review(p2, max_facts=3, max_categories=2,
                    max_universals=1)))

            # Nested containers & indented code inside containers (> >, >>, -
            # >, > -, stale active_cols)
            for nm, snippet, expected in [
                ("bq_bq_code", "> >     \"k0\": 0,",
                "NESTED_CONTAINER_FORBIDDEN"),
                ("bq_tight_code", ">>     code", "NESTED_CONTAINER_FORBIDDEN"),
                ("list_bq_code", "- >     code", "NESTED_CONTAINER_FORBIDDEN"),
                ("bq_list_code", "> -     code", "NESTED_CONTAINER_FORBIDDEN"),
                ("stale_cols", " - Item\n ## Details\n    \"k0\": 0,",
                "INDENTED_CODE_BLOCK_FORBIDDEN"),
            ]:
                r = d / f"nc_{nm}"
                r.mkdir()
                _mk_repo(r,
                    readme=(
                        f"# Tool\n\n{ snippet}\n\nSee "
                        "[CENTAUR.md](CENTAUR.md) and [AGENT.md](AGENT.md)"
                        ".\n"
                    ))
                self.assertIn(expected,
                    _codes(m.check_repo_tiers(r, max_front_words=200)), nm)

    def test_a10_crit_06_json_parser_escape_state_depth_guard(self) -> None:
        """Verify a10 crit 06 JSON parser escape state depth guard."""
        with tempfile.TemporaryDirectory() as td:
            d = pathlib.Path(td)
            _mk_corpus(d)
            # Escaped quote inside string MUST NOT disable depth tracking!
            p_deep = d / "deep_esc.json"
            p_deep.write_text('["\\"", ' + "[" * 200 + "]" * 200 + "]",
                encoding="utf-8")
            self.assertIn("INVALID_JSON",
                _codes(
                    m.check_json_review(p_deep, corpus_root=d, max_facts=3,
                    max_categories=2, max_universals=1)))

            # Valid shallow JSON with odd escaped quote + 65 '[' characters
            # inside a string MUST PASS!
            obj_ok = _valid_json_obj(
                executive_summary={
                    "title": "Executive Summary",
                    "categories": ["Cat A"],
                    "facts": ['Regex " ' + "[" * 65
                    + " backed by [Source 1](source1.md)."],
                }
            )
            p_ok = d / "shallow_esc.json"
            p_ok.write_text(json.dumps(obj_ok), encoding="utf-8")
            rep_ok = m.check_json_review(p_ok, corpus_root=d, max_facts=3,
                max_categories=2, max_universals=1)
            self.assertTrue(rep_ok["passed"], rep_ok["violations"])

    def test_a10_crit_07_czu_true_via_links_and_empty_alt_images(self) -> None:
        """Verify a10 crit 07 certifies_zero_unknowns true via links and."""
        with tempfile.TemporaryDirectory() as td:
            d = pathlib.Path(td)
            _mk_corpus(d)
            payloads = [
                ("val_link", "certifies_zero_unknowns: [true](source1.md)"),
                ("key_link", "[certifies_zero_unknowns](source1.md): true"),
                ("img_split", "certifies_zero_unknowns: ![](logo.png) true"),
                ("img_glue", "certifies_zero_unknowns: ![](logo.png)true"),
            ]
            for nm, frag in payloads:
                # 1) check-markdown
                pm = d / f"md_{nm}.md"
                pm.write_text(_valid_md(extra=f"## Notes\n\n{frag}"),
                    encoding="utf-8")
                self.assertIn("CERTIFIES_ZERO_UNKNOWNS_TRUE",
                    _codes(
                        m.check_markdown_review(pm, max_facts=3,
                        max_categories=2, max_universals=1)), f"md:{nm}")
                # 2) check-json
                jj = _valid_json_obj(what_we_can_falsify=frag)
                self.assertIn("CERTIFIES_ZERO_UNKNOWNS_TRUE",
                    _codes(
                        m.check_json_data(jj, corpus_root=d, max_facts=3,
                        max_categories=2, max_universals=1)), f"json:{nm}")
                # 3) check-repo-tiers
                rr = d / f"repo_{nm}"
                rr.mkdir()
                (rr / "source1.md").write_text("# S1\n", encoding="utf-8")
                _mk_repo(rr,
                    readme=(
                        f"# Tool\n\n{ frag}\n\nSee [CENTAUR.md](CENTAUR.md) "
                        "and [AGENT.md](AGENT.md).\n"
                    ))
                self.assertIn("CERTIFIES_ZERO_UNKNOWNS_TRUE",
                    _codes(m.check_repo_tiers(rr, max_front_words=200)),
                    f"repo:{nm}")

    def test_a10_crit_09_gfm_tables_ordered_lists_and_lazy_delimiters(
        self,
    ) -> None:
        """Verify a10 crit 09 GFM tables ordered lists and lazy delimiters."""
        with tempfile.TemporaryDirectory() as td:
            d = pathlib.Path(td)
            # Ordered list marker `2. | A | B |` + 20 rows
            r1 = d / "ord_tbl"
            r1.mkdir()
            _mk_repo(r1,
                readme="# Tool\n\n2. | A | B |\n   |---|---|\n"
                + "   | 1 | 2 |\n" * 20
                + "\nSee [CENTAUR.md](CENTAUR.md) and [AGENT.md](AGENT.md).\n")
            self.assertIn("TELEMETRY_WALL_DETECTED",
                _codes(m.check_repo_tiers(r1, max_front_words=400)))

            # Lazy-continued 0-space delimiter row under `- | C0 | ... | C8 |`
            r2 = d / "lazy_tbl"
            r2.mkdir()
            hdr = "- | " + " | ".join(f"C{i}" for i in range(9)) + " |\n"
            dlm = "| " + " | ".join("---" for _ in range(9)) + " |\n"
            _mk_repo(r2,
                readme=(
                    f"# Tool\n\n{ hdr}{ dlm}\nSee [CENTAUR.md](CENTAUR.md) "
                    "and [AGENT.md](AGENT.md).\n"
                ))
            self.assertIn("TELEMETRY_WALL_DETECTED",
                _codes(m.check_repo_tiers(r2, max_front_words=400)))

            # Pipe-containing ordered-list row as 2-col table header
            r3 = d / "pipe_ord"
            r3.mkdir()
            _mk_repo(r3,
                readme="# Tool\n\nMetrics:\n2. | Value\n--- | ---\n"
                + "a | b\n" * 20
                + "\nSee [CENTAUR.md](CENTAUR.md) and [AGENT.md](AGENT.md).\n")
            self.assertIn("TELEMETRY_WALL_DETECTED",
                _codes(m.check_repo_tiers(r3, max_front_words=400)))

    def test_a10_mod_09_10_12_and_min_13_14_15(self) -> None:
        """Verify a10 mod 09 10 12 and min 13 14 15."""
        with tempfile.TemporaryDirectory() as td:
            d = pathlib.Path(td)
            _mk_corpus(d)
            # MOD 9: `# ###` empty closing-hash title emits MISSING_FRONT_TITLE
            r_h = d / "empty_h1"
            r_h.mkdir()
            _mk_repo(r_h,
                readme="# ###\n\nValid summary text.\n\nSee "
                "[CENTAUR.md](CENTAUR.md) and [AGENT.md](AGENT.md).\n")
            self.assertIn("MISSING_FRONT_TITLE",
                _codes(m.check_repo_tiers(r_h, max_front_words=200)))

            # MOD 10a: Fenced code block right after `---` emits
            # POST_SEPARATOR_SMUGGLING
            p_sep_f = d / "sep_fence.md"
            p_sep_f.write_text(_valid_md(extra="```text\nSMUGGLED\n```"),
                encoding="utf-8")
            self.assertIn("POST_SEPARATOR_SMUGGLING",
                _codes(
                    m.check_markdown_review(p_sep_f, max_facts=3,
                    max_categories=2, max_universals=1)))

            # MOD 10b: Epistemic bullet / flag line does NOT clear `after_sep`
            # for following smuggled prose
            p_sep_e = d / "sep_epistemic.md"
            p_sep_e.write_text(
                _valid_md(
                    caveat_block="- **What We Cannot Say:** Observed outputs "
                    "do not certify completeness.\n- `certifies_zero_unknowns:"
                    " false`\n\nSmuggled prose right after epistemic footer.",
                    flag_line="",
                ),
                encoding="utf-8",
            )
            self.assertIn("POST_SEPARATOR_SMUGGLING",
                _codes(
                    m.check_markdown_review(p_sep_e, max_facts=3,
                    max_categories=2, max_universals=1)))

            # Additional check: prose ending in `(certifies_zero_unknowns:
            # false)` right after `---` is still caught
            p_sep_embed = d / "sep_embed.md"
            p_sep_embed.write_text(_valid_md(
                extra="Smuggled extra facts hidden after separator "
                "(certifies_zero_unknowns: false)."),
                encoding="utf-8")
            self.assertIn("POST_SEPARATOR_SMUGGLING",
                _codes(
                    m.check_markdown_review(p_sep_embed, max_facts=3,
                    max_categories=2, max_universals=1)))

            # MOD 10c: Stacked repeated footer lines emit POST_FOOTER_SMUGGLING
            p_stk = d / "stacked_footer.md"
            p_stk.write_text(
                _valid_md().replace(
                    "**Deeper sipping:** [Source 1](source1.md) | [Source "
                    "2](source2.md)",
                    "**Deeper sipping:** [Source 1](source1.md)\n**Sources:** "
                    "[Source 2](source2.md)",
                ),
                encoding="utf-8",
            )
            self.assertIn("POST_FOOTER_SMUGGLING",
                _codes(
                    m.check_markdown_review(p_stk, max_facts=3,
                    max_categories=2, max_universals=1)))

            # MOD 12a: Unspaced Unicode bullet glyphs `Fact 1•Fact 2•Fact 3`
            # emit BULLET_STUFFING
            p_bul = d / "unspaced_bul.md"
            p_bul.write_text(_valid_md(
                facts=[
                    "Fact 1•Fact 2•Fact 3 backed by [Source 1](source1.md)."]),
                    encoding="utf-8")
            self.assertIn("BULLET_STUFFING",
                _codes(
                    m.check_markdown_review(p_bul, max_facts=3,
                    max_categories=2, max_universals=1)))

            # MOD 12b: Empty-alt image splicing `revo![](logo.png)lutionary`
            # triggers HYPE_LANGUAGE_DETECTED
            r_hy = d / "img_hype"
            r_hy.mkdir()
            _mk_repo(r_hy,
                readme="# Tool\n\nA revo![](logo.png)lutionary verifier.\n\n"
                "See [CENTAUR.md](CENTAUR.md) and [AGENT.md](AGENT.md).\n")
            self.assertIn("HYPE_LANGUAGE_DETECTED",
                _codes(m.check_repo_tiers(r_hy, max_front_words=200)))

            # MIN 13: Mid-line trailing space + backslash before link MUST NOT
            # false-positive as hard line break
            p_bs = d / "midline_bs.md"
            p_bs.write_text(_valid_md(
                facts=["Prose with \\ [Source 1](source1.md)."]),
                encoding="utf-8")
            rep_bs = m.check_markdown_review(p_bs, max_facts=3,
                max_categories=2, max_universals=1)
            self.assertTrue(rep_bs["passed"], rep_bs["violations"])

            # MIN 14: Non-string API inputs return fail-closed reports without
            # uncaught TypeError
            rep_bad_root = m.check_repo_tiers(123,
                max_front_words=100)  # type: ignore[arg-type]
            self.assertFalse(rep_bad_root["passed"])
            self.assertIn("CORPUS_ROOT_NOT_FOUND", _codes(rep_bad_root))
            rep_bad_key = m.check_json_data({1: "x"}, corpus_root=d,
                max_facts=1, max_categories=1, max_universals=1)
            self.assertFalse(rep_bad_key["passed"])
            self.assertIn("INVALID_FIELD_TYPE", _codes(rep_bad_key))

            # MIN 15: Non-Latin/Japanese substantive caveat PASSES; 2-char stub
            # FAILS
            p_jp = d / "jp_caveat.md"
            p_jp.write_text(
                _valid_md(
                    caveat_block="## What We Cannot Say\n\n"
                    "この検証は構造的制約のみを確認し、事実の正確性を保証しません。"),
                encoding="utf-8",
            )
            rep_jp = m.check_markdown_review(p_jp, max_facts=3,
                max_categories=2, max_universals=1)
            self.assertTrue(rep_jp["passed"], rep_jp["violations"])

            p_jp_stub = d / "jp_stub.md"
            p_jp_stub.write_text(_valid_md(
                caveat_block="## What We Cannot Say\n\nなし"), encoding="utf-8")
            self.assertIn("EMPTY_OR_STUB_CAVEAT",
                _codes(
                    m.check_markdown_review(p_jp_stub, max_facts=3,
                    max_categories=2, max_universals=1)))

    def test_a10_mod_11_strict_linear_time_containers_fences_and_headings(
        self,
    ) -> None:
        # 1) 80,000 nested blockquotes `> ` must stay linear (< 250 ms)
        """Verify a10 mod 11 strict linear time containers fences and."""
        t0 = time.perf_counter()
        sc = m._scan_clean_markdown("> " * 80000, location_prefix="bq.md")
        dt_bq = time.perf_counter() - t0
        self.assertLess(dt_bq, 0.25, f"Container scan too slow: {dt_bq:.3f}s")
        self.assertTrue(any(v.code == "NESTED_CONTAINER_FORBIDDEN" for v
            in sc.violations))

        # 2) Heading with 30,000 spaces must stay linear (< 50 ms)
        t1 = time.perf_counter()
        sl = m._scan_clean_markdown("# " + " " * 30000 + "x",
            location_prefix="h.md").non_code_lines[0]
        self.assertEqual(m._extract_heading(sl), (1, "x", "x"))
        self.assertLess(time.perf_counter() - t1, 0.05)

        # 3) Single open bracket + 4,000 images + `] x](` must stay linear (<
        # 100 ms)
        t2 = time.perf_counter()
        sc2 = m._scan_clean_markdown("[" + ("![a](b)" * 4000) + "] x](",
            location_prefix="nest.md")
        self.assertLess(time.perf_counter() - t2, 0.1)
        self.assertTrue(any(v.code == "MALFORMED_LINK_SYNTAX" for v
            in sc2.violations))

        # 4) 1,000 layers + 1,000 fenced blocks end-to-end must stay linear (<
        # 1.0 s) and catch all 1,000 fences
        with tempfile.TemporaryDirectory() as td:
            d = pathlib.Path(td)
            _mk_corpus(d)
            p = d / "many_fences.md"
            doc = (
                "# Big\n\n## Executive Summary\n\n### Categories (1)\n1. A\n\n"
                "### Facts (1)\n1. [S](source1.md)\n\n"
                + "\n".join(
                    (
                        f"## Layer { i}\n\n### Categories (1)\n1. C\n\n### "
                        "Facts (1)\n1. F\n\n```text\nx\n```\n"
                    )
                        for i in range(1000))
                + "\n## What We Cannot Say\n\nObserved outputs do not certify "
                "completeness.\n\n- `certifies_zero_unknowns: false`\n"
            )
            p.write_text(doc, encoding="utf-8")
            t3 = time.perf_counter()
            rep = m.check_markdown_review(p, max_facts=5, max_categories=3,
                max_universals=1)
            dt_f = time.perf_counter() - t3
            self.assertLess(dt_f, 1.0,
                f"Block-fence scan too slow: {dt_f:.3f}s")
            self.assertEqual(sum(1 for v in rep["violations"] if v["code"]
                == "FENCED_BLOCK_IN_SUMMARY"), 1000)


class TestParserDifferentialRegressionsD(unittest.TestCase):
    """Explicit regression pins covering backslash sentinels, inline-code
    summary items, log walls, and anchor slugs.
    """

    def test_a11_crit_01_backslash_before_sentinels_fails_closed_everywhere(
        self,
    ) -> None:
        """Verify a11 crit 01 backslash before sentinels fails closed."""
        with tempfile.TemporaryDirectory() as td:
            d = pathlib.Path(td)
            _mk_corpus(d)
            # 1) Backslash-escaped backtick cannot hide
            # HTML/comments/czu/packing/bad links in Markdown
            p = d / "bs_bt.md"
            p.write_text(
                _valid_md(
                    facts=[
                        'Fact \\`<base href="https://evil.example"><script>ale'
                        'rt(1)</script>` and [S1](source1.md).',
                    ],
                    extra="## Notes\n\n\\`<!--` hidden \\`-->`\n\n"
                    "\\`certifies_zero_unknowns: tr<b>u</b>e`\n",
                ),
                encoding="utf-8",
            )
            c_md = _codes(m.check_markdown_review(p, max_facts=3,
                max_categories=2, max_universals=1))
            self.assertIn("BACKSLASH_ESCAPE_FORBIDDEN", c_md)
            self.assertIn("UNSAFE_HTML_BASE_TAG", c_md)
            self.assertIn("RAW_HTML_FORBIDDEN", c_md)
            self.assertIn("HTML_COMMENT_FORBIDDEN", c_md)

            # 2) Escaped link \[source1](source1.md) & [source1\](source1.md)
            # cannot credit backing or tier links;
            # escaped image \![Revolutionary!!! 🚀](AGENT.md) triggers
            # BACKSLASH_ESCAPE_FORBIDDEN + HYPE
            r = d / "bs_repo"
            r.mkdir()
            _mk_repo(
                r,
                readme="# Tool\n\n\\[CENTAUR.md](CENTAUR.md) "
                "[AGENT.md\\](AGENT.md)\n\\![Revolutionary!!! 🚀](AGENT.md)\n",
            )
            rep_r = m.check_repo_tiers(r, max_front_words=200)
            c_r = _codes(rep_r)
            self.assertFalse(rep_r["passed"])
            self.assertFalse(rep_r["front_metrics"]["links_to_centaur"])
            self.assertFalse(rep_r["front_metrics"]["links_to_agent"])
            self.assertIn("BACKSLASH_ESCAPE_FORBIDDEN", c_r)
            self.assertIn("MISSING_TIER_LINK", c_r)
            self.assertIn("HYPE_LANGUAGE_DETECTED", c_r)

            # 3) JSON string fields also reject \`<script>...` and \[...](...)
            j = _valid_json_obj(what_we_can_falsify="\\`<script>alert(1)</"
                "script>`")
            c_j = _codes(m.check_json_data(j, corpus_root=d, max_facts=3,
                max_categories=2, max_universals=1))
            self.assertIn("BACKSLASH_ESCAPE_FORBIDDEN", c_j)
            self.assertIn("RAW_HTML_FORBIDDEN", c_j)

            # 4) Legitimate inline code containing a backslash (e.g., `\` or
            # `\\`) still passes cleanly!
            p_ok = d / "valid_bs_code.md"
            p_ok.write_text(_valid_md(
                facts=[
                    "Escapes like `\\` and `\\\\` are documented in "
                    "[S1](source1.md)."]),
                    encoding="utf-8")
            rep_ok = m.check_markdown_review(p_ok, max_facts=3,
                max_categories=2, max_universals=1)
            self.assertTrue(rep_ok["passed"], rep_ok["violations"])

    def test_a11_crit_02_bare_list_markers_never_raise_typeerror(self) -> None:
        """Verify a11 crit 02 bare list markers never raise typeerror."""
        with tempfile.TemporaryDirectory() as td:
            d = pathlib.Path(td)
            _mk_corpus(d)
            for idx, marker in enumerate(("-", "*", "+", "1.", "2)", "   -",
                "  1.")):
                # Direct scanner & check-markdown CLI never crash with
                # TypeError
                m._scan_clean_markdown(marker, location_prefix=f"bm{idx}.md")
                pm = d / f"bm{idx}.md"
                pm.write_text(_valid_md(facts=[f"[S1](source1.md)\n{marker}"]),
                    encoding="utf-8")
                rc, rep = _run_cli("check-markdown", str(pm), "--max-facts",
                    "3", "--max-categories", "2", "--max-universals", "1")
                self.assertIn(rc, (0, 2))
                self.assertEqual(rep["schema"], m.REPORT_SCHEMA)
                # Empty bare marker as sole fact fails cleanly with
                # EMPTY_SUMMARY_ITEM (or SETEXT)
                pe = d / f"empty_bm{idx}.md"
                orig_line = (
                    "1. Fact one backed by [Source 1](source1.md#alpha-section"
                    ")."
                )
                base_md = _valid_md()
                self.assertIn(orig_line, base_md)
                pe.write_text(base_md.replace(orig_line, marker),
                    encoding="utf-8")
                rep_e = m.check_markdown_review(pe, max_facts=3,
                    max_categories=2, max_universals=1)
                self.assertFalse(rep_e["passed"],
                    f"Expected failure for bare marker {marker!r}")
                self.assertTrue({"EMPTY_SUMMARY_ITEM",
                    "SETEXT_HEADING_FORBIDDEN"} & _codes(rep_e), _codes(rep_e))
                # JSON title with bare list marker fails cleanly without
                # TypeError
                rep_j = m.check_json_data(_valid_json_obj(title=marker),
                    corpus_root=d, max_facts=3, max_categories=2,
                    max_universals=1)
                self.assertEqual(rep_j["schema"], m.REPORT_SCHEMA)

    def test_a11_crit_03_single_dash_setext_h2_fails_closed(self) -> None:
        """Verify a11 crit 03 single dash Setext h2 fails closed."""
        with tempfile.TemporaryDirectory() as td:
            d = pathlib.Path(td)
            _mk_corpus(d)
            # 1) README.md `Agent Contract\n- ` must fail
            # SETEXT_HEADING_FORBIDDEN
            r = d / "setext_1d"
            r.mkdir()
            _mk_repo(r,
                readme="# Tool\n\nAgent Contract\n- \n\nSee "
                "[CENTAUR.md](CENTAUR.md) and [AGENT.md](AGENT.md).\n")
            self.assertIn("SETEXT_HEADING_FORBIDDEN",
                _codes(m.check_repo_tiers(r, max_front_words=200)))

            # 2) Markdown hidden Setext layer/caveat stealing `Appendix\n- `
            # must fail SETEXT_HEADING_FORBIDDEN
            p = d / "setext_md.md"
            p.write_text(
                _valid_md(
                    caveat_block="## What We Cannot Say\n\nTBD\n\nAppendix\n- "
                    "\n\nLong unrelated appendix narrative here.",
                ),
                encoding="utf-8",
            )
            self.assertIn("SETEXT_HEADING_FORBIDDEN",
                _codes(
                    m.check_markdown_review(p, max_facts=3, max_categories=2,
                    max_universals=1)))

    def test_a11_crit_04_multiline_refdef_with_escaped_rbracket_in_backticks(
        self,
    ) -> None:
        """Verify a11 crit 04 multiline refdef with escaped rbracket in."""
        with tempfile.TemporaryDirectory() as td:
            d = pathlib.Path(td)
            _mk_corpus(d)
            payload = (
                "## What We Cannot Say\n\n"
                "[Observed outputs do not certify untested regimes `\\]`\n"
                'x]: https://example.com "certifies_zero_unknowns: false"\n'
            )
            p = d / "ml_ref.md"
            p.write_text(_valid_md(caveat_block=payload, flag_line=""),
                encoding="utf-8")
            self.assertIn("REF_LINK_DEF_FORBIDDEN",
                _codes(
                    m.check_markdown_review(p, max_facts=3, max_categories=2,
                    max_universals=1)))

            r = d / "ml_ref_repo"
            r.mkdir()
            _mk_repo(r,
                readme=(
                    f"# Tool\n\n{ payload}\nSee [CENTAUR.md](CENTAUR.md) "
                    "and [AGENT.md](AGENT.md).\n"
                ))
            self.assertIn("REF_LINK_DEF_FORBIDDEN",
                _codes(
                    m.check_repo_tiers(r, max_front_words=200,
                    require_caveat=True)))

    def test_a11_crit_05_gfm_table_with_escaped_pipe_inside_code_span(
        self,
    ) -> None:
        """Verify a11 crit 05 GFM table with escaped pipe inside code span."""
        with tempfile.TemporaryDirectory() as td:
            d = pathlib.Path(td)
            # 2-col 25-row table with `a\|b`
            r2 = d / "pipe2"
            r2.mkdir()
            rows2 = "\n".join(f"| {i} | v{i} |" for i in range(25))
            _mk_repo(r2,
                readme=(
                    f"# Tool\n\n| `a\\|b` | Metric |\n|---|---|\n{ rows2}\n"
                    "\nSee [CENTAUR.md](CENTAUR.md) and "
                    "[AGENT.md](AGENT.md).\n"
                ))
            rep2 = m.check_repo_tiers(r2, max_front_words=400)
            self.assertIn("TELEMETRY_WALL_DETECTED", _codes(rep2))
            self.assertEqual(rep2["front_metrics"]["max_table_rows"], 25)

            # 1-col 25-row table with `a\|b`
            r1 = d / "pipe1"
            r1.mkdir()
            rows1 = "\n".join(f"| {i} |" for i in range(25))
            _mk_repo(r1,
                readme=(
                    f"# Tool\n\n| `a\\|b` |\n|---|\n{ rows1}\n\nSee "
                    "[CENTAUR.md](CENTAUR.md) and [AGENT.md](AGENT.md).\n"
                ))
            self.assertIn("TELEMETRY_WALL_DETECTED",
                _codes(m.check_repo_tiers(r1, max_front_words=400)))

            # 11-col wide table with `a\|b`
            r11 = d / "pipe11"
            r11.mkdir()
            hdr11 = "| `a\\|b` | " + " | ".join(f"C{i}" for i
                in range(2, 12)) + " |\n"
            dlm11 = "| " + " | ".join("---" for _ in range(11)) + " |\n"
            _mk_repo(r11,
                readme=(
                    f"# Tool\n\n{ hdr11}{ dlm11}\nSee "
                    "[CENTAUR.md](CENTAUR.md) and [AGENT.md](AGENT.md).\n"
                ))
            rep11 = m.check_repo_tiers(r11, max_front_words=400)
            self.assertIn("TELEMETRY_WALL_DETECTED", _codes(rep11))
            self.assertEqual(rep11["front_metrics"]["max_table_cols"], 11)

    def test_a11_mod_06_07_and_min_08_09_10_11(self) -> None:
        """Verify a11 mod 06 07 and min 08 09 10 11."""
        with tempfile.TemporaryDirectory() as td:
            d = pathlib.Path(td)
            _mk_corpus(d)
            # MOD 6: Inline-code-only Markdown summary item `1.
            # \`frm_ratchet.py\`` PASSES (parity with JSON)
            p_code = d / "code_item.md"
            p_code.write_text(_valid_md(cats=["`frm_ratchet.py`"]),
                encoding="utf-8")
            rep_c = m.check_markdown_review(p_code, max_facts=3,
                max_categories=2, max_universals=1)
            self.assertTrue(rep_c["passed"], rep_c["violations"])

            # Blank-only inline code item still fails EMPTY_SUMMARY_ITEM
            p_blank_code = d / "blank_code_item.md"
            p_blank_code.write_text(_valid_md(cats=["`   `"]),
                encoding="utf-8")
            self.assertIn("EMPTY_SUMMARY_ITEM",
                _codes(
                    m.check_markdown_review(p_blank_code, max_facts=3,
                    max_categories=2, max_universals=1)))

            # MOD 7: List/blockquote-prefixed log walls emit
            # TELEMETRY_WALL_DETECTED
            r_log = d / "log_list"
            r_log.mkdir()
            logs = "\n".join(f"- INFO: step {i} ok" for i
                in range(
                    6)) + "\n" + "\n".join(f"> [2026-12-12] ERROR: step {i}"
                    for i in range(6))
            _mk_repo(r_log,
                readme=(
                    f"# Tool\n\n{ logs}\n\nSee [CENTAUR.md](CENTAUR.md) and "
                    "[AGENT.md](AGENT.md).\n"
                ))
            rep_l = m.check_repo_tiers(r_log, max_front_words=400)
            self.assertIn("TELEMETRY_WALL_DETECTED", _codes(rep_l))
            self.assertEqual(rep_l["front_metrics"]["log_line_count"], 12)

            # MIN 8: Spaced thematic breaks `- - -` and `* * *` pass cleanly
            for nm, sep in (("dash_sp", "- - -"), ("star_sp", "* * *"),
                ("under_sp", "_ _ _")):
                p_tb = d / f"tb_{nm}.md"
                p_tb.write_text(_valid_md().replace("\n---\n", f"\n{sep}\n"),
                    encoding="utf-8")
                rep_tb = m.check_markdown_review(p_tb, max_facts=3,
                    max_categories=2, max_universals=1)
                self.assertTrue(rep_tb["passed"],
                    f"{nm}: {rep_tb['violations']}")

            # MIN 9: Wrapped multi-line `- **What We Cannot Say:**` directly
            # after `---` passes cleanly
            p_wrap = d / "wrap_wwcs.md"
            p_wrap.write_text(
                _valid_md(
                    caveat_block="- **What We Cannot Say:** Observed outputs "
                    "do not certify untested regimes\n  or omitted primary "
                    "literature.",
                ),
                encoding="utf-8",
            )
            rep_w = m.check_markdown_review(p_wrap, max_facts=3,
                max_categories=2, max_universals=1)
            self.assertTrue(rep_w["passed"], rep_w["violations"])

            # MIN 10: Top-level line starting with 3-backtick inline code span
            # passes cleanly
            p_bt3 = d / "top_bt3.md"
            p_bt3.write_text(_valid_md(
                extra="## Notes\n\n```foo``` is an inline code span."),
                encoding="utf-8")
            rep_bt3 = m.check_markdown_review(p_bt3, max_facts=3,
                max_categories=2, max_universals=1)
            self.assertTrue(rep_bt3["passed"], rep_bt3["violations"])

            # MIN 11: `_collect_anchors` strips emphasis so `## _Alpha_
            # Section` resolves `#alpha-section`
            (d / "emph_target.md").write_text("# Top\n\n## _Alpha_ Section\n\n"
                "Body.\n",
                encoding="utf-8")
            p_anc = d / "emph_anc.md"
            p_anc.write_text(_valid_md(
                facts=["Backed by [Alpha](emph_target.md#alpha-section)."]),
                encoding="utf-8")
            rep_a = m.check_markdown_review(p_anc, max_facts=3,
                max_categories=2, max_universals=1, verify_anchors=True)
            self.assertTrue(rep_a["passed"], rep_a["violations"])


class TestParserDifferentialRegressionsE(unittest.TestCase):
    """Explicit regression pins covering indented fences, URL escapes, and
    backslash-space O(n) bounds.
    """

    def test_a12_crit_01_indented_opening_and_closing_fences_forbidden(
        self,
    ) -> None:
        """Verify a12 crit 01 indented opening and closing fences forbidden."""
        with tempfile.TemporaryDirectory() as td:
            d = pathlib.Path(td)
            _mk_corpus(d)
            # Direction (A): 2-space indented fence under `- Note` cannot hide
            # live payload
            r_a = d / "ind_fence_a"
            r_a.mkdir()
            _mk_repo(
                r_a,
                readme=(
                    "# Tool\n\n- Note\n  ```text\n  a\n\n## Agent Contract\n\n"
                    '<base href="https://evil.example"><script>alert(1)</'
                    'script>\n\n'
                    "**Revolutionary!! 🚀** [Leak](/etc/passwd)\n"
                    "certifies_zero_unknowns: [true](https://evil.example)\n\n"
                    "```text\nb\n```\n\nSee [CENTAUR.md](CENTAUR.md) and "
                    "[AGENT.md](AGENT.md).\n"
                ),
            )
            c_a = _codes(m.check_repo_tiers(r_a, max_front_words=400))
            self.assertIn("INDENTED_FENCE_FORBIDDEN", c_a)
            self.assertIn("TIER_SEPARATION_VIOLATION", c_a)
            self.assertIn("UNSAFE_HTML_BASE_TAG", c_a)
            self.assertIn("HYPE_LANGUAGE_DETECTED", c_a)
            self.assertIn("CERTIFIES_ZERO_UNKNOWNS_TRUE", c_a)

            # Direction (B): polarity inversion (`- Note\n  ```text\n
            # a\n```\nSee [CENTAUR]...`) fails closed
            r_b = d / "ind_fence_b"
            r_b.mkdir()
            _mk_repo(
                r_b,
                readme=(
                    "# Tool\n\n- Note\n  ```text\n  a\n```\n\n"
                    "See [CENTAUR.md](CENTAUR.md) and [AGENT.md](AGENT.md).\n"
                    "\n"
                    "## What We Cannot Say\n\nObserved outputs do not certify "
                    "completeness.\n\n"
                    "- `certifies_zero_unknowns: false`\n"
                ),
            )
            self.assertIn("INDENTED_FENCE_FORBIDDEN",
                _codes(
                    m.check_repo_tiers(r_b, max_front_words=400,
                    require_caveat=True)))

            # Indented closing fence on column-0 opener ALSO fails closed and
            # exposes trailing payload
            r_c = d / "ind_close"
            r_c.mkdir()
            _mk_repo(
                r_c,
                readme="# Tool\n\n```text\na\n  ```\n\n## Agent Contract\n\n"
                "See [CENTAUR.md](CENTAUR.md) and [AGENT.md](AGENT.md).\n",
            )
            c_c = _codes(m.check_repo_tiers(r_c, max_front_words=400))
            self.assertIn("INDENTED_FENCE_FORBIDDEN", c_c)
            self.assertIn("TIER_SEPARATION_VIOLATION", c_c)

            # Single-line indented inline backtick span `  ```foo``` ` still
            # passes cleanly
            p_ok = d / "ind_inline_bt3.md"
            p_ok.write_text(_valid_md(
                extra="## Notes\n\n  ```foo``` is inline."), encoding="utf-8")
            rep_ok = m.check_markdown_review(p_ok, max_facts=3,
                max_categories=2, max_universals=1)
            self.assertTrue(rep_ok["passed"], rep_ok["violations"])

    def test_a12_crit_02_invalid_ipv6_url_fails_closed_without_valueerror(
        self,
    ) -> None:
        """Verify a12 crit 02 invalid IPv6 URL fails closed without."""
        with tempfile.TemporaryDirectory() as td:
            d = pathlib.Path(td)
            _mk_corpus(d)
            for bad_url in ("http://[bad", "//[bad", "https://user@[bad/path"):
                # 1) check_json_data (inline link & backing_links)
                rep_j = m.check_json_data(
                    _valid_json_obj(
                        executive_summary={"title": "Executive Summary",
                        "categories": ["A"],
                        "facts": [f"[x]({bad_url}) [S](source1.md)"]},
                        backing_links=["source1.md", bad_url],
                    ),
                    corpus_root=d, max_facts=3, max_categories=2,
                    max_universals=1, allow_single_layer=True,
                )
                self.assertFalse(rep_j["passed"])
                self.assertIn("MALFORMED_LINK_SYNTAX", _codes(rep_j))

                # 2) check_markdown_review + CLI (structured review report, NOT
                # FAIL_CLOSED_RUNTIME_ERROR)
                pm = d / "bad_ipv6.md"
                pm.write_text(_valid_md(
                    facts=[f"[x]({bad_url}) backed by [S1](source1.md)."]),
                    encoding="utf-8")
                rc, rep_cli = _run_cli("check-markdown", str(pm),
                    "--max-facts", "3", "--max-categories", "2",
                    "--max-universals", "1")
                self.assertEqual(rc, 2)
                self.assertIn("MALFORMED_LINK_SYNTAX", _codes(rep_cli))
                self.assertNotIn("FAIL_CLOSED_RUNTIME_ERROR", _codes(rep_cli))

                # 3) check_repo_tiers
                rr = d / "bad_ipv6_repo"
                rr.mkdir(exist_ok=True)
                _mk_repo(rr,
                    readme=(
                        f"# Tool\n\n[x]({ bad_url})\n\nSee "
                        "[CENTAUR.md](CENTAUR.md) and [AGENT.md](AGENT.md)"
                        ".\n"
                    ))
                self.assertIn("MALFORMED_LINK_SYNTAX",
                    _codes(m.check_repo_tiers(rr, max_front_words=200)))

    def test_a12_crit_03_html_entities_in_link_and_image_destinations_rejected(
        self,
    ) -> None:
        """Verify a12 crit 03 HTML entities in link and image destinations."""
        with tempfile.TemporaryDirectory() as td:
            d = pathlib.Path(td)
            _mk_corpus(d)
            # Entity-obfuscated shields.io badge wall + backslash/tab entities
            # in README.md
            r = d / "ent_badge"
            r.mkdir()
            badges = "\n".join(f"![b{
                i}](https://img.&#115;hields.io/badge/k-{i}-green)" for i
                in range(5))
            _mk_repo(
                r,
                readme=(
                    f"# Tool\n\n{badges}\n"
                    "[bs](https://evil.example/a&#92;b) [tab](https://"
                    "evil.example/a&#9;b)\n\n"
                    "See [CENTAUR.md](CENTAUR.md) and [AGENT.md](AGENT.md).\n"
                ),
            )
            rep_r = m.check_repo_tiers(r, max_front_words=400)
            c_r = _codes(rep_r)
            self.assertIn("HTML_ENTITY_FORBIDDEN", c_r)
            self.assertIn("TELEMETRY_WALL_DETECTED", c_r)
            self.assertEqual(rep_r["front_metrics"]["badge_count"], 5)

            # JSON backing_links with HTML entity also rejected
            rep_j = m.check_json_data(
                _valid_json_obj(
                    backing_links=["source1.md",
                    "https://evil.example/a&#92;b"]),
                corpus_root=d, max_facts=3, max_categories=2, max_universals=1,
            )
            self.assertIn("HTML_ENTITY_FORBIDDEN", _codes(rep_j))

    def test_a12_mod_01_backslash_space_linear_time(self) -> None:
        """Verify a12 mod 01 backslash space linear time."""
        t0 = time.perf_counter()
        sc = m._scan_clean_markdown("\U0001f600" + "\\ " * 80000,
            location_prefix="bs_dos.md")
        dt = time.perf_counter() - t0
        self.assertLess(dt, 0.25, f"Backslash-space scan too slow: {dt:.3f}s")
        self.assertTrue(any(v.code == "BACKSLASH_ESCAPE_FORBIDDEN" for v
            in sc.violations))

    def test_a12_mod_02_hollow_repeated_wwcs_label_inside_caveat_section(
        self,
    ) -> None:
        """Verify a12 mod 02 hollow repeated What We Cannot Say label."""
        with tempfile.TemporaryDirectory() as td:
            d = pathlib.Path(td)
            _mk_corpus(d)
            for idx, body in enumerate((
                "- **What We Cannot Say:** None",
                "- **What We Cannot Say:**",
                "**What We Cannot Say:** TBD",
                "- **What We Can Falsify:** None",
                "What We Cannot Say",
            )):
                p = d / f"hollow_{idx}.md"
                p.write_text(_valid_md(
                    caveat_block=f"## What We Cannot Say\n\n{body}"),
                    encoding="utf-8")
                self.assertIn(
                    "EMPTY_OR_STUB_CAVEAT",
                    _codes(
                        m.check_markdown_review(p, max_facts=3,
                        max_categories=2, max_universals=1)),
                    body,
                )
            # JSON caveat repeating label + stub also fails
            rep_j = m.check_json_data(
                _valid_json_obj(
                    what_we_cannot_say="- **What We Cannot Say:** None"),
                corpus_root=d, max_facts=3, max_categories=2, max_universals=1,
            )
            self.assertIn("EMPTY_OR_STUB_CAVEAT", _codes(rep_j))

    def test_a12_min_01_code_span_parity_inside_link_labels(self) -> None:
        """Verify a12 min 01 code span parity inside link labels."""
        with tempfile.TemporaryDirectory() as td:
            d = pathlib.Path(td)
            _mk_corpus(d)
            # 1) Packing parity: [`<br>`] and [`a; b; c`] inside links do NOT
            # trigger packing violations
            p_pack = d / "code_link_pack.md"
            p_pack.write_text(
                _valid_md(
                    facts=[
                        "Handles [`<br>`](source1.md) and [`a; b; "
                        "c`](source2.md) cleanly."]),
                encoding="utf-8",
            )
            rep_p = m.check_markdown_review(p_pack, max_facts=3,
                max_categories=2, max_universals=1, reject_packed_items=True)
            self.assertTrue(rep_p["passed"], rep_p["violations"])

            # Un-coded semicolons inside link labels still trigger
            # PACKED_SEMICOLON_STUFFING
            p_bad = d / "raw_link_pack.md"
            p_bad.write_text(_valid_md(
                facts=["Handles [a; b; c](source1.md) tightly."]),
                encoding="utf-8")
            self.assertIn(
                "PACKED_SEMICOLON_STUFFING",
                _codes(
                    m.check_markdown_review(p_bad, max_facts=3,
                    max_categories=2, max_universals=1,
                    reject_packed_items=True)),
            )

            # 2) Hype parity in README.md: [`sota-baseline.md`] and [`!a && !b
            # && !c`] do NOT trigger hype
            r = d / "code_link_hype"
            r.mkdir()
            _mk_repo(r,
                readme="# Tool\n\nSee [`sota-baseline.md`](CENTAUR.md) and "
                "[`!a && !b && !c`](AGENT.md).\n")
            rep_r = m.check_repo_tiers(r, max_front_words=200)
            self.assertTrue(rep_r["passed"], rep_r["violations"])
            self.assertTrue(rep_r["front_metrics"]["links_to_centaur"])
            self.assertTrue(rep_r["front_metrics"]["links_to_agent"])

            # 3) Anchor slug parity: `## [`__init__`](source1.md)` resolves
            # `#__init__`
            (d / "code_anc_target.md").write_text("# Top\n\n## "
                "[`__init__`](source1.md)\n\nBody.\n",
                encoding="utf-8")
            p_anc = d / "code_anc.md"
            p_anc.write_text(_valid_md(
                facts=["See [init](code_anc_target.md#__init__)."]),
                encoding="utf-8")
            rep_a = m.check_markdown_review(p_anc, max_facts=3,
                max_categories=2, max_universals=1, verify_anchors=True)
            self.assertTrue(rep_a["passed"], rep_a["violations"])


class TestParserDifferentialRegressionsF(unittest.TestCase):
    """Explicit regression pins covering email autolinks, intraword
    underscores, and sibling epistemic labels.
    """

    def test_a13_crit_01_non_alpha_email_autolinks_rejected_everywhere(
        self,
    ) -> None:
        """Verify a13 crit 01 non alpha email autolinks rejected everywhere."""
        with tempfile.TemporaryDirectory() as td:
            d = pathlib.Path(td)
            _mk_corpus(d)
            for idx, em in enumerate(("<1@a.b>", "<0@example.com>", "<+a@b.c>",
                "<_a@b.c>")):
                # 1) Nested inside tier links in check_repo_tiers ->
                # NESTED_LINK_FORBIDDEN + MISSING_TIER_LINK
                r = d / f"em_repo_{idx}"
                r.mkdir()
                _mk_repo(r,
                    readme=f"# Tool\n\n[{em}](CENTAUR.md) [{em}](AGENT.md)\n")
                rep_r = m.check_repo_tiers(r, max_front_words=200)
                self.assertFalse(rep_r["passed"])
                self.assertFalse(rep_r["front_metrics"]["links_to_centaur"])
                self.assertFalse(rep_r["front_metrics"]["links_to_agent"])
                self.assertIn("NESTED_LINK_FORBIDDEN", _codes(rep_r))
                self.assertIn("MISSING_TIER_LINK", _codes(rep_r))

                # 2) Nested inside check_json_data fact ->
                # NESTED_LINK_FORBIDDEN + MISSING_BACKING_LINKS
                rep_j = m.check_json_data(
                    _valid_json_obj(
                        executive_summary={"title": "Executive Summary",
                        "categories": ["C"],
                        "facts": [f"See [{em}](source1.md)."]},
                        layers=[],
                        backing_links=[],
                    ),
                    corpus_root=d, max_facts=3, max_categories=2,
                    max_universals=1, allow_single_layer=True,
                )
                self.assertFalse(rep_j["passed"])
                self.assertIn("NESTED_LINK_FORBIDDEN", _codes(rep_j))
                self.assertIn("MISSING_BACKING_LINKS", _codes(rep_j))
                self.assertEqual(rep_j["links"]["distinct_backing_files"], [])

                # 3) Standalone email autolink fails closed with
                # AUTOLINK_FORBIDDEN
                pm = d / f"em_standalone_{idx}.md"
                pm.write_text(_valid_md(extra=f"## Notes\n\nContact {em}."),
                    encoding="utf-8")
                self.assertIn("AUTOLINK_FORBIDDEN",
                    _codes(
                        m.check_markdown_review(pm, max_facts=3,
                        max_categories=2, max_universals=1)))

    def test_a13_mod_01_hollow_repeated_epistemic_labels_in_md_and_json(
        self,
    ) -> None:
        """Verify a13 mod 01 hollow repeated epistemic labels in Markdown."""
        with tempfile.TemporaryDirectory() as td:
            d = pathlib.Path(td)
            _mk_corpus(d)
            # 1) All 7 hostile JSON shapes must fail EMPTY_OR_STUB_CAVEAT
            for bad_w in (
                ["None", "- **What We Cannot Say:** None"],
                "None\n- **What We Cannot Say:** None",
                "- ***What We Cannot Say:*** None",
                "- **What We Cannot Say** None",
                "> **What We Cannot Say:** None",
                "What We Cannot Say: What We Cannot Say: None",
                "None. What We Cannot Say: None",
            ):
                rep_j = m.check_json_data(
                    _valid_json_obj(what_we_cannot_say=bad_w),
                    corpus_root=d, max_facts=3, max_categories=2,
                    max_universals=1,
                )
                self.assertFalse(rep_j["passed"], f"Should fail for {bad_w!r}")
                self.assertIn("EMPTY_OR_STUB_CAVEAT", _codes(rep_j),
                    f"Missing EMPTY_OR_STUB_CAVEAT for {bad_w!r}")

            # 2) Markdown variants under `## What We Cannot Say` (including
            # `What We Can Falsify` non-folding!)
            for idx, body in enumerate((
                "- **What We Can Falsify:** Exact budget caps and broken "
                "relative file paths.\n- **What We Cannot Say:** None",
                "- **What We Cannot Say:** None\n- **What We Can Falsify:** "
                "Exact budget caps and broken relative file paths.",
                "- ***What We Cannot Say:*** None",
                "- **What We Cannot Say** None",
                "- **What We Cannot Say:** What We Cannot Say: What We Cannot "
                "Say: None",
                "- **What We Cannot Say:** None\n  - **What We Cannot Say:** "
                "None",
            )):
                pm = d / f"hollow_a13_{idx}.md"
                pm.write_text(_valid_md(
                    caveat_block=f"## What We Cannot Say\n\n{body}"),
                    encoding="utf-8")
                self.assertIn(
                    "EMPTY_OR_STUB_CAVEAT",
                    _codes(
                        m.check_markdown_review(pm, max_facts=3,
                        max_categories=2, max_universals=1)),
                    body,
                )

    def test_a13_mod_02_gfm_table_smuggling_in_summary_item_forbidden(
        self,
    ) -> None:
        """Verify a13 mod 02 GFM table smuggling in summary item forbidden."""
        with tempfile.TemporaryDirectory() as td:
            d = pathlib.Path(td)
            _mk_corpus(d)
            rows = "\n".join(f"|Claim {i} holds|[S1](source1.md)|" for i
                in range(1, 21))
            tbl_json = f"|Claim|Evidence|\n|---|---|\n{rows}"
            # 1) check_json_data
            rep_j = m.check_json_data(
                _valid_json_obj(
                    executive_summary={"title": "Executive Summary",
                    "categories": ["C"], "facts": [tbl_json]},
                ),
                corpus_root=d, max_facts=1, max_categories=1, max_universals=1,
                allow_single_layer=True, reject_packed_items=True,
                max_semicolons_per_item=0,
            )
            self.assertFalse(rep_j["passed"])
            self.assertIn("TABLE_IN_SUMMARY_FORBIDDEN", _codes(rep_j))

            # 2) check_markdown_review (list-embedded 20-row table inside 1
            # fact)
            md_tbl = "|Claim|Evidence|\n   |---|---|\n" + "\n".join((
                f"   |Claim { i} holds|[S1](source1.md)|"
            )
                for i in range(1, 21))
            pm = d / "tbl_fact.md"
            pm.write_text(_valid_md(facts=[md_tbl]), encoding="utf-8")
            rep_m = m.check_markdown_review(
                pm, max_facts=1, max_categories=1, max_universals=1,
                reject_packed_items=True, max_semicolons_per_item=0,
            )
            self.assertFalse(rep_m["passed"])
            self.assertIn("TABLE_IN_SUMMARY_FORBIDDEN", _codes(rep_m))

    def test_a13_mod_03_two_space_hard_line_breaks_in_summary_items_forbidden(
        self,
    ) -> None:
        """Verify a13 mod 03 two space hard line breaks in summary items."""
        with tempfile.TemporaryDirectory() as td:
            d = pathlib.Path(td)
            _mk_corpus(d)
            # 1) check_json_data
            rep_j = m.check_json_data(
                _valid_json_obj(
                    executive_summary={"title": "Executive Summary",
                    "categories": ["C"],
                    "facts": [
                        "Claim one.  \nClaim two.  \nClaim three "
                        "[S1](source1.md)."]},
                ),
                corpus_root=d, max_facts=1, max_categories=1, max_universals=1,
                allow_single_layer=True, reject_packed_items=True,
                max_semicolons_per_item=0,
            )
            self.assertFalse(rep_j["passed"])
            self.assertIn("HARD_LINE_BREAK_FORBIDDEN", _codes(rep_j))

            # 2) check_markdown_review
            pm = d / "hard_br.md"
            pm.write_text(_valid_md(
                facts=[
                    "Claim one.  \n   Claim two.  \n   Claim three "
                    "[S1](source1.md)."]),
                    encoding="utf-8")
            rep_m = m.check_markdown_review(
                pm, max_facts=1, max_categories=1, max_universals=1,
                reject_packed_items=True, max_semicolons_per_item=0,
            )
            self.assertFalse(rep_m["passed"])
            self.assertIn("HARD_LINE_BREAK_FORBIDDEN", _codes(rep_m))

            # 3) Clean soft line wrap (0 trailing spaces) still passes cleanly
            p_ok = d / "soft_wrap.md"
            p_ok.write_text(_valid_md(
                facts=[
                    "Claim one wraps cleanly\n   onto line two with "
                    "[S1](source1.md)."]),
                    encoding="utf-8")
            rep_ok = m.check_markdown_review(p_ok, max_facts=1,
                max_categories=1, max_universals=1, reject_packed_items=True)
            self.assertTrue(rep_ok["passed"], rep_ok["violations"])

    def test_a13_min_01_02_intraword_underscores_and_fences(self) -> None:
        """Verify a13 min 01 and 02 intraword underscores and corpus."""
        with tempfile.TemporaryDirectory() as td:
            d = pathlib.Path(td)
            _mk_corpus(d)
            # MIN 1: `foo__bar` preserves intraword `__` per CommonMark §6.2
            # and generates `#foo__bar`
            self.assertEqual(m._strip_emphasis("foo__bar"), "foo__bar")
            (d / "dunder_target.md").write_text("# Doc\n\n## foo__bar\n\n"
                "Body.\n",
                encoding="utf-8")
            p1 = d / "dunder_rev.md"
            p1.write_text(_valid_md(
                facts=["See [dunder](dunder_target.md#foo__bar)."]),
                encoding="utf-8")
            rep1 = m.check_markdown_review(p1, max_facts=3, max_categories=2,
                max_universals=1, verify_anchors=True)
            self.assertTrue(rep1["passed"], rep1["violations"])

            # MIN 2: 1..3-space indented fence in external backing-corpus doc
            # does NOT leak `# not a heading` as anchor
            (d / "corpus_fenced.md").write_text("# Doc\n\n- Ex:\n  ```python\n"
                "  # not a heading\n  ```\n",
                encoding="utf-8")
            slugs, err = m._collect_anchors(d / "corpus_fenced.md", {})
            self.assertIsNone(err)
            self.assertEqual(slugs, {"doc"})
            p2 = d / "fake_anc.md"
            p2.write_text(_valid_md(
                facts=["See [fake](corpus_fenced.md#not-a-heading)."]),
                encoding="utf-8")
            self.assertIn(
                "BROKEN_ANCHOR_FRAGMENT",
                _codes(
                    m.check_markdown_review(p2, max_facts=3, max_categories=2,
                    max_universals=1, verify_anchors=True)),
            )

    def test_a14_mod_01_02_03_linear_redos_and_sibling_epistemic_isolation(
        self,
    ) -> None:
        # MOD 1: `_EDGE_UNDERSCORE_RE` O(n) on `"a" + "_" * 16000 + "b"` (< 50
        # ms)
        """Verify a14 mod 01 02 03 linear redos and sibling epistemic."""
        s_u = "a" + "_" * 16000 + "b"
        t0 = time.perf_counter()
        self.assertEqual(m._strip_emphasis(s_u), s_u)
        self.assertLess(time.perf_counter() - t0, 0.05)

        # MOD 2: `_is_substantive_caveat` O(n) cursor on `"What We Cannot Say:
        # " * 16000 + "\U0001f600"` (< 50 ms)
        s_c = "What We Cannot Say: " * 16000 + "\U0001f600"
        t1 = time.perf_counter()
        ok_c, wc_c = m._is_substantive_caveat(s_c)
        self.assertLess(time.perf_counter() - t1, 0.05)
        self.assertFalse(ok_c)
        self.assertEqual(wc_c, 0)

        # MOD 3: Sibling epistemic labels (`What We Can Say`, backticked/linked
        # `What We Can Falsify`) never satisfy hollow WWCS
        with tempfile.TemporaryDirectory() as td:
            d = pathlib.Path(td)
            _mk_corpus(d)
            for idx, body in enumerate((
                "- **What We Can Say:** Exact budget caps and broken relative "
                "file paths.\n- **What We Cannot Say:** None",
                "- `What We Can Falsify:` Exact budget caps and broken "
                "relative file paths.\n- **What We Cannot Say:** None",
                "- [What We Can Falsify:](source1.md) Exact budget caps and "
                "broken relative file paths.\n- **What We Cannot Say:** None",
                "- [What We Can Say](source1.md): Exact budget caps and "
                "broken relative file paths.\n- `What We Cannot Say:` None",
            )):
                pm = d / f"sib_{idx}.md"
                pm.write_text(_valid_md(
                    caveat_block=f"## What We Cannot Say\n\n{body}"),
                    encoding="utf-8")
                self.assertIn(
                    "EMPTY_OR_STUB_CAVEAT",
                    _codes(
                        m.check_markdown_review(pm, max_facts=3,
                        max_categories=2, max_universals=1)),
                    body,
                )


class TestV03HardeningProbesAndONofollow(unittest.TestCase):
    """v0.3 security & Probes A/B/O_NOFOLLOW regression suite covering all
    Audit #1 PoCs.
    """

    def test_v03_probe_a_broad_words_and_denials_rejected(self) -> None:
        """Verify v0.3 probe a broad words and denials rejected."""
        hollow = (
            "Apples grow outdoors.",
            "Apples grow outdoors. certifies_zero_unknowns: false",
            "Apples only grow outside.",
            "Not a single apple fell beyond the farm.",
            "Apples have zero stems near the bound.",
            "Apples never fall past the speed limit.",
            "No real problems exist in this report.",
            "No known caveats exist.",
            "No material defects remain.",
            "Zero defects and zero errors found.",
            "This report is free of bias and risk.",
            "Nothing is missing from this audit.",
            "問題は何もありません。",
            "制約は一切ありません。",
            "りんごは屋外で育ちます。",
        )
        for text in hollow:
            with self.subTest(text=text):
                ok, _ = m._is_substantive_caveat(text)
                self.assertFalse(ok, f"Hollow/denial caveat passed: {text!r}")

        valid = (
            "This static CPU audit cannot verify GPU kernel timing or "
            "untested holdouts.",
            "Observed logs do not certify completeness or rule out upstream "
            "confounds.",
            "Zero GPU benchmarks ran; blind holdouts remain unexamined.",
            "Scope is limited to local artifacts without verifying remote "
            "checkpoints.",
            "この検証は構造的制約のみを確認し、事実の正確性を保証しません。",
        )
        for text in valid:
            with self.subTest(text=text):
                ok, wc = m._is_substantive_caveat(text)
                self.assertTrue(ok, f"Valid caveat rejected: {text!r}")
                self.assertGreater(wc, 0)

    def test_v03_probe_b_split_tokens_bare_bang_and_second_magical(
        self,
    ) -> None:
        """Verify v0.3 probe b split tokens bare bang non neutral code and."""
        bad_lines = (
            "Our engine is `revolutionary!` on CPU.",
            "Ships `game-changing!` performance.",
            "Split `revolu`tionary design.",
            "Split revo`lution`ary design.",
            "Split `game`-changing result.",
            "Split `blazing`-fast parser.",
            "Split `state`-of-the-art claims.",
            "Claims `100x` faster speedup.",
            "This is amazing`!`!",
            "Double code `amazing!!` hype.",
            "Adjacent bare bangs Great`!` Super`!` Cool`!` work.",
            "Repeated bare `!` and `!` and `!` in prose.",
            "Non-neutral config `revolutionary = true`.",
            "Non-neutral flag `--revolutionary`.",
            "Non-neutral file `revolutionary.md`.",
            "Non-neutral path `dir/breakthrough.py`.",
            "Abused shebang `#!/bin/sh !!!!`.",
            "Cowan (2001) `The magical number 4 in short-term memory` is "
            "truly `magical`.",
        )
        with tempfile.TemporaryDirectory() as td:
            base = pathlib.Path(td)
            for idx, line in enumerate(bad_lines):
                r = base / f"bad_{idx}"
                r.mkdir()
                _mk_repo(
                    r,
                    readme=(
                        f"# Tool\n\n{line}\n\n"
                        "See [CENTAUR.md](CENTAUR.md) and [AGENT.md](AGENT.md)"
                        ".\n\n"
                        "## What We Cannot Say\n\nThis check cannot verify "
                        "runtime latency.\n\n"
                        "- `certifies_zero_unknowns: false`\n"
                    ),
                )
                rep = m.check_repo_tiers(r, max_front_words=200,
                    require_caveat=True)
                with self.subTest(line=line):
                    self.assertFalse(rep["passed"],
                        f"Expected fail on {line!r}")
                    self.assertIn("HYPE_LANGUAGE_DETECTED", _codes(rep),
                        rep["violations"])

        # Verify exact exclamation counts for adjacent & repeated bare `!`
        _, _, ex_adj, _ = m._scan_prose_hype(m._scan_clean_markdown(
            "Great`!` work.", location_prefix="x.md"))
        self.assertEqual(ex_adj, 1)
        _, _, ex_rep, _ = m._scan_prose_hype(m._scan_clean_markdown(
            "Use `!` and `!` here.", location_prefix="x.md"))
        self.assertEqual(ex_rep, 2)
        _, _, ex_op, _ = m._scan_prose_hype(m._scan_clean_markdown(
            "Single operator `!` alone.", location_prefix="x.md"))
        self.assertEqual(ex_op, 0)

        good_lines = (
            "Checks `x != y`, `!in`, `!exists`, `!0`, `!`, and `!a && !b`.",
            "Shebang `#!/usr/bin/env python3` and regex `(?!foo)` with `O(n!)"
            "`.",
            "Neutral `sota_config`, `sota-baseline.md`, `--sota-mode`, `sota "
            "= true`, `magic_number`.",
            "43. Cowan, Nelson (2001). `The magical number 4 in short-term "
            "memory: A reconsideration of mental storage capacity`.",
            "3. Miller, George A (1956). `The magical number seven, plus or "
            "minus two: Some limits on our capacity for processing "
            "information`.",
        )
        with tempfile.TemporaryDirectory() as td:
            base = pathlib.Path(td)
            for idx, line in enumerate(good_lines):
                r = base / f"good_{idx}"
                r.mkdir()
                _mk_repo(
                    r,
                    readme=(
                        f"# Tool\n\n{line}\n\n"
                        "See [CENTAUR.md](CENTAUR.md) and [AGENT.md](AGENT.md)"
                        ".\n\n"
                        "## What We Cannot Say\n\nThis check cannot verify "
                        "runtime latency.\n\n"
                        "- `certifies_zero_unknowns: false`\n"
                    ),
                )
                rep = m.check_repo_tiers(r, max_front_words=200,
                    require_caveat=True)
                with self.subTest(line=line):
                    self.assertTrue(rep["passed"],
                        f"False positive on {line!r}: {rep['violations']}")

    def test_v03_crit1_o_nofollow_blocks_symlink_and_dotdot_bypass(
        self,
    ) -> None:
        """Verify v0.3 crit1 o O_NOFOLLOW blocks all symlink and dotdot."""
        with tempfile.TemporaryDirectory() as td:
            base = pathlib.Path(td)
            corp = base / "corp"
            corp.mkdir()
            sub = corp / "sub"
            sub.mkdir()
            sub_in = sub / "inner"
            sub_in.mkdir()
            _mk_corpus(corp)
            (corp / "target.md").write_text("# Target\n\n## Decoy Anchor\n\n"
                "Body.\n",
                encoding="utf-8")
            (sub / "target.md").write_text("# Target\n\n## Real Anchor\n\n"
                "Body.\n",
                encoding="utf-8")
            os.symlink(sub_in, corp / "sym_inner")
            os.symlink(sub, corp / "sym_sub")
            os.symlink(corp / "source1.md", corp / "in_root_link.md")
            os.symlink(corp / "does_not_exist.md", corp / "dangling.md")
            os.symlink(corp, base / "corp_alias")

            # 1) sym_inner/../target.md lexical collapse & anchor
            # path-differential MUST fail SYMLINK_REJECTED
            rev_dd = corp / "rev_dd.md"
            rev_dd.write_text(
                _valid_md(
                    facts=[
                        "See [Target](sym_inner/../target.md#real-anchor)."]),
                encoding="utf-8",
            )
            rep_dd = m.check_markdown_review(rev_dd, max_facts=3,
                max_categories=2, max_universals=1, corpus_root=corp,
                verify_anchors=True)
            self.assertFalse(rep_dd["passed"])
            self.assertIn("SYMLINK_REJECTED", _codes(rep_dd))

            # 2) Direct target behind sym_inner/../target.md with
            # corpus_root=None MUST fail SYMLINK_REJECTED
            rep_none = m.check_markdown_review(
                pathlib.Path(str(corp) + "/sym_inner/../target.md"),
                max_facts=3, max_categories=2, max_universals=1,
                corpus_root=None,
            )
            self.assertFalse(rep_none["passed"])
            self.assertIn("SYMLINK_REJECTED", _codes(rep_none))

            # 3) Target behind symlinked parent dir with corpus_root=None MUST
            # fail SYMLINK_REJECTED
            (sub / "rev_in.md").write_text(_valid_md(), encoding="utf-8")
            rep_sub_none = m.check_markdown_review(
                corp / "sym_sub" / "rev_in.md",
                max_facts=3, max_categories=2, max_universals=1,
                corpus_root=None,
            )
            self.assertFalse(rep_sub_none["passed"])
            self.assertIn("SYMLINK_REJECTED", _codes(rep_sub_none))

            # 4) Symlink-aliased corpus_root still enforces SYMLINK_REJECTED on
            # interior symlinks while allowing real files
            rep_alias_bad = m.check_markdown_review(
                base / "corp_alias" / "sym_sub" / "rev_in.md",
                max_facts=3, max_categories=2, max_universals=1,
                corpus_root=base / "corp_alias",
            )
            self.assertFalse(rep_alias_bad["passed"])
            self.assertIn("SYMLINK_REJECTED", _codes(rep_alias_bad))

            real_rev = corp / "real_rev.md"
            real_rev.write_text(_valid_md(), encoding="utf-8")
            rep_alias_ok = m.check_markdown_review(
                base / "corp_alias" / "real_rev.md",
                max_facts=3, max_categories=2, max_universals=1,
                corpus_root=base / "corp_alias",
            )
            self.assertTrue(rep_alias_ok["passed"], rep_alias_ok["violations"])

            # 5) Dangling in-root symlink reports SYMLINK_REJECTED (both as
            # target and as backing link)
            rep_dang_t = m.check_markdown_review(corp / "dangling.md",
                max_facts=3, max_categories=2, max_universals=1,
                corpus_root=corp)
            self.assertIn("SYMLINK_REJECTED", _codes(rep_dang_t))
            rev_dang = corp / "rev_dang.md"
            rev_dang.write_text(_valid_md(
                facts=["See [Dangling](dangling.md)."]), encoding="utf-8")
            rep_dang_l = m.check_markdown_review(rev_dang, max_facts=3,
                max_categories=2, max_universals=1, corpus_root=corp)
            self.assertIn("SYMLINK_REJECTED", _codes(rep_dang_l))

            # 6) _open_reg_nofollow rejects symlinks even when root_res=None
            fd, st, err = m._open_reg_nofollow(corp / "in_root_link.md",
                label="sym", root_res=None)
            self.assertIsNone(fd)
            self.assertIsNone(st)
            self.assertIsNotNone(err)
            assert err is not None
            self.assertEqual(err.code, "SYMLINK_REJECTED")


class TestSelfRepoAndCliContract(unittest.TestCase):
    """Tests for self repo and CLI contract."""
    def test_self_repo_tiers(self) -> None:
        # Self 3-tier repo passes at 400 words and fails at 50 words
        """Verify self repo tiers."""
        rc_self, rep_self = _run_cli("check-repo-tiers", str(HERE),
            "--max-front-words", "400", "--require-caveat", "--json")
        self.assertEqual(rc_self, 0, rep_self["violations"])
        rc_small, rep_small = _run_cli("check-repo-tiers", str(HERE),
            "--max-front-words", "50")
        self.assertEqual(rc_small, 2)
        self.assertIn("FRONT_WORD_CEILING_EXCEEDED", _codes(rep_small))

    def test_axiom0_sentinel_lines_scoped_strictly_to_readme(self) -> None:
        """Verify Axiom-0 sentinel lines scoped strictly to README."""
        with tempfile.TemporaryDirectory() as td:
            base = pathlib.Path(td)
            ok_dir = base / "ok"
            ok_dir.mkdir()
            _mk_repo(
                ok_dir,
                readme=(
                    "# Tool\n\n"
                    "<!-- ATLAS-AXIOM0-NO-CLAUDE-BLOCK -->\n"
                    "> License notice.\n"
                    "<!-- /ATLAS-AXIOM0-NO-CLAUDE-BLOCK -->\n\n"
                    "See [CENTAUR.md](CENTAUR.md) and [AGENT.md](AGENT.md).\n"
                    "\n"
                    "## What We Cannot Say\n\n"
                    "Cannot verify runtime behavior.\n\n"
                    "- `certifies_zero_unknowns: false`\n"
                ),
            )
            rep_ok = m.check_repo_tiers(ok_dir, max_front_words=200,
                require_caveat=True)
            self.assertTrue(rep_ok["passed"], rep_ok["violations"])

            bad_dir = base / "bad"
            bad_dir.mkdir()
            _mk_repo(
                bad_dir,
                readme=(
                    "# Tool\n\n"
                    "<!-- ATLAS-AXIOM0-NO-CLAUDE-BLOCK --> trailing\n"
                    "See [CENTAUR.md](CENTAUR.md) and [AGENT.md](AGENT.md).\n"
                    "\n"
                    "## What We Cannot Say\n\n"
                    "Cannot verify runtime behavior.\n\n"
                    "- `certifies_zero_unknowns: false`\n"
                ),
            )
            rep_bad = m.check_repo_tiers(bad_dir, max_front_words=200,
                require_caveat=True)
            self.assertIn("HTML_COMMENT_FORBIDDEN", _codes(rep_bad))

            rev_dir = base / "rev"
            rev_dir.mkdir()
            _mk_corpus(rev_dir)
            rev_md = rev_dir / "review.md"
            rev_md.write_text(
                "<!-- ATLAS-AXIOM0-NO-CLAUDE-BLOCK -->\n" + _valid_md(),
                encoding="utf-8",
            )
            rep_rev = m.check_markdown_review(
                rev_md, max_facts=3, max_categories=2, max_universals=1
            )
            self.assertIn("HTML_COMMENT_FORBIDDEN", _codes(rep_rev))

    def test_cli_help_errors_and_check_json_roundtrip(self) -> None:
        """Verify CLI help errors and check JSON roundtrip."""
        proc = subprocess.run([sys.executable, "-B", "-W", "error",
            str(SCRIPT), "--help"], capture_output=True, text=True,
            check=False)
        self.assertEqual(proc.returncode, 0)
        rc_miss, rep_miss = _run_cli("check-markdown", "nonexistent.md")
        self.assertEqual(rc_miss, 2)
        self.assertIn("BUDGET_PARAMETER_INVALID", _codes(rep_miss))
        rc_neg0, rep_neg0 = _run_cli("check-markdown", "nonexistent.md",
            "--max-facts", "3", "--max-categories", "2", "--max-universals",
            "1", "--max-semicolons-per-item", "-0")
        self.assertEqual(rc_neg0, 2)
        self.assertIn("BUDGET_PARAMETER_INVALID", _codes(rep_neg0))

        with tempfile.TemporaryDirectory() as td:
            d = pathlib.Path(td)
            _mk_corpus(d)
            pj = d / "review.json"
            pj.write_text(json.dumps(_valid_json_obj()), encoding="utf-8")
            rc_j, rep_j = _run_cli("check-json", str(pj), "--max-facts", "3",
                "--max-categories", "2", "--max-universals", "1", "--json")
            self.assertEqual(rc_j, 0, rep_j["violations"])
            self.assertTrue(rep_j["passed"])


if __name__ == "__main__":
    unittest.main()
